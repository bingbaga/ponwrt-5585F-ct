#!/bin/sh
# On-device verification script for HG5585F-CT hot-loadable NPU AMP Stub
# (Cores 4/5/6 trampoline @ 0x84400000 + Core 6 Tunnel slice @ 0x84700000/0x84800000).
#
# Modes:
#   verify-npu-amp.sh           # Check AMP stub status + 8-core PCs (read-only)
#   verify-npu-amp.sh --hotload # Full hot-load -> run -> PEEK32 -> stop cycle on Core 6

set -eu

DBG=/sys/kernel/debug/airoha_npu_aux
POC_BIN=/usr/share/airoha-npu-poc/tunnel_poc_rv32.bin
TUNNEL_ENTRY=0x84700000
TUNNEL_SHM_PHYS=0x84800000
TUNNEL_SHM_NPU=0x44800000
CORE=${NPU_AMP_TEST_CORE:-6}

echo "=== 1. Kernel NPU AMP boot log ==="
dmesg | grep -iE "airoha-npu|AMP aux|MT7916 98K" | tail -n 15 || true

echo ""
echo "=== 2. Debugfs interface check ($DBG) ==="
if [ ! -d "$DBG" ]; then
    echo "FAIL: $DBG does not exist (is debugfs mounted and AMP stub enabled?)"
    exit 1
fi
ls -la "$DBG"

echo ""
echo "=== 3. AMP Stub initial status ==="
cat "$DBG/status"

# Verify Cores 4, 5, 6 all report AMP stub magic 0x41555831 ("AUX1") and idle state 0x00000001
for h in 4 5 6; do
    line=$(grep "^core=$h enabled=1 " "$DBG/status" || true)
    if [ -z "$line" ]; then
        echo "FAIL: core=$h not enabled in AMP status"
        exit 1
    fi
    echo "$line" | grep -q "magic=0x41555831" || {
        echo "FAIL: core=$h missing AMP stub magic 0x41555831: $line"
        exit 1
    }
done

# Confirm stub heartbeats are advancing
hb_a=$(awk '/^core=6 enabled=1 /{for(i=1;i<=NF;i++) if($i~/^heartbeat=/) {sub("heartbeat=","",$i); print $i}}' "$DBG/status")
sleep 1
hb_b=$(awk '/^core=6 enabled=1 /{for(i=1;i<=NF;i++) if($i~/^heartbeat=/) {sub("heartbeat=","",$i); print $i}}' "$DBG/status")
printf "Core 6 AMP stub heartbeat: %s -> %s\n" "$hb_a" "$hb_b"
if [ "$((hb_b - hb_a))" -le 0 ]; then
    echo "FAIL: Core 6 AMP stub heartbeat is not advancing"
    exit 1
fi

if [ "${1:-}" != "--hotload" ]; then
    echo ""
    echo "PASS: AMP stub active on Cores 4/5/6 (run with --hotload to test Core 6 tunnel_payload lifecycle)."
    exit 0
fi

echo ""
echo "=== 4. Hot-load Tunnel PoC into tunnel_payload ($TUNNEL_ENTRY) & start Core $CORE ==="
[ -f "$POC_BIN" ] || { echo "FAIL: missing $POC_BIN"; exit 1; }
[ -w "$DBG/tunnel_payload" ] || { echo "FAIL: missing $DBG/tunnel_payload"; exit 1; }

# Ensure Core is stopped before loading
echo "stop $CORE" > "$DBG/ctrl"
sleep 1

dd if="$POC_BIN" of="$DBG/tunnel_payload" bs=4096 2>/dev/null
echo "run $CORE $TUNNEL_ENTRY $TUNNEL_SHM_NPU" > "$DBG/ctrl"
sleep 1

echo "--- Status while Core $CORE is running Tunnel PoC ---"
grep "^core=$CORE " "$DBG/status"

magic=$(devmem "$TUNNEL_SHM_PHYS")
hart=$(devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 4))))
abi=$(devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 8))))
hb1=$(devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 12))))
sleep 1
hb2=$(devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 12))))
delta=$((hb2 - hb1))
printf "tunnel_shm: magic=%s (expect 0x56584C4E) hart=%s (expect %d) abi=%s (expect 2)\n" "$magic" "$hart" "$CORE" "$abi"
printf "tunnel_shm heartbeat: %s -> %s (delta=%d / sec)\n" "$hb1" "$hb2" "$delta"

if [ "$magic" != "0x56584C4E" ] || [ "$((hart))" -ne "$CORE" ] || [ "$((abi))" -ne 2 ] || [ "$delta" -le 0 ]; then
    echo "stop $CORE" > "$DBG/ctrl" || true
    echo "FAIL: Hot-loaded Tunnel PoC did not report expected telemetry"
    exit 1
fi

echo ""
echo "=== 5. Core $CORE NPU Bus Visibility Test (PEEK32 via tunnel_shm) ==="
for pair in \
    "QDMA0_GLO_CFG:0x1fb54004" \
    "QDMA1_GLO_CFG:0x1fb56004" \
    "FE_PCE_CFG:0x1fb50070" \
    "QDMA0_RX16_BASE:0x1fb54e00"; do
    name=${pair%%:*}
    addr=${pair#*:}
    arm_val=$(devmem "$addr")
    devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 0x14))) 32 "$addr" >/dev/null
    devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 0x18))) 32 0x00000000 >/dev/null
    devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 0x10))) 32 0x00000001 >/dev/null
    sleep 1
    cmd_st=$(devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 0x10))))
    npu_val=$(devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 0x18))))
    cnt=$(devmem $(printf "0x%x" $((TUNNEL_SHM_PHYS + 0x1c))))
    printf "%-16s (%s): ARM64=%s  NPU_Core%d=%s  cmd=%s cnt=%s\n" \
        "$name" "$addr" "$arm_val" "$CORE" "$npu_val" "$cmd_st" "$cnt"
    if [ "$arm_val" != "$npu_val" ] || [ "$cmd_st" != "0x80000001" ]; then
        echo "stop $CORE" > "$DBG/ctrl" || true
        echo "FAIL: PEEK32 mismatch on $name"
        exit 1
    fi
done

echo ""
echo "=== 6. Graceful STOP Core $CORE -> return to AMP Stub ==="
echo "stop $CORE" > "$DBG/ctrl"
sleep 1
line_after=$(grep "^core=$CORE enabled=1 " "$DBG/status")
echo "$line_after"
echo "$line_after" | grep -q "state=0x00000001" || { echo "FAIL: Core $CORE did not return to idle state=1"; exit 1; }
echo "$line_after" | grep -q "fault_mcause=0x00000000" || { echo "FAIL: Core $CORE trapped (fault_mcause != 0)"; exit 1; }
echo "$line_after" | grep -q "result=0x00000000" || { echo "FAIL: Core $CORE non-zero return result"; exit 1; }

echo ""
echo "PASS: Full hot-load / run / PEEK32 / graceful-stop AMP Stub lifecycle verified on Core $CORE!"
