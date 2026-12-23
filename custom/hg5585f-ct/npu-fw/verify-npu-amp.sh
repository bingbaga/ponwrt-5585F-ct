#!/bin/sh
# On-device verification script for HG5585F-CT hot-loadable NPU AMP Stub
# (Cores 4/5/6/7 trampoline @ 0x84400000 + Core 6 Tunnel slice @ 0x84700000/0x84800000).
#
# Modes:
#   verify-npu-amp.sh           # Check AMP stub status + 8-core PCs (read-only)
#   verify-npu-amp.sh --hotload # Full hot-load -> run -> PEEK32 -> stop cycle on Core 6

set -eu

DBG=${NPU_AMP_DEBUGFS:-/sys/kernel/debug/airoha_npu_aux}
POC_BIN=/usr/share/airoha-npu-poc/tunnel_poc_rv32.bin
TUNNEL_ENTRY=0x84700000
TUNNEL_SHM_NPU=0x44800000
CORE=${NPU_AMP_TEST_CORE:-6}
CORE_STARTED=0

shm_read32() {
    offset=$(( $1 ))
    bytes=$(dd if="$DBG/tunnel_shm" bs=1 skip="$offset" count=4 2>/dev/null |
            hexdump -v -e '1/1 "%02x"' | tr -d ' \n')
    [ "${#bytes}" -eq 8 ] || {
        echo "FAIL: short read from $DBG/tunnel_shm offset $offset" >&2
        return 1
    }
    b0=${bytes%??????}
    b1=${bytes#??}
    b1=${b1%????}
    b2=${bytes#????}
    b2=${b2%??}
    b3=${bytes#??????}
    printf '0x%08x\n' "$(( 0x$b0 | (0x$b1 << 8) |
                           (0x$b2 << 16) | (0x$b3 << 24) ))"
}

shm_write32() {
    offset=$(( $1 ))
    value=$2
    value=$((value & 0xffffffff))
    b0=$((value & 0xff))
    b1=$(((value >> 8) & 0xff))
    b2=$(((value >> 16) & 0xff))
    b3=$(((value >> 24) & 0xff))
    printf "\\$(printf '%03o' "$b0")\\$(printf '%03o' "$b1")\\$(printf '%03o' "$b2")\\$(printf '%03o' "$b3")" |
        dd of="$DBG/tunnel_shm" bs=1 seek="$offset" count=4 conv=notrunc 2>/dev/null
}

stop_core() {
    [ "$CORE_STARTED" -eq 1 ] || return 0
    echo "stop $CORE" > "$DBG/ctrl"
    CORE_STARTED=0
}

cleanup() {
    stop_core >/dev/null 2>&1 || true
}

if [ "${1:-}" = "--self-test-shm" ]; then
    case "$DBG" in
        /data/tmp/*) ;;
        *)
            echo "FAIL: --self-test-shm requires NPU_AMP_DEBUGFS below /data/tmp" >&2
            exit 2
            ;;
    esac
    [ -f "$DBG/tunnel_shm" ] || {
        echo "FAIL: missing scoped tunnel_shm test file" >&2
        exit 2
    }
    shm_write32 0x10 0x89abcdef
    [ "$(shm_read32 0x10)" = "0x89abcdef" ] || {
        echo "FAIL: tunnel_shm 32-bit I/O round trip" >&2
        exit 1
    }
    echo "PASS: tunnel_shm 32-bit I/O round trip"
    exit 0
fi

echo "=== 1. Kernel NPU AMP boot log ==="
dmesg | grep -iE "airoha-npu|AMP aux|MT7916 98K" | tail -n 15 || true

echo ""
echo "=== 2. Debugfs interface check ($DBG) ==="
if [ ! -d "$DBG" ]; then
    echo "FAIL: $DBG does not exist (is debugfs mounted and AMP stub enabled?)"
    exit 1
fi
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
ls -la "$DBG"

echo ""
echo "=== 3. AMP Stub initial status ==="
cat "$DBG/status"

# Verify Cores 4, 5, 6, 7 all report AMP stub magic 0x41555831 ("AUX1").
# Individual cores may be idle (state=0x00000001) or running (state=0x00000002).
for h in 4 5 6 7; do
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

# Confirm stub heartbeats are advancing on every idle AMP core (at least Core 7 when unused).
hb_checked=0
for h in 4 5 6 7; do
    line=$(grep "^core=$h enabled=1 " "$DBG/status" || true)
    echo "$line" | grep -q "state=0x00000001" || continue
    hb_a=$(awk -v c="^core=$h enabled=1 " '$0 ~ c {for(i=1;i<=NF;i++) if($i~/^heartbeat=/) {sub("heartbeat=","",$i); print $i}}' "$DBG/status")
    sleep 1
    hb_b=$(awk -v c="^core=$h enabled=1 " '$0 ~ c {for(i=1;i<=NF;i++) if($i~/^heartbeat=/) {sub("heartbeat=","",$i); print $i}}' "$DBG/status")
    printf "Core %d AMP stub heartbeat: %s -> %s\n" "$h" "$hb_a" "$hb_b"
    if [ "$((hb_b - hb_a))" -le 0 ]; then
        echo "FAIL: Core $h AMP stub heartbeat is not advancing"
        exit 1
    fi
    hb_checked=$((hb_checked + 1))
done
if [ "$hb_checked" -eq 0 ] && [ "${1:-}" != "--hotload" ]; then
    echo "WARN: no idle AMP core found to verify stub heartbeat (all cores currently running workloads)"
fi

if [ "${1:-}" != "--hotload" ]; then
    echo ""
    echo "PASS: AMP stub active on Cores 4/5/6/7 (run with --hotload to test Core 6 tunnel_payload lifecycle)."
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
CORE_STARTED=1
echo "run $CORE $TUNNEL_ENTRY $TUNNEL_SHM_NPU" > "$DBG/ctrl"
sleep 1

echo "--- Status while Core $CORE is running Tunnel PoC ---"
grep "^core=$CORE " "$DBG/status"

magic=$(shm_read32 0x00)
hart=$(shm_read32 0x04)
abi=$(shm_read32 0x08)
hb1=$(shm_read32 0x0c)
sleep 1
hb2=$(shm_read32 0x0c)
delta=$((hb2 - hb1))
printf "tunnel_shm: magic=%s (expect 0x56584C4E) hart=%s (expect %d) abi=%s (expect 2)\n" "$magic" "$hart" "$CORE" "$abi"
printf "tunnel_shm heartbeat: %s -> %s (delta=%d / sec)\n" "$hb1" "$hb2" "$delta"

if [ "$magic" != "0x56584C4E" ] || [ "$((hart))" -ne "$CORE" ] || [ "$((abi))" -ne 2 ] || [ "$delta" -le 0 ]; then
    stop_core || true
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
    arm_val=$(shm_read32 0x1c)
    shm_write32 0x14 "$addr"
    shm_write32 0x18 0x00000000
    shm_write32 0x10 0x00000001
    sleep 1
    cmd_st=$(shm_read32 0x10)
    npu_val=$(shm_read32 0x18)
    cnt=$(shm_read32 0x1c)
    printf "%-16s (%s): ARM64=%s  NPU_Core%d=%s  cmd=%s cnt=%s\n" \
        "$name" "$addr" "$arm_val" "$CORE" "$npu_val" "$cmd_st" "$cnt"
    if [ "$arm_val" != "$npu_val" ] || [ "$cmd_st" != "0x80000001" ]; then
        stop_core || true
        echo "FAIL: PEEK32 mismatch on $name"
        exit 1
    fi
done

echo ""
echo "=== 6. Graceful STOP Core $CORE -> return to AMP Stub ==="
stop_core
sleep 1
line_after=$(grep "^core=$CORE enabled=1 " "$DBG/status")
echo "$line_after"
echo "$line_after" | grep -q "state=0x00000001" || { echo "FAIL: Core $CORE did not return to idle state=1"; exit 1; }
echo "$line_after" | grep -q "fault_mcause=0x00000000" || { echo "FAIL: Core $CORE trapped (fault_mcause != 0)"; exit 1; }
echo "$line_after" | grep -q "result=0x00000000" || { echo "FAIL: Core $CORE non-zero return result"; exit 1; }

echo ""
echo "PASS: Full hot-load / run / PEEK32 / graceful-stop AMP Stub lifecycle verified on Core $CORE!"
