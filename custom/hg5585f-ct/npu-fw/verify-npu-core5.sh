#!/bin/sh
# On-device verification script for HG5585F-CT dual-firmware NPU Core 5 Stage-0 PoC.
# Safe, read-only except for interactive PEEK32 mailbox requests in SHM 0x84600000.

set -eu

SHM_BASE=0x84600000

echo "=== 1. Kernel NPU boot log ==="
dmesg | grep -iE "airoha-npu|core5|MT7916 98K" | tail -n 15 || true

echo ""
echo "=== 2. NPU 8-Core BOOT_BASE / PC / WDT ==="
for i in 0 1 2 3 4 5 6 7; do
    bb=$(devmem $(printf "0x%x" $((0x1ec06020 + i * 4))))
    pc=$(devmem $(printf "0x%x" $((0x1ec05000 + i * 0x100))))
    wdt=$(devmem $(printf "0x%x" $((0x1ec10100 + i * 0x100))))
    printf "Core%d: BASE=%s PC=%s WDT=%s\n" "$i" "$bb" "$pc" "$wdt"
done

echo ""
echo "=== 3. Core 5 SHM Telemetry (0x84600000) ==="
magic=$(devmem 0x84600000)
hart=$(devmem 0x84600004)
abi=$(devmem 0x84600008)
hb1=$(devmem 0x8460000c)
sleep 1
hb2=$(devmem 0x8460000c)
delta=$((hb2 - hb1))
printf "magic=%s (expect 0x56584C4E) hart=%s (expect 5) abi=%s\n" "$magic" "$hart" "$abi"
printf "heartbeat: %s -> %s (delta=%d / sec)\n" "$hb1" "$hb2" "$delta"

if [ "$magic" != "0x56584C4E" ] || [ "$((hart))" -ne 5 ] || [ "$delta" -le 0 ]; then
    echo "FAIL: Core 5 custom firmware did not report expected heartbeat"
    exit 1
fi

if [ "${1:-}" = "--peek" ]; then
    echo ""
    echo "=== 4. Core 5 Bus Visibility Test (PEEK32 from NPU side) ==="
    for pair in \
        "QDMA0_GLO_CFG:0x1fb54004" \
        "QDMA1_GLO_CFG:0x1fb56004" \
        "FE_PCE_CFG:0x1fb50070" \
        "QDMA0_RX16_BASE:0x1fb54e00"; do
        name=${pair%%:*}
        addr=${pair#*:}
        arm_val=$(devmem "$addr")
        devmem 0x84600014 32 "$addr" >/dev/null
        devmem 0x84600018 32 0x00000000 >/dev/null
        devmem 0x84600010 32 0x00000001 >/dev/null
        sleep 1
        cmd_st=$(devmem 0x84600010)
        npu_val=$(devmem 0x84600018)
        cnt=$(devmem 0x8460001c)
        printf "%-16s (%s): ARM64=%s  NPU_Core5=%s  cmd=%s cnt=%s\n" \
            "$name" "$addr" "$arm_val" "$npu_val" "$cmd_st" "$cnt"
    done
fi

echo ""
echo "PASS: Core 5 dual-firmware PoC verified!"
