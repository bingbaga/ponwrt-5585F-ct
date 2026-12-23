#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT_DIR=${1:-"$SCRIPT_DIR"}
CLANG=${CLANG:-clang}
LD_LLD=${LD_LLD:-ld.lld}
OBJCOPY=${OBJCOPY:-llvm-objcopy}
OBJDUMP=${OBJDUMP:-llvm-objdump}

mkdir -p "$OUT_DIR"

"$CLANG" \
    --target=riscv32 \
    -march=rv32imc_zicsr_zifencei \
    -mabi=ilp32 \
    -Os \
    -ffreestanding \
    -fno-builtin \
    -fno-pic \
    -fno-pie \
    -fno-stack-protector \
    -fno-jump-tables \
    -mno-relax \
    -fstack-usage \
    -Wall -Wextra -Werror \
    -c "$SCRIPT_DIR/diytun_npu_core6.c" \
    -o "$OUT_DIR/diytun_npu_core6.o"

"$LD_LLD" \
    -m elf32lriscv \
    -T "$SCRIPT_DIR/diytun_npu.ld" \
    --gc-sections \
    "$OUT_DIR/diytun_npu_core6.o" \
    -o "$OUT_DIR/diytun_npu_core6.elf"

"$OBJCOPY" -O binary "$OUT_DIR/diytun_npu_core6.elf" "$OUT_DIR/diytun_npu_core6.bin"
"$OBJDUMP" -d "$OUT_DIR/diytun_npu_core6.elf" > "$OUT_DIR/diytun_npu_core6.dis"

max_stack=$(awk '$2 ~ /^[0-9]+$/ { print $2 }' "$OUT_DIR/diytun_npu_core6.su" |
    sort -nr | head -n 1)
if [ -n "$max_stack" ] && [ "$max_stack" -gt 8192 ]; then
    echo "error: diytun_npu_core6 stack frame $max_stack exceeds 8 KiB single-frame guard" >&2
    exit 1
fi

ENTRY_ADDR=$("$OBJDUMP" -f "$OUT_DIR/diytun_npu_core6.elf" | awk '/start address/{print $NF}')
echo "Built $OUT_DIR/diytun_npu_core6.bin ($(wc -c < "$OUT_DIR/diytun_npu_core6.bin") bytes, entry=$ENTRY_ADDR, max stack ${max_stack:-unknown} bytes)"
sha256sum "$OUT_DIR/diytun_npu_core6.bin"
