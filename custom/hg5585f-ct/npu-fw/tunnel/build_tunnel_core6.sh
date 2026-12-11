#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT_DIR=${1:-"$SCRIPT_DIR"}
CLANG=${CLANG:-clang}
LD_LLD=${LD_LLD:-ld.lld}
OBJCOPY=${OBJCOPY:-llvm-objcopy}
OBJDUMP=${OBJDUMP:-llvm-objdump}
MAX_STACK_FRAME=${MAX_STACK_FRAME:-32768}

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
    -Wframe-larger-than=${MAX_STACK_FRAME} \
    -Wall -Wextra -Werror \
    -c "$SCRIPT_DIR/tunnel_core6.c" \
    -o "$OUT_DIR/tunnel_core6.o"

"$LD_LLD" \
    -m elf32lriscv \
    -T "$SCRIPT_DIR/tunnel_core6.ld" \
    --gc-sections \
    "$OUT_DIR/tunnel_core6.o" \
    -o "$OUT_DIR/tunnel_core6.elf"

"$OBJCOPY" -O binary "$OUT_DIR/tunnel_core6.elf" "$OUT_DIR/tunnel_core6.bin"
"$OBJDUMP" -d "$OUT_DIR/tunnel_core6.elf" > "$OUT_DIR/tunnel_core6.dis"

ENTRY_ADDR=$("$OBJDUMP" -f "$OUT_DIR/tunnel_core6.elf" | awk '/start address/{print $NF}')
echo "Built $OUT_DIR/tunnel_core6.bin ($(wc -c < "$OUT_DIR/tunnel_core6.bin") bytes, entry=$ENTRY_ADDR)"
echo "Max stack frame budget: ${MAX_STACK_FRAME} bytes"
awk -F '\t' '{ print $2 "\t" $1 }' "$OUT_DIR/tunnel_core6.su" | sort -nr | head -5
sha256sum "$OUT_DIR/tunnel_core6.bin"
