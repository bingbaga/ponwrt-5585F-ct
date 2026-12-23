#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_dir=${1:-/data/tmp/npu-audit-build}
install -d "$output_dir"

common_flags="-Os -ffreestanding -fno-builtin -fno-common -fno-pic -fno-pie
	-fno-stack-protector -fno-jump-tables
	-fno-asynchronous-unwind-tables -fno-unwind-tables -mno-relax
	-msmall-data-limit=0 -fstack-usage -Wall -Wextra -Werror"

if command -v "${CLANG:-clang}" >/dev/null 2>&1 &&
   command -v "${LD_LLD:-ld.lld}" >/dev/null 2>&1 &&
   command -v "${OBJCOPY:-llvm-objcopy}" >/dev/null 2>&1 &&
   command -v "${OBJDUMP:-llvm-objdump}" >/dev/null 2>&1; then
	clang=${CLANG:-clang}
	ld_lld=${LD_LLD:-ld.lld}
	objcopy=${OBJCOPY:-llvm-objcopy}
	objdump=${OBJDUMP:-llvm-objdump}
	"$clang" --target=riscv32 -march=rv32imc_zicsr_zifencei -mabi=ilp32 \
		$common_flags -c "$script_dir/npu_audit.c" \
		-o "$output_dir/npu_audit.o"
	"$ld_lld" -m elf32lriscv -T "$script_dir/npu_audit.ld" \
		--gc-sections "$output_dir/npu_audit.o" -o "$output_dir/npu_audit.elf"
else
	tool_prefix=${RV32_TOOLCHAIN:-}
	if [ -z "$tool_prefix" ]; then
		for candidate in riscv64-unknown-elf- riscv32-unknown-elf- \
			riscv64-linux-gnu- riscv32-linux-gnu-; do
			if command -v "${candidate}gcc" >/dev/null 2>&1; then
				tool_prefix=$candidate
				break
			fi
		done
	fi
	[ -n "$tool_prefix" ] || {
		echo "error: clang/ld.lld unavailable and no RISC-V GCC was found" >&2
		exit 1
	}
	command -v "${tool_prefix}gcc" >/dev/null 2>&1 || {
		echo "error: clang/ld.lld unavailable and ${tool_prefix}gcc not found" >&2
		exit 1
	}
	compiler="${tool_prefix}gcc"
	objcopy="${tool_prefix}objcopy"
	objdump="${tool_prefix}objdump"
	"$compiler" -march=rv32imc_zicsr_zifencei -mabi=ilp32 \
		$common_flags -fno-tree-switch-conversion -nostdlib -nostartfiles \
		-Wl,-T,"$script_dir/npu_audit.ld" -Wl,--gc-sections \
		"$script_dir/npu_audit.c" -o "$output_dir/npu_audit.elf"
fi

max_stack=$(awk '$2 ~ /^[0-9]+$/ { print $2 }' "$output_dir/npu_audit.su" |
	sort -nr | head -n 1)
if [ -n "$max_stack" ] && [ "$max_stack" -gt 8192 ]; then
	echo "error: stack frame $max_stack exceeds the 8 KiB single-frame guard (16 KiB AMP call-chain budget)" >&2
	exit 1
fi

"$objcopy" -O binary "$output_dir/npu_audit.elf" "$output_dir/npu_audit.bin"
"$objdump" -d "$output_dir/npu_audit.elf" > "$output_dir/npu_audit.dis"
"$objdump" -h "$output_dir/npu_audit.elf" > "$output_dir/npu_audit.sections"

for section in .rodata .srodata .data .sdata .bss .sbss; do
	section_size=$(awk -v name="$section" '$2 == name { print $3; exit }' \
		"$output_dir/npu_audit.sections")
	if [ -n "$section_size" ] && [ "$section_size" != "00000000" ]; then
		echo "error: non-zero $section is forbidden ($section_size bytes)" >&2
		exit 1
	fi
done

${HOST_CC:-cc} -std=c11 -O2 -Wall -Wextra -Werror \
	"$script_dir/audit_selftest.c" -o "$output_dir/audit_selftest"
"$output_dir/audit_selftest"

printf 'Built %s (%s bytes, max stack %s bytes)\n' "$output_dir/npu_audit.bin" \
	"$(wc -c < "$output_dir/npu_audit.bin")" "${max_stack:-unknown}"
sha256sum "$output_dir/npu_audit.bin"
