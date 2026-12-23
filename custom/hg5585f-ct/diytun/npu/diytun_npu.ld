OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS
{
    . = 0x84700000;
    .text : { *(.text.entry) *(.text .text.*) }
    .rodata : { *(.rodata .rodata.* .srodata .srodata.*) }
    .data : { *(.data .data.* .sdata .sdata.*) }
    .bss : { *(.bss .bss.* .sbss .sbss.* COMMON) }
    /DISCARD/ : { *(.comment) *(.riscv.attributes) }
    ASSERT(. <= 0x84800000, "diytun_npu_core6 exceeds 1 MiB tunnel_payload window")
    ASSERT(SIZEOF(.rodata) == 0, "diytun_npu_core6 must have zero .rodata (D-cache safety)")
    ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "diytun_npu_core6 must have zero .data/.bss")
}
