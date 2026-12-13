OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS
{
    /* Two-core image serves only Core 4 and Core 5. Core 6 is reserved
     * for the independent TUN3 tunnel offload payload at 0x84700000.
     */
    . = 0x84420000;
    .text : { *(.text.entry) *(.text .text.*) }
    .rodata : { *(.rodata .rodata.* .srodata .srodata.*) }
    .data : { *(.data .data.* .sdata .sdata.*) }
    .bss : { *(.bss .bss.* .sbss .sbss.* COMMON) }
    /DISCARD/ : { *(.comment) *(.riscv.attributes) }
    ASSERT(. <= 0x84520000, "payload exceeds 1 MiB")
    ASSERT(SIZEOF(.rodata) == 0, "audit must contain no read-only data")
    ASSERT(SIZEOF(.data) == 0, "audit must contain no initialized data")
    ASSERT(SIZEOF(.bss) == 0, "audit must contain no global mutable state")
}
