ENTRY(reset)
SECTIONS {
  . = 0x00000000;
  .vectors : { KEEP(*(.vectors)) }
  .text : { *(.text*) *(.rodata*) }
}
