/* Linker script snippet for STM32F411CEU6 (512 KB Flash, 128 KB SRAM)
 * Reserves 4 KB at the base of SRAM (0x20000000) as NOLOAD for SRAM PUF.
 */
MEMORY
{
  FLASH (rx)      : ORIGIN = 0x08000000, LENGTH = 512K
  PUF_SRAM (rw)   : ORIGIN = 0x20000000, LENGTH = 4K
  RAM (xrw)       : ORIGIN = 0x20001000, LENGTH = 124K
}

SECTIONS
{
  .puf_sram (NOLOAD) :
  {
    . = ALIGN(4);
    _spuf_sram = .;
    KEEP(*(.puf_sram))
    . = ALIGN(4);
    _epuf_sram = .;
  } > PUF_SRAM
}
