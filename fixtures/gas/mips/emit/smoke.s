	.module arch=mips32r2
	.set noreorder
	.text
	.globl mips_smoke
mips_smoke:
	addiu $2,$0,1
	j local
	nop
local:
	jr $31
	nop

	.data
	.globl mips_data
mips_data:
	.long 0x11223344
	.long ext_target+4

	.bss
	.globl mips_bss
mips_bss:
	.zero 8
