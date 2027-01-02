	.text
	.globl m68k_smoke
m68k_smoke:
	moveq #1,%d0
	move.l %d0,%d1
	nop
	rts

	.data
	.globl m68k_data
m68k_data:
	.long 0x11223344
	.long ext_target+4

	.bss
	.globl m68k_bss
m68k_bss:
	.zero 8
