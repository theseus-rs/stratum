	.syntax unified
	.arch armv7-a
	.thumb
	.text
	.globl thumb_relax
thumb_relax:
	b .Lfar
	beq .Lfar
	bne.w .Lnear
.Lnear:
	b external
	beq external
	.space 2050
.Lfar:
	bgt .Lnear
	b .Lnear
	bx lr
