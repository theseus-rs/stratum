	.syntax unified
	.arch armv7-a
	.thumb
	.text
	.globl thumb_branches
thumb_branches:
	b .Lnext
	nop
.Lnext:
	beq .Lthumb_local
	b.w .Lnext
.Lthumb_local:
	bl .Lnext
	bl ext_target+4
	bx lr
