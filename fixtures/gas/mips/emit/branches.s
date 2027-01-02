	.set noreorder
	.text
	.globl branch_test
branch_test:
	beq $8,$9,forward
	nop
back:
	bne $8,$9,external+8
	nop
forward:
	bnez $8,back
	nop
	b external
	nop
	blt $8,$9,back
	nop
	bge $8,$9,external-4
	nop
