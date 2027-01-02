	.set noreorder
	.text
	.globl load_address
load_address:
	lui $2,%hi(target+0x17fff)
	addiu $2,$2,%lo(target+0x17fff)
	lui $3,%hi(target-0x8001)
	lw $3,%lo(target-0x8001)($3)
	j ext_fn+8
	nop
	.data
	.long target-8
