	.set noreorder
	.text
	.globl load_address
load_address:
	lui $2,%hi(target+0x18000)
	addiu $2,$2,%lo(target+0x18000)
	lui $3,%hi(target-4)
	lw $3,%lo(target-4)($3)
	j ext_fn+4
	nop
	.data
	.long target-8
