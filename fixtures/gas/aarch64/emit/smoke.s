	.text
	.globl aarch64_smoke
aarch64_smoke:
	nop
	add x0, x1, x2
	sub x3, x4, #7
	ret

	.data
	.globl aarch64_data
aarch64_data:
	.quad 0x1122334455667788
	.quad ext_target

	.bss
	.globl aarch64_bss
aarch64_bss:
	.zero 16
