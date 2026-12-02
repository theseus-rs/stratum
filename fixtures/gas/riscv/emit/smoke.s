	.text
	.globl riscv_smoke
riscv_smoke:
	nop
	add a0, a1, a2
	addi a0, a0, 1
	ret

	.data
	.globl riscv_data
riscv_data:
	.quad 0x1122334455667788
	.quad ext_target

	.bss
	.globl riscv_bss
riscv_bss:
	.zero 16
