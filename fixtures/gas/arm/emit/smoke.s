	.text
	.globl arm_smoke
arm_smoke:
	nop
	mov r0, r1
	add r2, r3, r4
	sub r5, r6, r7

	.data
	.globl arm_data
arm_data:
	.long 0x12345678
	.long ext_target

	.bss
	.globl arm_bss
arm_bss:
	.zero 8
