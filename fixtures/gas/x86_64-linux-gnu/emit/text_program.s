	.text
	.globl func
func:
	push %rbp
	mov %rsp,%rbp
	mov $1,%eax
	add $4,%rax
	lea -8(%rbp),%rax
	nop
loop:
	inc %rax
	dec %rcx
	xor %edx,%edx
	pop %rbp
	leave
	ret
