	.text
	.globl main
main:
	push %rbp
	mov %rsp,%rbp
	call foo
	call ext
	jmp ext
	pop %rbp
	ret
	.globl foo
foo:
	ret
