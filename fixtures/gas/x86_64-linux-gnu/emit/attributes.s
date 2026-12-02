	.data
	.weak wsym
wsym:
	.byte 1
	.globl g
	.type g,@object
	.size g,4
g:
	.long 0
	.set a, 5
	.local l
l:
	.byte 2
