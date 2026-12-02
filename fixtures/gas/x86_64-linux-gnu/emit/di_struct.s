.struct 0
a:
.byte 0
b:
.word 0
c:
.struct c + 4
d:
.offset 64
e:
.text
.quad a, b, c, d, e
