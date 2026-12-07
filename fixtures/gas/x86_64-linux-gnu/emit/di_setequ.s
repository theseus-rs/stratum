.set foo, 5
.equ bar, foo + 2
.set wide, bar + 0x1122334455667700
.data
.byte foo, bar
.long wide - 0x1122334455667700
.quad wide
