.text
.option rvc
li a0,4097
li a1,0xffffffff
flw fa1,12(a0)
fsw fa2,4(a1)
flw ft0,12(sp)
fsw ft1,16(sp)
fld ft0,8(sp)
fsd ft1,24(sp)
addi sp,sp,-16
slli a0,a0,31
srli a0,a0,1
c.srai a0,4
c.flw fa1,8(s0)
c.fsw fa1,8(s0)
c.flwsp fa1,8(sp)
c.fswsp fa1,8(sp)
.option norvc
nop
.option rvc
ret
