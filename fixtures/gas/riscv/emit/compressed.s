.text
.globl pack
pack:
    nop
    .option push
    .option rvc
    addi sp,sp,-16
    addi sp,sp,64
    addi a1,sp,12
    addi a1,zero,-4
    addi a1,zero,0
    addi a0,a0,0
    addi x0,x0,0
    addi x0,zero,1
    addi a1,a2,0
    addi a0,a0,-1
    addi a0,a0,-33
    addiw a0,a0,0
    addiw a0,zero,1
    li a0,0
    li a1,-32
    li a0,32
    li a0,4097
    lui s0,0xfffff
    mv a3,a2
    mv a3,zero
    mv zero,a3
    add a0,a0,a1
    add a0,a1,a0
    add a0,zero,a1
    add a0,a1,zero
    add a0,a0,zero
    addw a0,a1,a0
    sub a0,a0,a1
    subw a0,a0,a1
    or a0,a1,a0
    and a0,a0,a1
    xor a1,a0,a1
    slli a1,a1,63
    srli a1,a1,5
    srai a1,a1,32
    andi a2,a2,15
    ld a1,8(sp)
    sd ra,0(sp)
    lw a0,12(a1)
    sw a1,12(a2)
    fld fa0,16(sp)
    fsd fa1,24(a1)
    nop
    ebreak
    jr a0
    jalr ra
    jalr a2,0(a1)
    jalr zero,0(ra)
    jalr ra,0(t0)
    jalr ra,ra,0
    c.li a0,1
    li a0,0x100000001
    li a2,0x1234567800000045
    li a1,0x7fffffff
    sext.w a1,a1
    sub a0,a1,a0
    addi a0,a1,17
    flw fa0,12(a0)
    slli a1,a1,0
    lw t1,0(a1)
    fld fa0,8(a1)
    fsd fa0,8(sp)
    addi a0,a0,1024
    .option push
    .option norvc
    nop
    .option pop
    ret
    .option pop
    ret
