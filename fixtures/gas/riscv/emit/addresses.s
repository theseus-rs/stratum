.text
.globl addresses
addresses:
    lui a0,%hi(ext+4)
    addi a0,a0,%lo(ext+4)
    sw a1,%lo(ext+4)(a0)
.Lpair:
    auipc t1,%pcrel_hi(ext+8)
    ld a2,%pcrel_lo(.Lpair)(t1)
    sw a2,%pcrel_lo(.Lpair)(t1)
    la a0,ext
    lla a1,ext+4
    .option push
    .option pic
    la a2,ext
    lla a3,ext
    .option norelax
    la a4,ext
    lla a5,ext
    call ext
    .option pop
    call t0,ext
    tail ext
    ret
