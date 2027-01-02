.text
.option rvc
base:
    beqz a0,far
    bne a1,zero,far
    c.beqz a1,far
    beqz a1,mid
    j far
    jal far
    .space 300
mid:
    c.bnez a2,base
    .space 4096
far:
    c.bnez a3,base
    bne s1,s2,base
    j base
    ret
