.option rvc
.text
.globl test
test:
    beqz a0,.Lout
    bne a1,zero,.Lout
    beq zero,a1,.Lout
    beqz t0,.Lout
    c.j .Lout
    j .Lout
    jal zero,.Lout
    jal .Lout
    c.beqz a1,test
    bnez s1,test
    c.j test
.Lout:
    beqz a1,ext
    j ext
    c.j ext
    c.beqz a2,ext
    bne a0,a1,ext
    ret
