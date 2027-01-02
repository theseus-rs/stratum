.text
.globl count
count:
    li a0,1
    addi a1,a1,-1
    bnez a1,count
    j exit
    nop
exit:
    beqz a0,external
    ret
