.text
.globl scoped
scoped:
    addi sp,sp,-16
    addi a0,zero,7
    .option push
    .option norvc
    addi a1,zero,7
    .option pop
    ret
