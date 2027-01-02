.text
.globl entry
entry:
    .p2align 3
    nop
    .p2align 4
next:
    .option push
    .option rvc
    .align 2
    nop
    .balign 8
done:
    ret
    .option pop
.size entry, .-entry
