.text
.option pic
la a0,ext
lga a1,ext
lla a2,ext
.option nopic
la a3,ext
lga a4,ext
lw a5,ext
sw a5,ext,t0
flw fa0,ext,t0
fsw fa1,ext,t1
ret
