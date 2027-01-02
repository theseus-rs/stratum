.option rvc
.text
here:
    jal here
    jal ra,here
    c.jal here
    beq a0,zero,here
    beq zero,a0,here
    jal zero,here
    j here
    jal extern
    jal ra,extern
    c.jal extern
    beq a1,zero,extern
