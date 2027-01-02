.text
    lui a1,%hi(ext+0x9876)
    addi a1,a1,%lo(ext+0x9876)
    addi a1,a1,%lo(ext-4)
    sw a2,%lo(ext+0x9876)(a1)
    auipc a1,%pcrel_hi(ext+0x9876)
    auipc a1,%got_pcrel_hi(ext)
    call ext+4
    la a2,ext+0x9876
    lui a0,%tprel_hi(tls+0x1234)
    add a0,a0,tp,%tprel_add(tls)
    addi a0,a0,%tprel_lo(tls+0x1234)
    sw a1,%tprel_lo(tls+0x1234)(tp)
    ret
