.text
.global store_mix, store_word
.type store_mix,#function
store_mix:
    xor %g2, %g3, %o0
    xor %o0, %g4, %o0
    xor %o0, %g5, %o0
    xor %o0, %g6, %o0
    ldx [%sp+0x8af], %o1
    xor %o0, %o1, %o0
    ldx [%sp+0x8b7], %o1
    xor %o0, %o1, %o0
    retl
    stx %o0, [%g1]
.size store_mix, .-store_mix

.type store_word,#function
store_word:
    retl
    st %g2, [%g1]
.size store_word, .-store_word
