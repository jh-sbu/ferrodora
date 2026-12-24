.text
.global mix_eight, read_word, write_word, store_and_return
.type mix_eight,#function
mix_eight:
    xor %o0, %o1, %o0
    xor %o0, %o2, %o0
    xor %o0, %o3, %o0
    xor %o0, %o4, %o0
    xor %o0, %o5, %o0
.if WIDE
    ldx [%sp+0x8af], %o1
    xor %o0, %o1, %o0
    ldx [%sp+0x8b7], %o1
.else
    ld [%sp+0x5c], %o1
    xor %o0, %o1, %o0
    ld [%sp+0x60], %o1
.endif
    retl
    xor %o0, %o1, %o0
.size mix_eight, .-mix_eight

.type read_word,#function
read_word:
    retl
.if WIDE
    ldx [%o0], %o0
.else
    ld [%o0], %o0
.endif
.size read_word, .-read_word

.type write_word,#function
write_word:
    retl
    st %o1, [%o0]
.size write_word, .-write_word

.type store_and_return,#function
store_and_return:
    st %o0, [%o1]
    retl
    mov %o1, %o0
.size store_and_return, .-store_and_return

.if WIDE
.global window_xor
.type window_xor,#function
window_xor:
    save %sp, -176, %sp
    xor %i0, %i1, %i0
    ret
    restore
.size window_xor, .-window_xor
.endif
