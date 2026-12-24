.text
.global mix_ten, extend_signed, is_below, is_negative, read_word, write_word, store_and_return
.type mix_ten,@function
mix_ten:
    xor $a0, $a0, $a1
    xor $a0, $a0, $a2
    xor $a0, $a0, $a3
    xor $a0, $a0, $a4
    xor $a0, $a0, $a5
    xor $a0, $a0, $a6
    xor $a0, $a0, $a7
.if WIDE
    ld.d $t0, $sp, 0
    xor $a0, $a0, $t0
    ld.d $t0, $sp, 8
.else
    ld.w $t0, $sp, 0
    xor $a0, $a0, $t0
    ld.w $t0, $sp, 4
.endif
    xor $a0, $a0, $t0
    ret
.size mix_ten, .-mix_ten

.type extend_signed,@function
extend_signed:
.if WIDE
    slli.w $a0, $a0, 0
.else
    ext.w.h $a0, $a0
.endif
    ret
.size extend_signed, .-extend_signed

.type is_below,@function
is_below:
    sltu $a0, $a0, $a1
    ret
.size is_below, .-is_below

.type is_negative,@function
is_negative:
    slt $a0, $a0, $zero
    ret
.size is_negative, .-is_negative

.type read_word,@function
read_word:
.if WIDE
    ld.d $a0, $a0, 0
.else
    ld.w $a0, $a0, 0
.endif
    ret
.size read_word, .-read_word

.type write_word,@function
write_word:
    st.w $a1, $a0, 0
    ret
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    st.w $a0, $a1, 0
    move $a0, $a1
    ret
.size store_and_return, .-store_and_return
