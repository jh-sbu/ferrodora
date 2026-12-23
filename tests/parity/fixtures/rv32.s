.text
.option norvc
.global mix_ten, extend_signed, is_below, is_negative, read_word, write_word, store_and_return

// Eight 32-bit integer register arguments (a0-a7) plus two stack arguments at 0(sp) and 4(sp).
.type mix_ten,@function
mix_ten:
    xor a0, a0, a1
    xor a0, a0, a2
    xor a0, a0, a3
    xor a0, a0, a4
    xor a0, a0, a5
    xor a0, a0, a6
    xor a0, a0, a7
    lw t0, 0(sp)
    xor a0, a0, t0
    lw t0, 4(sp)
    xor a0, a0, t0
    ret
.size mix_ten, .-mix_ten

.type extend_signed,@function
extend_signed:
    slli a0, a0, 16
    srai a0, a0, 16
    ret
.size extend_signed, .-extend_signed

.type is_below,@function
is_below:
    sltu a0, a0, a1
    ret
.size is_below, .-is_below

.type is_negative,@function
is_negative:
    slt a0, a0, zero
    ret
.size is_negative, .-is_negative

.type read_word,@function
read_word:
    lw a0, 0(a0)
    ret
.size read_word, .-read_word

.type write_word,@function
write_word:
    sw a1, 0(a0)
    ret
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    sw a0, 0(a1)
    mv a0, a1
    ret
.size store_and_return, .-store_and_return
