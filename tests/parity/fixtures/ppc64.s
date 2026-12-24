.text
.abiversion 2
.global mix_ten, extend_signed, is_below, is_negative, read_quad, write_word, store_and_return

# Eight 64-bit integer register arguments (r3-r10) plus two stack arguments at 112(r1) and 120(r1).
.type mix_ten,@function
mix_ten:
    xor 3, 3, 4
    xor 3, 3, 5
    xor 3, 3, 6
    xor 3, 3, 7
    xor 3, 3, 8
    xor 3, 3, 9
    xor 3, 3, 10
    ld 11, 112(1)
    xor 3, 3, 11
    ld 11, 120(1)
    xor 3, 3, 11
    blr
.size mix_ten, .-mix_ten

.type extend_signed,@function
extend_signed:
    extsw 3, 3
    blr
.size extend_signed, .-extend_signed

.type is_below,@function
is_below:
    cmpld 3, 4
    li 3, 1
    blt 1f
    li 3, 0
1:
    blr
.size is_below, .-is_below

.type is_negative,@function
is_negative:
    cmpdi 3, 0
    li 3, 1
    blt 1f
    li 3, 0
1:
    blr
.size is_negative, .-is_negative

.type read_quad,@function
read_quad:
    ld 3, 0(3)
    blr
.size read_quad, .-read_quad

.type write_word,@function
write_word:
    stw 4, 0(3)
    blr
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    stw 3, 0(4)
    mr 3, 4
    blr
.size store_and_return, .-store_and_return
