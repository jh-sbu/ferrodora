.text
.global mix_ten, extend_signed, is_below, is_negative, read_quad, write_word, store_and_return

// Eight 64-bit integer register arguments (x0-x7) plus two stack arguments at [sp] and [sp, #8].
.type mix_ten,@function
mix_ten:
    eor x0, x0, x1
    eor x0, x0, x2
    eor x0, x0, x3
    eor x0, x0, x4
    eor x0, x0, x5
    eor x0, x0, x6
    eor x0, x0, x7
    ldr x9, [sp]
    eor x0, x0, x9
    ldr x9, [sp, #8]
    eor x0, x0, x9
    ret
.size mix_ten, .-mix_ten

.type extend_signed,@function
extend_signed:
    sxtw x0, w0
    ret
.size extend_signed, .-extend_signed

.type is_below,@function
is_below:
    cmp w0, w1
    cset w0, lo
    ret
.size is_below, .-is_below

.type is_negative,@function
is_negative:
    cmp w0, #0
    cset w0, lt
    ret
.size is_negative, .-is_negative

.type read_quad,@function
read_quad:
    ldr x0, [x0]
    ret
.size read_quad, .-read_quad

.type write_word,@function
write_word:
    str w1, [x0]
    ret
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    str w0, [x1]
    mov x0, x1
    ret
.size store_and_return, .-store_and_return
