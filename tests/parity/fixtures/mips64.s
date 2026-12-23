.text
.set noreorder
.global mix_ten, extend_signed, is_below, is_negative, read_quad, write_word, store_and_return

# Eight 64-bit integer register arguments ($4-$11) plus two stack arguments at 0($sp) and 8($sp).
.type mix_ten,@function
mix_ten:
    xor $v0, $4, $5
    xor $v0, $v0, $6
    xor $v0, $v0, $7
    xor $v0, $v0, $8
    xor $v0, $v0, $9
    xor $v0, $v0, $10
    xor $v0, $v0, $11
    ld $12, 0($sp)
    xor $v0, $v0, $12
    ld $12, 8($sp)
    xor $v0, $v0, $12
    jr $ra
    nop
.size mix_ten, .-mix_ten

.type extend_signed,@function
extend_signed:
    sll $v0, $4, 0
    daddiu $v0, $v0, 1
    jr $ra
    nop
.size extend_signed, .-extend_signed

.type is_below,@function
is_below:
    sltu $v0, $4, $5
    jr $ra
    nop
.size is_below, .-is_below

.type is_negative,@function
is_negative:
    slt $v0, $4, $zero
    jr $ra
    nop
.size is_negative, .-is_negative

.type read_quad,@function
read_quad:
    ld $v0, 0($4)
    jr $ra
    nop
.size read_quad, .-read_quad

.type write_word,@function
write_word:
    sw $5, 0($4)
    jr $ra
    nop
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    sw $4, 0($5)
    move $v0, $5
    jr $ra
    nop
.size store_and_return, .-store_and_return
