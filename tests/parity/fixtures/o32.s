.text
.set noreorder
.global mix_six, extend_signed, is_below, is_negative, read_word, write_word, store_and_return

# Four 32-bit integer register arguments (a0-a3) plus two stack arguments at 16($sp) and 20($sp).
.type mix_six,@function
mix_six:
    xor $v0, $a0, $a1
    xor $v0, $v0, $a2
    xor $v0, $v0, $a3
    lw $t0, 16($sp)
    xor $v0, $v0, $t0
    lw $t0, 20($sp)
    xor $v0, $v0, $t0
    jr $ra
    nop
.size mix_six, .-mix_six

.type extend_signed,@function
extend_signed:
    sll $v0, $a0, 16
    sra $v0, $v0, 16
    jr $ra
    nop
.size extend_signed, .-extend_signed

.type is_below,@function
is_below:
    sltu $v0, $a0, $a1
    jr $ra
    nop
.size is_below, .-is_below

.type is_negative,@function
is_negative:
    slt $v0, $a0, $zero
    jr $ra
    nop
.size is_negative, .-is_negative

.type read_word,@function
read_word:
    lw $v0, 0($a0)
    jr $ra
    nop
.size read_word, .-read_word

.type write_word,@function
write_word:
    sw $a1, 0($a0)
    jr $ra
    nop
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    sw $a0, 0($a1)
    move $v0, $a1
    jr $ra
    nop
.size store_and_return, .-store_and_return
