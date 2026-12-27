.text
.set noreorder
.global mix_six, write_word
.type mix_six,@function
mix_six:
    xor $v0, $a0, $a1
    xor $v0, $v0, $a2
    xor $v0, $v0, $a3
    lw $t0, 16($sp)
    xor $v0, $v0, $t0
    lw $t0, 20($sp)
    jr $ra
    xor $v0, $v0, $t0
.size mix_six, .-mix_six

.type write_word,@function
write_word:
    jr $ra
    sw $a1, 0($a0)
.size write_word, .-write_word
