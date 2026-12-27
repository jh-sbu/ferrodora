.text
.set noreorder
.global o64_mix, n32_mix, write_word
.type o64_mix,@function
o64_mix:
    xor $v0, $a0, $a1
    xor $v0, $v0, $a2
    xor $v0, $v0, $a3
    ld $12, 32($sp)
    xor $v0, $v0, $12
    ld $12, 40($sp)
    jr $ra
    xor $v0, $v0, $12
.size o64_mix, .-o64_mix

.type n32_mix,@function
n32_mix:
    xor $v0, $a0, $a1
    xor $v0, $v0, $a2
    xor $v0, $v0, $a3
    xor $v0, $v0, $8
    xor $v0, $v0, $9
    xor $v0, $v0, $10
    xor $v0, $v0, $11
    ld $12, 0($sp)
    xor $v0, $v0, $12
    ld $12, 8($sp)
    jr $ra
    xor $v0, $v0, $12
.size n32_mix, .-n32_mix

.type write_word,@function
write_word:
    jr $ra
    sw $a1, 0($a0)
.size write_word, .-write_word
