.text
.set noreorder
.global mix_ten, entry_read
.type mix_ten,@function
mix_ten:
    xor $v0, $a0, $a1
    xor $v0, $v0, $a2
    xor $v0, $v0, $a3
    xor $v0, $v0, $t0
    xor $v0, $v0, $t1
    xor $v0, $v0, $t2
    xor $v0, $v0, $t3
    lw $t4, 0($sp)
    xor $v0, $v0, $t4
    lw $t4, 4($sp)
    jr $ra
    xor $v0, $v0, $t4
.size mix_ten, .-mix_ten

.type entry_read,@function
entry_read:
    jr $ra
    lw $v0, 0($v0)
.size entry_read, .-entry_read
