.text
.global mix_ten, read_word, write_word
.type mix_ten,@function
mix_ten:
    xor 3, 3, 4
    xor 3, 3, 5
    xor 3, 3, 6
    xor 3, 3, 7
    xor 3, 3, 8
    xor 3, 3, 9
    xor 3, 3, 10
    lwz 11, 56(1)
    xor 3, 3, 11
    lwz 11, 60(1)
    xor 3, 3, 11
    blr
.size mix_ten, .-mix_ten

.type read_word,@function
read_word:
    lwz 3, 0(3)
    blr
.size read_word, .-read_word

.type write_word,@function
write_word:
    stw 4, 0(3)
    blr
.size write_word, .-write_word
