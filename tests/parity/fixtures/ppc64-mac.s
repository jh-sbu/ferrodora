.text
.global mix_ten, read_qword, write_word
.type mix_ten,@function
mix_ten:
    xor 3, 3, 4
    xor 3, 3, 5
    xor 3, 3, 6
    xor 3, 3, 7
    xor 3, 3, 8
    xor 3, 3, 9
    xor 3, 3, 10
    ld 11, 192(1)
    xor 3, 3, 11
    ld 11, 200(1)
    xor 3, 3, 11
    blr
.size mix_ten, .-mix_ten

.type read_qword,@function
read_qword:
    ld 3, 0(3)
    blr
.size read_qword, .-read_qword

.type write_word,@function
write_word:
    stw 4, 0(3)
    blr
.size write_word, .-write_word
