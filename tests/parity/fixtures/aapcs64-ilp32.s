.text
.global mix_ten, read_qword, write_word
.type mix_ten,%function
mix_ten:
    eor x0, x0, x1
    eor x0, x0, x2
    eor x0, x0, x3
    eor x0, x0, x4
    eor x0, x0, x5
    eor x0, x0, x6
    eor x0, x0, x7
    ldr w9, [sp]
    eor x0, x0, x9
    ldr w9, [sp, #4]
    eor x0, x0, x9
    ret
.size mix_ten, .-mix_ten

.type read_qword,%function
read_qword:
    ldr x0, [x0]
    ret
.size read_qword, .-read_qword

.type write_word,%function
write_word:
    str w1, [x0]
    ret
.size write_word, .-write_word
