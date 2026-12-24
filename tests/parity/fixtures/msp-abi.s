.text
.global mix_six, read_word, write_word, store_and_return
.type mix_six,@function
mix_six:
    mov r2, r7
    xor r13, r12
    xor r14, r12
    xor r15, r12
    xor 2(r1), r12
    xor 4(r1), r12
    mov r7, r2
    ret
.size mix_six, .-mix_six

.type read_word,@function
read_word:
    mov @r12, r12
    ret
.size read_word, .-read_word

.type write_word,@function
write_word:
    mov r13, 0(r12)
    ret
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    mov r12, 0(r13)
    mov r13, r12
    ret
.size store_and_return, .-store_and_return
