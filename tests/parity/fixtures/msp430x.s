.text
.global write_word, store_and_return, write_pair
# LLVM MC lacks the large-model MOVA and RETA mnemonics.
.type write_word,@function
write_word:
    mov r13, 0(r12)
    .short 0x0110  ; RETA
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    mov r12, 0(r13)
    .short 0x0dcc  ; MOVA R13, R12
    .short 0x0110
.size store_and_return, .-store_and_return

.type write_pair,@function
write_pair:
    mov r13, 0(r12)
    mov r15, 0(r14)
    .short 0x0110
.size write_pair, .-write_pair
