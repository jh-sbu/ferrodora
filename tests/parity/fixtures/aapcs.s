.syntax unified
.arm
.text
.global mix_six, extend_signed, is_below, is_negative, read_word, write_word, store_and_return

// Four 32-bit integer register arguments (r0-r3) plus two stack arguments at [sp] and [sp, #4].
.type mix_six,%function
mix_six:
    eor r0, r0, r1
    eor r0, r0, r2
    eor r0, r0, r3
    ldr r12, [sp]
    eor r0, r0, r12
    ldr r12, [sp, #4]
    eor r0, r0, r12
    bx lr
.size mix_six, .-mix_six

.type extend_signed,%function
extend_signed:
    sxth r0, r0
    bx lr
.size extend_signed, .-extend_signed

.type is_below,%function
is_below:
    cmp r0, r1
    mov r0, #0
    movlo r0, #1
    bx lr
.size is_below, .-is_below

.type is_negative,%function
is_negative:
    cmp r0, #0
    mov r0, #0
    movlt r0, #1
    bx lr
.size is_negative, .-is_negative

.type read_word,%function
read_word:
    ldr r0, [r0]
    bx lr
.size read_word, .-read_word

.type write_word,%function
write_word:
    str r1, [r0]
    bx lr
.size write_word, .-write_word

.type store_and_return,%function
store_and_return:
    str r0, [r1]
    mov r0, r1
    bx lr
.size store_and_return, .-store_and_return
