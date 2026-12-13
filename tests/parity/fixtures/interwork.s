.syntax unified
.text
.arm
mov r0, #42
bx lr
.word 0
.thumb
movs r0, #7
bx lr
.arm
mov r0, #9
bx lr
