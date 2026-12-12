.text
.global entry
entry:
.byte 0x11, 0x22
.section .text.second,"ax",@progbits
.p2align 2
.byte 0x33, 0x44
.data
.byte 0x55, 0x66, 0x77
.bss
.p2align 2
.space 3
