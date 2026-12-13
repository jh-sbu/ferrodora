.text
.globl entry
entry:
.long 0x11223344
.section .text.second,"ax",@progbits
.p2align 4
.long 0x55667788
.data
.short 0xabcd
.bss
.p2align 3
.space 5
