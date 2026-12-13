.global narrow
.type narrow,@function
.text
narrow:
    movabs $0x102030405060708, %rax
    nop
    mov $0x1234, %eax
    ret
.size narrow, .-narrow
