.global root
.type root,@function
.text
root:
    cmp $3, %edi
    ja .Ldefault
    mov %edi, %eax
    jmp *.Ltable(,%rax,8)
.Lzero:
    mov $10, %eax
    ret
.Lone:
    mov $20, %eax
    ret
.Lthree:
    mov $30, %eax
    ret
.Ldefault:
    mov $40, %eax
    ret
.size root, .-root

.section .rodata
.p2align 3
.Ltable:
    .quad .Lzero, .Lone, .Lzero, .Lthree
