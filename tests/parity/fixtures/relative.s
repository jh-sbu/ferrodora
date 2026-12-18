.global root
.type root,@function
.text
root:
    cmp $4, %edi
    jae .Ldefault
    mov %edi, %eax
    lea .Ltable(%rip), %rdx
    movslq (%rdx,%rax,4), %rax
    add %rdx, %rax
    jmp *%rax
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
.p2align 2
.Ltable:
    .long .Lzero-.Ltable, .Lone-.Ltable, .Lzero-.Ltable, .Lthree-.Ltable
