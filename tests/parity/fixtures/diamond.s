.global diamond
.type diamond,@function
.text
diamond:
    test %edi, %edi
    je .Lzero
    mov $42, %eax
    jmp .Ldone
    nop
.Lzero:
    mov $42, %eax
.Ldone:
    ret
.size diamond, .-diamond
