.global caller
.type caller,@function
.text
caller:
    call helper
    test %eax, %eax
    je .Ldone
    call helper
.Ldone:
    mov $42, %eax
    ret
.size caller, .-caller

.type helper,@function
helper:
    mov $7, %eax
    ret
.size helper, .-helper
