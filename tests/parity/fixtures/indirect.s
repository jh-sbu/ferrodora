.global root
.type root,@function
.text
root:
    lea helper(%rip), %rax
    call *%rax
    mov $42, %eax
    ret
.size root, .-root

.type helper,@function
helper:
    mov $7, %eax
    ret
.size helper, .-helper
