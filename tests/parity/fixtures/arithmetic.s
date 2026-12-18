.global root
.type root,@function
.text
root:
    mov $7, %ecx
    imul $6, %ecx, %eax
    add $1, %eax
    xor $1, %eax
    ret
.size root, .-root
