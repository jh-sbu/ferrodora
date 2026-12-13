.global answer
.type answer,@function
.text
answer:
    mov $42, %eax
    jmp done
    nop
done:
    ret
.size answer, .-answer
