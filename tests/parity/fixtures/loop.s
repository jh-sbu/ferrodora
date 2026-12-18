.global countdown
.type countdown,@function
.text
countdown:
    mov $42, %eax
.Lloop:
    dec %edi
    jnz .Lloop
    ret
.size countdown, .-countdown
