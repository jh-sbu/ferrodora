.text
.global mix_eight
.type mix_eight,@function
mix_eight:
    mov %rdi, %rax
    xor %rsi, %rax
    xor %rdx, %rax
    xor %rcx, %rax
    xor %r8, %rax
    xor %r9, %rax
    xor 8(%rsp), %rax
    xor 16(%rsp), %rax
    ret
.size mix_eight, .-mix_eight
