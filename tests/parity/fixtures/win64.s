.text
.global mix_six, extend_signed, is_below, is_negative, read_quad, write_word, store_and_return

# Four integer registers, then two stack arguments past the return
# address and the four eight-byte home slots.
mix_six:
    mov %rcx, %rax
    xor %rdx, %rax
    xor %r8, %rax
    xor %r9, %rax
    xor 40(%rsp), %rax
    xor 48(%rsp), %rax
    ret

extend_signed:
    movslq %ecx, %rax
    ret

is_below:
    cmp %edx, %ecx
    setb %al
    movzbl %al, %eax
    ret

is_negative:
    test %ecx, %ecx
    sets %al
    movzbl %al, %eax
    ret

read_quad:
    mov (%rcx), %rax
    ret

write_word:
    mov %edx, (%rcx)
    ret

store_and_return:
    mov %edx, (%rcx)
    mov %rcx, %rax
    ret
