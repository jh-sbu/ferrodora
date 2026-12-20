.text
.global extend_signed, is_below, is_negative, read_quad, write_word, store_and_return

.type extend_signed,@function
extend_signed:
    movslq %edi, %rax
    ret
.size extend_signed, .-extend_signed

.type is_below,@function
is_below:
    cmp %esi, %edi
    setb %al
    movzbl %al, %eax
    ret
.size is_below, .-is_below

.type is_negative,@function
is_negative:
    test %edi, %edi
    sets %al
    movzbl %al, %eax
    ret
.size is_negative, .-is_negative

.type read_quad,@function
read_quad:
    mov (%rdi), %rax
    ret
.size read_quad, .-read_quad

.type write_word,@function
write_word:
    mov %esi, (%rdi)
    ret
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    mov %esi, (%rdi)
    mov %rdi, %rax
    ret
.size store_and_return, .-store_and_return
