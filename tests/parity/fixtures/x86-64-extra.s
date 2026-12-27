.text
.global syscall_mix, entry_read, go_internal, go_abi0, win64_this_read, win64_this_write
.type syscall_mix,@function
syscall_mix:
    mov %rdi, %rax
    xor %rsi, %rax
    xor %rdx, %rax
    xor %r10, %rax
    xor %r8, %rax
    xor %r9, %rax
    ret
.size syscall_mix, .-syscall_mix

.type entry_read,@function
entry_read:
    mov (%rdx), %rax
    ret
.size entry_read, .-entry_read

.type go_internal,@function
go_internal:
    xor %rbx, %rax
    xor %rcx, %rax
    xor %rdi, %rax
    xor %rsi, %rax
    xor %r8, %rax
    xor %r9, %rax
    xor %r10, %rax
    xor %r11, %rax
    xor 8(%rsp), %rax
    ret
.size go_internal, .-go_internal

.type go_abi0,@function
go_abi0:
    mov 8(%rsp), %rax
    mov 16(%rsp), %rcx
    mov %rcx, (%rax)
    ret
.size go_abi0, .-go_abi0

.type win64_this_read,@function
win64_this_read:
    mov (%rcx), %rax
    ret
.size win64_this_read, .-win64_this_read

.type win64_this_write,@function
win64_this_write:
    mov %edx, (%rcx)
    ret
.size win64_this_write, .-win64_this_write
