.text
.global mix_four, extend_signed, is_below, is_negative, read_word, write_word, store_and_return

# Four 32-bit stack arguments past the 4-byte return address.
.type mix_four,@function
mix_four:
    mov 4(%esp), %eax
    xor 8(%esp), %eax
    xor 12(%esp), %eax
    xor 16(%esp), %eax
    ret
.size mix_four, .-mix_four

.type extend_signed,@function
extend_signed:
    movswl 4(%esp), %eax
    ret
.size extend_signed, .-extend_signed

.type is_below,@function
is_below:
    mov 4(%esp), %eax
    cmp 8(%esp), %eax
    setb %al
    movzbl %al, %eax
    ret
.size is_below, .-is_below

.type is_negative,@function
is_negative:
    mov 4(%esp), %eax
    test %eax, %eax
    sets %al
    movzbl %al, %eax
    ret
.size is_negative, .-is_negative

.type read_word,@function
read_word:
    mov 4(%esp), %eax
    mov (%eax), %eax
    ret
.size read_word, .-read_word

.type write_word,@function
write_word:
    mov 4(%esp), %ecx
    mov 8(%esp), %edx
    mov %edx, (%ecx)
    ret
.size write_word, .-write_word

.type store_and_return,@function
store_and_return:
    mov 4(%esp), %ecx
    mov 8(%esp), %edx
    mov %edx, (%ecx)
    mov %ecx, %eax
    ret
.size store_and_return, .-store_and_return
