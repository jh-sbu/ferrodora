.text
.global _mix, _read_word, _write_word, _store_and_return

# FLAG 0 = stdcall, 1 = fastcall, 2 = thiscall, 3 = cdecl.
.macro stack_return bytes
.if FLAG == 3
    ret
.else
    ret $\bytes
.endif
.endm

_mix:
.if FLAG == 0 || FLAG == 3
    mov 4(%esp), %eax
    xor 8(%esp), %eax
    xor 12(%esp), %eax
    xor 16(%esp), %eax
    stack_return 16
.elseif FLAG == 1
    mov %ecx, %eax
    xor %edx, %eax
    xor 4(%esp), %eax
    xor 8(%esp), %eax
    ret $8
.else
    mov (%ecx), %eax
    xor 4(%esp), %eax
    ret $4
.endif

.p2align 5
_read_word:
.if FLAG == 2
    # Exchange the member with a stack parameter, returning its old value.
    mov (%ecx), %eax
    mov 4(%esp), %edx
    mov %edx, (%ecx)
    ret $4
.elseif FLAG == 0 || FLAG == 3
    mov 4(%esp), %ecx
    mov (%ecx), %eax
    stack_return 4
.else
    mov (%ecx), %eax
    ret
.endif

.macro store
.if FLAG == 0 || FLAG == 3
    mov 4(%esp), %ecx
    mov 8(%esp), %edx
.elseif FLAG == 2
    mov 4(%esp), %edx
.endif
    mov %edx, (%ecx)
.endm

.macro cleanup
.if FLAG == 0 || FLAG == 3
    stack_return 8
.elseif FLAG == 1
    ret
.else
    ret $4
.endif
.endm

.p2align 4
_write_word:
    store
    cleanup

.p2align 4
_store_and_return:
    store
    mov %ecx, %eax
    cleanup
