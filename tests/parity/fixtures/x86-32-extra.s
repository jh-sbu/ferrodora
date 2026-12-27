.text
.global regparm3_mix, borland_mix, compat_regparm2, compat_const, regparm2_stack, regparm1_stack, cdeclf_store, syscall32_mix, entry32_read, borland_stdcall, borland_this_read, borland_this_write, go32_gcwrite_batch, go32_gcwrite_buffered, go32_duffzero, go32_duffcopy, regparm3_auto, compat_regparm3_reg, compat_regparm1_reg, compat_cdeclf_void, compat_fastcall_reg, compat_thiscall_reg
.type regparm3_mix,@function
regparm3_mix:
    xor %edx, %eax
    xor %ecx, %eax
    xor 4(%esp), %eax
    ret
.size regparm3_mix, .-regparm3_mix

.type borland_mix,@function
borland_mix:
    xor %edx, %eax
    xor %ecx, %eax
    xor 4(%esp), %eax
    ret $4
.size borland_mix, .-borland_mix

.type compat_regparm2,@function
compat_regparm2:
    xor %edx, %eax
    ret
.size compat_regparm2, .-compat_regparm2

.type compat_const,@function
compat_const:
    mov $42, %eax
    ret
.size compat_const, .-compat_const

.type regparm2_stack,@function
regparm2_stack:
    xor %edx, %eax
    xor 4(%esp), %eax
    ret
.size regparm2_stack, .-regparm2_stack

.type regparm1_stack,@function
regparm1_stack:
    xor 4(%esp), %eax
    ret
.size regparm1_stack, .-regparm1_stack

.type cdeclf_store,@function
cdeclf_store:
    mov 4(%esp), %eax
    mov 8(%esp), %ecx
    mov %ecx, (%eax)
    ret
.size cdeclf_store, .-cdeclf_store

.type syscall32_mix,@function
syscall32_mix:
    mov %ebx, %eax
    xor %ecx, %eax
    xor %edx, %eax
    xor %esi, %eax
    xor %edi, %eax
    xor %ebp, %eax
    ret
.size syscall32_mix, .-syscall32_mix

.type entry32_read,@function
entry32_read:
    mov (%edx), %eax
    ret
.size entry32_read, .-entry32_read

.type borland_stdcall,@function
borland_stdcall:
    mov 4(%esp), %eax
    xor 8(%esp), %eax
    ret $8
.size borland_stdcall, .-borland_stdcall

.type borland_this_read,@function
borland_this_read:
    mov (%eax), %eax
    ret
.size borland_this_read, .-borland_this_read

.type borland_this_write,@function
borland_this_write:
    mov %edx, (%eax)
    ret
.size borland_this_write, .-borland_this_write

.type go32_gcwrite_batch,@function
go32_gcwrite_batch:
    mov (%edi), %edi
    ret
.size go32_gcwrite_batch, .-go32_gcwrite_batch

.type go32_gcwrite_buffered,@function
go32_gcwrite_buffered:
    mov %edi, (%eax)
    ret
.size go32_gcwrite_buffered, .-go32_gcwrite_buffered

.type go32_duffzero,@function
go32_duffzero:
    mov %eax, (%edi)
    add $4, %edi
    ret
.size go32_duffzero, .-go32_duffzero

.type go32_duffcopy,@function
go32_duffcopy:
    mov (%esi), %ecx
    mov %ecx, (%edi)
    ret
.size go32_duffcopy, .-go32_duffcopy

.type regparm3_auto,@function
regparm3_auto:
    xor %edx, %eax
    xor %ecx, %eax
    xor 4(%esp), %eax
    ret
.size regparm3_auto, .-regparm3_auto

.type compat_regparm3_reg,@function
compat_regparm3_reg:
    xor %edx, %eax
    xor %ecx, %eax
    ret
.size compat_regparm3_reg, .-compat_regparm3_reg

.type compat_regparm1_reg,@function
compat_regparm1_reg:
    xor $7, %eax
    ret
.size compat_regparm1_reg, .-compat_regparm1_reg

.type compat_cdeclf_void,@function
compat_cdeclf_void:
    ret
.size compat_cdeclf_void, .-compat_cdeclf_void

.type compat_fastcall_reg,@function
compat_fastcall_reg:
    mov %ecx, %eax
    xor %edx, %eax
    ret
.size compat_fastcall_reg, .-compat_fastcall_reg

.type compat_thiscall_reg,@function
compat_thiscall_reg:
    mov (%ecx), %eax
    ret
.size compat_thiscall_reg, .-compat_thiscall_reg
