.text
.global regparm3_mix, borland_mix, compat_regparm2, compat_const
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
