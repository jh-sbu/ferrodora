.code16
.text
near_void:
    ret
far_void:
    lret
regcall_mix:
    xor %bx, %ax
    xor %cx, %ax
    xor %dx, %ax
    ret
