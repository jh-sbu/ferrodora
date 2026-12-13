.text
.set noreorder
.globl answer
answer:
    addiu $2, $0, 42
    jr    $31
    addiu $2, $0, 43

.globl preserved
preserved:
    addiu $2, $0, 42
    jr    $31
    nop
