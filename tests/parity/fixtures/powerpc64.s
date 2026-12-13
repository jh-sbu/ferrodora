.text
.globl ppc64_example
ppc64_example:
    li      3, 42
    addi    4, 3, 1
    ld      5, 8(4)
    std     5, 16(4)
    cmpdi   5, 42
    beq     1f
    nop
1:
    blr
