.text
.globl ppc32_example
ppc32_example:
    li      3, 42
    addi    4, 3, 1
    lwz     5, 4(4)
    stw     5, 8(4)
    cmpwi   5, 42
    beq     1f
    nop
1:
    blr
