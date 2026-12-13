.text
.option rvc
c.nop
c.addi a0, 1
c.sdsp a0, 24(sp)
.option norvc
addi a0, a1, -7
addiw a2, a3, 5
sltu a4, a5, a6
ld a0, 12(sp)
sd a1, 16(sp)
beq a0, a1, .
jal ra, .
jalr zero, 0(ra)
fadd.d fa0, fa1, fa2
fmul.d ft0, ft1, ft2
amoadd.d a0, a1, (a2)
fsflags a0, a1
csrrs a0, mepc, a1
csrrwi a0, mstatus, 7
ecall
fence.i
.globl riscv_constant_return
riscv_constant_return:
addi a0, zero, 42
ret
