.text
.option rvc
c.nop
c.addi a0, 1
c.mv a1, a0
c.swsp a0, 12(sp)
.option norvc
addi a0, a1, -7
sltu a2, a3, a4
lw a0, 12(sp)
sw a1, 16(sp)
beq a0, a1, .
jal ra, .
jalr zero, 0(ra)
fadd.s fa0, fa1, fa2
fmul.s ft0, ft1, ft2
amoadd.w a0, a1, (a2)
fsflags a0, a1
csrrs a0, mepc, a1
csrrwi a0, mstatus, 7
ecall
fence.i
.globl riscv_constant_return
riscv_constant_return:
addi a0, zero, 42
ret
