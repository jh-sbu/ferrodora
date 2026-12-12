.global _start
.global payload
.section .text
_start:
  nop
  ret
.section .data
payload:
  .byte 0xde, 0xad, 0xbe, 0xef
