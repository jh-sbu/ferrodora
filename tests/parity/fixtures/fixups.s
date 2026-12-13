.text
.quad payload+2
.long payload-.
.long payload
.data
.globl payload
payload:
.byte 1,2,3,4
