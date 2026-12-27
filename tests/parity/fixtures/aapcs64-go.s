.text
.global go_internal, go_abi0, go_gcwrite_batch, go_gcwrite_buffered, go_duffzero, go_duffcopy
.type go_internal,%function
go_internal:
    eor x0, x0, x1
    eor x0, x0, x2
    eor x0, x0, x3
    eor x0, x0, x4
    eor x0, x0, x5
    eor x0, x0, x6
    eor x0, x0, x7
    eor x0, x0, x8
    eor x0, x0, x9
    eor x0, x0, x10
    eor x0, x0, x11
    eor x0, x0, x12
    eor x0, x0, x13
    eor x0, x0, x14
    eor x0, x0, x15
    ldr x19, [sp, #8]
    eor x0, x0, x19
    ret
.size go_internal, .-go_internal

.type go_abi0,%function
go_abi0:
    ldr x0, [sp, #8]
    ldr x1, [sp, #16]
    str x1, [x0]
    ret
.size go_abi0, .-go_abi0

.type go_gcwrite_batch,%function
go_gcwrite_batch:
    ldr x25, [x25]
    ret
.size go_gcwrite_batch, .-go_gcwrite_batch

.type go_gcwrite_buffered,%function
go_gcwrite_buffered:
    str x2, [x3]
    ret
.size go_gcwrite_buffered, .-go_gcwrite_buffered

.type go_duffzero,%function
go_duffzero:
    str xzr, [x20]
    add x20, x20, #8
    ret
.size go_duffzero, .-go_duffzero

.type go_duffcopy,%function
go_duffcopy:
    ldr x19, [x20]
    str x19, [x21]
    add x21, x21, #8
    ret
.size go_duffcopy, .-go_duffcopy
