.global root
.text
root:
    call left
    call shared
    ret

left:
    test %edi, %edi
    je .Ljoin
    dec %edi
    call right
.Ljoin:
    call shared
    ret

right:
    test %edi, %edi
    je .Ldone
    dec %edi
    call left
.Ldone:
    ret

shared:
    test %edi, %edi
    je .Lreturn
    dec %edi
    call shared
.Lreturn:
    ret
