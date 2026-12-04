.text
.p2align 4
.globl driver
.seh_proc driver
driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    movl %ecx, %eax
    andl $7, %eax
.macro compare n
    cmpl $\n, %eax
    je .Lcall\n
.endm
.irp k,0,1,2,3,4,5,6
    compare \k
.endr
    jmp .Lcall7
.macro invoke n
.Lcall\n:
    call worker\n
    jmp .Ljoin
.endm
.irp k,0,1,2,3,4,5,6,7
    invoke \k
.endr
.Ljoin:
    addq $40, %rsp
    ret
.seh_endproc
.macro helper n
.p2align 4
.globl worker\n
.seh_proc worker\n
worker\n:
    .seh_endprologue
    mfence
    leal 11*\n+7(%rcx,%rcx,2), %eax
    mfence
    ret
.seh_endproc
.endm
.irp k,0,1,2,3,4,5,6,7
    helper \k
.endr
.data
    .quad driver
