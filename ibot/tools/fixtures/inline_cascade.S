.text
.p2align 4
.globl cascade_driver
.seh_proc cascade_driver
cascade_driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    call cascade_choose
    addl $7, %eax
    addq $40, %rsp
    ret
.seh_endproc

.p2align 4
.globl cascade_choose
.seh_proc cascade_choose
cascade_choose:
    .seh_endprologue
    testb $1, %cl
    jz .Leven
    addl $3, %ecx
    jmp cascade_odd
.Leven:
    addl $2, %ecx
    jmp cascade_even
.seh_endproc

.p2align 4
.globl cascade_odd
.seh_proc cascade_odd
cascade_odd:
    .seh_endprologue
    leal 11(%rcx,%rcx,2), %eax
    xorl $0x2468ace0, %eax
    ret
.seh_endproc

.p2align 4
.globl cascade_even
.seh_proc cascade_even
cascade_even:
    .seh_endprologue
    leal 5(%rcx,%rcx,4), %eax
    xorl $0x13579bdf, %eax
    ret
.seh_endproc

.data
.quad cascade_driver
