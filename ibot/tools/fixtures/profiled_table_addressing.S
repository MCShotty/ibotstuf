.text
.globl driver
.seh_proc driver
driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    imull $13, %ecx, %edx
    addl $7, %edx
    andl $15, %ecx
    call choose
    xorl $0x10203, %eax
    addq $40, %rsp
    ret
.seh_endproc

.p2align 4
.globl choose
.seh_proc choose
choose:
    .seh_endprologue
    cmpl $7, %ecx
    ja .Ldefault
    movl %ecx, %ecx
#if ADDRESSING == 1
    jmp *.Ltable(,%rcx,8)
#elif ADDRESSING == 2
    leaq .Ltable(%rip), %r8
    jmp *(%r8,%rcx,8)
#elif ADDRESSING == 3
    leaq .Ltable-16(%rip), %r8
    jmp *16(%r8,%rcx,8)
#elif ADDRESSING == 4
    leaq .Ltable(%rip), %r8
    movq (%r8,%rcx,8), %rax
    jmp *%rax
#else
    leaq .Ltable(%rip), %r8
    movslq (%r8,%rcx,4), %rax
    addq %r8, %rax
    jmp *%rax
#endif
.macro arm n, offset
.Lc\n:
    leal \offset(%rdx), %eax
    ret
.endm
    arm 0, 11
    arm 1, 23
    arm 2, 37
    arm 3, 53
    arm 4, 71
    arm 5, 91
    arm 6, 113
    arm 7, 137
.Ldefault:
    xorl %eax, %eax
    ret
.seh_endproc

.section .rdata,"dr"
.p2align 3
.Ltable:
.irp n,0,1,2,3,4,5,6,7
#if ADDRESSING
    .quad .Lc\n
#elif defined(SHARED_LAST_CASE)
    .if \n == 7
    .long SHARED_LAST_CASE - .Ltable
    .else
    .long .Lc\n - .Ltable
    .endif
#else
    .long .Lc\n - .Ltable
#endif
.endr

.data
    .quad driver
