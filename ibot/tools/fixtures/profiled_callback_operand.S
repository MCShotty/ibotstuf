.text
.globl driver
.seh_proc driver
driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    leal 11(%rcx,%rcx,2), %edx
    call choose
    addl $43, %eax
    addq $40, %rsp
    ret
.seh_endproc

.p2align 4
.globl choose
.seh_proc choose
choose:
#if GUARD == 2
    pushq %rbx
    .seh_pushreg %rbx
#endif
    .seh_endprologue
#if GUARD
    testl $1, %ecx
    jne .Ldefault
#endif
#if GUARD == 2
    popq %rbx
#endif
#if FORM == 0
    jmp *.Lslot(%rip)
#elif FORM == 1
    jmp *.Lslot
#elif FORM == 2
    leaq .Lslot(%rip), %r8
    jmp *(%r8)
#elif FORM == 3
    movq .Lslot(%rip), %r8
    jmp *%r8
#elif FORM == 4 || FORM == 5 || FORM == 6 || FORM == 7
    leaq .Lslot(%rip), %r8
#if FORM == 4
    jmp *(,%r8,1)
#elif FORM == 5
    shrq $1, %r8
    jmp *(,%r8,2)
#elif FORM == 6
    shrq $2, %r8
    jmp *(,%r8,4)
#else
    shrq $3, %r8
    jmp *(,%r8,8)
#endif
#elif FORM == 8
    xorl %r8d, %r8d
    jmp *.Lslot(,%r8,1)
#elif FORM == 9
    xorl %r8d, %r8d
    jmp *.Lslot(,%r8,8)
#elif FORM == 10
    xorl %r8d, %r8d
    jmp *.Lslot(%r8)
#endif
#if GUARD
.Ldefault:
#if GUARD == 2
    popq %rbx
#endif
    leal 5(%rcx), %eax
    ret
#endif
.seh_endproc

.p2align 4
.globl arithmetic
.seh_proc arithmetic
arithmetic:
    .seh_endprologue
    imull $5, %edx, %eax
    addl $19, %eax
    xorl $0x401, %eax
    ret
.seh_endproc

.section .rdata,"dr"
.p2align 3
.Lslot:
    .quad arithmetic
