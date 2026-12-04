.text
.globl driver
.seh_proc driver
driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    movl %ecx, %edx
#if SAME_OWNER
    call both
#else
    andl $1, %ecx
    testl $2, %edx
    jne .Lsecond
    call first
    jmp .Ldone
.Lsecond:
    call second
.Ldone:
#endif
    addq $40, %rsp
    ret
.seh_endproc

.macro dispatch name, table, bias, left, right
    cmpl $1, %ecx
    ja .Ldefault\name
    .if \bias
    addl $\bias, %ecx
    .endif
    leaq __ImageBase(%rip), %r8
    movslq \table\()@IMGREL(%r8,%rcx,4), %rax
    addq %r8, %rax
    jmp *%rax
.Lleft\name:
    leal \left(%rdx), %eax
    ret
.Lright\name:
    leal \right(%rdx), %eax
    ret
.Ldefault\name:
    xorl %eax, %eax
    ret
.endm

.p2align 4
#if SAME_OWNER
.globl both
.seh_proc both
both:
    .seh_endprologue
    testl $2, %ecx
    jne .Lsecond
    andl $1, %ecx
    dispatch first, .Ltable1, 0, 11, 23
.Lsecond:
    andl $1, %ecx
    dispatch second, .Ltable2, 2, 37, 53
.seh_endproc
#else
.globl first
.seh_proc first
first:
    .seh_endprologue
    dispatch first, .Ltable1, 0, 11, 23
.seh_endproc

.p2align 4
.globl second
.seh_proc second
second:
    .seh_endprologue
    dispatch second, .Ltable2, 2, 37, 53
.seh_endproc
#endif

.section .rdata,"dr"
.p2align 2
.Ltable1:
    .rva .Lleftfirst, .Lrightfirst
#if EXTRA_ZERO_SLOTS
    .fill EXTRA_ZERO_SLOTS, 4, 0
#endif
#if SEPARATE_TABLES
    .long -1
#endif
    .fill GAP, 1, 0
.Ltable2:
    .long 0, 0
    .rva .Lleftsecond, .Lrightsecond
    .long -1

.data
    .quad driver
