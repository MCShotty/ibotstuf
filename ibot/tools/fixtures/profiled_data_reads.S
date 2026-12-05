.text
.globl driver
.seh_proc driver
driver:
    subq $40,%rsp
    .seh_stackalloc 40
    .seh_endprologue
    call select_word
    xorl $53,%eax
    addq $40,%rsp
    ret
.seh_endproc
.p2align 4
.globl select_word
.seh_proc select_word
select_word:
    .seh_endprologue
    testl $1,%ecx
    jne .Lodd
    movl .Lfirst(%rip),%eax
    addl .Lsecond(%rip),%eax
    addl %ecx,%eax
    ret
.Lodd:
#if THROUGH_LEA
    leaq .Lthird(%rip),%r8
    movl (%r8),%eax
#if DIRECT_SAME
    addl .Lthird(%rip),%eax
#endif
#else
    movl .Lthird(%rip),%eax
#endif
    addl .Lmutable(%rip),%eax
    xorl %ecx,%eax
    ret
.seh_endproc
#if MERGE_CONSTANTS
.text
#else
.section .rdata,"dr"
#endif
.p2align 5
.Lfirst:
    .long 41
.Lsecond:
    .long 7
.Lthird:
    .long 81
.data
    .quad driver
.Lmutable:
    .long 3
