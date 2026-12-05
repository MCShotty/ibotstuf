.text
.globl driver
.seh_proc driver
driver:
    subq $40,%rsp
    .seh_stackalloc 40
    .seh_endprologue
    call kernel
    xorl $53,%eax
    addq $40,%rsp
    ret
.seh_endproc
.p2align 4
.globl kernel
.seh_proc kernel
kernel:
    subq $56,%rsp
    .seh_stackalloc 56
    .seh_endprologue
    movl $7,8(%rsp)
#if PAIRS == 2
    movl $11,24(%rsp)
    movl $216,%r11d
#else
    movl $84,%r11d
#endif
    movl $0x3f800000,%r9d
    vmovd %r9d,%xmm1
    vxorps %ymm0,%ymm0,%ymm0
#if TWO_ENTRIES
    movl $7,16(%rsp)
#if PAIRS == 2
    movl $11,32(%rsp)
#endif
    testl $2,%ecx
    jnz .Lentry_b
    movl $4,%r8d
    jmp .Louter
.Lentry_b:
    movl $4,%r8d
#else
    movl $4,%r8d
    testl %r8d,%r8d
    jz .Lfinish
#endif
.Louter:
    movl $3,%edx
    testl $1,%ecx
    jnz .Lpacked
.Lscalar:
    movl 8(%rsp),%r10d
    movl %r10d,16(%rsp)
#if PAIRS == 2
#if SEPARATE
    movl %r11d,40(%rsp)
#endif
    movl 24(%rsp),%r9d
    movl %r9d,32(%rsp)
#endif
#if SPILL_CONSUMER
    subl 16(%rsp),%r11d
#else
    movl 16(%rsp),%eax
    subl %eax,%r11d
#endif
#if PAIRS == 2
    movl 32(%rsp),%eax
    subl %eax,%r11d
#endif
    vaddss %xmm1,%xmm0,%xmm0
    subl $1,%edx
    jnz .Lscalar
    jmp .Lnext
.Lpacked:
#if PAIRS == 2
    subl $18,%r11d
#else
    subl $7,%r11d
#endif
    vaddps %ymm1,%ymm0,%ymm0
    subl $1,%edx
    jnz .Lpacked
.Lnext:
    subl $1,%r8d
    jnz .Louter
.Lfinish:
    vmovd %xmm0,%eax
    xorl %r11d,%eax
    xorl %r10d,%r10d
    addq $56,%rsp
    vzeroupper
    ret
.seh_endproc
