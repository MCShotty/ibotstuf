.text
.p2align 4
.globl scalar_driver
.seh_proc scalar_driver
scalar_driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    call scalar_kernel
    addq $40, %rsp
    ret
.seh_endproc

.p2align 4
.globl scalar_kernel
.seh_proc scalar_kernel
scalar_kernel:
    .seh_endprologue
    movl %edx, %eax
#if STACK_SOURCE
    movl %eax, 8(%rsp)
#endif
#if DIAMOND
    movl %ecx, %r9d
#endif
#if DOUBLE_PRECISION
    vmovups (%r8), %xmm4
    vmovups 16(%r8), %xmm3
.Lbody:
    vcvtsi2sdl %eax, %xmm4, %xmm5
    vmulsd %xmm5, %xmm5, %xmm4
#else
    vmovups (%r8), %xmm2
    vmovups 16(%r8), %xmm3
.Lbody:
#if INVARIANT_MERGE
    vcvtsi2ssl %eax, %xmm3, %xmm1
#elif STACK_SOURCE
    vcvtsi2ssl 8(%rsp), %xmm2, %xmm1
#else
    vcvtsi2ssl %eax, %xmm2, %xmm1
#endif
#if DIAMOND
    testl $1, %eax
#if OVERWRITE_LAST
    je .Loverwrite
    addl $1, %r9d
    jmp .Ljoin
.Loverwrite:
    vmovaps %xmm3, %xmm1
#else
    jne .Lkeep
    vmovaps %xmm3, %xmm1
    jmp .Ljoin
.Lkeep:
    addl $1, %r9d
#endif
.Ljoin:
#endif
    vmulss %xmm1, %xmm1, %xmm2
#if STACK_FEEDBACK
    vmovd %xmm2, %r9d
    movl %r9d, 8(%rsp)
#elif STACK_READ_MODIFY_WRITE
    orl $0, 8(%rsp)
#endif
#endif
    subl $1, %ecx
    jne .Lbody
#if DOUBLE_PRECISION
    vmovq %xmm4, %rax
#else
    vmovd %xmm2, %eax
#endif
    ret
.seh_endproc

.data
.p2align 3
.quad scalar_kernel
