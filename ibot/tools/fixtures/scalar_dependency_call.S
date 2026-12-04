.text
.p2align 4
.globl scalar_driver
.seh_proc scalar_driver
scalar_driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    movl %edx, %eax
    vmovups (%r8), %xmm2
    vmovups 16(%r8), %xmm3
.Lloop:
    movl %edx, %eax
#if !CALLEE_CONVERT
    vcvtsi2ssl %eax, %xmm2, %xmm1
#endif
#if SPLIT_CALL
    jmp .Lcall
.Lcall:
#endif
    call scalar_kernel
#if CALLEE_CONVERT
    vmulss %xmm1, %xmm1, %xmm2
#endif
    subl $1, %ecx
    jne .Lloop
    vmovd %xmm2, %eax
    addq $40, %rsp
    ret
.seh_endproc
.p2align 4
.globl scalar_kernel
.seh_proc scalar_kernel
scalar_kernel:
    .seh_endprologue
    movq %rsp, %r11
#if CALLEE_CONVERT
    vcvtsi2ssl %eax, %xmm2, %xmm1
#else
    vmulss %xmm1, %xmm1, %xmm2
#endif
#if MULTIPLE_EXITS
#if BALANCED_EXITS
    testl $1, %edx
    jne .Lalternate
#else
    cmpl $0x00abcdef, %edx
    je .Lalternate
#endif
    cmpl %edx, %edx
    ret
.Lalternate:
#if NESTED_CALL
    subq $40, %rsp
    xorl %edx, %edx
    movl $1, %ecx
    call scalar_kernel
    addq $40, %rsp
    movq %rsp, %r11
#else
    leaq (%r11), %r11
#endif
    jmp .Lterminal
.Lterminal:
    cmpl %edx, %edx
#endif
#if NONRETURNING_EXIT
    ud2
#else
    ret
#endif
.seh_endproc
.data
.p2align 3
.quad scalar_kernel
