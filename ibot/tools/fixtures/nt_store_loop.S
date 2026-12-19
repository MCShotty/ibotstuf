.text
.p2align 4
.globl nt_driver
.seh_proc nt_driver
nt_driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    call nt_kernel
    addq $40, %rsp
    ret
.seh_endproc

.p2align 4
.globl nt_kernel
.seh_proc nt_kernel
nt_kernel:
    .seh_endprologue
#if WIDE_STORES
    vpcmpeqd %ymm0, %ymm0, %ymm0
#else
    pcmpeqd %xmm0, %xmm0
#endif
#ifdef SIDE_EXIT
    /* A stack read keeps the loop in its own function. */
    testb $0, (%rsp)
    testl %edx, %edx
    jne .Lexit
#endif
.Lstore:
#if WIDE_STORES
    vmovdqu %ymm0, (%r8)
    vmovdqu %ymm0, 32(%r8)
    addq $64, %r8
#else
    vmovdqu %xmm0, (%r8)
    vmovdqu %xmm0, 16(%r8)
    addq $32, %r8
#endif
    subl $1, %ecx
    jne .Lstore
.Lexit:
    ret
.seh_endproc

.data
.p2align 3
.quad nt_kernel
