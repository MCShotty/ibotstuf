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
    andl $3, %eax
    vmovups (%r8), %xmm2
    vmovups 16(%r8), %xmm3
    vcvtsi2ssl %eax, %xmm2, %xmm2
.Lbody:
#if INTEGER_FEEDBACK
    vcvttss2si %xmm2, %eax
    andl $3, %eax
#if INVARIANT_MERGE
    vcvtsi2ssl %eax, %xmm3, %xmm1
#else
    vcvtsi2ssl %eax, %xmm2, %xmm1
#endif
    vmulss %xmm1, %xmm1, %xmm2
#else
    vcvtsi2ssl %eax, %xmm2, %xmm1
    vcvtsi2ssl %eax, %xmm3, %xmm4
#if CROSSED
    vmulss %xmm4, %xmm4, %xmm2
    vmulss %xmm1, %xmm1, %xmm3
#else
    vmulss %xmm1, %xmm1, %xmm2
    vmulss %xmm4, %xmm4, %xmm3
#endif
#endif
    subl $1, %ecx
    jne .Lbody
    vmovd %xmm2, %eax
    ret
.seh_endproc

.data
.p2align 3
.quad scalar_kernel
