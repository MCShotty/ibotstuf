#if SOURCE_BITS == 128
#define ACC %xmm0
#define ADDEND %xmm1
#else
#define ACC %ymm0
#define ADDEND %ymm1
#endif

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
    subq $264,%rsp
    .seh_stackalloc 264
    .seh_endprologue
    movl $0x3f800000,%r9d
    vmovd %r9d,%xmm1
    vxorps %ymm0,%ymm0,%ymm0
    vbroadcastss %xmm1,%ymm1
    vmovups %ymm0,0(%rsp)
    vmovups %ymm0,32(%rsp)
    vmovups %ymm0,64(%rsp)
    vmovups %ymm0,96(%rsp)
    movl $4,%r8d
.Louter:
    xorl %edx,%edx
    testl $1,%ecx
    jnz .Lvector
.Lscalar:
    vaddss %xmm1,%xmm0,%xmm0
    addq $16,%rdx
    cmpl $48,%edx
    jb .Lscalar
    jmp .Lnext
.Lvector:
    vaddps ADDEND,ACC,ACC
    vmovups ACC,(%rsp,%rdx,1)
#if STRIDE_VIA_LEA
    leaq 16(%rdx),%rdx
#else
    addq $16,%rdx
#endif
    cmpl $48,%edx
    jb .Lvector
.Lnext:
    subl $1,%r8d
    jnz .Louter
    shrl $1,%ecx
    andl $31,%ecx
    movl (%rsp,%rcx,4),%eax
    vzeroupper
    addq $264,%rsp
    ret
.seh_endproc
