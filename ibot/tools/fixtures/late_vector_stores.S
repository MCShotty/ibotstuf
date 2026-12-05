#if SOURCE_BITS == 128
#define ACC %xmm0
#define ADDEND %xmm1
#define OTHER_RESULT %xmm2
#else
#define ACC %ymm0
#define ADDEND %ymm1
#define OTHER_RESULT %ymm2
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
#if PACKED_LOAD_SCALE
    leaq .Linput+128(%rip),%r10
#endif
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
#if PACKED_LOAD_SCALE
#if SEPARATE_RESULT
    vaddps PACKED_LOAD_OFFSET(%r10,%rdx,PACKED_LOAD_SCALE),ACC,OTHER_RESULT
    vmovups OTHER_RESULT,ACC
#else
    vaddps PACKED_LOAD_OFFSET(%r10,%rdx,PACKED_LOAD_SCALE),ACC,ACC
#endif
#else
    vaddps ADDEND,ACC,ACC
#endif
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

#if PACKED_LOAD_SCALE
.section .rdata,"dr"
.p2align 6
.Linput:
    .set .Lword,0
    .rept 128
    .long 0x3f800000 + (.Lword << 16)
    .set .Lword,.Lword+1
    .endr
#endif
