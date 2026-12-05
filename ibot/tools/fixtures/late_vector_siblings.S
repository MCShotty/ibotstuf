#ifndef INNER_TRIPS
#define INNER_TRIPS 3
#endif
.set .Linner_count, INNER_TRIPS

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
    .seh_endprologue
    movl $0x3f800000,%r9d
    vmovd %r9d,%xmm1
#if UNEQUAL_ADDENDS
    movl $0x40000000,%r9d
    vmovd %r9d,%xmm2
#endif
    vxorps %ymm0,%ymm0,%ymm0
    movl $4,%r8d
.Louter:
#if !SETUP_BLOCKS
    movl $.Linner_count,%edx
#endif
#if ZERO_DEFINITIONS
    movl $0,%r10d
#if ZERO_DEFINITIONS == 2
    xorl %r11d,%r11d
#endif
#if READ_ZERO_ALIAS
    testb %r10b,%r10b
#endif
#endif
    testl $1,%ecx
#if SETUP_BLOCKS
    jnz .Lvector_setup
#if SETUP_BLOCKS == 2
    movl $(.Linner_count-1),%edx
.Lscalar_mid:
    addl $1,%edx
#else
    movl $.Linner_count,%edx
#endif
#else
    jnz .Lvector
#endif
.Lscalar:
    vaddss %xmm1,%xmm0,%xmm0
    subl $1,%edx
    jnz .Lscalar
    jmp .Lnext
#if SETUP_BLOCKS
.Lvector_setup:
    movl $.Linner_count,%edx
#if SETUP_BLOCKS == 2
    testl %edx,%edx
    jz .Lscalar_mid
#endif
#endif
.Lvector:
#if UNEQUAL_ADDENDS
    vaddps %ymm2,%ymm0,%ymm0
#else
    vaddps %ymm1,%ymm0,%ymm0
#endif
    subl $1,%edx
    jnz .Lvector
.Lnext:
    subl $1,%r8d
    jnz .Louter
    vmovd %xmm0,%eax
#if ZERO_DEFINITIONS
    xorl %r10d,%eax
#if ZERO_DEFINITIONS == 2
    xorl %r11d,%eax
#endif
#endif
    vzeroupper
    ret
.seh_endproc
