#if VALUE_BITS == 64
#define MOVE movq
#define SUBTRACT subq
#define ACCUMULATOR %r11
#define SCRATCH %r10
#else
#define MOVE movl
#define SUBTRACT subl
#define ACCUMULATOR %r11d
#define SCRATCH %r10d
#endif

.macro spill_pair
    MOVE 8(%rsp),SCRATCH
    MOVE SCRATCH,16(%rsp)
#if WINDOW_READ
    movl %eax,32(%rsp)
#endif
#if OTHER_SLOT
    SUBTRACT 24(%rsp),ACCUMULATOR
#else
    SUBTRACT 16(%rsp),ACCUMULATOR
#endif
.endm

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
    subq $40,%rsp
    .seh_stackalloc 40
    .seh_endprologue
    MOVE $7,8(%rsp)
#if OTHER_SLOT
    MOVE $7,24(%rsp)
#endif
#if DOUBLE_PAIR
    movl $168,%r11d
#else
    movl $84,%r11d
#endif
    movl $0x3f800000,%r9d
    vmovd %r9d,%xmm1
    vxorps %ymm0,%ymm0,%ymm0
    movl $4,%r8d
.Louter:
    movl $3,%edx
    testl $1,%ecx
    jnz .Lpacked
.Lscalar:
#if PIN_EAX || WINDOW_READ
    movl $17,%eax
#endif
    spill_pair
#if PIN_EAX == 2
    testl %r10d,%eax
#elif PIN_EAX
    testl %eax,%eax
#endif
#if DOUBLE_PAIR
    spill_pair
#endif
    vaddss %xmm1,%xmm0,%xmm0
    subl $1,%edx
    jnz .Lscalar
    jmp .Lnext
.Lpacked:
#if DOUBLE_PAIR
    SUBTRACT $14,ACCUMULATOR
#else
    SUBTRACT $7,ACCUMULATOR
#endif
    vaddps %ymm1,%ymm0,%ymm0
    subl $1,%edx
    jnz .Lpacked
.Lnext:
    subl $1,%r8d
    jnz .Louter
    vmovd %xmm0,%eax
    xorl %r11d,%eax
    xorl %r10d,%r10d
    addq $40,%rsp
    vzeroupper
    ret
.seh_endproc
