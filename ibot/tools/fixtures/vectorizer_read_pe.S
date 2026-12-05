.text

#ifdef FIRST_READ_SQUARE
#define FIRST_READ_VALUE %xmm1
#else
#define FIRST_READ_VALUE %xmm0
#endif

.macro read_loop offset
    movq 16+\offset(%r15), %r10
#ifdef FIRST_READ_INVARIANT
    .if \offset == 0
    vmovss 4(%rsi), %xmm5
    .endif
#endif
    xorq %rax, %rax
.Lread\@:
    vmovss (%rsi,%rax,4), %xmm0
#ifdef FIRST_READ_SQUARE
    .if \offset == 0
    vmulss %xmm0, %xmm0, %xmm1
#ifdef FIRST_READ_ADD_CONSUMER
    vaddss %xmm1, %xmm0, %xmm2
#endif
    .endif
#endif
#ifdef FIRST_READ_FMA
    .if \offset == 0
    vaddss %xmm0, %xmm0, %xmm1
#if defined(FIRST_READ_INDEXED)
    vmulss 4(%rsi,%rax,4), %xmm0, %xmm2
    FIRST_READ_FMA %xmm2, %xmm0, %xmm1
#elif defined(FIRST_READ_FIXED)
    FIRST_READ_FMA 4(%rsi), %xmm0, %xmm1
#elif defined(FIRST_READ_INVARIANT)
    FIRST_READ_FMA %xmm5, %xmm0, %xmm1
#else
    FIRST_READ_FMA %xmm0, %xmm0, %xmm1
#endif
    .endif
#endif
#ifdef FIRST_READ_SECOND
    .if \offset == 0
    vaddss %xmm0, %xmm0, %xmm1
    FIRST_READ_SECOND %xmm1, %xmm0, %xmm2
    .endif
#endif
#if defined(FIRST_READ_ROUND) || defined(FIRST_READ_CONSTANTS)
    .if \offset == 0
#ifdef FIRST_READ_ROUND
    vaddss %xmm0, %xmm0, %xmm2
    vroundss $0, %xmm2, %xmm0, %xmm1
#else
    vmovd %xmm0, %r11d
    .set .Laddend,1
    .rept FIRST_READ_CONSTANTS
    addl $.Laddend, %r11d
    .set .Laddend,.Laddend+1
    .endr
    vmovd %r11d, %xmm1
#endif
    .endif
#endif
#if defined(FIRST_READ_STORE_INDEXED) || defined(FIRST_READ_STORE_COMPUTED)
    .if \offset == 0
#ifdef FIRST_READ_STORE_COMPUTED
    leaq (%rdi,%rax,4), %r11
    vmovss FIRST_READ_VALUE, (%r11)
#else
    vmovss FIRST_READ_VALUE, (%rdi,%rax,4)
#endif
    .endif
#endif
    addq $1, %rax
    cmpq %r10, %rax
    jne .Lread\@
    movq %rax, \offset(%r15)
#if defined(FIRST_READ_LAST_FROM_REGISTER) || defined(FIRST_READ_LAST_FROM_ARRAY)
    .if \offset == 0
#ifdef FIRST_READ_LAST_FROM_ARRAY
    vmovss -4(%rdi,%rax,4), %xmm5
    vmovss %xmm5, (%rdi)
#else
    vmovss FIRST_READ_VALUE, (%rdi)
#endif
    .endif
#endif
#ifdef FIRST_READ_LIVE_RESULT
    .if \offset == 0
    vmovss %xmm1, (%rdi)
    .endif
#endif
.endm

.macro finish
    addq $40, %rsp
    popq %r15
    popq %r14
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
.endm

.p2align 4
.globl read_both
.seh_proc read_both
read_both:
    pushq %rbx
    .seh_pushreg %rbx
    pushq %rsi
    .seh_pushreg %rsi
    pushq %rdi
    .seh_pushreg %rdi
    pushq %r12
    .seh_pushreg %r12
    pushq %r14
    .seh_pushreg %r14
    pushq %r15
    .seh_pushreg %r15
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    testq %r8, %r8
    je .Lzero
    movq %rcx, %rdi
    movq %rdx, %rbx
    movq %rdx, %rsi
    movq %r8, %r14
    movq %r9, %r15
    xorq %r12, %r12
.Lcompute:
    vmovss (%rbx), %xmm0
    call twice
    call twice
    call twice
    vmulss (%rbx), %xmm0, %xmm1
    vmovaps %xmm1, %xmm2
    vfmadd231ss (%rbx), %xmm1, %xmm2
    vsubss %xmm0, %xmm2, %xmm3
    vfmadd213ss %xmm1, %xmm2, %xmm3
    vmulss %xmm3, %xmm2, %xmm4
    vaddss %xmm3, %xmm4, %xmm4
    vdivss %xmm1, %xmm4, %xmm5
    vcvttss2si %xmm5, %r11d
    movb %r11b, (%rdi,%r12)
    addq $4, %rbx
    addq $1, %r12
    cmpq %r14, %r12
    jne .Lcompute
    read_loop 0
    read_loop 8
    finish
.Lzero:
    xorl %eax, %eax
    movq %rax, (%r9)
    movq %rax, 8(%r9)
    finish
.seh_endproc

.data
.p2align 3
.quad read_both
