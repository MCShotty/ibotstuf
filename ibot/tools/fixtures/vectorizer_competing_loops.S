# The caller gets an output byte array, float input, length and result record via Win64.
# The record supplies independent trip counts for the two reads at offsets 16 and 24.
.macro visit slot
#ifdef MEASURE_VISITS
    pushfq
    incq visit_counts+8*(\slot)(%rip)
    popfq
#endif
.endm

.macro read_loop ordinal, keep, predicate
    movq 16+8*\ordinal(%r15), %r10
    xorq %rax, %rax
.Lread\@:
    visit 4+2*\ordinal
    vmovss (%rsi,%rax,4), %xmm0
    addq $1, %rax
    cmpq %r10, %rax
.if \predicate == 2
    setne %r11b
    testb %r11b, %r11b
    jne .Lread\@
.elseif \predicate == 1
    jb .Lread\@
.else
    jne .Lread\@
.endif
    visit 5+2*\ordinal
    movq %rax, 8*\ordinal(%r15)
.if \keep
    vmovss %xmm0, 32+4*\ordinal(%r15)
.endif
.endm

.text
.macro caller name, keep_a, keep_b, pred_a, pred_b
.p2align 4
.globl \name
.type \name,@function
\name:
    visit 0
    testq %r8, %r8
    je .Lzero\@
    visit 1
    pushq %rbx
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r14
    pushq %r15
    subq $40, %rsp
    movq %rcx, %rdi
    movq %rdx, %rbx
    movq %rdx, %rsi
    movq %r8, %r14
    movq %r9, %r15
    xorq %r12, %r12
.Lcompute\@:
    visit 2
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
    jne .Lcompute\@
    visit 3
    read_loop 0, \keep_a, \pred_a
    read_loop 1, \keep_b, \pred_b
    addq $40, %rsp
    popq %r15
    popq %r14
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
.Lzero\@:
    visit 8
    xorl %eax, %eax
    movq %rax, (%r9)
    movq %rax, 8(%r9)
    ret
.size \name, .-\name
.endm

caller read_both,0,0,0,0
caller keep_first,1,0,0,0
caller keep_second,0,1,0,0
caller keep_both,1,1,0,0
caller unsigned_first,0,0,1,0
caller unsigned_second,0,0,0,1
caller flag_first,0,0,2,0
caller flag_second,0,0,0,2
caller flag_both,0,0,2,2

#ifdef MEASURE_VISITS
.data
.p2align 3
.globl visit_counts
.protected visit_counts
.type visit_counts,@object
.size visit_counts,72
visit_counts:
.zero 72
#endif
.section .note.GNU-stack,"",@progbits
