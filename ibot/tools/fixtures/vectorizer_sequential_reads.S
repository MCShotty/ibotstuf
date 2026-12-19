# Windows x64 arguments are output bytes, input floats, length and an output record.
.text
.macro sequential_reader name, keep_last
.p2align 4
.globl \name
.type \name,@function
\name:
    testq %r8, %r8
    je .Lzero\@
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
    movq %r14, %r10
    xorq %rax, %rax
.Lread\@:
    vmovss (%rsi,%rax,4), %xmm0
    addq $1, %rax
    cmpq %r10, %rax
    jne .Lread\@
    movq %rax, (%r15)
.if \keep_last
    vmovss %xmm0, 8(%r15)
.endif
    addq $40, %rsp
    popq %r15
    popq %r14
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
.Lzero\@:
    xorl %eax, %eax
    movq %rax, (%r9)
    ret
.size \name, .-\name
.endm

sequential_reader count_reads,0
sequential_reader keep_last_read,1
.section .note.GNU-stack,"",@progbits
