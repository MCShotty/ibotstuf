# The two Windows x64 loops perform the same computation and call the same C helper.
.text
.macro numerical_loop name, address:vararg
.p2align 4
.globl \name
.type \name,@function
\name:
    testl %r8d, %r8d
    je .Lreturn\@
    pushq %rbx
    pushq %rsi
    pushq %rdi
    pushq %r12
    subq $40, %rsp
    movq %rdx, %rbx
    movq %rcx, %rdi
    movl %r8d, %esi
    xorq %r12, %r12
.Lloop\@:
    vmovss \address, %xmm0
    call twice
    call twice
    call twice
    vmulss \address, %xmm0, %xmm1
    vmovaps %xmm1, %xmm2
    vfmadd231ss \address, %xmm1, %xmm2
    vsubss %xmm0, %xmm2, %xmm3
    vfmadd213ss %xmm1, %xmm2, %xmm3
    vmulss %xmm3, %xmm2, %xmm4
    vaddss %xmm3, %xmm4, %xmm4
    vdivss %xmm1, %xmm4, %xmm5
    vcvttss2si %xmm5, %r11d
    movb %r11b, (%rdi,%r12)
.ifc \name,advancing_base
    addq $4, %rbx
.endif
    addq $1, %r12
    cmpq %rsi, %r12
    jne .Lloop\@
    addq $40, %rsp
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
.Lreturn\@:
    ret
.size \name, .-\name
.endm

numerical_loop advancing_base,(%rbx)
numerical_loop indexed_base,(%rbx,%r12,4)
.section .note.GNU-stack,"",@progbits
