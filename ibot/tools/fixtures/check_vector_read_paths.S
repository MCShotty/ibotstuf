.text
.globl run_fixture
.type run_fixture, @function
run_fixture:
#ifdef TRACE_VECTOR_FRAME
    pushq %rbp
    movq %rsp,%rbp
    andq $-32,%rsp
    subq $(32+FRAME_BIAS),%rsp
#else
    subq $40, %rsp
#endif
    movq %rcx, %r9
    movq %rdx, %r8
    movq %rsi, %rdx
    movq %rdi, %rcx
    pushfq
    orq $0x100, (%rsp)
    popfq
    call fixture_start + ENTRY_RVA
.globl fixture_return
fixture_return:
    vzeroupper
#ifdef TRACE_VECTOR_FRAME
    movq %rbp,%rsp
    popq %rbp
#else
    addq $40, %rsp
#endif
    ret
.size run_fixture, .-run_fixture

#ifdef FIXED_READ_PLACEMENT
.section .fixture_code,"ax",@progbits
#endif
.p2align 12
.globl fixture_start
fixture_start:
.incbin "vector-read-image.bin"
.globl fixture_end
fixture_end:
.section .note.GNU-stack,"",@progbits
