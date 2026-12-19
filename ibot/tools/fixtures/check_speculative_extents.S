.text
.globl run_fixture
.type run_fixture, @function
run_fixture:
    movl %edi, %eax
    leaq fixture_start(%rip), %r10
    addq %r10, %rax
    movl %esi, %ecx
    subq $40, %rsp
#ifndef FIXTURE_VALUES_ONLY
    pushfq
    orq $0x100, (%rsp)
    popfq
#endif
    call *%rax
.globl fixture_return
fixture_return:
    addq $40, %rsp
    ret
.size run_fixture, .-run_fixture

.section .fixture_code,"ax",@progbits
.p2align 12
.globl fixture_start
fixture_start:
.incbin "speculative-extents.bin"
.globl fixture_end
fixture_end:
.section .note.GNU-stack,"",@progbits
