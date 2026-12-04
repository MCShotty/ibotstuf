.text
.globl run_fixture
.type run_fixture, @function
run_fixture:
    subq $40, %rsp
    leaq fixture_start(%rip), %r11
    addq %rdi, %r11
    movq %rcx, %r8
    movl %esi, %ecx
    pushfq
    orq $0x100, (%rsp)
    popfq
    call *%r11
.globl fixture_return
fixture_return:
    addq $40, %rsp
    ret
.size run_fixture, .-run_fixture

.p2align 12
.globl fixture_start
fixture_start:
.incbin "prefetch-fixture.bin"
.globl fixture_end
fixture_end:
.section .note.GNU-stack,"",@progbits
