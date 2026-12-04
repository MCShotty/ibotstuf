.text
.macro capture name, body, offset
.globl \name
.type \name, @function
\name:
    subq $56, %rsp
    stmxcsr 32(%rsp)
    movq %rsi, 40(%rsp)
    movq %rsp, 48(%rsp)
    ldmxcsr 524(%rdi)
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    vmovdqu 32*\n(%rdi), %ymm\n
    .endr
    movq 512(%rdi), %rcx
    movl 520(%rdi), %edx
    movq %rdi, %r8
#if OBSERVE_STACK
    movabsq $0x6db579e1ca03f84b, %r9
    movq %r9, (%rsp)
#endif
#if OBSERVE_CALLEE_FRAME
    movl %edx, %eax
    cmpl %edx, %edx
#endif
    call \body + \offset
    movq 40(%rsp), %rsi
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    vmovdqu %ymm\n, 32*\n(%rsi)
    .endr
    movq %rax, 512(%rsi)
    movq %rcx, 520(%rsi)
#if OBSERVE_R9
    movq %r9, 548(%rsi)
#endif
#if OBSERVE_STACK
    movq (%rsp), %r10
    movq %r10, 556(%rsi)
#endif
    pushfq
    popq %r10
    andl $0x8d5, %r10d
    movq %r10, 536(%rsi)
#if OBSERVE_CALLEE_FRAME
    subq 48(%rsp), %r11
    movq %r11, 548(%rsi)
#endif
    movq %rsp, %r10
    subq 48(%rsp), %r10
    movq %r10, 528(%rsi)
    stmxcsr 544(%rsi)
    ldmxcsr 32(%rsp)
    vzeroupper
    addq $56, %rsp
    ret
.endm

capture source_driver, .Lsource, SOURCE_DRIVER
capture source_kernel, .Lsource, SOURCE_KERNEL
capture linked_driver, .Llinked, LINKED_DRIVER
capture linked_kernel, .Llinked, LINKED_KERNEL
.p2align 4
.Lsource:
.incbin "scalar-source.bin"
.p2align 4
.Llinked:
.incbin "scalar-linked.bin"
.section .note.GNU-stack,"",@progbits
