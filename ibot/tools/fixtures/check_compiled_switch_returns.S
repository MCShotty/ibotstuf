# Each row holds the two Win64 arguments, incoming RAX and the expected 32-bit return.
.section .text
.global _start
_start:
    leaq cases(%rip), %r12
    leaq end_cases(%rip), %r13
    subq $32, %rsp
.Lnext:
    movl (%r12), %ecx
    movl 4(%r12), %edx
    movq 8(%r12), %rax
    call choose
    cmpl 16(%r12), %eax
    jne .Ldiffer
    addq $24, %r12
    cmpq %r13, %r12
    jne .Lnext
    xorl %edi, %edi
    jmp .Lexit
.Ldiffer:
    movl $1, %edi
.Lexit:
    movl $60, %eax
    syscall

.section .rodata
.p2align 3
cases:
.incbin "cases.bin"
end_cases:

.section .switchcode,"ax",@progbits
choose:
.incbin "code.bin"

.section .switchtable,"a",@progbits
.incbin "table.bin"

.section .note.GNU-stack,"",@progbits
