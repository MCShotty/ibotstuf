# Each row ends with the repeat count and a flag selecting direct entry to the helper.
.ifndef caller_offset
.set caller_offset, 0
.endif
.text
.global _start
_start:
    leaq inputs(%rip), %r12
    leaq inputs_end(%rip), %r13
    subq $32, %rsp
.Lnext:
    movl 24(%r12), %r14d
.Lrepeat:
    movq (%r12), %rcx
    movq 8(%r12), %r8
    movl 16(%r12), %edx
    cmpl $0, 28(%r12)
    jne .Lindependent
    movabsq $original, %rax
    call *%rax
    cmpl 20(%r12), %eax
    jne .Lfail
    movq (%r12), %rcx
    movq 8(%r12), %r8
    movl 16(%r12), %edx
    movabsq $translated+caller_offset, %rax
    call *%rax
    jmp .Lcheck
.Lindependent:
    call *%r8
.Lcheck:
    cmpl 20(%r12), %eax
    jne .Lfail
    decl %r14d
    jne .Lrepeat
    addq $32, %r12
    cmpq %r13, %r12
    jne .Lnext
    xorl %edi, %edi
    jmp .Ldone
.Lfail:
    movl $1, %edi
.Ldone:
    movl $60, %eax
    syscall

.section .rodata
.p2align 3
inputs:
.incbin "mixed-inputs.bin"
inputs_end:
.section .sourcetext,"ax",@progbits
original:
.incbin "mixed-text.bin"
.section .sourcetable,"a",@progbits
.incbin "mixed-table.bin"
.section .translated,"ax",@progbits
translated:
.incbin "mixed-output.bin"
.section .note.GNU-stack,"",@progbits
