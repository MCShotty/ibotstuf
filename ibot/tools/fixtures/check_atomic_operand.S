.text
.globl main
.type main, @function
main:
    subq $8, %rsp
    movq %rsp, %rcx
    movabsq $SOURCE_VALUE, %rax
    movq %rax, (%rcx)
    call compare_slot
    movl %eax, %r8d
    movabsq $PEEK_VALUE, %rax
    movq %rax, (%rcx)
    call compare_slot
    leal (%r8,%rax,2), %eax
    addq $8, %rsp
    ret
.size main, .-main

compare_slot:
    .incbin "linked-comparison.bin"
    sete %al
    movzbl %al, %eax
    ret
.section .note.GNU-stack,"",@progbits
