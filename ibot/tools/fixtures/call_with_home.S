# Call a Win64 numerical fixture and copy its four argument home slots back to the SysV test.
.text
.globl call_with_home
.type call_with_home, @function
call_with_home:
    pushq %rbx
    movq %rdx, %rbx
    subq $32, %rsp
    movabsq $0xa55a6de19170beef, %r8
    .irp offset,0,8,16,24
        movq %r8, \offset(%rsp)
        incq %r8
    .endr
    movl %esi, %ecx
    call *%rdi
    movdqu (%rsp), %xmm0
    movdqu 16(%rsp), %xmm1
    movdqu %xmm0, (%rbx)
    movdqu %xmm1, 16(%rbx)
    addq $32, %rsp
    popq %rbx
    ret
.size call_with_home, .-call_with_home
.section .note.GNU-stack,"",@progbits
