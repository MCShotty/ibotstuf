#define driver switch_driver
#include "profiled_table_addressing.S"
#undef driver

.text
.p2align 4
.globl driver
.seh_proc driver
driver:
    pushq %rbx
    .seh_pushreg %rbx
    pushq %rsi
    .seh_pushreg %rsi
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    movl %ecx, %ebx
    testl $256, %ecx
    jnz .Lcalibrate
    testl $8, %ecx
    jnz .Lswitch
    movl %ecx, %edx
    andl $7, %edx
    leaq .Lcallbacks(%rip), %r8
    movq (%r8,%rdx,8), %rax
    call *%rax
    jmp .Ldone
.Lswitch:
    shrl $4, %ecx
    call switch_driver
    jmp .Ldone
.Lcalibrate:
    call f0
    movl %eax, %esi
    .irp n,1,2,3,4
    movl %ebx, %ecx
    call f\n
    addl %eax, %esi
    .endr
    movl %esi, %eax
.Ldone:
    addq $40, %rsp
    popq %rsi
    popq %rbx
    ret
.seh_endproc

.macro callback n, factor, offset
.p2align 4
.globl f\n
.seh_proc f\n
f\n:
    .seh_endprologue
    imull $\factor, %ecx, %eax
    addl $\offset, %eax
    xorl $0x12345, %eax
    ret
.seh_endproc
.endm
callback 0, 3, 11
callback 1, 5, 23
callback 2, 7, 37
callback 3, 9, 53
callback 4, 11, 71
callback 5, 13, 91

.section .rdata,"dr"
.p2align 3
.Lcallbacks:
    .quad f0, f1, f2, f3, f4, f5, f5, f5
