.text
.p2align 4
.globl tail_switch
.seh_proc tail_switch
tail_switch:
    .seh_endprologue
    movl %ecx, %ecx
    leaq .Lcases(%rip), %rax
    cmpl $2, %ecx
    ja .Ldefault
    movslq (%rax,%rcx,4), %rdx
    addq %rax, %rdx
    jmp *%rdx
.Lzero:
    movl $19, %eax
    ret
.Lone:
    movl $31, %eax
    ret
.Ltwo:
    movl $47, %eax
    ret
.Ldefault:
    movl $59, %eax
    ret
.seh_endproc

.section .rdata,"dr"
.p2align 2
.Lcases:
    .long .Lzero - .Lcases, .Lone - .Lcases, .Ltwo - .Lcases
    .long 0x12345678
