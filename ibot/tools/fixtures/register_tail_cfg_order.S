.text
.p2align 4
.globl tail_dispatch
.seh_proc tail_dispatch
tail_dispatch:
    .seh_endprologue
    testl $1, %edx
    jne .Lsecond
#if RESTORE_FIRST
    pushq %r8
    popq %r8
#endif
    movq %rcx, %rax
    leal 1(%rdx), %ecx
    jmp *%rax
.Lsecond:
#if !RESTORE_FIRST
    pushq %r8
    popq %r8
#endif
    movq %rcx, %rax
    leal 1(%rdx), %ecx
    jmp *%rax
.seh_endproc
