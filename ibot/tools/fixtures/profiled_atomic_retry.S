.text
.globl driver
.seh_proc driver
driver:
    subq $56, %rsp
    .seh_stackalloc 56
    .seh_endprologue
    leal 7(%rcx,%rcx,2), %edx
    movq $0, 32(%rsp)
    leaq 32(%rsp), %rcx
    call update_slot
    addl 32(%rsp), %eax
    addq $56, %rsp
    ret
.seh_endproc

.p2align 4
.globl update_slot
.seh_proc update_slot
update_slot:
    .seh_endprologue
    leaq 13(%rdx), %r8
    jmp .Lagain
.Lagain:
    xorl %eax, %eax
#if LOCKED
    lock
#endif
#if WIDTH == 64
    cmpxchgq %r8, (%rcx)
#elif WIDTH == 32
    cmpxchgl %r8d, (%rcx)
#elif WIDTH == 16
    cmpxchgw %r8w, (%rcx)
#elif WIDTH == 8
    cmpxchgb %r8b, (%rcx)
#endif
#if EXIT_FIRST
    je .Ldone
    jmp .Lagain
#else
    jne .Lagain
#endif
.Ldone:
    leal 9(%r8), %eax
    ret
.seh_endproc

.data
    .quad driver
