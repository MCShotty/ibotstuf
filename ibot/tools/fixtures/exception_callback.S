/* A numerical callback with different live state at the two call sites. */
.text
.globl driver
.seh_proc driver
driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    leaq operation(%rip), %rdx
    call bridge
    addq $40, %rsp
    ret
.seh_endproc

.p2align 4
.globl bridge
.seh_proc bridge
bridge:
    pushq %r12
    .seh_pushreg %r12
    pushq %r13
    .seh_pushreg %r13
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    leal 13(%rcx), %r12d
    leal 37(%rcx,%rcx,4), %r13d
#if BRIDGE_RECOVERY
.Lprotected:
#endif
    call invoke
#if BRIDGE_RECOVERY
    nop
.Lafter:
#endif
    addl %r12d, %eax
    xorl %r13d, %eax
#if BRIDGE_RECOVERY
    jmp .Lreturn
.Llanding:
    movl $0x6653, %eax
#if BRIDGE_RECOVERY == 2
    addl %r12d, %eax
    xorl %r13d, %eax
#endif
.Lreturn:
#endif
    addq $40, %rsp
    popq %r13
    popq %r12
    ret
#if BRIDGE_RECOVERY
    .seh_handler __C_specific_handler, @except
    .seh_handlerdata
    .long 1
    .rva .Lprotected, .Lafter
    .long 1
    .rva .Llanding
    .text
#endif
.seh_endproc

.p2align 4
.globl invoke
.seh_proc invoke
invoke:
    pushq %rbx
    .seh_pushreg %rbx
    pushq %rsi
    .seh_pushreg %rsi
    pushq %rdi
    .seh_pushreg %rdi
    subq $32, %rsp
    .seh_stackalloc 32
    .seh_endprologue
    movl %ecx, %ebx
    movq %rdx, %rsi
    testb $1, %bl
    jnz .Lodd
    leal 5(%rbx), %edi
    movl %edi, %ecx
    call *%rsi
    addl %edi, %eax
    jmp .Ldone
.Lodd:
    leal 9(%rbx,%rbx), %edi
    movl %edi, %ecx
    call *%rsi
    subl %ebx, %eax
.Ldone:
    addq $32, %rsp
    popq %rdi
    popq %rsi
    popq %rbx
    ret
.seh_endproc

.p2align 4
.globl operation
.seh_proc operation
operation:
    .seh_endprologue
    leal 17(%rcx,%rcx,2), %eax
    ret
.seh_endproc

#ifdef LAYOUT_TEST_DLL
.p2align 4
.globl dll_entry
.seh_proc dll_entry
dll_entry:
    .seh_endprologue
    movl $1, %eax
    ret
.seh_endproc
#endif
