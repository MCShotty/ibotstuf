/* Handle one application-defined exception across the fixed numerical fixture. */
.text
.globl catch_invoke
.seh_proc catch_invoke
catch_invoke:
    pushq %rbx
    .seh_pushreg %rbx
    pushq %rsi
    .seh_pushreg %rsi
    pushq %rdi
    .seh_pushreg %rdi
    pushq %r12
    .seh_pushreg %r12
    pushq %r13
    .seh_pushreg %r13
    subq $32, %rsp
    .seh_stackalloc 32
    .seh_endprologue
    movq %rsp, saved_probe_rsp(%rip)
    movl $0x13579bdf, %ebx
    movl $0x2468ace0, %esi
    movl $0x17263544, %edi
    movl $0x34561782, %r12d
    movl $0x45672183, %r13d
    movq %rcx, %rax
    movl %edx, %ecx
    leaq checked_operation(%rip), %rdx
.Lscope_begin:
    call *%rax
.globl catch_return
catch_return:
    nop
.Lscope_end:
    jmp .Lcheck
.Lcaught:
    incl handler_landings(%rip)
    movl $0x4a42c123, %eax
.Lcheck:
    cmpq saved_probe_rsp(%rip), %rsp
    jne .Lbad
    cmpq $0x13579bdf, %rbx
    jne .Lbad
    cmpq $0x2468ace0, %rsi
    jne .Lbad
    cmpq $0x17263544, %rdi
    jne .Lbad
    cmpq $0x34561782, %r12
    jne .Lbad
    cmpq $0x45672183, %r13
    jne .Lbad
    incl preserved_frames(%rip)
.Lbad:
    addq $32, %rsp
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
    .seh_handler __C_specific_handler, @except
    .seh_handlerdata
    .long 1
    .rva .Lscope_begin, .Lscope_end, check_exception, .Lcaught
    .text
.seh_endproc
