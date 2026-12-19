.text
.globl switch_driver
.seh_proc switch_driver
switch_driver:
    subq $40,%rsp
    .seh_stackalloc 40
    .seh_endprologue
    call switch_kernel
    addq $40,%rsp
    ret
.seh_endproc

.p2align 4
.globl switch_kernel
.seh_proc switch_kernel
switch_kernel:
    .seh_endprologue
    cmpl $3,%ecx
    ja .Ldefault
    leaq __ImageBase(%rip),%rdx
#if USE_BASE
    movq %rdx,%r10
#endif
    movl %ecx,%ecx
#if SIGNED_LOAD
    movslq .Ltable@IMGREL(%rdx,%rcx,4),%rax
#else
    movl .Ltable@IMGREL(%rdx,%rcx,4),%eax
#endif
    addq %rdx,%rax
    jmp *%rax
.Lzero:
    movl $11,%eax
    ret
.Lone:
    movl $23,%eax
    ret
.Ltwo:
    movl $37,%eax
    ret
.Lthree:
    movl $53,%eax
    ret
.Ldefault:
    xorl %eax,%eax
    ret
#if !EMBED_TABLE
.seh_endproc
.section .rdata,"dr"
#endif
.p2align 2
.Ltable:
    .rva .Lzero, .Lone, .Ltwo, .Lthree
    .long -1
#if EMBED_TABLE
.seh_endproc
#endif
.data
.quad switch_driver
