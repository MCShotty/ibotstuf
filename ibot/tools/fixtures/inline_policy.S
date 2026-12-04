.text
.globl policy_driver
.seh_proc policy_driver
policy_driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    movl %ecx, %eax
    andl $3, %eax
    jz .Louter
    cmpl $1, %eax
    je .Lstack
    cmpl $2, %eax
    je .Ltail
    leaq policy_leaf(%rip), %r11
    call policy_bounce
    movl %eax, %ecx
    call policy_stack_bits
    addl $4, %eax
    jmp .Ldone
.Louter:
    call policy_outer
    addl $1, %eax
    jmp .Ldone
.Lstack:
    call policy_stack
    movl %eax, %ecx
    call policy_argument_bits
    addl $2, %eax
    jmp .Ldone
.Ltail:
    call policy_tail
    addl $3, %eax
.Ldone:
    addq $40, %rsp
    ret
.seh_endproc

/* Keep the code bytes fixed while selecting the end of a short function's unwind record. */
.macro end_short name
#if SHORT_WINDOW == 0
    .seh_endproc
#endif
    .fill 7 - (. - \name), 1, 0x90
#if SHORT_WINDOW == 7
    .seh_endproc
#endif
    .byte 0x90
#if SHORT_WINDOW == 8
    .seh_endproc
#endif
.endm

/* Five volatile pushes reserve the Windows shadow space and align the nested call. */
.macro push_frame
    .rept 5
    pushq %r10
    .seh_stackalloc 8
    .endr
    .seh_endprologue
.endm
.macro pop_frame
    .rept 5
    popq %r10
    .endr
.endm

.p2align 4
.globl policy_outer
.seh_proc policy_outer
policy_outer:
    push_frame
    call policy_plain
    addl $17, %eax
    pop_frame
    ret
.seh_endproc

.p2align 4
.globl policy_plain
.seh_proc policy_plain
policy_plain:
    push_frame
    leaq policy_leaf(%rip), %r11
    call *%r11
    addl $11, %eax
    pop_frame
    ret
.seh_endproc

.p2align 4
.globl policy_stack
.seh_proc policy_stack
policy_stack:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    leaq policy_leaf(%rip), %r11
    call *%r11
    addl $13, %eax
    addq $40, %rsp
    ret
.seh_endproc

.p2align 4
.globl policy_tail
.seh_proc policy_tail
policy_tail:
    .seh_endprologue
    jmp policy_stack
    end_short policy_tail

.p2align 4
.globl policy_bounce
.seh_proc policy_bounce
policy_bounce:
    .seh_endprologue
    jmp *%r11
    end_short policy_bounce

.p2align 4
.globl policy_leaf
.seh_proc policy_leaf
policy_leaf:
    .seh_endprologue
    leal 7(%rcx,%rcx,2), %eax
    ret
    end_short policy_leaf

.macro bits name, reg
.p2align 4
.globl \name
.seh_proc \name
\name:
    .seh_endprologue
    popcntq \reg, %r10
    movl %ecx, %eax
    ret
.seh_endproc
.endm

bits policy_stack_bits, %rsp
bits policy_argument_bits, %rcx

.data
.quad policy_driver
