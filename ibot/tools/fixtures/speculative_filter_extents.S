.text
.p2align 4
.globl spec_driver
.seh_proc spec_driver
spec_driver:
    subq $56, %rsp
    .seh_stackalloc 56
    .seh_endprologue
    movl %ecx, 32(%rsp)
    call spec_exact
    movl %eax, 36(%rsp)
    movl 32(%rsp), %ecx
    call spec_short_one
    addl %eax, 36(%rsp)
    movl 32(%rsp), %ecx
    call spec_short_ret
    addl %eax, 36(%rsp)
    movl 32(%rsp), %ecx
    call spec_short_nop
    addl 36(%rsp), %eax
    addq $56, %rsp
    ret
.seh_endproc

.macro polynomial name, constant, padding, terminal
.p2align 4
.globl \name
.seh_proc \name
\name:
    .seh_endprologue
    movl %ecx, %eax
    imull %ecx, %eax
    addl $\constant, %eax
    ret
    .rept \padding
    nop
    .endr
    .if \terminal
    ret
    .endif
.seh_endproc
.endm

polynomial spec_exact, 3, 0, 0
polynomial spec_short_one, 5, 0, 1
polynomial spec_short_ret, 7, 2, 1
polynomial spec_short_nop, 11, 3, 0

.data
.p2align 3
.quad spec_driver
