# A second caller in .text makes cross_entry visible to Intel's section scanner.
.text
nominate:
    subq $40, %rsp
    call cross_entry
    addq $40, %rsp
    ret
.Lnominate_end:
.p2align 4
cross_entry:
    subq $40, %rsp
    call local_entry
    addq $40, %rsp
    ret
.Lcross_end:
.p2align 4
local_entry:
#ifdef USE_ARGUMENT_HOME
    movl %ecx, 8(%rsp)
    movl 8(%rsp), %eax
    addl $7, %eax
#else
    leal 7(%rcx), %eax
    .rept LEAF_PADDING
    nop
    .endr
#endif
    ret
.Llocal_end:

.section .aux,"ax",@progbits
.globl driver
driver:
    subq $40, %rsp
    call cross_entry
    addq $40, %rsp
    ret
.Ldriver_end:

.section .xdata,"a",@progbits
.Lstack40: .byte 1, 4, 1, 0, 4, 0x42, 0, 0
.Lleaf: .byte 1, 0, 0, 0
.section .pdata,"a",@progbits
.macro extent start, end, unwind
    .long \start - 0x140000000, \end - 0x140000000, \unwind - 0x140000000
.endm
extent nominate, .Lnominate_end, .Lstack40
extent cross_entry, .Lcross_end, .Lstack40
extent local_entry, .Llocal_end, .Lleaf
extent driver, .Ldriver_end, .Lstack40

# The audit fills this directory and CodeView record after the linker assigns file offsets.
.section .cvinfo,"a",@progbits
.space 96
