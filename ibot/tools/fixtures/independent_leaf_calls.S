#include "cross_section_calls.S"

# This second entry reaches the same leaf without calling the outer function.
.section .aux,"ax",@progbits
.p2align 4
leaf_driver:
    subq $40, %rsp
    call local_entry
    addq $40, %rsp
    ret
.Lleaf_driver_end:

.section .pdata,"a",@progbits
extent leaf_driver, .Lleaf_driver_end, .Lstack40
