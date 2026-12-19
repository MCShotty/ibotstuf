.text
.p2align 4
.globl prefetch_driver
.seh_proc prefetch_driver
prefetch_driver:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    prefetcht0 24(%r8)
    prefetcht1 56(%r8)
    call prefetch_kernel
    addl $7, %eax
    addq $40, %rsp
    ret
.seh_endproc

.p2align 4
.globl prefetch_kernel
.seh_proc prefetch_kernel
prefetch_kernel:
    .seh_endprologue
    testb $0, (%rsp)
    movl %edx, %eax
    testl %ecx, %ecx
    jz .Ldone
.Lloop:
    prefetcht2 64(%r8)
    prefetchnta 96(%r8)
    addl (%r8), %eax
    testl $1, %edx
    jne .Lodd
    prefetcht1 32(%r8)
    addl %ecx, %eax
    jmp .Lnext
.Lodd:
    prefetcht0 40(%r8)
    subl %ecx, %eax
.Lnext:
    addq $4, %r8
    subl $1, %ecx
    jne .Lloop
.Ldone:
    prefetcht2 (%r8)
    ret
.seh_endproc

.data
.p2align 3
.quad prefetch_kernel
