#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <string.h>

typedef struct __attribute__((aligned(16))) {
    uint64_t rsp;
    uint64_t rip;
    uint64_t rbx;
    uint64_t rbp;
    uint64_t rsi;
    uint64_t rdi;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint8_t  xmm[10][16]; /* XMM6..XMM15 */
    uint64_t handler_va;
    uint64_t establisher_frame;
    uint32_t found_rf;
    uint32_t rf_begin;
    uint32_t rf_end;
    uint32_t rf_unwind;
} UnwindCheckResult;

__declspec(dllexport)
int __cdecl run_ntdll_virtual_unwind(
    uint64_t image_base,
    uint64_t control_pc,
    uint32_t handler_type,
    const UnwindCheckResult *in_regs,
    UnwindCheckResult *out_regs
) {
    DWORD64 found_base = 0;
    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(control_pc, &found_base, NULL);
    memset(out_regs, 0, sizeof(*out_regs));

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_FULL;
    ctx.Rsp = in_regs->rsp;
    ctx.Rip = in_regs->rip;
    ctx.Rbx = in_regs->rbx;
    ctx.Rbp = in_regs->rbp;
    ctx.Rsi = in_regs->rsi;
    ctx.Rdi = in_regs->rdi;
    ctx.R12 = in_regs->r12;
    ctx.R13 = in_regs->r13;
    ctx.R14 = in_regs->r14;
    ctx.R15 = in_regs->r15;
    memcpy(&ctx.Xmm6,  in_regs->xmm[0], 16);
    memcpy(&ctx.Xmm7,  in_regs->xmm[1], 16);
    memcpy(&ctx.Xmm8,  in_regs->xmm[2], 16);
    memcpy(&ctx.Xmm9,  in_regs->xmm[3], 16);
    memcpy(&ctx.Xmm10, in_regs->xmm[4], 16);
    memcpy(&ctx.Xmm11, in_regs->xmm[5], 16);
    memcpy(&ctx.Xmm12, in_regs->xmm[6], 16);
    memcpy(&ctx.Xmm13, in_regs->xmm[7], 16);
    memcpy(&ctx.Xmm14, in_regs->xmm[8], 16);
    memcpy(&ctx.Xmm15, in_regs->xmm[9], 16);

    if (rf == NULL) {
        /* Leaf function or entry thunk: Windows x64 pops return RIP from [RSP] */
        out_regs->found_rf = 0;
        uint64_t ret_rip = *(const uint64_t *)(uintptr_t)ctx.Rsp;
        ctx.Rip = ret_rip;
        ctx.Rsp += 8;
    } else {
        out_regs->found_rf = 1;
        out_regs->rf_begin = rf->BeginAddress;
        out_regs->rf_end = rf->EndAddress;
        out_regs->rf_unwind = rf->UnwindData;

        PVOID handler_data = NULL;
        DWORD64 establisher = 0;
        PEXCEPTION_ROUTINE handler = RtlVirtualUnwind(
            handler_type,
            found_base,
            control_pc,
            rf,
            &ctx,
            &handler_data,
            &establisher,
            NULL
        );
        out_regs->handler_va = (uint64_t)(uintptr_t)handler;
        out_regs->establisher_frame = (uint64_t)establisher;
    }

    out_regs->rsp = ctx.Rsp;
    out_regs->rip = ctx.Rip;
    out_regs->rbx = ctx.Rbx;
    out_regs->rbp = ctx.Rbp;
    out_regs->rsi = ctx.Rsi;
    out_regs->rdi = ctx.Rdi;
    out_regs->r12 = ctx.R12;
    out_regs->r13 = ctx.R13;
    out_regs->r14 = ctx.R14;
    out_regs->r15 = ctx.R15;
    memcpy(out_regs->xmm[0], &ctx.Xmm6,  16);
    memcpy(out_regs->xmm[1], &ctx.Xmm7,  16);
    memcpy(out_regs->xmm[2], &ctx.Xmm8,  16);
    memcpy(out_regs->xmm[3], &ctx.Xmm9,  16);
    memcpy(out_regs->xmm[4], &ctx.Xmm10, 16);
    memcpy(out_regs->xmm[5], &ctx.Xmm11, 16);
    memcpy(out_regs->xmm[6], &ctx.Xmm12, 16);
    memcpy(out_regs->xmm[7], &ctx.Xmm13, 16);
    memcpy(out_regs->xmm[8], &ctx.Xmm14, 16);
    memcpy(out_regs->xmm[9], &ctx.Xmm15, 16);
    return (int)out_regs->found_rf;
}

__declspec(dllexport)
int __cdecl register_func_table(void *rf_array, uint32_t entry_count, uint64_t base_addr) {
    return RtlAddFunctionTable((PRUNTIME_FUNCTION)rf_array, (DWORD)entry_count, (DWORD64)base_addr) ? 1 : 0;
}

__declspec(dllexport)
int __cdecl unregister_func_table(void *rf_array) {
    return RtlDeleteFunctionTable((PRUNTIME_FUNCTION)rf_array) ? 1 : 0;
}
