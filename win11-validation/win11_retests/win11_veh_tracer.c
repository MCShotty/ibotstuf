#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

static uint64_t g_base = 0;
static uint64_t g_end = 0;
static uint64_t g_stop = 0;
static uint32_t *g_buf = NULL;
static uint32_t g_cap = 0;
static uint32_t g_cnt = 0;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP) {
        uint64_t rip = ep->ContextRecord->Rip;
        if (rip == g_stop) {
            ep->ContextRecord->EFlags &= ~0x100UL;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (rip >= g_base && rip < g_end) {
            if (g_cnt < g_cap) {
                g_buf[g_cnt++] = (uint32_t)(rip - g_base);
            }
            ep->ContextRecord->EFlags |= 0x100UL;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        /* Keep stepping until we enter target or hit stop */
        ep->ContextRecord->EFlags |= 0x100UL;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Assembly trampoline: sets TF right before calling target(arg), returns to .Lstop */
__attribute__((noinline))
static uint32_t invoke_traced(uint64_t target, uint32_t arg, uint64_t *stop_addr_out) {
    uint32_t res = 0;
    uint64_t stop_va = 0;
    __asm__ __volatile__ (
        "subq $40, %%rsp\n\t"
        "leaq 1f(%%rip), %[stop]\n\t"
        "movq %[stop], (%[stop_out])\n\t"
        "movl %[arg], %%ecx\n\t"
        "pushfq\n\t"
        "orq $0x100, (%%rsp)\n\t"
        "popfq\n\t"
        "call *%[tgt]\n\t"
        "1:\n\t"
        "addq $40, %%rsp\n\t"
        "movl %%eax, %[res]\n\t"
        : [res] "=r" (res), [stop] "=&r" (stop_va)
        : [tgt] "r" (target), [arg] "r" (arg), [stop_out] "r" (stop_addr_out)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
    return res;
}

__declspec(dllexport)
uint32_t __cdecl trace_call_win11(
    uint64_t base,
    uint64_t size,
    uint32_t entry_rva,
    uint32_t arg,
    uint32_t *out_rvas,
    uint32_t max_rvas,
    uint32_t *out_count
) {
    g_base = base;
    g_end = base + size;
    g_buf = out_rvas;
    g_cap = max_rvas;
    g_cnt = 0;
    g_stop = 0;

    PVOID h = AddVectoredExceptionHandler(1, veh_handler);
    uint32_t ret = invoke_traced(base + entry_rva, arg, &g_stop);
    RemoveVectoredExceptionHandler(h);
    *out_count = g_cnt;
    return ret;
}
