#ifndef CAPTURE_READ_RESULT_H
#define CAPTURE_READ_RESULT_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>

// One scalar or packed result per iteration of the first read_both loop.
static uint32_t result_count;
static uint32_t result_samples[96][9];

static void capture_read_result(uint32_t rva, const ucontext_t *frame)
{
    if (rva != SCALAR_RESULT_NEXT && rva != PACKED_RESULT_NEXT)
        return;
    if (result_count == sizeof(result_samples) / sizeof(*result_samples))
        _Exit(10);
    uint32_t *sample = result_samples[result_count++];
    const struct _libc_fpstate *fp = frame->uc_mcontext.fpregs;
    if (!fp)
        _Exit(11);
    if (rva == SCALAR_RESULT_NEXT) {
        sample[0] = 1;
        memcpy(sample + 1, &fp->_xmm[1], sizeof(*sample));
        return;
    }
    sample[0] = 8;
    memcpy(sample + 1, &fp->_xmm[1], 16);
    // The Linux x86-64 signal frame places its software descriptor at byte 464 of FXSAVE.
    const uint8_t *bytes = (const uint8_t *)fp;
    struct _fpx_sw_bytes descriptor;
    memcpy(&descriptor, bytes + 464, sizeof(descriptor));
    size_t high = offsetof(struct _xstate, ymmh) + 16;  // High half of YMM1.
    if (descriptor.magic1 != FP_XSTATE_MAGIC1 || descriptor.xstate_size < high + 16)
        _Exit(12);
    struct _xsave_hdr header;
    memcpy(&header, bytes + offsetof(struct _xstate, xstate_hdr), sizeof(header));
    if (header.xstate_bv & 4)
        memcpy(sample + 5, bytes + high, 16);
    else
        memset(sample + 5, 0, 16);
}

#endif
