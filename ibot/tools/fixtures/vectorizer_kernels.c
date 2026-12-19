/* Standalone numerical functions compiled with the Windows x64 calling convention. */
#define KERNEL __attribute__((noipa))

#if HELPER_LOADS
static const float offsets[17] = {
    0.03125f, -0.03125f, 0.03125f, -0.03125f, 0.03125f, -0.03125f,
    0.03125f, -0.03125f, 0.03125f, -0.03125f, 0.03125f, -0.03125f,
    0.03125f, -0.03125f, 0.03125f, -0.03125f, 0.03125f
};
#endif

static KERNEL float twice(float value)
{
#if HELPER_LOADS
    const volatile float *table = offsets;
#pragma GCC unroll 32
    for (unsigned j = 0; j < HELPER_LOADS; ++j)
        value += table[j];
#endif
    return value + value;
}

KERNEL void saxpy(float *restrict out, const float *restrict in, unsigned count, float scale)
{
    for (unsigned i = 0; i < count; ++i)
        out[i] = scale * in[i] + out[i];
}

KERNEL void three_calls(unsigned char *out, const float *in, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        float value = twice(twice(twice(in[i])));
        out[i] = (unsigned char)(int)value;
    }
}

/* Fix only the arithmetic instruction forms for the signature control. GCC
   supplies the calls, register allocation, byte store and loop control. */
KERNEL void signature_control(unsigned char *out, const float *in, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        float value = twice(twice(twice(in[i])));
        int result;
        __asm__(
            "vmulss (%[input]), %[value], %%xmm1\n\t"
            "vmovaps %%xmm1, %%xmm2\n\t"
            "vfmadd231ss (%[input]), %%xmm1, %%xmm2\n\t"
            "vsubss %[value], %%xmm2, %%xmm3\n\t"
            "vfmadd213ss %%xmm1, %%xmm2, %%xmm3\n\t"
            "vmulss %%xmm3, %%xmm2, %%xmm4\n\t"
            "vaddss %%xmm3, %%xmm4, %%xmm4\n\t"
#if OMIT_DIVIDE
            "vmulss %%xmm1, %%xmm4, %%xmm5\n\t"
#else
            "vdivss %%xmm1, %%xmm4, %%xmm5\n\t"
#endif
            "vcvttss2si %%xmm5, %[result]"
            : [result] "=r" (result)
            : [value] "x" (value), [input] "r" (&in[i]), "m" (in[i])
            : "xmm1", "xmm2", "xmm3", "xmm4", "xmm5");
        out[i] = (unsigned char)result;
    }
}
