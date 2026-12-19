#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <malloc.h>

typedef struct { uint64_t limit; uint32_t decision; uint32_t pad; } indep_entry_t;
extern uint64_t indep_branch(const indep_entry_t *, uint64_t);
extern uint64_t indep_intel(const indep_entry_t *, uint64_t);
extern uint64_t indep_setae(const indep_entry_t *, uint64_t);
extern uint64_t indep_bmi2(const indep_entry_t *, uint64_t);
typedef uint64_t (*indep_fn)(const indep_entry_t *, uint64_t);

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; *s = x;
    return x * 2685821657736338717ULL;
}
static uint64_t exp_r8(uint64_t r8, uint32_t dec) { return dec >= 8 ? (uint64_t)((uint32_t)r8 >> 2) : r8; }
static int cmp_d(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

int main(int argc, char **argv) {
    SetProcessAffinityMask(GetCurrentProcess(), 1);
    SetThreadAffinityMask(GetCurrentThread(), 1);
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    Sleep(10);
    if (GetCurrentProcessorNumber() != 0) return 1;

    FILE *f = fopen(argv[1], "r");
    if (!f) return 2;
    char line[256];
    fgets(line, sizeof(line), f);
    uint32_t lim[1861], shf[1861];
    int n = 0;
    while (fgets(line, sizeof(line), f) && n < 1861) {
        char inp[64]; int lvl, idx, s; unsigned cl, pl, gm, d;
        if (sscanf(line, "%63[^,],%d,%d,%u,%u,%u,%d,%u", inp, &lvl, &idx, &cl, &pl, &gm, &s, &d) == 8) {
            lim[n] = cl; shf[n] = (uint32_t)s; n++;
        }
    }
    fclose(f);
    const size_t N = 1861 * 32;
    indep_entry_t *arr = (indep_entry_t *)_aligned_malloc(N * sizeof(indep_entry_t), 64);
    for (int c = 0; c < 32; c++) {
        for (int i = 0; i < 1861; i++) {
            arr[c * 1861 + i].limit = lim[i];
            arr[c * 1861 + i].decision = shf[i] ? 8U : 7U;
            arr[c * 1861 + i].pad = 0;
        }
    }
    indep_fn fns[4] = { indep_branch, indep_intel, indep_setae, indep_bmi2 };
    const char *names[4] = { "Branch", "Intel", "SETAE", "BMI2" };
    LARGE_INTEGER freq; QueryPerformanceFrequency(&freq);

    /* Test 0: repeated 32x1861 shuffled independently; Test 1: global full 59,552 shuffle (no 1861-entry period!) */
    for (int mode = 0; mode < 2; mode++) {
        uint64_t rng = 0xDEADBEEFCAFE1234ULL + (uint64_t)mode * 99991ULL;
        if (mode == 0) {
            for (int c = 0; c < 32; c++) {
                indep_entry_t *ch = arr + c * 1861;
                for (int i = 1860; i > 0; i--) {
                    int j = (int)(xorshift64(&rng) % (uint64_t)(i + 1));
                    indep_entry_t t = ch[i]; ch[i] = ch[j]; ch[j] = t;
                }
            }
        } else {
            for (size_t i = N - 1; i > 0; i--) {
                size_t j = (size_t)(xorshift64(&rng) % (i + 1));
                indep_entry_t t = arr[i]; arr[i] = arr[j]; arr[j] = t;
            }
        }
        uint64_t exp_chk = 0;
        for (size_t i = 0; i < N; i++) exp_chk += exp_r8(arr[i].limit, arr[i].decision);
        /* Verify non-zero additive checksum matches across all 4 variants */
        for (int v = 0; v < 4; v++) {
            uint64_t got = fns[v](arr, N);
            if (got != exp_chk || got == 0) { fprintf(stderr, "CHK FAIL %d %d\n", mode, v); return 3; }
        }
        /* Warmup + measure 48 batches */
        for (int w = 0; w < 16; w++) (void)fns[w & 3](arr, N);
        double res[4][48];
        for (int b = 0; b < 48; b++) {
            for (int v = 0; v < 4; v++) {
                LARGE_INTEGER t0, t1; uint64_t sum = 0;
                _mm_lfence(); QueryPerformanceCounter(&t0);
                for (int r = 0; r < 8; r++) sum += fns[v](arr, N);
                _mm_lfence(); QueryPerformanceCounter(&t1);
                if (sum != exp_chk * 8ULL) { fprintf(stderr, "SUM FAIL\n"); return 4; }
                res[v][b] = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / ((double)freq.QuadPart * (double)N * 8.0);
            }
        }
        printf("MODE=%s exp_chk=0x%llX (8x=0x%llX) | ",
               mode ? "global_59552_shuffle_no_period" : "per_copy_1861_shuffled",
               (unsigned long long)exp_chk, (unsigned long long)(exp_chk * 8ULL));
        for (int v = 0; v < 4; v++) {
            qsort(res[v], 48, sizeof(double), cmp_d);
            printf("%s:%.3f ", names[v], 0.5 * (res[v][23] + res[v][24]));
        }
        printf("\n");
    }
    _aligned_free(arr);
    return 0;
}
