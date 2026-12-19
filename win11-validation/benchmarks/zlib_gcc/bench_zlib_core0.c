#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "zlib.h"

typedef int (*compress2_fn)(Bytef *, uLongf *, const Bytef *, uLong, int);

static const int PERMS24[24][4] = {
    {0,1,2,3},{0,1,3,2},{0,2,1,3},{0,2,3,1},{0,3,1,2},{0,3,2,1},
    {1,0,2,3},{1,0,3,2},{1,2,0,3},{1,2,3,0},{1,3,0,2},{1,3,2,0},
    {2,0,1,3},{2,0,3,1},{2,1,0,3},{2,1,3,0},{2,3,0,1},{2,3,1,0},
    {3,0,1,2},{3,0,2,1},{3,1,0,2},{3,1,2,0},{3,2,0,1},{3,2,1,0}
};

static uint8_t *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return NULL; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    fread(buf, 1, (size_t)sz, f);
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <inputs_dir> <dll_dir> <out_csv> [extra_dll_names...]\n", argv[0]);
        return 1;
    }
    HANDLE proc = GetCurrentProcess();
    HANDLE thr = GetCurrentThread();
    if (!SetProcessAffinityMask(proc, 1) || !SetThreadAffinityMask(thr, 1)) {
        fprintf(stderr, "Affinity pin failed\n"); return 2;
    }
    SetPriorityClass(proc, HIGH_PRIORITY_CLASS);
    SetThreadPriority(thr, THREAD_PRIORITY_HIGHEST);
    Sleep(10);
    DWORD_PTR pmask = 0, smask = 0;
    GetProcessAffinityMask(proc, &pmask, &smask);
    printf("ZLIB_BENCH_PIN: process_affinity=0x%llX current_lp=%lu\n",
           (unsigned long long)pmask, (unsigned long)GetCurrentProcessorNumber());
    if (pmask != 1 || GetCurrentProcessorNumber() != 0) return 3;

    const char *var_names[4] = { "Branch", "Intel", "SETAE", "BMI2" };
    const char *dll_files[4] = { "zlib_branch.dll", "zlib_intel.dll", "zlib_setae.dll", "zlib_bmi2.dll" };
    compress2_fn fns[4] = {0};
    for (int i = 0; i < 4; i++) {
        char p[512];
        snprintf(p, sizeof(p), "%s/%s", argv[2], dll_files[i]);
        HMODULE h = LoadLibraryA(p);
        if (!h) { fprintf(stderr, "LoadLibrary failed: %s (%lu)\n", p, GetLastError()); return 4; }
        fns[i] = (compress2_fn)GetProcAddress(h, "compress2");
        if (!fns[i]) { fprintf(stderr, "GetProcAddress(compress2) failed: %s\n", p); return 5; }
    }

    /* Verify all 12 compressed outputs match across all 4 DLLs */
    const char *inps[3] = { "text", "high_entropy", "mixed" };
    int lvls[4] = { 0, 1, 6, 9 };
    uint8_t *inp_data[3] = {0};
    size_t inp_len[3] = {0};
    for (int i = 0; i < 3; i++) {
        char p[512];
        snprintf(p, sizeof(p), "%s/%s.bin", argv[1], inps[i]);
        inp_data[i] = read_all(p, &inp_len[i]);
        if (!inp_data[i]) return 6;
    }
    uint8_t *dst_ref = (uint8_t *)malloc(16384);
    uint8_t *dst_cur = (uint8_t *)malloc(16384);
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 4; j++) {
            uLongf ref_len = 16384;
            if (fns[0](dst_ref, &ref_len, inp_data[i], (uLong)inp_len[i], lvls[j]) != Z_OK) return 7;
            for (int v = 1; v < 4; v++) {
                uLongf cur_len = 16384;
                if (fns[v](dst_cur, &cur_len, inp_data[i], (uLong)inp_len[i], lvls[j]) != Z_OK) return 8;
                if (cur_len != ref_len || memcmp(dst_cur, dst_ref, ref_len) != 0) {
                    fprintf(stderr, "STREAM MISMATCH %s L%d variant %s\n", inps[i], lvls[j], var_names[v]);
                    return 9;
                }
            }
        }
    }
    printf("ZLIB_BENCH_VERIFY: all 12 streams byte-identical across all 4 GCC 14.2.0 DLLs!\n");

    FILE *csv = fopen(argv[3], "w");
    if (!csv) { perror(argv[3]); return 10; }
    fprintf(csv, "level,session,batch,perm_idx,pos_in_perm,variant,calls,elapsed_ns,us_per_call,out_len,cpu_before,cpu_after\n");

    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    const uint8_t *mixed = inp_data[2];
    const uLong mixed_len = (uLong)inp_len[2]; /* 6120 bytes */
    const int SESSIONS = 3, PERM_REPS = 2, CALLS = 192;
    const int test_levels[2] = { 6, 9 };

    /* Warmup */
    for (int v = 0; v < 4; v++) {
        for (int c = 0; c < 32; c++) {
            uLongf dl = 16384;
            fns[v](dst_cur, &dl, mixed, mixed_len, 6);
        }
    }

    for (int li = 0; li < 2; li++) {
        int lvl = test_levels[li];
        int batch = 0;
        for (int s = 0; s < SESSIONS; s++) {
            for (int pr = 0; pr < PERM_REPS; pr++) {
                for (int pi = 0; pi < 24; pi++) {
                    for (int pos = 0; pos < 4; pos++) {
                        int v = PERMS24[pi][pos];
                        uLongf last_len = 0;
                        DWORD c0 = GetCurrentProcessorNumber();
                        LARGE_INTEGER t0, t1;
                        _mm_lfence();
                        QueryPerformanceCounter(&t0);
                        for (int c = 0; c < CALLS; c++) {
                            uLongf dl = 16384;
                            int rc = fns[v](dst_cur, &dl, mixed, mixed_len, lvl);
                            if (rc != Z_OK) { fprintf(stderr, "compress2 err %d\n", rc); return 11; }
                            last_len = dl;
                        }
                        _mm_lfence();
                        QueryPerformanceCounter(&t1);
                        DWORD c1 = GetCurrentProcessorNumber();
                        double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)freq.QuadPart;
                        double us_per_call = ns / (1000.0 * CALLS);
                        fprintf(csv, "%d,%d,%d,%d,%d,%s,%d,%.2f,%.4f,%lu,%lu,%lu\n",
                                lvl, s, batch, pi, pos, var_names[v], CALLS,
                                ns, us_per_call, (unsigned long)last_len,
                                (unsigned long)c0, (unsigned long)c1);
                    }
                    batch++;
                }
            }
        }
        printf("DONE zlib compress2 L%d (batches=%d, calls/batch=%d)\n", lvl, batch, CALLS);
        fflush(stdout);
    }

    fclose(csv);
    free(dst_ref);
    free(dst_cur);
    for (int i = 0; i < 3; i++) free(inp_data[i]);
    return 0;
}
