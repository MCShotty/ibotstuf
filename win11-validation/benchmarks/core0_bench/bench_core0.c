#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <malloc.h>

typedef struct {
    uint64_t limit;
    uint32_t decision;
    uint32_t pad;
} indep_entry_t;

typedef struct {
    uint32_t limit;
    uint32_t decision;
    uint64_t next_off;
} dep_entry_t;

/* Exact MASM kernels (bench_kernels.asm) */
extern uint64_t reg_check_branch(uint64_t r8_val, uint32_t decision_eax);
extern uint64_t reg_check_intel(uint64_t r8_val, uint32_t decision_eax);
extern uint64_t reg_check_setae(uint64_t r8_val, uint32_t decision_eax);
extern uint64_t reg_check_bmi2(uint64_t r8_val, uint32_t decision_eax);

extern uint64_t indep_branch(const indep_entry_t *entries, uint64_t count);
extern uint64_t indep_intel(const indep_entry_t *entries, uint64_t count);
extern uint64_t indep_setae(const indep_entry_t *entries, uint64_t count);
extern uint64_t indep_bmi2(const indep_entry_t *entries, uint64_t count);

extern uint64_t dep_alone_branch(const dep_entry_t *base, uint64_t count);
extern uint64_t dep_alone_intel(const dep_entry_t *base, uint64_t count);
extern uint64_t dep_alone_setae(const dep_entry_t *base, uint64_t count);
extern uint64_t dep_alone_bmi2(const dep_entry_t *base, uint64_t count);

extern uint64_t dep_r8_branch(const dep_entry_t *base, uint64_t count);
extern uint64_t dep_r8_intel(const dep_entry_t *base, uint64_t count);
extern uint64_t dep_r8_setae(const dep_entry_t *base, uint64_t count);
extern uint64_t dep_r8_bmi2(const dep_entry_t *base, uint64_t count);

typedef uint64_t (*indep_fn)(const indep_entry_t *, uint64_t);
typedef uint64_t (*dep_fn)(const dep_entry_t *, uint64_t);

static const char *VAR_NAMES[4] = { "Branch", "Intel", "SETAE", "BMI2" };

/* All 24 permutations of {0,1,2,3} */
static const int PERMS24[24][4] = {
    {0,1,2,3},{0,1,3,2},{0,2,1,3},{0,2,3,1},{0,3,1,2},{0,3,2,1},
    {1,0,2,3},{1,0,3,2},{1,2,0,3},{1,2,3,0},{1,3,0,2},{1,3,2,0},
    {2,0,1,3},{2,0,3,1},{2,1,0,3},{2,1,3,0},{2,3,0,1},{2,3,1,0},
    {3,0,1,2},{3,0,2,1},{3,1,0,2},{3,1,2,0},{3,2,0,1},{3,2,1,0}
};

/* Deterministic xorshift64* PRNG */
static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

static uint64_t expected_r8(uint64_t r8, uint32_t dec_eax) {
    if (dec_eax >= 8) {
        return (uint64_t)((uint32_t)r8 >> 2);
    }
    return r8;
}

static int pin_core0_pcore(void) {
    HANDLE proc = GetCurrentProcess();
    HANDLE thr = GetCurrentThread();
    DWORD_PTR pmask = 1, smask = 1;
    if (!SetProcessAffinityMask(proc, 1)) {
        fprintf(stderr, "ERROR: SetProcessAffinityMask(1) failed: %lu\n", GetLastError());
        return 0;
    }
    DWORD_PTR prev = SetThreadAffinityMask(thr, 1);
    if (!prev) {
        fprintf(stderr, "ERROR: SetThreadAffinityMask(1) failed: %lu\n", GetLastError());
        return 0;
    }
    SetPriorityClass(proc, HIGH_PRIORITY_CLASS);
    SetThreadPriority(thr, THREAD_PRIORITY_HIGHEST);
    Sleep(10);
    if (!GetProcessAffinityMask(proc, &pmask, &smask)) {
        fprintf(stderr, "ERROR: GetProcessAffinityMask failed\n");
        return 0;
    }
    DWORD cpu = GetCurrentProcessorNumber();
    printf("PINNING: process_affinity=0x%llX system_affinity=0x%llX current_lp=%lu priority_class=0x%lX thread_prio=%d\n",
           (unsigned long long)pmask, (unsigned long long)smask, (unsigned long)cpu,
           (unsigned long)GetPriorityClass(proc), GetThreadPriority(thr));
    if (pmask != 1 || cpu != 0) {
        fprintf(stderr, "ERROR: Failed to strictly pin to LP 0!\n");
        return 0;
    }
    return 1;
}

static int run_register_equivalence(void) {
    uint64_t (*fns[4])(uint64_t, uint32_t) = {
        reg_check_branch, reg_check_intel, reg_check_setae, reg_check_bmi2
    };
    uint64_t checked = 0;
    for (uint32_t u = 0; u < 65536; u++) {
        uint64_t vals[4];
        vals[0] = (uint64_t)u;
        vals[1] = ~(uint64_t)u;
        vals[2] = ((uint64_t)u) << 16;
        vals[3] = (((uint64_t)u) << 48) | 0x80000003ULL;
        for (int vi = 0; vi < 4; vi++) {
            uint64_t v = vals[vi];
            for (int cf = 0; cf < 2; cf++) {
                uint32_t dec = cf ? 7U : 8U; /* 7 < 8 => CF=1 (skip); 8 >= 8 => CF=0 (shift) */
                uint64_t exp = expected_r8(v, dec);
                for (int k = 0; k < 4; k++) {
                    uint64_t got = fns[k](v, dec);
                    if (got != exp) {
                        fprintf(stderr, "REGCHECK MISMATCH: variant=%s v=0x%llX dec=%u got=0x%llX exp=0x%llX\n",
                                VAR_NAMES[k], (unsigned long long)v, dec,
                                (unsigned long long)got, (unsigned long long)exp);
                        return 0;
                    }
                }
                checked++;
            }
        }
    }
    /* Extra edge cases */
    static const uint64_t extra_vals[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 4ULL, 7ULL, 8ULL, 32ULL, 128ULL, 4096ULL,
        0xFFFFFFFFULL, 0x100000000ULL, 0xFFFFFFFF00000003ULL, 0xFFFFFFFFFFFFFFFFULL
    };
    static const uint32_t extra_decs[] = { 0U, 1U, 7U, 8U, 9U, 258U, 0xFFFFFFFFU };
    uint64_t extra_checked = 0;
    for (size_t i = 0; i < sizeof(extra_vals) / sizeof(extra_vals[0]); i++) {
        for (size_t j = 0; j < sizeof(extra_decs) / sizeof(extra_decs[0]); j++) {
            uint64_t exp = expected_r8(extra_vals[i], extra_decs[j]);
            for (int k = 0; k < 4; k++) {
                uint64_t got = fns[k](extra_vals[i], extra_decs[j]);
                if (got != exp) {
                    fprintf(stderr, "EXTRA MISMATCH: variant=%s v=0x%llX dec=%u got=0x%llX exp=0x%llX\n",
                            VAR_NAMES[k], (unsigned long long)extra_vals[i], extra_decs[j],
                            (unsigned long long)got, (unsigned long long)exp);
                    return 0;
                }
            }
            extra_checked++;
        }
    }
    printf("REGCHECK: PASS core_combinations=%llu extra_edge_cases=%llu all_4_variants=OK\n",
           (unsigned long long)checked, (unsigned long long)extra_checked);
    return 1;
}

typedef struct {
    uint32_t limit;
    uint32_t shifted;
} base_dec_t;

static int load_zlib_decisions(const char *csv_path, base_dec_t *out, int max_n) {
    FILE *f = fopen(csv_path, "r");
    if (!f) { perror(csv_path); return -1; }
    char line[256];
    int n = 0;
    /* skip header */
    if (!fgets(line, sizeof(line), f)) { fclose(f); return -1; }
    while (fgets(line, sizeof(line), f) && n < max_n) {
        char inp[64];
        int lvl, idx, shifted;
        unsigned int chain_len, prev_len, good_match, decs;
        if (sscanf(line, "%63[^,],%d,%d,%u,%u,%u,%d,%u",
                   inp, &lvl, &idx, &chain_len, &prev_len, &good_match, &shifted, &decs) == 8) {
            out[n].limit = chain_len;
            out[n].shifted = (uint32_t)shifted;
            n++;
        }
    }
    fclose(f);
    return n;
}

static uint64_t timed_indep(indep_fn fn, const indep_entry_t *arr, uint64_t n, int reps,
                            LARGE_INTEGER freq, double *out_ns, uint64_t *out_tsc,
                            DWORD *cpu0, DWORD *cpu1) {
    uint64_t sum = 0;
    unsigned int aux = 0;
    LARGE_INTEGER t0, t1;
    *cpu0 = GetCurrentProcessorNumber();
    _mm_lfence();
    QueryPerformanceCounter(&t0);
    uint64_t c0 = __rdtscp(&aux);
    _mm_lfence();
    for (int r = 0; r < reps; r++) {
        sum ^= fn(arr, n);
    }
    _mm_lfence();
    uint64_t c1 = __rdtscp(&aux);
    QueryPerformanceCounter(&t1);
    *cpu1 = GetCurrentProcessorNumber();
    *out_ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)freq.QuadPart;
    *out_tsc = c1 - c0;
    return sum;
}

static uint64_t timed_dep(dep_fn fn, const dep_entry_t *arr, uint64_t n, int reps,
                          LARGE_INTEGER freq, double *out_ns, uint64_t *out_tsc,
                          DWORD *cpu0, DWORD *cpu1) {
    uint64_t sum = 0;
    unsigned int aux = 0;
    LARGE_INTEGER t0, t1;
    *cpu0 = GetCurrentProcessorNumber();
    _mm_lfence();
    QueryPerformanceCounter(&t0);
    uint64_t c0 = __rdtscp(&aux);
    _mm_lfence();
    for (int r = 0; r < reps; r++) {
        sum ^= fn(arr, n);
    }
    _mm_lfence();
    uint64_t c1 = __rdtscp(&aux);
    QueryPerformanceCounter(&t1);
    *cpu1 = GetCurrentProcessorNumber();
    *out_ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)freq.QuadPart;
    *out_tsc = c1 - c0;
    return sum;
}

static void fill_indep_order(indep_entry_t *dst, const base_dec_t *base, int base_n, int copies,
                             const char *mode, uint64_t seed, int *out_shifts) {
    uint64_t rng = seed;
    int shifts = 0;
    if (strcmp(mode, "zlib") == 0) {
        for (int c = 0; c < copies; c++) {
            for (int i = 0; i < base_n; i++) {
                size_t k = (size_t)c * base_n + i;
                dst[k].limit = base[i].limit;
                dst[k].decision = base[i].shifted ? 8U : 7U;
                dst[k].pad = 0;
                shifts += base[i].shifted ? 1 : 0;
            }
        }
    } else if (strcmp(mode, "shuffled") == 0) {
        for (int c = 0; c < copies; c++) {
            indep_entry_t *chunk = dst + (size_t)c * base_n;
            for (int i = 0; i < base_n; i++) {
                chunk[i].limit = base[i].limit;
                chunk[i].decision = base[i].shifted ? 8U : 7U;
                chunk[i].pad = 0;
                shifts += base[i].shifted ? 1 : 0;
            }
            for (int i = base_n - 1; i > 0; i--) {
                int j = (int)(xorshift64(&rng) % (uint64_t)(i + 1));
                indep_entry_t tmp = chunk[i];
                chunk[i] = chunk[j];
                chunk[j] = tmp;
            }
        }
    } else { /* random_bit */
        for (int c = 0; c < copies; c++) {
            for (int i = 0; i < base_n; i++) {
                size_t k = (size_t)c * base_n + i;
                int s = (int)(xorshift64(&rng) & 1ULL);
                dst[k].limit = base[i].limit;
                dst[k].decision = s ? 8U : 7U;
                dst[k].pad = 0;
                shifts += s;
            }
        }
    }
    *out_shifts = shifts;
}

static void fill_indep_rate(indep_entry_t *dst, const base_dec_t *base, int base_n, int copies,
                            int pct, uint64_t seed, int *out_shifts) {
    uint64_t rng = seed;
    int shifts = 0;
    int per_copy = (int)((double)base_n * pct / 100.0 + 0.5);
    if (per_copy > base_n) per_copy = base_n;
    for (int c = 0; c < copies; c++) {
        indep_entry_t *chunk = dst + (size_t)c * base_n;
        for (int i = 0; i < base_n; i++) {
            chunk[i].limit = base[i].limit;
            chunk[i].decision = (i < per_copy) ? 8U : 7U;
            chunk[i].pad = 0;
        }
        /* Shuffle decisions independently (keep limits in place, or shuffle pairs — shuffle decisions only for uniform rate) */
        for (int i = base_n - 1; i > 0; i--) {
            int j = (int)(xorshift64(&rng) % (uint64_t)(i + 1));
            uint32_t td = chunk[i].decision;
            chunk[i].decision = chunk[j].decision;
            chunk[j].decision = td;
        }
        shifts += per_copy;
    }
    *out_shifts = shifts;
}

static void build_dep_from_indep(const indep_entry_t *src, size_t n,
                                 dep_entry_t *alone, dep_entry_t *need_r8) {
    for (size_t i = 0; i < n; i++) {
        uint64_t next_off = (uint64_t)(((i + 1) % n) * sizeof(dep_entry_t));
        uint64_t ans = expected_r8((uint64_t)src[i].limit, src[i].decision);
        alone[i].limit = (uint32_t)src[i].limit;
        alone[i].decision = src[i].decision;
        alone[i].next_off = next_off;
        need_r8[i].limit = (uint32_t)src[i].limit;
        need_r8[i].decision = src[i].decision;
        need_r8[i].next_off = next_off ^ ans;
    }
}

static uint64_t expected_checksum(const indep_entry_t *arr, size_t n) {
    uint64_t s = 0;
    for (size_t i = 0; i < n; i++) {
        s += expected_r8(arr[i].limit, arr[i].decision);
    }
    return s;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <decisions.csv> <out_csv>\n", argv[0]);
        return 1;
    }
    if (!pin_core0_pcore()) return 2;
    if (!run_register_equivalence()) return 3;

    base_dec_t base[2048];
    int base_n = load_zlib_decisions(argv[1], base, 2048);
    if (base_n != 1861) {
        fprintf(stderr, "ERROR: expected 1861 decisions, got %d\n", base_n);
        return 4;
    }
    const int COPIES = 32;
    const size_t N = (size_t)base_n * COPIES; /* 59,552 entries */

    FILE *csv = fopen(argv[2], "w");
    if (!csv) { perror(argv[2]); return 5; }
    fprintf(csv, "experiment,workload,order_name,shift_pct_target,shift_count,total_entries,reps,session,batch,perm_idx,pos_in_perm,variant,elapsed_ns,ns_per_decision,tsc_cycles,tsc_per_decision,checksum_hex,cpu_before,cpu_after\n");

    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    printf("QPC_FREQ_HZ: %lld\n", (long long)freq.QuadPart);

    indep_entry_t *indep_buf = (indep_entry_t *)_aligned_malloc(N * sizeof(indep_entry_t), 64);
    dep_entry_t *dep_alone_buf = (dep_entry_t *)_aligned_malloc(N * sizeof(dep_entry_t), 64);
    dep_entry_t *dep_r8_buf = (dep_entry_t *)_aligned_malloc(N * sizeof(dep_entry_t), 64);
    if (!indep_buf || !dep_alone_buf || !dep_r8_buf) { fprintf(stderr, "OOM\n"); return 6; }

    indep_fn INDEP_FNS[4] = { indep_branch, indep_intel, indep_setae, indep_bmi2 };
    dep_fn DEP_ALONE_FNS[4] = { dep_alone_branch, dep_alone_intel, dep_alone_setae, dep_alone_bmi2 };
    dep_fn DEP_R8_FNS[4] = { dep_r8_branch, dep_r8_intel, dep_r8_setae, dep_r8_bmi2 };

    const int SESSIONS = 3;
    const int PERM_REPS = 2; /* 2 * 24 = 48 batches per session; 3 sessions = 144 batches per cell */
    const int INDEP_REPS = 8; /* ~0.4-3 ms per timed batch for crisp QPC resolution */
    const int DEP_REPS = 4;   /* ~0.7-2 ms per timed batch */

    /* Warmup */
    int tmp_shifts = 0;
    fill_indep_order(indep_buf, base, base_n, COPIES, "zlib", 0x123456789ABCDEF0ULL, &tmp_shifts);
    uint64_t warm = 0;
    for (int k = 0; k < 4; k++) warm ^= INDEP_FNS[k](indep_buf, N);
    for (int i = 0; i < 64; i++) warm ^= INDEP_FNS[i & 3](indep_buf, N);
    printf("WARMUP_CHECKSUM: 0x%llX (entries=%zu, zlib_shifts=%d)\n", (unsigned long long)warm, N, tmp_shifts);

    /* 1. Independent throughput loop: zlib, Shuffled, Random bit */
    const char *orders[3] = { "zlib", "shuffled", "random_bit" };
    for (int oi = 0; oi < 3; oi++) {
        int shifts = 0;
        fill_indep_order(indep_buf, base, base_n, COPIES, orders[oi], 0xA5A50001ULL + (uint64_t)oi * 99991ULL, &shifts);
        uint64_t exp_chk = expected_checksum(indep_buf, N);
        /* Quick sanity check on all 4 */
        for (int k = 0; k < 4; k++) {
            uint64_t got = INDEP_FNS[k](indep_buf, N);
            if (got != exp_chk) {
                fprintf(stderr, "INDEP CHECKSUM MISMATCH %s %s: 0x%llX != 0x%llX\n",
                        orders[oi], VAR_NAMES[k], (unsigned long long)got, (unsigned long long)exp_chk);
                return 7;
            }
        }
        /* Pre-run warmup */
        for (int k = 0; k < 4; k++) (void)INDEP_FNS[k](indep_buf, N);

        int batch = 0;
        for (int s = 0; s < SESSIONS; s++) {
            for (int pr = 0; pr < PERM_REPS; pr++) {
                for (int pi = 0; pi < 24; pi++) {
                    for (int pos = 0; pos < 4; pos++) {
                        int v = PERMS24[pi][pos];
                        double ns = 0.0;
                        uint64_t tsc = 0;
                        DWORD c0 = 0, c1 = 0;
                        uint64_t chk = timed_indep(INDEP_FNS[v], indep_buf, N, INDEP_REPS, freq, &ns, &tsc, &c0, &c1);
                        double total_dec = (double)N * (double)INDEP_REPS;
                        fprintf(csv, "indep_order,indep,%s,-1,%d,%zu,%d,%d,%d,%d,%d,%s,%.2f,%.6f,%llu,%.6f,0x%llX,%lu,%lu\n",
                                orders[oi], shifts, N, INDEP_REPS, s, batch, pi, pos, VAR_NAMES[v],
                                ns, ns / total_dec, (unsigned long long)tsc, (double)tsc / total_dec,
                                (unsigned long long)chk, (unsigned long)c0, (unsigned long)c1);
                    }
                    batch++;
                }
            }
        }
        printf("DONE indep_order/%s (shifts=%d, batches=%d)\n", orders[oi], shifts, batch);
        fflush(stdout);
    }

    /* 2. Independent shift-frequency sweep: 0, 2, 4, 5, 6, 7, 8, 10, 12, 15, 20 % */
    static const int PCTS[] = { 0, 2, 4, 5, 6, 7, 8, 10, 12, 15, 20 };
    for (size_t ri = 0; ri < sizeof(PCTS) / sizeof(PCTS[0]); ri++) {
        int pct = PCTS[ri];
        int shifts = 0;
        fill_indep_rate(indep_buf, base, base_n, COPIES, pct, 0x55AA0007ULL + (uint64_t)pct * 7919ULL, &shifts);
        uint64_t exp_chk = expected_checksum(indep_buf, N);
        for (int k = 0; k < 4; k++) {
            uint64_t got = INDEP_FNS[k](indep_buf, N);
            if (got != exp_chk) {
                fprintf(stderr, "SWEEP CHECKSUM MISMATCH %d%% %s\n", pct, VAR_NAMES[k]);
                return 8;
            }
        }
        int batch = 0;
        for (int s = 0; s < SESSIONS; s++) {
            for (int pr = 0; pr < PERM_REPS; pr++) {
                for (int pi = 0; pi < 24; pi++) {
                    for (int pos = 0; pos < 4; pos++) {
                        int v = PERMS24[pi][pos];
                        double ns = 0.0;
                        uint64_t tsc = 0;
                        DWORD c0 = 0, c1 = 0;
                        uint64_t chk = timed_indep(INDEP_FNS[v], indep_buf, N, INDEP_REPS, freq, &ns, &tsc, &c0, &c1);
                        double total_dec = (double)N * (double)INDEP_REPS;
                        fprintf(csv, "indep_sweep,sweep,rate_%dpct,%d,%d,%zu,%d,%d,%d,%d,%d,%s,%.2f,%.6f,%llu,%.6f,0x%llX,%lu,%lu\n",
                                pct, pct, shifts, N, INDEP_REPS, s, batch, pi, pos, VAR_NAMES[v],
                                ns, ns / total_dec, (unsigned long long)tsc, (double)tsc / total_dec,
                                (unsigned long long)chk, (unsigned long)c0, (unsigned long)c1);
                    }
                    batch++;
                }
            }
        }
        printf("DONE indep_sweep/%d%% (shifts=%d, batches=%d)\n", pct, shifts, batch);
        fflush(stdout);
    }

    /* 3. Dependent pointer-chase loop: Offset alone (R9=0) vs Offset needs R8 */
    for (int oi = 0; oi < 3; oi++) {
        int shifts = 0;
        fill_indep_order(indep_buf, base, base_n, COPIES, orders[oi], 0xA5A50001ULL + (uint64_t)oi * 99991ULL, &shifts);
        build_dep_from_indep(indep_buf, N, dep_alone_buf, dep_r8_buf);
        uint64_t exp_chk = expected_checksum(indep_buf, N);
        for (int k = 0; k < 4; k++) {
            if (DEP_ALONE_FNS[k](dep_alone_buf, N) != exp_chk) {
                fprintf(stderr, "DEP_ALONE CHECKSUM MISMATCH %s %s\n", orders[oi], VAR_NAMES[k]);
                return 9;
            }
            if (DEP_R8_FNS[k](dep_r8_buf, N) != exp_chk) {
                fprintf(stderr, "DEP_R8 CHECKSUM MISMATCH %s %s\n", orders[oi], VAR_NAMES[k]);
                return 10;
            }
        }
        for (int mode = 0; mode < 2; mode++) {
            const char *mname = mode ? "dep_r8" : "dep_alone";
            const dep_entry_t *arr = mode ? dep_r8_buf : dep_alone_buf;
            dep_fn *fns = mode ? DEP_R8_FNS : DEP_ALONE_FNS;
            int batch = 0;
            for (int s = 0; s < SESSIONS; s++) {
                for (int pr = 0; pr < PERM_REPS; pr++) {
                    for (int pi = 0; pi < 24; pi++) {
                        for (int pos = 0; pos < 4; pos++) {
                            int v = PERMS24[pi][pos];
                            double ns = 0.0;
                            uint64_t tsc = 0;
                            DWORD c0 = 0, c1 = 0;
                            uint64_t chk = timed_dep(fns[v], arr, N, DEP_REPS, freq, &ns, &tsc, &c0, &c1);
                            double total_dec = (double)N * (double)DEP_REPS;
                            fprintf(csv, "dep_chase,%s,%s,-1,%d,%zu,%d,%d,%d,%d,%d,%s,%.2f,%.6f,%llu,%.6f,0x%llX,%lu,%lu\n",
                                    mname, orders[oi], shifts, N, DEP_REPS, s, batch, pi, pos, VAR_NAMES[v],
                                    ns, ns / total_dec, (unsigned long long)tsc, (double)tsc / total_dec,
                                    (unsigned long long)chk, (unsigned long)c0, (unsigned long)c1);
                        }
                        batch++;
                    }
                }
            }
            printf("DONE %s/%s (shifts=%d, batches=%d)\n", mname, orders[oi], shifts, batch);
            fflush(stdout);
        }
    }

    fclose(csv);
    _aligned_free(indep_buf);
    _aligned_free(dep_alone_buf);
    _aligned_free(dep_r8_buf);
    printf("ALL_CORE0_MICROBENCH_DONE\n");
    return 0;
}
