#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef unsigned long uLong;
typedef unsigned long uLongf;
typedef unsigned char Bytef;
typedef int (*compress2_fn)(Bytef *, uLongf *, const Bytef *, uLong, int);

static const int PERMS6[6][3] = {
    {0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}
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

static int resolve_pe_imports(uint8_t *base) {
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(base + dir.VirtualAddress);
    for (; imp->Name; imp++) {
        const char *dll_name = (const char *)(base + imp->Name);
        HMODULE mod = LoadLibraryA(dll_name);
        if (!mod) { fprintf(stderr, "LoadLibrary(%s) failed\n", dll_name); return 0; }
        IMAGE_THUNK_DATA64 *orig = (IMAGE_THUNK_DATA64 *)(base + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
        IMAGE_THUNK_DATA64 *iat = (IMAGE_THUNK_DATA64 *)(base + imp->FirstThunk);
        for (; orig->u1.AddressOfData; orig++, iat++) {
            FARPROC p = NULL;
            if (orig->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                p = GetProcAddress(mod, (LPCSTR)(orig->u1.Ordinal & 0xFFFF));
            } else {
                IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(base + orig->u1.AddressOfData);
                p = GetProcAddress(mod, (LPCSTR)ibn->Name);
            }
            if (!p) { fprintf(stderr, "GetProcAddress failed in %s\n", dll_name); return 0; }
            iat->u1.Function = (ULONGLONG)p;
        }
    }
    return 1;
}

static int map_pe_at(const uint8_t *raw, uint8_t *base, size_t *out_size) {
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)raw;
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(raw + dos->e_lfanew);
    *out_size = nt->OptionalHeader.SizeOfImage;
    memcpy(base, raw, nt->OptionalHeader.SizeOfHeaders);
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (sec[i].SizeOfRawData > 0) {
            memcpy(base + sec[i].VirtualAddress, raw + sec[i].PointerToRawData, sec[i].SizeOfRawData);
        }
    }
    /* Apply base relocations from 0x241b90000 -> base (0x140000000) */
    int64_t delta = (int64_t)(uintptr_t)base - (int64_t)nt->OptionalHeader.ImageBase;
    if (delta != 0) {
        IMAGE_DATA_DIRECTORY rdir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (rdir.Size > 0) {
            uint8_t *ptr = base + rdir.VirtualAddress;
            uint8_t *end = ptr + rdir.Size;
            while (ptr < end) {
                IMAGE_BASE_RELOCATION *blk = (IMAGE_BASE_RELOCATION *)ptr;
                if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
                size_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                WORD *entries = (WORD *)(ptr + sizeof(IMAGE_BASE_RELOCATION));
                for (size_t i = 0; i < cnt; i++) {
                    WORD type = entries[i] >> 12;
                    WORD off = entries[i] & 0x0FFF;
                    if (type == IMAGE_REL_BASED_DIR64) {
                        uint64_t *slot = (uint64_t *)(base + blk->VirtualAddress + off);
                        *slot = (uint64_t)((int64_t)(*slot) + delta);
                    }
                }
                ptr += blk->SizeOfBlock;
            }
        }
    }
    return resolve_pe_imports(base);
}

static void write_trampoline(uint8_t *addr, uint64_t target) {
    addr[0] = 0x48;
    addr[1] = 0xB8;
    memcpy(addr + 2, &target, 8);
    addr[10] = 0xFF;
    addr[11] = 0xE0;
    FlushInstructionCache(GetCurrentProcess(), addr, 12);
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "Usage: %s <zlib1.dll> <11910.bin> <11911.bin> <inputs_dir> <out_csv>\n", argv[0]);
        return 1;
    }
    HANDLE proc = GetCurrentProcess(), thr = GetCurrentThread();
    if (!SetProcessAffinityMask(proc, 1) || !SetThreadAffinityMask(thr, 1)) return 2;
    SetPriorityClass(proc, HIGH_PRIORITY_CLASS);
    SetThreadPriority(thr, THREAD_PRIORITY_HIGHEST);
    Sleep(10);
    if (GetCurrentProcessorNumber() != 0) return 3;

    const uintptr_t TARGET_BASE = 0x140000000ULL;
    const size_t REGION_SIZE = 0x40000; /* 256 KiB covers zlib1.dll (0x2a000) + output_rva (0x30000..0x40000) */
    uint8_t *base = (uint8_t *)VirtualAlloc((LPVOID)TARGET_BASE, REGION_SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!base || (uintptr_t)base != TARGET_BASE) {
        fprintf(stderr, "VirtualAlloc at 0x%llX failed (got %p, err=%lu)\n",
                (unsigned long long)TARGET_BASE, base, GetLastError());
        return 4;
    }

    size_t zlen = 0, b10_len = 0, b11_len = 0;
    uint8_t *zraw = read_all(argv[1], &zlen);
    uint8_t *b10 = read_all(argv[2], &b10_len);
    uint8_t *b11 = read_all(argv[3], &b11_len);
    if (!zraw || !b10 || !b11) return 5;

    size_t mapped_sz = 0;
    if (!map_pe_at(zraw, base, &mapped_sz)) return 6;
    printf("MAPPED Debian zlib1.dll NATIVELY at 0x%llX (SizeOfImage=0x%zX)\n",
           (unsigned long long)TARGET_BASE, mapped_sz);

    uint8_t *out_addr = base + 0x30000;
    uint8_t *lm_addr = base + 0x2990;
    uint8_t orig_12[12];
    memcpy(orig_12, lm_addr, 12);

    compress2_fn c2 = (compress2_fn)(base + 0x1b30);
    const char *inps[3] = { "text", "high_entropy", "mixed" };
    int lvls[4] = { 0, 1, 6, 9 };
    uint8_t *inp_data[3]; size_t inp_len[3];
    for (int i = 0; i < 3; i++) {
        char p[512]; snprintf(p, sizeof(p), "%s/%s.bin", argv[4], inps[i]);
        inp_data[i] = read_all(p, &inp_len[i]);
        if (!inp_data[i]) return 7;
    }

    uint8_t *dst_ref = (uint8_t *)malloc(16384);
    uint8_t *dst_cur = (uint8_t *)malloc(16384);
    uint8_t ref_streams[12][16384];
    uLongf ref_lens[12];

    /* 1. Capture original 12 compressed streams */
    int idx = 0;
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 4; j++) {
            ref_lens[idx] = 16384;
            int rc = c2(ref_streams[idx], &ref_lens[idx], inp_data[i], (uLong)inp_len[i], lvls[j]);
            if (rc != 0) { fprintf(stderr, "orig compress2 failed %d\n", rc); return 8; }
            idx++;
        }
    }
    printf("NATIVE_ORIGINAL: all 12 streams compressed cleanly!\n");

    /* 2. Verify Intel 11910 (6B jae) & 11911 (43B conditional shift) NATIVELY! */
    const uint8_t *bins[2] = { b10, b11 };
    const size_t blens[2] = { b10_len, b11_len };
    const char *vnames[3] = { "Orig_zlib1", "Intel_11910_6B", "Intel_11911_43B" };
    for (int m = 0; m < 2; m++) {
        memcpy(out_addr, bins[m], blens[m]);
        FlushInstructionCache(proc, out_addr, blens[m]);
        write_trampoline(lm_addr, (uint64_t)(uintptr_t)(out_addr + 1488));
        idx = 0;
        for (int i = 0; i < 3; i++) {
            for (int j = 0; j < 4; j++) {
                uLongf dl = 16384;
                int rc = c2(dst_cur, &dl, inp_data[i], (uLong)inp_len[i], lvls[j]);
                if (rc != 0 || dl != ref_lens[idx] || memcmp(dst_cur, ref_streams[idx], dl) != 0) {
                    fprintf(stderr, "NATIVE MISMATCH %s on %s L%d (rc=%d len=%lu vs %lu)\n",
                            vnames[m + 1], inps[i], lvls[j], rc, (unsigned long)dl, (unsigned long)ref_lens[idx]);
                    return 9;
                }
                idx++;
            }
        }
        printf("NATIVE_%s: ALL 12 STREAMS 100%% BYTE-IDENTICAL TO ORIGINAL zlib1.dll ON REAL LION COVE HARDWARE!!\n", vnames[m + 1]);
    }

    /* 3. Benchmark all 3 natively on Core 0 P-Core (3 sessions x 8 x 6 perms = 144 batches x 192 calls) */
    FILE *csv = fopen(argv[5], "w");
    fprintf(csv, "level,session,batch,perm_idx,pos_in_perm,variant,calls,elapsed_ns,us_per_call,out_len,cpu_before,cpu_after\n");
    LARGE_INTEGER freq; QueryPerformanceFrequency(&freq);
    const uint8_t *mixed = inp_data[2];
    const uLong mixed_len = (uLong)inp_len[2];
    const int test_levels[2] = { 6, 9 };
    const int SESSIONS = 3, PERM_REPS = 8, CALLS = 192;

    for (int li = 0; li < 2; li++) {
        int lvl = test_levels[li];
        int batch = 0;
        for (int s = 0; s < SESSIONS; s++) {
            for (int pr = 0; pr < PERM_REPS; pr++) {
                for (int pi = 0; pi < 6; pi++) {
                    for (int pos = 0; pos < 3; pos++) {
                        int v = PERMS6[pi][pos];
                        if (v == 0) {
                            memcpy(lm_addr, orig_12, 12);
                            FlushInstructionCache(proc, lm_addr, 12);
                        } else {
                            memcpy(out_addr, bins[v - 1], blens[v - 1]);
                            FlushInstructionCache(proc, out_addr, blens[v - 1]);
                            write_trampoline(lm_addr, (uint64_t)(uintptr_t)(out_addr + 1488));
                        }
                        /* short warmup of 4 calls to refill icache after patching */
                        for (int w = 0; w < 4; w++) { uLongf dl = 16384; c2(dst_cur, &dl, mixed, mixed_len, lvl); }
                        uLongf last_len = 0;
                        DWORD c0 = GetCurrentProcessorNumber();
                        LARGE_INTEGER t0, t1;
                        _mm_lfence(); QueryPerformanceCounter(&t0);
                        for (int c = 0; c < CALLS; c++) {
                            uLongf dl = 16384;
                            c2(dst_cur, &dl, mixed, mixed_len, lvl);
                            last_len = dl;
                        }
                        _mm_lfence(); QueryPerformanceCounter(&t1);
                        DWORD c1 = GetCurrentProcessorNumber();
                        double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)freq.QuadPart;
                        fprintf(csv, "%d,%d,%d,%d,%d,%s,%d,%.2f,%.4f,%lu,%lu,%lu\n",
                                lvl, s, batch, pi, pos, vnames[v], CALLS, ns, ns / (1000.0 * CALLS),
                                (unsigned long)last_len, (unsigned long)c0, (unsigned long)c1);
                    }
                    batch++;
                }
            }
        }
        printf("DONE native real Intel zlib1.dll L%d (batches=%d)\n", lvl, batch);
    }
    fclose(csv);
    free(dst_ref); free(dst_cur);
    return 0;
}
