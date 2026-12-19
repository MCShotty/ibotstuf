#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef LONG (WINAPI *RtlGetVersionPtr)(PRTL_OSVERSIONINFOW);

static void json_escape_print(const char *s) {
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"') printf("\\\"");
        else if (c == '\\') printf("\\\\");
        else if (c == '\n') printf("\\n");
        else if (c == '\r') printf("\\r");
        else if (c == '\t') printf("\\t");
        else if (c >= 0x20 && c < 0x7f) putchar(c);
        else printf("\\u%04x", c);
    }
    putchar('"');
}

static uint64_t mask_to_u64(KAFFINITY m) {
    return (uint64_t)m;
}

static const char *core_type_name(uint32_t t) {
    if (t == 0x40) return "Intel Core (P-core)";
    if (t == 0x20) return "Intel Atom (E-core)";
    return "Non-hybrid / Unknown";
}

static void trim_right(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) {
        s[--n] = '\0';
    }
}

int main(void) {
    int info[4] = {0};
    char vendor[13] = {0};
    __cpuid(info, 0);
    int max_leaf = info[0];
    memcpy(vendor + 0, &info[1], 4);
    memcpy(vendor + 4, &info[3], 4);
    memcpy(vendor + 8, &info[2], 4);

    __cpuid(info, 0x80000000);
    uint32_t max_ext_leaf = (uint32_t)info[0];
    char brand[49] = {0};
    if (max_ext_leaf >= 0x80000004) {
        __cpuid((int *)(brand + 0), 0x80000002);
        __cpuid((int *)(brand + 16), 0x80000003);
        __cpuid((int *)(brand + 32), 0x80000004);
    }
    char *brand_start = brand;
    while (*brand_start == ' ') brand_start++;
    trim_right(brand_start);

    __cpuid(info, 1);
    uint32_t sig = (uint32_t)info[0];
    uint32_t stepping = sig & 0xF;
    uint32_t base_model = (sig >> 4) & 0xF;
    uint32_t base_family = (sig >> 8) & 0xF;
    uint32_t ext_model = (sig >> 16) & 0xF;
    uint32_t ext_family = (sig >> 20) & 0xFF;
    uint32_t display_family = (base_family == 0xF) ? (base_family + ext_family) : base_family;
    uint32_t display_model = (base_family == 0x6 || base_family == 0xF) ? ((ext_model << 4) + base_model) : base_model;
    uint32_t ecx1 = (uint32_t)info[2];
    uint32_t edx1 = (uint32_t)info[3];

    int is_hybrid = 0;
    int has_bmi1 = 0, has_bmi2 = 0, has_avx2 = 0, has_avx512f = 0, has_movbe = 0;
    has_movbe = (ecx1 >> 22) & 1;
    if (max_leaf >= 7) {
        __cpuidex(info, 7, 0);
        has_bmi1 = (info[1] >> 3) & 1;
        has_avx2 = (info[1] >> 5) & 1;
        has_bmi2 = (info[1] >> 8) & 1;
        has_avx512f = (info[1] >> 16) & 1;
        is_hybrid = (info[3] >> 15) & 1;
    }

    int has_tsc = (edx1 >> 4) & 1;
    int has_inv_tsc = 0;
    if (max_ext_leaf >= 0x80000007) {
        __cpuid(info, 0x80000007);
        has_inv_tsc = (info[3] >> 8) & 1;
    }

    uint32_t base_mhz = 0, max_mhz = 0, bus_mhz = 0;
    if (max_leaf >= 0x16) {
        __cpuid(info, 0x16);
        base_mhz = (uint32_t)info[0];
        max_mhz = (uint32_t)info[1];
        bus_mhz = (uint32_t)info[2];
    }

    uint32_t tsc_denom = 0, tsc_num = 0, crystal_hz = 0;
    if (max_leaf >= 0x15) {
        __cpuid(info, 0x15);
        tsc_denom = (uint32_t)info[0];
        tsc_num = (uint32_t)info[1];
        crystal_hz = (uint32_t)info[2];
    }

    /* OS version */
    DWORD os_major = 0, os_minor = 0, os_build = 0;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll) {
        RtlGetVersionPtr pRtlGetVersion = (RtlGetVersionPtr)GetProcAddress(ntdll, "RtlGetVersion");
        if (pRtlGetVersion) {
            RTL_OSVERSIONINFOW osvi;
            memset(&osvi, 0, sizeof(osvi));
            osvi.dwOSVersionInfoSize = sizeof(osvi);
            if (pRtlGetVersion(&osvi) == 0) {
                os_major = osvi.dwMajorVersion;
                os_minor = osvi.dwMinorVersion;
                os_build = osvi.dwBuildNumber;
            }
        }
    }

    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);

    LARGE_INTEGER qpc_freq;
    QueryPerformanceFrequency(&qpc_freq);

    DWORD total_lps = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);

    printf("{\n");
    printf("  \"vendor\": "); json_escape_print(vendor); printf(",\n");
    printf("  \"brand\": "); json_escape_print(brand_start); printf(",\n");
    printf("  \"cpuid_signature_hex\": \"0x%08X\",\n", sig);
    printf("  \"family\": %u,\n", display_family);
    printf("  \"model\": %u,\n", display_model);
    printf("  \"model_hex\": \"0x%02X\",\n", display_model);
    printf("  \"stepping\": %u,\n", stepping);
    printf("  \"max_cpuid_leaf\": \"0x%X\",\n", max_leaf);
    printf("  \"is_hybrid\": %s,\n", is_hybrid ? "true" : "false");
    printf("  \"features\": {\n");
    printf("    \"bmi1\": %s,\n", has_bmi1 ? "true" : "false");
    printf("    \"bmi2\": %s,\n", has_bmi2 ? "true" : "false");
    printf("    \"movbe\": %s,\n", has_movbe ? "true" : "false");
    printf("    \"avx2\": %s,\n", has_avx2 ? "true" : "false");
    printf("    \"avx512f\": %s,\n", has_avx512f ? "true" : "false");
    printf("    \"tsc\": %s,\n", has_tsc ? "true" : "false");
    printf("    \"invariant_tsc\": %s\n", has_inv_tsc ? "true" : "false");
    printf("  },\n");
    printf("  \"cpuid_0x15\": { \"denominator\": %u, \"numerator\": %u, \"crystal_hz\": %u, \"computed_tsc_hz\": %llu },\n",
           tsc_denom, tsc_num, crystal_hz,
           (unsigned long long)(tsc_denom ? ((uint64_t)crystal_hz * tsc_num / tsc_denom) : 0ULL));
    printf("  \"cpuid_0x16\": { \"base_mhz\": %u, \"max_mhz\": %u, \"bus_mhz\": %u },\n", base_mhz, max_mhz, bus_mhz);
    printf("  \"qpc_freq_hz\": %lld,\n", (long long)qpc_freq.QuadPart);
    printf("  \"os\": { \"major\": %lu, \"minor\": %lu, \"build\": %lu },\n",
           (unsigned long)os_major, (unsigned long)os_minor, (unsigned long)os_build);
    printf("  \"ram_bytes\": %llu,\n", (unsigned long long)ms.ullTotalPhys);
    printf("  \"ram_gib\": %.2f,\n", (double)ms.ullTotalPhys / (1024.0 * 1024.0 * 1024.0));
    printf("  \"active_logical_processors\": %lu,\n", (unsigned long)total_lps);

    /* Query RelationProcessorCore */
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, NULL, &len);
    BYTE *buf = (BYTE *)malloc(len);
    if (!buf || !GetLogicalProcessorInformationEx(RelationProcessorCore, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &len)) {
        fprintf(stderr, "GetLogicalProcessorInformationEx(RelationProcessorCore) failed\n");
        return 1;
    }

    int lp0_is_pcore = -1;
    uint8_t lp0_eff_class = 255;
    uint32_t lp0_core_type = 0;
    uint64_t lp0_core_mask = 0;
    int max_eff_class = 0;
    int core_count = 0;

    /* First pass to find max efficiency class */
    for (DWORD off = 0; off < len; ) {
        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX e = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off);
        if (e->Relationship == RelationProcessorCore) {
            if ((int)e->Processor.EfficiencyClass > max_eff_class) max_eff_class = (int)e->Processor.EfficiencyClass;
            core_count++;
        }
        off += e->Size;
    }

    printf("  \"physical_core_count\": %d,\n", core_count);
    printf("  \"max_efficiency_class\": %d,\n", max_eff_class);
    printf("  \"cores\": [\n");

    HANDLE cur_thread = GetCurrentThread();
    DWORD_PTR old_aff = SetThreadAffinityMask(cur_thread, 1);
    int idx = 0;
    for (DWORD off = 0; off < len; ) {
        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX e = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off);
        if (e->Relationship == RelationProcessorCore) {
            uint64_t mask = mask_to_u64(e->Processor.GroupMask[0].Mask);
            WORD grp = e->Processor.GroupMask[0].Group;
            int eff = (int)e->Processor.EfficiencyClass;
            int smt = (e->Processor.Flags & LTP_PC_SMT) ? 1 : 0;

            /* Probe CPUID leaf 0x1A on first LP in this core */
            DWORD first_lp = 0;
            for (DWORD b = 0; b < 64; b++) {
                if (mask & (1ULL << b)) { first_lp = b; break; }
            }
            uint32_t core_type = 0, native_model = 0;
            if (is_hybrid && max_leaf >= 0x1A && grp == 0) {
                DWORD_PTR r = SetThreadAffinityMask(cur_thread, (DWORD_PTR)(1ULL << first_lp));
                if (r != 0) {
                    int h[4] = {0};
                    __cpuidex(h, 0x1A, 0);
                    core_type = ((uint32_t)h[0] >> 24) & 0xFF;
                    native_model = (uint32_t)h[0] & 0xFFFFFF;
                }
            }
            if (grp == 0 && (mask & 1ULL)) {
                lp0_eff_class = (uint8_t)eff;
                lp0_core_type = core_type;
                lp0_core_mask = mask;
                if (is_hybrid) lp0_is_pcore = (core_type == 0x40 && eff == max_eff_class) ? 1 : 0;
                else lp0_is_pcore = 1;
            }
            printf("    { \"index\": %d, \"group\": %u, \"mask_hex\": \"0x%llX\", \"efficiency_class\": %d, \"smt\": %s, \"cpuid_1a_core_type_hex\": \"0x%02X\", \"cpuid_1a_core_type_name\": ",
                   idx, (unsigned)grp, (unsigned long long)mask, eff, smt ? "true" : "false", core_type);
            json_escape_print(core_type_name(core_type));
            printf(", \"native_model_id_hex\": \"0x%06X\" }%s\n", native_model, (idx + 1 < core_count) ? "," : "");
            idx++;
        }
        off += e->Size;
    }
    if (old_aff) SetThreadAffinityMask(cur_thread, old_aff);
    free(buf);
    printf("  ],\n");

    /* Per-LP CPUID 0x1A and APIC ID probe for group 0 LPs */
    printf("  \"logical_processors\": [\n");
    DWORD lp_probe_n = (total_lps <= 64) ? total_lps : 64;
    for (DWORD lp = 0; lp < lp_probe_n; lp++) {
        DWORD_PTR prev = SetThreadAffinityMask(cur_thread, (DWORD_PTR)(1ULL << lp));
        uint32_t apic = 0, core_type = 0, native_model = 0;
        if (prev != 0) {
            int r1[4] = {0};
            __cpuid(r1, 1);
            apic = ((uint32_t)r1[1] >> 24) & 0xFF;
            if (is_hybrid && max_leaf >= 0x1A) {
                int r1a[4] = {0};
                __cpuidex(r1a, 0x1A, 0);
                core_type = ((uint32_t)r1a[0] >> 24) & 0xFF;
                native_model = (uint32_t)r1a[0] & 0xFFFFFF;
            }
            SetThreadAffinityMask(cur_thread, prev);
        }
        printf("    { \"lp\": %lu, \"mask_hex\": \"0x%llX\", \"initial_apic_id\": %u, \"cpuid_1a_core_type_hex\": \"0x%02X\", \"cpuid_1a_core_type_name\": ",
               (unsigned long)lp, (unsigned long long)(1ULL << lp), apic, core_type);
        json_escape_print(core_type_name(core_type));
        printf(", \"native_model_id_hex\": \"0x%06X\" }%s\n", native_model, (lp + 1 < lp_probe_n) ? "," : "");
    }
    printf("  ],\n");

    /* Caches touching LP 0 */
    DWORD clen = 0;
    GetLogicalProcessorInformationEx(RelationCache, NULL, &clen);
    BYTE *cbuf = (BYTE *)malloc(clen);
    printf("  \"lp0_caches\": [\n");
    if (cbuf && GetLogicalProcessorInformationEx(RelationCache, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)cbuf, &clen)) {
        int first = 1;
        for (DWORD off = 0; off < clen; ) {
            PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX e = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(cbuf + off);
            if (e->Relationship == RelationCache && e->Cache.GroupMask.Group == 0 && (e->Cache.GroupMask.Mask & 1ULL)) {
                const char *ctype = (e->Cache.Type == CacheInstruction) ? "I" :
                                    (e->Cache.Type == CacheData) ? "D" :
                                    (e->Cache.Type == CacheUnified) ? "U" : "Other";
                if (!first) printf(",\n");
                first = 0;
                printf("    { \"level\": %u, \"type\": \"%s\", \"size_bytes\": %lu, \"line_size\": %u, \"associativity\": %u, \"group_mask_hex\": \"0x%llX\" }",
                       (unsigned)e->Cache.Level, ctype, (unsigned long)e->Cache.CacheSize,
                       (unsigned)e->Cache.LineSize, (unsigned)e->Cache.Associativity,
                       (unsigned long long)e->Cache.GroupMask.Mask);
            }
            off += e->Size;
        }
        printf("\n");
    }
    if (cbuf) free(cbuf);
    printf("  ],\n");

    printf("  \"lp0_summary\": {\n");
    printf("    \"affinity_mask\": \"0x1\",\n");
    printf("    \"core_mask_hex\": \"0x%llX\",\n", (unsigned long long)lp0_core_mask);
    printf("    \"efficiency_class\": %u,\n", (unsigned)lp0_eff_class);
    printf("    \"cpuid_1a_core_type_hex\": \"0x%02X\",\n", lp0_core_type);
    printf("    \"cpuid_1a_core_type_name\": "); json_escape_print(core_type_name(lp0_core_type)); printf(",\n");
    printf("    \"is_pcore\": %s\n", (lp0_is_pcore == 1) ? "true" : "false");
    printf("  }\n");
    printf("}\n");
    return 0;
}
