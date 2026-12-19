/* Load the fixed numerical DLL produced by the Intel static writer. */
#include <stdint.h>
#include <stdio.h>
#include <windows.h>
#include "layout_case.h"

typedef unsigned (*numeric_fn)(unsigned);
typedef unsigned (*bridge_fn)(unsigned, numeric_fn);

#if RECOVERY_KIND
static unsigned raised;

static unsigned raise_from_source(unsigned value) {
    ++raised;
    RaiseException(0xe042494f, 0, 0, NULL);
    return value;
}
#endif

int main(void) {
    HMODULE module = LoadLibraryW(L".\\numerical-layout.dll");
    if (!module) {
        fprintf(stderr, "LoadLibraryW failed with %lu\n", GetLastError());
        return 1;
    }
    uintptr_t base = (uintptr_t)module;
    printf("base %llu\n", (unsigned long long)base);
    for (unsigned pc = SECTION_START; pc <= SECTION_END; ++pc) {
        DWORD64 found_base = 0;
        PRUNTIME_FUNCTION row = RtlLookupFunctionEntry(base + pc, &found_base, NULL);
        if (row && found_base != base)
            return 2;
        printf("%u %lu %lu %lu\n", pc, row ? row->BeginAddress : 0, row ? row->EndAddress : 0,
               row ? row->UnwindData : 0);
    }
    const unsigned inputs[] = {0, 1, 2, 3, 42, 255, 0x12345678u, 0xffffffefu};
    numeric_fn source = (numeric_fn)(base + SOURCE_DRIVER), translated = (numeric_fn)(base + LINKED_DRIVER);
    for (unsigned i = 0; i < sizeof(inputs)/sizeof(inputs[0]); ++i) {
        unsigned n = inputs[i];
        printf("result %u %u %u\n", n, source(n), translated(n));
#if RECOVERY_KIND
        bridge_fn bridge = (bridge_fn)(base + SOURCE_BRIDGE);
        unsigned before = raised;
        unsigned recovery = bridge(n, raise_from_source);
        if (raised != before + 1)
            return 3;
        printf("source_handler %u %u\n", n, recovery);
#endif
    }
    return FreeLibrary(module) ? 0 : 4;
}
