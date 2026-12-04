/* Read the pinned Intel compiler's defaults after normal DLL initialization. */
#include <stdint.h>
#include <stdio.h>
#include <windows.h>

int main(void) {
    HMODULE module = LoadLibraryW(L"ibtpgo64.dll");
    if (!module) {
        fprintf(stderr, "Could not load the compiler (Windows error %lu)\n", GetLastError());
        return 1;
    }

    const uint8_t *base = (const uint8_t *)module;
    unsigned jump_tables = base[0x2201d80];
    unsigned no_threads = base[0x2204988];
    uint32_t threads = *(const uint32_t *)(base + 0x22048a8);
    uint32_t batches = *(const uint32_t *)(base + 0x22047c8);
    printf("{\"jump_tables\":%u,\"no_threads\":%u,\"threads\":%u,\"batches\":%u}\n",
           jump_tables, no_threads, (unsigned)threads, (unsigned)batches);
    return !(jump_tables == 1 && no_threads == 1 && threads == 1 && batches == 20);
}
