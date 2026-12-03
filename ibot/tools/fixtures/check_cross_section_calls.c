#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (__attribute__((ms_abi)) *caller)(uint32_t);
extern caller const callers[];
extern uint32_t const caller_count;

int main(void) {
    const uint32_t edges[] = {0, 1, 0x7fffffff, 0x80000000, 0xfffffff8, 0xfffffff9, UINT32_MAX};
    uint32_t random = 0x926aa393, checks = 0;
    for (unsigned i = 0; i < 263; ++i) {
        random = random * 1664525u + 1013904223u;
        uint32_t value = i < sizeof(edges) / sizeof(edges[0]) ? edges[i] : random;
        for (uint32_t j = 0; j < caller_count; ++j) {
            if (callers[j](value) != value + 7u)
                return 1;
            ++checks;
        }
    }
    printf("%" PRIu32 "\n", checks);
    return 0;
}
