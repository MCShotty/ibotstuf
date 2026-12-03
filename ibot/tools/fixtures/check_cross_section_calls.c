#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (__attribute__((ms_abi)) *caller)(uint32_t);
extern caller const callers[];
extern uint32_t const caller_count;

#ifdef CHECK_ARGUMENT_HOME
extern uint8_t const writes_argument_home[];
extern uint32_t call_with_home(caller target, uint32_t value, uint64_t observed[4]);
#endif

int main(void) {
    const uint32_t edges[] = {0, 1, 0x7fffffff, 0x80000000, 0xfffffff8, 0xfffffff9, UINT32_MAX};
    uint32_t random = 0x926aa393, checks = 0;
    for (unsigned i = 0; i < 263; ++i) {
        random = random * 1664525u + 1013904223u;
        uint32_t value = i < sizeof(edges) / sizeof(edges[0]) ? edges[i] : random;
        for (uint32_t j = 0; j < caller_count; ++j) {
#ifdef CHECK_ARGUMENT_HOME
            const uint64_t initial = UINT64_C(0xa55a6de19170beef);
            uint64_t observed[4];
            if (call_with_home(callers[j], value, observed) != value + 7u)
                return 1;
            for (unsigned k = 0; k < 4; ++k) {
                uint64_t expected = initial + k;
                if (k == 0 && writes_argument_home[j])
                    expected = (expected & ~UINT64_C(0xffffffff)) | value;
                if (observed[k] != expected)
                    return 2;
            }
#else
            if (callers[j](value) != value + 7u)
                return 1;
#endif
            ++checks;
        }
    }
    printf("%" PRIu32 "\n", checks);
    return 0;
}
