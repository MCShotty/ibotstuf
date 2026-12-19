/* Compare the original and reordered Windows-ABI numerical functions on x86-64. */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

extern double __attribute__((ms_abi)) original_score(uint64_t, uint64_t, uint64_t, double);
extern double __attribute__((ms_abi)) reordered_score(uint64_t, uint64_t, uint64_t, double);

int main(void) {
    uint64_t distance, limit, count, weight_bits, expected;
    size_t compared = 0;
    int fields;
    while ((fields = scanf("%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
                           &distance, &limit, &count, &weight_bits, &expected)) == 5) {
        double weight;
        memcpy(&weight, &weight_bits, sizeof(weight));
        double original = original_score(distance, limit, count, weight);
        double selected = reordered_score(distance, limit, count, weight);
        if (memcmp(&original, &expected, sizeof(original)) || memcmp(&selected, &expected, sizeof(selected)))
            return 1;
        ++compared;
    }
    if (fields != EOF) return 2;
    printf("%zu\n", compared);
    return 0;
}
