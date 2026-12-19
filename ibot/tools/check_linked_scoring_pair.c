/* Run all linked layouts with the original five-argument Windows x64 ABI. */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

typedef double (__attribute__((ms_abi)) *score_fn)(uint64_t, uint64_t, uint64_t, uint64_t, unsigned char);
extern score_fn const scoring_functions[];
extern const uint64_t scoring_count;

int main(void) {
    uint64_t source, size, target, count, conditional, expected;
    size_t evaluated = 0;
    int fields;
    while ((fields = scanf("%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
                           &source, &size, &target, &count, &conditional, &expected)) == 6) {
        for (size_t i = 0; i < scoring_count; ++i) {
            double result = scoring_functions[i](source, size, target, count, (unsigned char)conditional);
            if (memcmp(&result, &expected, sizeof(result))) {
                fprintf(stderr, "Scoring mismatch at evaluation %zu, variant %zu\n", evaluated, i);
                return 1;
            }
            ++evaluated;
        }
    }
    if (fields != EOF) return 2;
    printf("%zu\n", evaluated);
    return 0;
}
