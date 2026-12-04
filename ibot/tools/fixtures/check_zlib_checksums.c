#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (__attribute__((ms_abi)) *checksum_fn)(uint32_t, const void *, size_t);

extern const checksum_fn checksum_entries[][2];
extern const uint32_t checksum_count;

int main(void) {
    uint8_t data[8192];
    uint32_t header[4], cases = 0;
    size_t received;
    while ((received = fread(header, 1, sizeof(header), stdin)) == sizeof(header)) {
        uint32_t index = header[0], seed = header[1], size = header[2], expected = header[3];
        if (index >= checksum_count || size > sizeof(data) || fread(data, 1, size, stdin) != size)
            return 1;
        for (size_t copy = 0; copy < 2; ++copy) {
            uint32_t result = checksum_entries[index][copy](seed, data, size);
            if (result != expected) {
                fprintf(stderr, "case %" PRIu32 " copy %zu expected %" PRIu32 " got %" PRIu32 "\n",
                        cases, copy, expected, result);
                return 2;
            }
        }
        ++cases;
    }
    if (received || ferror(stdin))
        return 3;
    printf("%" PRIu32 "\n", cases);
    return 0;
}
