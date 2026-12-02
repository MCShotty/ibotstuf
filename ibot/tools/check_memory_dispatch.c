/* Call only the two packaged arithmetic entries using the Windows x64 ABI. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern void * __attribute__((ms_abi)) packaged_fill(void *, int, size_t);
extern void * __attribute__((ms_abi)) packaged_copy(void *, const void *, size_t);
extern uint64_t feature_word, fill_cache, copy_cache;

int main(void) {
    static unsigned char src[524416], dst[524416], expected[524416];
    static const size_t lengths[] = {0, 1, 2, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127,
                                    128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024, 4095, 4096,
                                    8191, 8192, 8193, 16383, 16384, 16385, 65535, 65536, 65537,
                                    131071, 131072, 131073, 524287, 524288, 524289};
    static const uint64_t words[] = {1, 0x6e, 0x9d9fee};
    for (size_t i = 0; i < sizeof(src); ++i) src[i] = (unsigned char)(i * 113 + i / 7 + 11);
    for (unsigned tier = 0; tier < 3; ++tier) {
        feature_word = words[tier];
        fill_cache = copy_cache = 0;
        unsigned pairs = 0;
        for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
            size_t n = lengths[i];
            for (size_t offset = 0; offset < 32; ++offset) {
                unsigned char *out = dst + 32 + offset;
                unsigned char *want = expected + 32 + offset;
                const unsigned char *in = src + 32 + (31 - offset);
                int byte = (int)(n + offset * 17) & 255;
                memset(dst, 0xa5, sizeof(dst));
                memset(expected, 0xa5, sizeof(expected));
                memset(want, byte, n);
                if (packaged_fill(out, byte, n) != out || memcmp(dst, expected, sizeof(dst))) return 1;
                memset(dst, 0xa5, sizeof(dst));
                memset(expected, 0xa5, sizeof(expected));
                memcpy(want, in, n);
                if (packaged_copy(out, in, n) != out || memcmp(dst, expected, sizeof(dst))) return 2;
                ++pairs;
            }
        }
        printf("%016llx %016llx %u\n", (unsigned long long)fill_cache, (unsigned long long)copy_cache, pairs);
    }
    return 0;
}
