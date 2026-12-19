/* Verify the two linked Windows-ABI leaf routines with ordinary numerical inputs. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void *__attribute__((ms_abi)) packaged_fill(void *, int, size_t);
extern void *__attribute__((ms_abi)) packaged_copy(void *, const void *, size_t);
extern uint32_t packaged_cpu_mode;

int main(void) {
    size_t maximum;
    if (scanf("%zu", &maximum) != 1 || maximum > SIZE_MAX - 191)
        return 1;
    size_t span = (maximum + 96 + 63) & ~(size_t)63;
    unsigned char *src = aligned_alloc(64, span);
    unsigned char *dst = aligned_alloc(64, span);
    unsigned char *expected = malloc(span);
    if (!src || !dst || !expected)
        return 1;
    for (size_t i = 0; i < span; ++i)
        src[i] = (unsigned char)(i * 113 + i / 7 + 11);
    size_t counts[2] = {0, 0};
    unsigned is_copy, dst_offset, src_offset, mode;
    size_t length;
    int fields;
    while ((fields = scanf("%u %zu %u %u %u", &is_copy, &length, &dst_offset, &src_offset, &mode)) == 5) {
        if (is_copy > 1 || length > maximum || dst_offset >= 16 || src_offset >= 16)
            return 1;
        size_t d = 32 + dst_offset, s = 32 + src_offset;
        memset(dst, 0xa5, span);
        memset(expected, 0xa5, span);
        packaged_cpu_mode = mode;
        void *result;
        if (is_copy) {
            memcpy(expected + d, src + s, length);
            result = packaged_copy(dst + d, src + s, length);
        } else {
            int value = (13 + length + 3 * dst_offset) & 127;
            memset(expected + d, value, length);
            result = packaged_fill(dst + d, value, length);
        }
        if (result != dst + d || memcmp(dst, expected, span) != 0)
            return 2;
        ++counts[is_copy];
    }
    if (fields != EOF)
        return 1;
    for (size_t i = 0; i < span; ++i)
        if (src[i] != (unsigned char)(i * 113 + i / 7 + 11))
            return 2;
    printf("%zu %zu\n", counts[0], counts[1]);
    free(src);
    free(dst);
    free(expected);
    return 0;
}
