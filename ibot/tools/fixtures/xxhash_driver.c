#include "xxhash.h"
#include <stdint.h>

#define HASH_BLOCK "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-"
static const unsigned char input[] = HASH_BLOCK HASH_BLOCK HASH_BLOCK HASH_BLOCK HASH_BLOCK;

uint32_t driver(uint32_t request)
{
    const unsigned char *data = input + ((request >> 8) & 7);
    uint32_t size = request & 255;
    uint32_t seed = request >> 13;
    uint32_t mode = (request >> 11) & 3;
    if (mode == 0)
        return XXH32(data, size, seed);
    uint64_t digest = XXH64(data, size, seed);
    if (mode == 2)
        return (uint32_t)(digest >> 32);
    return (uint32_t)digest;
}
