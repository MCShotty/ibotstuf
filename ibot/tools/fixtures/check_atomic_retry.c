#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (__attribute__((ms_abi)) *update_fn)(void *, uint64_t);
extern const update_fn update_entries[2];

#if WIDTH == 64
typedef uint64_t slot_word;
#else
typedef uint32_t slot_word;
#endif
#ifndef EMPTY_VALUE
#define EMPTY_VALUE 0
#endif

enum { workers = 4, rounds = 8 };
static struct {
    _Alignas(64) _Atomic(slot_word) value;
    uint32_t guard;
} slot;
static pthread_barrier_t ready;

struct job {
    update_fn update;
    uint64_t token;
    uint32_t result;
};

static void *publish(void *argument) {
    struct job *job = argument;
    pthread_barrier_wait(&ready);
    job->result = job->update(&slot.value, job->token - 13);
    return NULL;
}

int main(void) {
    unsigned handoffs = 0;
    if (pthread_barrier_init(&ready, NULL, workers + 1))
        return 1;
    for (unsigned image = 0; image < 2; ++image) {
        for (unsigned round = 0; round < rounds; ++round) {
            pthread_t threads[workers];
            struct job jobs[workers];
            unsigned seen = 0;
            slot.guard = UINT32_C(0xbf19ac3d);
            atomic_store(&slot.value, ~(slot_word)EMPTY_VALUE);
            for (unsigned i = 0; i < workers; ++i) {
                uint64_t token = 32 + round * workers + i;
#if WIDTH == 64
                token |= UINT64_C(0x813579ab) << 32;
#endif
                jobs[i] = (struct job){update_entries[image], token, 0};
                if (pthread_create(&threads[i], NULL, publish, &jobs[i]))
                    return 2;
            }
            pthread_barrier_wait(&ready);
            for (unsigned j = 0; j < workers; ++j) {
                atomic_store(&slot.value, (slot_word)EMPTY_VALUE);
                slot_word token;
                while ((token = atomic_load(&slot.value)) == (slot_word)EMPTY_VALUE)
                    sched_yield();
                unsigned index = 0;
                while (index < workers && token != jobs[index].token)
                    ++index;
                if (index == workers || (seen & (1u << index)))
                    return 3;
                seen |= 1u << index;
                ++handoffs;
            }
            for (unsigned i = 0; i < workers; ++i)
                if (pthread_join(threads[i], NULL) || jobs[i].result != (uint32_t)(jobs[i].token + 9))
                    return 4;
            if (seen != (1u << workers) - 1 || slot.guard != UINT32_C(0xbf19ac3d))
                return 5;
        }
    }
    pthread_barrier_destroy(&ready);
    printf("%u\n", handoffs);
    return 0;
}
