// CONTROL: the shape transport/tcp/common.h has today.
// The slot struct is complete in the header and the ring accessors are static inline. Thus a caller
// in any TU compiles the ring math straight into its own code.
#ifndef PUB_H
#define PUB_H

#include "embed_types.h"

#define RT_CAP 1024u
#define RT_SLOTS 8u

typedef struct
{
    uint8_t id;
    size_t head;
    size_t tail;
    uint8_t buf[RT_CAP];
} PubConn;

extern PubConn pub_pool[RT_SLOTS];

static inline size_t pub_available(uint8_t slot)
{
    const PubConn *c = &pub_pool[slot];
    size_t h = __atomic_load_n(&c->head, __ATOMIC_ACQUIRE);
    size_t t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    return (h - t) & (RT_CAP - 1u);
}

static inline int pub_read_byte(uint8_t slot, uint8_t *out)
{
    PubConn *c = &pub_pool[slot];
    size_t t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    if (t == __atomic_load_n(&c->head, __ATOMIC_ACQUIRE))
    {
        return 0;
    }
    *out = c->buf[t];
    __atomic_store_n(&c->tail, (t + 1u) & (RT_CAP - 1u), __ATOMIC_RELEASE);
    return 1;
}

void pub_produce(uint8_t slot, const uint8_t *src, size_t n);

#endif
