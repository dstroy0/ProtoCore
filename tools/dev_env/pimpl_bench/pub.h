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
    embed_u8 id;
    embed_word head;
    embed_word tail;
    embed_u8 buf[RT_CAP];
} PubConn;

extern PubConn pub_pool[RT_SLOTS];

static inline embed_word pub_available(embed_u8 slot)
{
    const PubConn *c = &pub_pool[slot];
    embed_word h = __atomic_load_n(&c->head, __ATOMIC_ACQUIRE);
    embed_word t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    return (h - t) & (RT_CAP - 1u);
}

static inline int pub_read_byte(embed_u8 slot, embed_u8 *out)
{
    PubConn *c = &pub_pool[slot];
    embed_word t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    if (t == __atomic_load_n(&c->head, __ATOMIC_ACQUIRE))
    {
        return 0;
    }
    *out = c->buf[t];
    __atomic_store_n(&c->tail, (t + 1u) & (RT_CAP - 1u), __ATOMIC_RELEASE);
    return 1;
}

void pub_produce(embed_u8 slot, const embed_u8 *src, embed_word n);

#endif
