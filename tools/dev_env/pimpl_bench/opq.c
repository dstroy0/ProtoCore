// The completed types and the accessor bodies. Nothing here is visible to a caller.
#include "opq.h"

// Bulk backing, split from the hot state so a sweep over RtInternal does not stride a ring.
struct RtStorage
{
    embed_u8 buf[RT_CAP];
};

struct RtInternal
{
    embed_u8 id;
    embed_word head;
    embed_word tail;
    struct RtStorage *store;
};

static struct RtStorage s_storage[RT_SLOTS];
static struct RtInternal s_internal[RT_SLOTS];

// Bound once at init, the way protocol.c would bind the pool.
__attribute__((constructor)) static void rt_bind(void)
{
    for (unsigned i = 0; i < RT_SLOTS; i++)
    {
        s_internal[i].id = (embed_u8)i;
        s_internal[i].store = &s_storage[i];
    }
}

embed_word rt_available(embed_u8 slot)
{
    const struct RtInternal *restrict c = &s_internal[slot];
    embed_word h = __atomic_load_n(&c->head, __ATOMIC_ACQUIRE);
    embed_word t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    return (h - t) & (RT_CAP - 1u);
}

int rt_read_byte(embed_u8 slot, embed_u8 *out)
{
    struct RtInternal *restrict c = &s_internal[slot];
    embed_word t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    if (t == __atomic_load_n(&c->head, __ATOMIC_ACQUIRE))
    {
        return 0;
    }
    *out = c->store->buf[t];
    __atomic_store_n(&c->tail, (t + 1u) & (RT_CAP - 1u), __ATOMIC_RELEASE);
    return 1;
}

void rt_produce(embed_u8 slot, const embed_u8 *src, embed_word n)
{
    struct RtInternal *restrict c = &s_internal[slot];
    embed_word h = __atomic_load_n(&c->head, __ATOMIC_ACQUIRE);
    for (embed_word i = 0; i < n; i++)
    {
        c->store->buf[h] = src[i];
        h = (h + 1u) & (RT_CAP - 1u);
    }
    __atomic_store_n(&c->head, h, __ATOMIC_RELEASE);
}
