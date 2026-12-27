// The control consumer: same loop, but the accessors are static inline from the header.
#include "pub.h"

PubConn pub_pool[RT_SLOTS];

// noinline for the same reason as hot_opq: keep it measurable under LTO.
__attribute__((noinline)) embed_word hot_pub(embed_u8 slot, int n)
{
    embed_word sum = 0;
    embed_u8 b;
    for (int i = 0; i < n; i++)
    {
        if (pub_available(slot) == 0)
        {
            break;
        }
        if (pub_read_byte(slot, &b))
        {
            sum += b;
        }
    }
    return sum;
}

void pub_produce(embed_u8 slot, const embed_u8 *src, embed_word n)
{
    PubConn *c = &pub_pool[slot];
    embed_word h = __atomic_load_n(&c->head, __ATOMIC_ACQUIRE);
    for (embed_word i = 0; i < n; i++)
    {
        c->buf[h] = src[i];
        h = (h + 1u) & (RT_CAP - 1u);
    }
    __atomic_store_n(&c->head, h, __ATOMIC_RELEASE);
}
