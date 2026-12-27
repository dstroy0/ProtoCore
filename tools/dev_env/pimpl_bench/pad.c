// Does sizeof(Internal) being a power of two change the index math in `&s_internal[slot]`?
//
// The claim under test: a non-power-of-two stride forces a multiply on every accessor. Thus Internal
// should be padded. The counter-claim: natural alignment padding already rounds the struct up. Thus
// the pad is usually a no-op.
#include "embed_types.h"

#define SLOTS 8u
#define CAP 1024u

struct Storage
{
    embed_u8 buf[CAP];
};

// Natural layout: 1 (+7 pad) + 8 + 8 + 8. Whatever that comes to is what it comes to.
struct Nat
{
    embed_u8 id;
    embed_word head;
    embed_word tail;
    struct Storage *store;
};

// One extra word past the natural size, to push it off a power of two.
struct Odd
{
    embed_u8 id;
    embed_word head;
    embed_word tail;
    struct Storage *store;
    embed_u64 extra;
};

// The same, explicitly padded back up to the next power of two.
struct Padded
{
    embed_u8 id;
    embed_word head;
    embed_word tail;
    struct Storage *store;
    embed_u64 extra;
    embed_u8 _pad[64 - 40]; // the fields above total 40, not 48 - counted by hand, then measured
};

_Static_assert(EMBED_SIZEOF(struct Nat) == 32, "Nat is expected to land on 32 naturally");
_Static_assert(EMBED_SIZEOF(struct Odd) == 40, "Odd is expected to land on 40");
_Static_assert(EMBED_SIZEOF(struct Padded) == 64, "Padded is expected to land on 64");

static struct Nat s_nat[SLOTS];
static struct Odd s_odd[SLOTS];
static struct Padded s_pad[SLOTS];

__attribute__((noinline)) embed_word nat_avail(embed_u8 slot)
{
    const struct Nat *restrict c = &s_nat[slot];
    embed_word h = __atomic_load_n(&c->head, __ATOMIC_ACQUIRE);
    embed_word t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    return (h - t) & (CAP - 1u);
}

__attribute__((noinline)) embed_word odd_avail(embed_u8 slot)
{
    const struct Odd *restrict c = &s_odd[slot];
    embed_word h = __atomic_load_n(&c->head, __ATOMIC_ACQUIRE);
    embed_word t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    return (h - t) & (CAP - 1u);
}

__attribute__((noinline)) embed_word pad_avail(embed_u8 slot)
{
    const struct Padded *restrict c = &s_pad[slot];
    embed_word h = __atomic_load_n(&c->head, __ATOMIC_ACQUIRE);
    embed_word t = __atomic_load_n(&c->tail, __ATOMIC_ACQUIRE);
    return (h - t) & (CAP - 1u);
}
