// What the opaque cross-TU call actually costs, in time and not in instruction counts.
//
// sweep.sh answers WHETHER the call survives. This answers what it is worth: the same ring
// accessors reached the two ways, timed. Thus the encapsulation is traded against a number.
//
// Two measurements:
//
// ```
//   avail  - available() in a tight loop. A pure read, no state change. Thus it isolates exactly the
//            thing that changes shape: a load-and-mask inline versus a call to the same.
//   drain  - refill the ring and read it out a byte at a time. Both variants pay the identical
//            refill cost. Thus the delta is still the accessor.
// ```
//
// Reported as the MINIMUM over trials, not the mean: the minimum is the run least disturbed by
// scheduling, and this is a comparison, not a throughput claim.

#include "opq.h"
#include "pub.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#define ITERS 200000
#define TRIALS 9
#define FILL 512

static double now_ns(void)
{
    return protocore_platform_monotonic_ns();
}

// Returned, never discarded. Thus the loops cannot be optimized away.
__attribute__((noinline)) static embed_word avail_opq(int iters)
{
    embed_word acc = 0;
    for (int i = 0; i < iters; i++)
    {
        acc += rt_available(0);
    }
    return acc;
}

__attribute__((noinline)) static embed_word avail_pub(int iters)
{
    embed_word acc = 0;
    for (int i = 0; i < iters; i++)
    {
        acc += pub_available(0);
    }
    return acc;
}

__attribute__((noinline)) static embed_word drain_opq(const embed_u8 *src, int rounds)
{
    embed_word acc = 0;
    embed_u8 b;
    for (int r = 0; r < rounds; r++)
    {
        rt_produce(0, src, FILL);
        while (rt_available(0) != 0)
        {
            if (rt_read_byte(0, &b))
            {
                acc += b;
            }
        }
    }
    return acc;
}

__attribute__((noinline)) static embed_word drain_pub(const embed_u8 *src, int rounds)
{
    embed_word acc = 0;
    embed_u8 b;
    for (int r = 0; r < rounds; r++)
    {
        pub_produce(0, src, FILL);
        while (pub_available(0) != 0)
        {
            if (pub_read_byte(0, &b))
            {
                acc += b;
            }
        }
    }
    return acc;
}

int main(void)
{
    embed_u8 src[FILL];
    for (int i = 0; i < FILL; i++)
    {
        src[i] = (embed_u8)i;
    }

    // Leave both rings holding the same bytes so available() reads the same value each way.
    rt_produce(0, src, FILL);
    pub_produce(0, src, FILL);

    embed_word sink = 0;
    double best_ao = 1e30, best_ap = 1e30, best_do = 1e30, best_dp = 1e30;

    sink += avail_opq(ITERS); // warm
    sink += avail_pub(ITERS);

    for (int t = 0; t < TRIALS; t++)
    {
        double t0 = now_ns();
        sink += avail_opq(ITERS);
        double t1 = now_ns();
        sink += avail_pub(ITERS);
        double t2 = now_ns();
        if (t1 - t0 < best_ao)
        {
            best_ao = t1 - t0;
        }
        if (t2 - t1 < best_ap)
        {
            best_ap = t2 - t1;
        }
    }

    const int rounds = ITERS / FILL;
    for (int t = 0; t < TRIALS; t++)
    {
        double t0 = now_ns();
        sink += drain_opq(src, rounds);
        double t1 = now_ns();
        sink += drain_pub(src, rounds);
        double t2 = now_ns();
        if (t1 - t0 < best_do)
        {
            best_do = t1 - t0;
        }
        if (t2 - t1 < best_dp)
        {
            best_dp = t2 - t1;
        }
    }

    const double bytes = (double)rounds * FILL;
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("avail_opaque_ns ") - 1u), "avail_opaque_ns "},
                             {MMGR_FK_FIX, 3u, 0u, EMBED_NULL},
                             {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" avail_inline_ns ") - 1u), " avail_inline_ns "},
                             {MMGR_FK_FIX, 3u, 0u, EMBED_NULL},
                             {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" drain_opaque_ns ") - 1u), " drain_opaque_ns "},
                             {MMGR_FK_FIX, 3u, 0u, EMBED_NULL},
                             {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" drain_inline_ns ") - 1u), " drain_inline_ns "},
                             {MMGR_FK_FIX, 3u, 0u, EMBED_NULL},
                             {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" sink ") - 1u), " sink "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                             MMGR_END},
        (const mmgr_fval[]){MMGR_VFIX((double)(best_ao / ITERS)), MMGR_VFIX((double)(best_ap / ITERS)),
                            MMGR_VFIX((double)(best_do / bytes)), MMGR_VFIX((double)(best_dp / bytes)),
                            MMGR_VU64((embed_u64)(sink))},
        5u);
    return 0;
}
