// Bitmask walk versus linear equality scan, for the lookup of pcb->slot.
//
// The question: to find which pool slot holds a given control block, is it faster to compare every
// slot's pointer, or to walk only the occupied slots via a ctz over the free bitmap?
//
// Both answer the same thing. The scan does N compares regardless of how many slots are live; the
// mask does one ctz plus one compare per LIVE slot. So the crossover is occupancy, and that is what
// this sweeps: full, half, and one-live pools, each for a hit and for a miss.
//
// Reported as the MINIMUM over trials - the run least disturbed by scheduling.

#include "memoria_operor/memoria_operor.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console
#include <stdatomic.h>
#include <stdint.h>

#ifndef SLOTS
#define SLOTS 8
#endif

#define ITERS 200000
#define TRIALS 9

typedef struct
{
    void *pcb;
    uint8_t pad[24]; // keep the stride realistic; the real entry is not just a pointer
} Slot;

static Slot pool[SLOTS];
static _Atomic uint32_t freemask;

static double now_ns(void)
{
    return protocore_platform_monotonic_ns();
}

// One text cell of @p width octets, with its spaces on the right.
static size_t row_text(char *out, size_t cap, size_t at, const char *text, size_t width)
{
    const size_t start = at;
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = text);
    return protocore_console_pad(out, cap, start, at, width);
}

// One number cell of 10 octets, with three decimals and its spaces on the right, then a space.
static size_t row_ns(char *out, size_t cap, size_t at, double ns)
{
    const size_t start = at;
    at = EMBED_CALL(verba_fractio.fixed, VerbaFractioCfg, .out = out, .cap = cap, .at = at, .real = ns, .decimals = 3u);
    at = protocore_console_pad(out, cap, start, at, 10u);
    return EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = " ");
}

// One row of the table: the live slots, the case, the three times, and the faster of the scan and the mask.
static void row(int live, const char *kind, double scan, double mask, double plain)
{
    char line[PROTOCORE_CONSOLE_LINE_MAX];
    const size_t cap = sizeof(line);
    size_t at = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = line, .cap = cap, .sval = live);
    at = protocore_console_pad(line, cap, 0u, at, 6u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = cap, .at = at, .text = " ");
    at = row_text(line, cap, at, kind, 5u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = cap, .at = at, .text = " | ");
    at = row_ns(line, cap, at, scan);
    at = row_ns(line, cap, at, mask);
    at = row_ns(line, cap, at, plain);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = cap, .at = at, .text = "| ");
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = cap, .at = at,
                    .text = mask < scan ? "mask\n" : "scan\n");
    protocore_console_write(PROTOCORE_CONSOLE_OUT, line, at);
}

static inline uint32_t slot_all(unsigned n)
{
    return (n >= 32u) ? 0xFFFFFFFFu : ((1u << n) - 1u);
}

__attribute__((noinline)) static int scan_lookup(const void *pcb)
{
    for (int i = 0; i < SLOTS; i++)
    {
        if (pool[i].pcb == pcb)
        {
            return i;
        }
    }
    return -1;
}

__attribute__((noinline)) static int mask_lookup(const void *pcb)
{
    uint32_t m = ~atomic_load_explicit(&freemask, memory_order_acquire) & slot_all(SLOTS);
    while (m != 0u)
    {
        int i = __builtin_ctz(m);
        if (pool[i].pcb == pcb)
        {
            return i;
        }
        m &= ~(1u << i);
    }
    return -1;
}

// Same walk without the atomic load, to price the acquire separately.
__attribute__((noinline)) static int mask_lookup_plain(const void *pcb, uint32_t occupied)
{
    uint32_t m = occupied;
    while (m != 0u)
    {
        int i = __builtin_ctz(m);
        if (pool[i].pcb == pcb)
        {
            return i;
        }
        m &= ~(1u << i);
    }
    return -1;
}

static void occupy(int live)
{
    uint32_t f = slot_all(SLOTS);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pool), .val = (uint8_t)(0), .bytes = (sizeof(pool)));
    for (int i = 0; i < live; i++)
    {
        pool[i].pcb = (void *)(uintptr_t)(0x1000 + i);
        f &= ~(1u << i); // not free
    }
    atomic_store_explicit(&freemask, f, memory_order_release);
}

static double timeit(int (*fn)(const void *), const void *target)
{
    double best = 1e30;
    volatile int sink = 0;
    for (int t = 0; t < TRIALS; t++)
    {
        double t0 = now_ns();
        for (int i = 0; i < ITERS; i++)
        {
            sink += fn(target);
        }
        double dt = now_ns() - t0;
        if (dt < best)
        {
            best = dt;
        }
    }
    (void)sink;
    return best / ITERS;
}

static double timeit_plain(const void *target, uint32_t occupied)
{
    double best = 1e30;
    volatile int sink = 0;
    for (int t = 0; t < TRIALS; t++)
    {
        double t0 = now_ns();
        for (int i = 0; i < ITERS; i++)
        {
            sink += mask_lookup_plain(target, occupied);
        }
        double dt = now_ns() - t0;
        if (dt < best)
        {
            best = dt;
        }
    }
    (void)sink;
    return best / ITERS;
}

int main(void)
{
    const int levels[] = {SLOTS, SLOTS / 2, 1};
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("slots=") - 1u), "slots="},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((int64_t)(SLOTS))}, 1u);
    static const char head[] = "live   case  | scan ns    mask ns    mask-noat  | winner\n";
    protocore_console_write(PROTOCORE_CONSOLE_OUT, head, sizeof(head) - 1u);
    for (unsigned L = 0; L < sizeof(levels) / sizeof(levels[0]); L++)
    {
        int live = levels[L] > 0 ? levels[L] : 1;
        occupy(live);
        uint32_t occupied = ~atomic_load_explicit(&freemask, memory_order_acquire) & slot_all(SLOTS);

        // hit: the LAST live entry. Thus both do their full work before they answer
        const void *hit = (const void *)(uintptr_t)(0x1000 + live - 1);
        const void *miss = (const void *)(uintptr_t)0xDEAD;

        double s_hit = timeit(scan_lookup, hit), m_hit = timeit(mask_lookup, hit);
        double p_hit = timeit_plain(hit, occupied);
        double s_mis = timeit(scan_lookup, miss), m_mis = timeit(mask_lookup, miss);
        double p_mis = timeit_plain(miss, occupied);

        row(live, "hit", s_hit, m_hit, p_hit);
        row(live, "miss", s_mis, m_mis, p_mis);
    }
    return 0;
}
