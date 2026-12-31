// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file failsafe.c
 * @brief Software watchdog / deadlock detection + safe-state (see failsafe.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FAILSAFE

#include "server/core/failsafe/failsafe.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.

EMBED_BEGIN_DECLS

/**
 * @brief The lifelines' compile-time storage: the table, and what a breach fires.
 */
struct FailsafeStorage
{
    protocore_lifeline lines[PROTOCORE_FAILSAFE_MAX_LIFELINES];
    protocore_failsafe_cb cb;
    void *cb_arg;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define FAILSAFE_OFF_CTX 0u
EMBED_STATIC_ASSERT(FAILSAFE_OFF_CTX + EMBED_SIZEOF(struct FailsafeStorage) <= PROTOCORE_FAILSAFE_BORROW,
                    "PROTOCORE_FAILSAFE_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define FAILSAFE_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct FailsafeStorage *)(const void *)((w) + FAILSAFE_OFF_CTX),                      \
        default: (struct FailsafeStorage *)(void *)((w) + FAILSAFE_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_FAILSAFE_BORROW persistent bytes
} FailsafeOwnCtx;
static FailsafeOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(failsafe_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_FAILSAFE_BORROW));
LocusCarcerum(failsafe_span_site, MMGR_MINIMUM_SECURITY(failsafe_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_failsafe_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&failsafe_span_site.failsafe_span_cells,
                                                                PROTOCORE_FAILSAFE_BORROW);
    }
    return s_own.borrow;
}

// Minimal unsigned -> decimal, no stdlib; returns chars written.
static embed_word u32_dec(embed_u32 v, char *out)
{
    char tmp[10];
    embed_word n = 0;
    do
    {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    for (embed_word i = 0; i < n; i++)
    {
        out[i] = tmp[n - 1 - i];
    }
    return n;
}

void protocore_failsafe_reset(embed_u8 *work)
{
    const protocore_lifeline blank = {0};
    for (int i = 0; i < PROTOCORE_FAILSAFE_MAX_LIFELINES; i++)
    {
        FAILSAFE_CTX(work)->lines[i] = blank;
    }
    FAILSAFE_CTX(work)->cb = EMBED_NULL;
    FAILSAFE_CTX(work)->cb_arg = EMBED_NULL;
}

void protocore_failsafe_add(embed_u8 *work)
{
    const char *name = FailsafeV.args.name;
    const embed_u32 deadline_ms = FailsafeV.args.deadline_ms;
    const embed_u32 now = FailsafeV.args.now;

    for (int i = 0; i < PROTOCORE_FAILSAFE_MAX_LIFELINES; i++)
    {
        if (!FAILSAFE_CTX(work)->lines[i].armed)
        {
            FAILSAFE_CTX(work)->lines[i].name = name;
            FAILSAFE_CTX(work)->lines[i].deadline_ms = deadline_ms;
            FAILSAFE_CTX(work)->lines[i].last_feed_ms = now; // starts fed. Thus it is not instantly overdue
            FAILSAFE_CTX(work)->lines[i].armed = EMBED_TRUE;
            FAILSAFE_CTX(work)->lines[i].breached = EMBED_FALSE;
            FailsafeV.i32 = i;
            return;
        }
    }
    FailsafeV.i32 = -1;
}

void protocore_failsafe_feed(embed_u8 *work)
{
    const int id = FailsafeV.args.id;
    const embed_u32 now = FailsafeV.args.now;

    if (id < 0 || id >= PROTOCORE_FAILSAFE_MAX_LIFELINES || !FAILSAFE_CTX(work)->lines[id].armed)
    {
        FailsafeV.ok = EMBED_FALSE;
        return;
    }
    FAILSAFE_CTX(work)->lines[id].last_feed_ms = now;
    FAILSAFE_CTX(work)->lines[id].breached =
        EMBED_FALSE; // a fresh check-in clears the breach so it can fire again next time
    FailsafeV.ok = EMBED_TRUE;
}

void protocore_failsafe_on_breach(embed_u8 *work)
{
    FAILSAFE_CTX(work)->cb = FailsafeV.out_args.cb;
    FAILSAFE_CTX(work)->cb_arg = FailsafeV.out_args.arg;
}

void protocore_failsafe_check(embed_u8 *work)
{
    const embed_u32 now = FailsafeV.args.now;

    embed_u32 breach_bits = 0;
    for (int i = 0; i < PROTOCORE_FAILSAFE_MAX_LIFELINES; i++)
    {
        protocore_lifeline *l = &FAILSAFE_CTX(work)->lines[i];
        if (!l->armed)
        {
            continue;
        }
        if (!protocore_lifeline_overdue(now, l->last_feed_ms, l->deadline_ms))
        {
            continue;
        }
        breach_bits |= (1u << i);
        if (l->breached) // fire once per stuck episode
        {
            continue;
        }
        l->breached = EMBED_TRUE;
        if (FAILSAFE_CTX(work)->cb)
        {
            FAILSAFE_CTX(work)->cb(i, l->name, FAILSAFE_CTX(work)->cb_arg);
        }
    }
    FailsafeV.breached = breach_bits;
}

// Append a literal into out[*n] below cap, and keep one octet for the NUL. A literal that does not fit stops at cap.
static void fs_put(char *out, embed_word cap, embed_word *n, const char *s)
{
    while (*s && *n + 1 < cap)
    {
        out[(*n)++] = *s++;
    }
}
// append @p v as decimal into out[*n], same bound.
static void fs_put_u32(char *out, embed_word cap, embed_word *n, embed_u32 v)
{
    char b[10];
    embed_word k = u32_dec(v, b);
    for (embed_word i = 0; i < k && *n + 1 < cap; i++)
    {
        out[(*n)++] = b[i];
    }
}

void protocore_failsafe_json(embed_u8 *work)
{
    const embed_u32 now = FailsafeV.args.now;
    char *out = FailsafeV.out_args.out;
    const embed_word cap = FailsafeV.out_args.cap;

    // {"lifelines":[{"name":"...","overdue":false,"age_ms":N,"deadline_ms":N},...]}
    FailsafeV.n = 0;
    if (!out || cap == 0)
    {
        return;
    }
    embed_word n = 0;
    fs_put(out, cap, &n, "{\"lifelines\":[");
    embed_bool first = EMBED_TRUE;
    for (int i = 0; i < PROTOCORE_FAILSAFE_MAX_LIFELINES; i++)
    {
        const protocore_lifeline *l = &FAILSAFE_CTX(work)->lines[i];
        if (!l->armed)
        {
            continue;
        }
        if (!first)
        {
            fs_put(out, cap, &n, ",");
        }
        first = EMBED_FALSE;
        fs_put(out, cap, &n, "{\"name\":\"");
        fs_put(out, cap, &n, l->name ? l->name : "");
        fs_put(out, cap, &n, "\",\"overdue\":");
        fs_put(out, cap, &n, protocore_lifeline_overdue(now, l->last_feed_ms, l->deadline_ms) ? "true" : "false");
        fs_put(out, cap, &n, ",\"age_ms\":");
        fs_put_u32(out, cap, &n, now - l->last_feed_ms);
        fs_put(out, cap, &n, ",\"deadline_ms\":");
        fs_put_u32(out, cap, &n, l->deadline_ms);
        fs_put(out, cap, &n, "}");
    }
    fs_put(out, cap, &n, "]}");
    // fs_put and fs_put_u32 advance n only while n + 1 < cap, and cap is above 0. Thus n is below cap here.
    out[n] = '\0';
    FailsafeV.n = (int)n;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
FailsafeVars FailsafeV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FAILSAFE
