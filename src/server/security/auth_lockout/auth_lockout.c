// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file auth_lockout.c
 * @brief Per-peer brute-force lockout state machine (PROTOCORE_ENABLE_AUTH_LOCKOUT).
 *
 * A bounded BSS table of buckets keyed by the source address (a protocore_ip. Thus IPv4 and IPv6 peers are
 * each their own bucket - never a lossy hash that a colliding address could poison). Each bucket
 * holds the consecutive-failure count and, once the threshold is crossed, the start and duration
 * of the current lockout (exponential backoff, capped). Compiled only when PROTOCORE_ENABLE_AUTH_LOCKOUT
 * is set; the host unit tests enable it.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_AUTH_LOCKOUT

#include "server/core/worker/worker.h" // the persistent end the table is taken from
#include "server/security/auth_lockout/auth_lockout.h"
#include "shared/ip/ip.h" // protocore_ip: the address a bucket is keyed on

EMBED_BEGIN_DECLS

typedef struct
{
    protocore_ip addr;       ///< source address (family IpFamily::PROTOCORE_IP_NONE marks an empty bucket).
    embed_u32 lock_start_ms; ///< millis() when the current lockout began.
    embed_u32 lock_ms;       ///< current lockout duration (0 = not locked).
    embed_u32 last_ms;       ///< millis() of the last recorded failure (LRU eviction).
    embed_u16 fails;         ///< consecutive failures from this address.
} LockoutBucket;

// The one definition, private to this TU. It sits at LOCKOUT_OFF_CTX in the caller's borrow. Thus its
// size never leaves this file and no consumer can name it.
typedef struct
{
    LockoutBucket buckets[PROTOCORE_AUTH_LOCKOUT_SLOTS];
} LockoutCtx;

// The caller's borrow, split: the whole table, at its offset.
#define LOCKOUT_OFF_CTX 0u
EMBED_STATIC_ASSERT(LOCKOUT_OFF_CTX + EMBED_SIZEOF(LockoutCtx) <= PROTOCORE_AUTH_LOCKOUT_BORROW,
                    "PROTOCORE_AUTH_LOCKOUT_BORROW is short of the bucket table - raise it in protocore_config.h, "
                    "which derives PROTOCORE_SECURE_ARENA_SIZE from it");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    LOCKOUT_OFF_CTX % EMBED_ALIGNOF(LockoutCtx) == 0,
    "LOCKOUT_OFF_CTX is not a multiple of alignof(LockoutCtx) - LOCKOUT_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define LOCKOUT_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const LockoutCtx *)(const void *)((w) + LOCKOUT_OFF_CTX),                                   \
        default: (LockoutCtx *)(void *)((w) + LOCKOUT_OFF_CTX))

// Whether @p a and @p b are the same family and address.
static embed_bool ip_same(const protocore_ip *a, const protocore_ip *b)
{
    IpV.args.ip = a;
    IpV.args.b = b;
    Ip.equal(protocore_auth_lockout_span());
    return IpV.ok;
}

// Whether @p ip names nothing: no family, or the all-zero address.
static embed_bool ip_none(const protocore_ip *ip)
{
    IpV.args.ip = ip;
    Ip.is_unspecified(protocore_auth_lockout_span());
    return IpV.ok;
}

// Returns a mutable bucket (callers mutate it). Thus it takes the owner by non-const reference.
LockoutBucket *find_bucket(LockoutCtx *c, const protocore_ip *ip)
{
    for (int i = 0; i < PROTOCORE_AUTH_LOCKOUT_SLOTS; i++)
    {
        if (c->buckets[i].addr.family != PROTOCORE_IP_NONE && ip_same(&c->buckets[i].addr, ip))
        {
            return &c->buckets[i];
        }
    }
    return EMBED_NULL;
}

embed_bool bucket_locked(const LockoutBucket *b, embed_u32 now_ms)
{
    // Unsigned subtraction wraps correctly across the millis() rollover.
    return b->lock_ms != 0 && (now_ms - b->lock_start_ms) < b->lock_ms;
}

// --- the program's shared table, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_AUTH_LOCKOUT_BORROW persistent bytes
} LockoutOwnCtx;
static LockoutOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(auth_lockout_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_AUTH_LOCKOUT_BORROW));
LocusCarcerum(auth_lockout_span_site, MMGR_MAXIMUM_SECURITY(auth_lockout_span_cells));

embed_u8 *protocore_auth_lockout_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&auth_lockout_span_site.auth_lockout_span_cells,
                                                                 PROTOCORE_AUTH_LOCKOUT_BORROW);
    }
    return s_own.borrow;
}

// --- the entries -----------------------------------------------------------

void protocore_auth_lockout_remaining(embed_u8 *work)
{
    AuthLockoutV.ok = EMBED_FALSE;
    AuthLockoutV.ms = 0;
    const protocore_ip *ip = AuthLockoutV.args.ip;
    if (ip_none(ip))
    {
        return; // untrackable source -> never reported as locked
    }
    LockoutCtx *s_lock = LOCKOUT_CTX(work);
    AuthLockoutV.ok = EMBED_TRUE;
    const LockoutBucket *b = find_bucket(s_lock, ip);
    if (!b || b->lock_ms == 0)
    {
        return;
    }
    embed_u32 elapsed = AuthLockoutV.args.now_ms - b->lock_start_ms; // wraps correctly across rollover
    if (elapsed >= b->lock_ms)
    {
        return; // the lockout window passed
    }
    AuthLockoutV.ms = b->lock_ms - elapsed;
}

void protocore_auth_lockout_fail(embed_u8 *work)
{
    AuthLockoutV.ok = EMBED_FALSE;
    const protocore_ip *ip = AuthLockoutV.args.ip;
    const embed_u32 now_ms = AuthLockoutV.args.now_ms;
    if (ip_none(ip))
    {
        return; // untrackable source
    }
    LockoutCtx *s_lock = LOCKOUT_CTX(work);
    AuthLockoutV.ok = EMBED_TRUE;

    LockoutBucket *b = find_bucket(s_lock, ip);
    if (!b)
    {
        // Claim a bucket: an empty one first; else evict the least-recently-used
        // address that is NOT currently locked; only if every bucket is locked do
        // we evict the overall LRU (so an active attacker cannot evict their own
        // lockout by flooding from other addresses).
        int slot = -1;
        int lru = 0;
        for (int i = 0; i < PROTOCORE_AUTH_LOCKOUT_SLOTS; i++)
        {
            if (s_lock->buckets[i].addr.family == PROTOCORE_IP_NONE)
            {
                slot = i;
                break;
            }
            if ((now_ms - s_lock->buckets[i].last_ms) > (now_ms - s_lock->buckets[lru].last_ms))
            {
                lru = i;
            }
            if (!bucket_locked(&s_lock->buckets[i], now_ms) &&
                (slot < 0 || (now_ms - s_lock->buckets[i].last_ms) > (now_ms - s_lock->buckets[slot].last_ms)))
            {
                slot = i;
            }
        }
        if (slot < 0)
        {
            slot = lru; // table full of active lockouts
        }
        b = &s_lock->buckets[slot];
        b->addr = *ip;
        b->fails = 0;
        b->lock_ms = 0;
        b->lock_start_ms = now_ms;
    }

    b->last_ms = now_ms;
    if (b->fails < 0xFFFF)
    {
        b->fails++;
    }

    if (b->fails >= PROTOCORE_AUTH_LOCKOUT_THRESHOLD)
    {
        // Exponential backoff: base << (fails - threshold), capped at max. Step the
        // double so the shift can never overflow: the cap is hit (and the loop
        // breaks) before dur could exceed MAX_MS, and the config caps MAX_MS at
        // 0x80000000 so the surviving dur << 1 always fits in a uint32.
        embed_u32 dur = PROTOCORE_AUTH_LOCKOUT_BASE_MS;
        for (embed_u16 n = (embed_u16)(b->fails - PROTOCORE_AUTH_LOCKOUT_THRESHOLD); n > 0; n--)
        {
            if (dur >= PROTOCORE_AUTH_LOCKOUT_MAX_MS)
            {
                dur = PROTOCORE_AUTH_LOCKOUT_MAX_MS;
                break;
            }
            dur <<= 1;
        }
        if (dur > PROTOCORE_AUTH_LOCKOUT_MAX_MS)
        {
            dur = PROTOCORE_AUTH_LOCKOUT_MAX_MS;
        }
        b->lock_ms = dur;
        b->lock_start_ms = now_ms;
    }
}

void protocore_auth_lockout_succeed(embed_u8 *work)
{
    AuthLockoutV.ok = EMBED_FALSE;
    const protocore_ip *ip = AuthLockoutV.args.ip;
    if (ip_none(ip))
    {
        return;
    }
    LockoutCtx *s_lock = LOCKOUT_CTX(work);
    AuthLockoutV.ok = EMBED_TRUE;
    LockoutBucket *b = find_bucket(s_lock, ip);
    if (b)
    {
        b->addr.family = PROTOCORE_IP_NONE;
        b->fails = 0;
        b->lock_ms = 0;
        b->lock_start_ms = 0;
        b->last_ms = 0;
    }
}

void protocore_auth_lockout_reset(embed_u8 *work)
{
    AuthLockoutV.ok = EMBED_FALSE;
    LockoutCtx *s_lock = LOCKOUT_CTX(work);
    AuthLockoutV.ok = EMBED_TRUE;
    for (int i = 0; i < PROTOCORE_AUTH_LOCKOUT_SLOTS; i++)
    {
        s_lock->buckets[i].addr.family = PROTOCORE_IP_NONE;
        s_lock->buckets[i].lock_start_ms = 0;
        s_lock->buckets[i].lock_ms = 0;
        s_lock->buckets[i].last_ms = 0;
        s_lock->buckets[i].fails = 0;
    }
}

/** @brief The operands and the outcome. */
AuthLockoutVars AuthLockoutV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_AUTH_LOCKOUT
