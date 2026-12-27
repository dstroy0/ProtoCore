// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file audit_log.c
 * @brief Hash-chained audit log - implementation.
 *
 * Fixed RAM ring of records. Each record's hash chains the previous record's
 * hash; the oldest retained record chains a moving "anchor" (the hash of the
 * last evicted record, genesis-zero before any eviction). Thus the retained window
 * verifies as a complete chain. SHA-256 comes from protocore_sha256 (HW-accelerated on
 * ESP32); the timestamp comes from the pluggable protocore_clock.
 */

#include "server/security/audit_log/audit_log.h"
#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "memoria_operor/memoria_operor.h"
#include "shared/hex/hex.h"
#include "spatium/spatium.h"
#include "verba_scribo/verba_scribo.h" // verba_scribo frame builder

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_AUDIT_LOG

#include "server/clock/clock.h"
#include "server/core/worker/worker.h" // the chain hash's working set, wiped on release
#include "src/sha256.h"                // sha256: the digest of a record

EMBED_BEGIN_DECLS

// All audit-log state, owned by one instance (internal linkage): the record ring, its
// head/count/seq cursors, the moving chain anchor, and the sink, grouped so it is one
// named owner, unreachable from any other translation unit.
typedef struct
{
    protocore_audit_entry ring[PROTOCORE_AUDIT_LOG_ENTRIES];
    embed_u16 head;                            // index of the oldest retained record
    embed_u16 count;                           // records currently retained
    embed_u32 seq;                             // last assigned sequence number (monotonic)
    embed_u8 anchor[PROTOCORE_AUDIT_HASH_LEN]; // prev-hash for the oldest retained record
    protocore_audit_sink_fn sink;
} AuditCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define AUDIT_LOG_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    AUDIT_LOG_OFF_CTX + EMBED_SIZEOF(AuditCtx) <= PROTOCORE_AUDIT_LOG_BORROW,
    "PROTOCORE_AUDIT_LOG_BORROW is short of the module context - raise it in protocore_config.h, which\n"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    AUDIT_LOG_OFF_CTX % EMBED_ALIGNOF(AuditCtx) == 0,
    "AUDIT_LOG_OFF_CTX is not a multiple of alignof(AuditCtx) - AUDIT_LOG_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define AUDIT_LOG_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const AuditCtx *)(const void *)((w) + AUDIT_LOG_OFF_CTX),                                   \
        default: (AuditCtx *)(void *)((w) + AUDIT_LOG_OFF_CTX))

static inline embed_u16 idx(const AuditCtx *c, embed_u16 i)
{
    return (embed_u16)((c->head + i) % PROTOCORE_AUDIT_LOG_ENTRIES);
}

static void put_le32(embed_u8 out[4], embed_u32 v)
{
    out[0] = (embed_u8)(v & 0xFF);
    out[1] = (embed_u8)((v >> 8) & 0xFF);
    out[2] = (embed_u8)((v >> 16) & 0xFF);
    out[3] = (embed_u8)((v >> 24) & 0xFF);
}

// hash = SHA-256(prev_hash || seq_le || ts_le || category || msg_len || msg).
// msg_len is length-prefixed so two records can never serialize ambiguously.
static void chain_hash(embed_u8 *work, const embed_u8 prev[PROTOCORE_AUDIT_HASH_LEN], const protocore_audit_entry *e,
                       embed_u8 out[PROTOCORE_AUDIT_HASH_LEN])
{
    embed_u8 *const c = work;
    sha256.begin(c);
    sha256.take(c, prev, PROTOCORE_AUDIT_HASH_LEN);
    embed_u8 le[4];
    put_le32(le, e->seq);
    sha256.take(c, le, 4);
    put_le32(le, e->ts);
    sha256.take(c, le, 4);
    sha256.take(c, (const embed_u8 *)&e->category, 1); // hash the raw category byte
    embed_u8 mlen =
        (embed_u8)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = e->msg, .cap = PROTOCORE_AUDIT_MSG_LEN - 1);
    sha256.take(c, &mlen, 1);
    sha256.take(c, (const embed_u8 *)e->msg, mlen);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha256.finish(c),
               .size = (embed_word)PROTOCORE_AUDIT_HASH_LEN);
}

// The lowercase hex character for one nibble.
static char hex_digit(embed_u8 nibble)
{
    HexV.args.nibble = nibble;
    HexV.args.upper = EMBED_FALSE;
    Hex.digit(protocore_audit_log_span());
    return HexV.ch;
}

// Append @p n JSON-escaped bytes of @p s into out[pos..cap); returns new pos, or
// cap+1 on overflow (caller checks pos <= cap).
static embed_word json_escape(char *out, embed_word pos, embed_word cap, const char *s)
{
    for (embed_word i = 0; s[i]; i++)
    {
        unsigned char ch = (unsigned char)s[i];
        const char *esc = EMBED_NULL;
        char ub[7];
        embed_word n;
        if (ch == '"')
        {
            esc = "\\\"";
            n = 2;
        }
        else if (ch == '\\')
        {
            esc = "\\\\";
            n = 2;
        }
        else if (ch == '\n')
        {
            esc = "\\n";
            n = 2;
        }
        else if (ch == '\r')
        {
            esc = "\\r";
            n = 2;
        }
        else if (ch == '\t')
        {
            esc = "\\t";
            n = 2;
        }
        else if (ch < 0x20)
        {
            ub[0] = '\\';
            ub[1] = 'u';
            ub[2] = '0';
            ub[3] = '0';
            ub[4] = hex_digit((embed_u8)((ch >> 4) & 0xF));
            ub[5] = hex_digit((embed_u8)(ch & 0xF));
            ub[6] = '\0';
            esc = ub;
            n = 6;
        }
        else
        {
            if (pos + 1 > cap)
            {
                return cap + 1;
            }
            out[pos++] = (char)ch;
            continue;
        }
        if (pos + n > cap)
        {
            return cap + 1;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = esc, .bytes = n);
        pos += n;
    }
    return pos;
}

static embed_word hex_hash(char *out, embed_word pos, embed_word cap, const embed_u8 *h)
{
    if (pos + PROTOCORE_AUDIT_HASH_LEN * 2 > cap)
    {
        return cap + 1;
    }
    for (embed_word i = 0; i < PROTOCORE_AUDIT_HASH_LEN; i++)
    {
        out[pos++] = hex_digit((embed_u8)((h[i] >> 4) & 0xF));
        out[pos++] = hex_digit((embed_u8)(h[i] & 0xF));
    }
    return pos;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_AUDIT_LOG_BORROW persistent bytes
} AuditLogOwnCtx;
static AuditLogOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(audit_log_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_AUDIT_LOG_BORROW));
LocusCarcerum(audit_log_span_site, MMGR_MAXIMUM_SECURITY(audit_log_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_audit_log_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_secure_persist_from(&audit_log_span_site.audit_log_span_cells,
                                                               PROTOCORE_AUDIT_LOG_BORROW);
    }
    return s_own.span;
}

void protocore_audit_log_reset(embed_u8 *work)
{
    (void)work;

    AUDIT_LOG_CTX(work)->head = 0;
    AUDIT_LOG_CTX(work)->count = 0;
    AUDIT_LOG_CTX(work)->seq = 0;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = AUDIT_LOG_CTX(work)->anchor, .val = 0,
               .bytes = EMBED_SIZEOF(AUDIT_LOG_CTX(work)->anchor)); // genesis
}

void protocore_audit_log_set_sink(embed_u8 *work)
{
    (void)work;
    protocore_audit_sink_fn sink = AuditLogV.set_sink_args.sink;

    AUDIT_LOG_CTX(work)->sink = sink;
}

void protocore_audit_log_append(embed_u8 *work)
{
    (void)work;
    AuditLogV.ms = 0;
    protocore_audit_cat category = AuditLogV.append_args.category;
    const char *msg = AuditLogV.append_args.msg;

    // prev = hash of the current newest record (anchor if the ring is empty).
    embed_u8 prev[PROTOCORE_AUDIT_HASH_LEN];
    if (AUDIT_LOG_CTX(work)->count == 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = prev, .src = AUDIT_LOG_CTX(work)->anchor,
                   .bytes = PROTOCORE_AUDIT_HASH_LEN);
    }
    else
    {
        EMBED_CALL(
            memor.cpy, MemoriaCfg, .dst = prev,
            .src =
                AUDIT_LOG_CTX(work)->ring[idx(AUDIT_LOG_CTX(work), (embed_u16)(AUDIT_LOG_CTX(work)->count - 1))].hash,
            .bytes = PROTOCORE_AUDIT_HASH_LEN);
    }

    // Full ring: evict the oldest; its hash advances the chain anchor so the
    // retained window still verifies. (Eviction touches only the oldest, never
    // the newest we just read as prev.)
    if (AUDIT_LOG_CTX(work)->count == PROTOCORE_AUDIT_LOG_ENTRIES)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = AUDIT_LOG_CTX(work)->anchor,
                   .src = AUDIT_LOG_CTX(work)->ring[AUDIT_LOG_CTX(work)->head].hash, .bytes = PROTOCORE_AUDIT_HASH_LEN);
        AUDIT_LOG_CTX(work)->head = (embed_u16)((AUDIT_LOG_CTX(work)->head + 1) % PROTOCORE_AUDIT_LOG_ENTRIES);
        AUDIT_LOG_CTX(work)->count--;
    }

    protocore_audit_entry *e = &AUDIT_LOG_CTX(work)->ring[idx(AUDIT_LOG_CTX(work), AUDIT_LOG_CTX(work)->count)];
    e->seq = ++AUDIT_LOG_CTX(work)->seq;
    e->ts = Clock.ms;
    e->category = category;
    if (msg)
    {
        embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = msg, .cap = PROTOCORE_AUDIT_MSG_LEN - 1);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->msg, .src = msg, .bytes = n);
        e->msg[n] = '\0';
    }
    else
    {
        e->msg[0] = '\0';
    }
    {
        // One borrow for this entry's chain hash, returned before the sink runs.
        mmgr_span ws = EMBED_CALL(spat.from, SpatiumCfg,
                                  .buf = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(
                                      IDEMIP_SHA256_STREAM_BYTES, protocore_secure_owner()),
                                  .cap = IDEMIP_SHA256_STREAM_BYTES);
        if (EMBED_CALL(spat.ok, SpatiumCfg, .span = ws))
        {
            chain_hash(ws.buf, prev, e, e->hash);
        }
        protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
    }
    AUDIT_LOG_CTX(work)->count++;

    if (AUDIT_LOG_CTX(work)->sink)
    {
        AUDIT_LOG_CTX(work)->sink(e);
    }
    AuditLogV.ms = e->seq;
    return;
}

void protocore_audit_log_count(embed_u8 *work)
{
    (void)work;
    AuditLogV.value = 0;

    AuditLogV.value = AUDIT_LOG_CTX(work)->count;
    return;
}

void protocore_audit_log_at(embed_u8 *work)
{
    (void)work;
    AuditLogV.ptr = 0;
    embed_u16 i = AuditLogV.at_args.i;

    if (i >= AUDIT_LOG_CTX(work)->count)
    {
        AuditLogV.ptr = EMBED_NULL;
        return;
    }
    AuditLogV.ptr = &AUDIT_LOG_CTX(work)->ring[idx(AUDIT_LOG_CTX(work), i)];
    return;
}

void protocore_audit_log_verify(embed_u8 *work)
{
    (void)work;
    embed_u32 *first_broken_seq = AuditLogV.verify_args.first_broken_seq;

    // One borrow for the whole walk: the chain hash re-runs per entry out of the same bytes.
    mmgr_span ws = EMBED_CALL(spat.from, SpatiumCfg,
                              .buf = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(
                                  IDEMIP_SHA256_STREAM_BYTES, protocore_secure_owner()),
                              .cap = IDEMIP_SHA256_STREAM_BYTES);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = ws))
    {
        AuditLogV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 expected[PROTOCORE_AUDIT_HASH_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = expected, .src = AUDIT_LOG_CTX(work)->anchor,
               .bytes = PROTOCORE_AUDIT_HASH_LEN);
    for (embed_u16 i = 0; i < AUDIT_LOG_CTX(work)->count; i++)
    {
        const protocore_audit_entry *e = &AUDIT_LOG_CTX(work)->ring[idx(AUDIT_LOG_CTX(work), i)];
        embed_u8 h[PROTOCORE_AUDIT_HASH_LEN];
        chain_hash(ws.buf, expected, e, h);
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = h, .other = e->hash, .bytes = PROTOCORE_AUDIT_HASH_LEN) != 0)
        {
            if (first_broken_seq)
            {
                *first_broken_seq = e->seq;
            }
            protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
            AuditLogV.ok = EMBED_FALSE;
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = expected, .src = e->hash, .bytes = PROTOCORE_AUDIT_HASH_LEN);
    }
    protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
    AuditLogV.ok = EMBED_TRUE;
    return;
}

void protocore_audit_log_cat_name(const embed_u8 *work)
{
    (void)work;
    AuditLogV.text = 0;
    protocore_audit_cat category = AuditLogV.cat_name_args.category;

    switch (category)
    {
    case PROTOCORE_AUDIT_AUTH:
        AuditLogV.text = "auth";
        return;
    case PROTOCORE_AUDIT_AUTH_FAIL:
        AuditLogV.text = "auth_fail";
        return;
    case PROTOCORE_AUDIT_ACCESS:
        AuditLogV.text = "access";
        return;
    case PROTOCORE_AUDIT_CONFIG:
        AuditLogV.text = "config";
        return;
    case PROTOCORE_AUDIT_ADMIN:
        AuditLogV.text = "admin";
        return;
    default:
        AuditLogV.text = "system";
        return;
    }
}

void protocore_audit_log_format(const embed_u8 *work)
{
    (void)work;
    AuditLogV.n = 0;
    const protocore_audit_entry *e = AuditLogV.format_args.entry;
    char *out = AuditLogV.format_args.out;
    embed_word cap = AuditLogV.format_args.cap;

    if (!e || !out || cap == 0)
    {
        AuditLogV.n = 0;
        return;
    }
    embed_word sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "{\"seq\":");
    sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u32)((unsigned long)e->seq));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = ",\"ts\":");
    sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u32)((unsigned long)e->ts));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = ",\"cat\":\"");
    AuditLogV.cat_name_args.category = e->category;
    protocore_audit_log_cat_name(work);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = AuditLogV.text);
    sb_out =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "\",\"msg\":\"");
    int head = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
    // Only head<0 is unreachable here: this format is fixed ("%lu%lu%s...", no floating point,
    // no wide chars) with always-valid args (protocore_audit_cat_name never returns null; the produced
    // text is bounded by PROTOCORE_AUDIT_MSG_LEN/PROTOCORE_AUDIT_HASH_LEN, both small fixed constants. Thus the
    // result can never approach 2147483647 either) - snprintf cannot signal an encoding error for it.
    // The (embed_word)head>=cap arm IS reachable and tested (test_format_fails_closed_all_stages's cap
    // sweep); gcovr has no sub-line exclusion granularity. Thus silencing the dead head<0 arm means
    // excluding the whole line's branch data.
    if (head < 0 || (embed_word)head >= cap)
    {
        AuditLogV.n = 0;
        return;
    }
    embed_word pos = (embed_word)head;
    pos = json_escape(out, pos, cap, e->msg);
    if (pos > cap)
    {
        AuditLogV.n = 0;
        return;
    }
    static const char mid[] = "\",\"hash\":\"";
    embed_word mid_len = EMBED_SIZEOF(mid) - 1;
    if (pos + mid_len > cap)
    {
        AuditLogV.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = mid, .bytes = mid_len);
    pos += mid_len;
    pos = hex_hash(out, pos, cap, e->hash);
    if (pos > cap)
    {
        AuditLogV.n = 0;
        return;
    }
    if (pos + 2 > cap) // closing "} plus NUL space
    {
        AuditLogV.n = 0;
        return;
    }
    out[pos++] = '"';
    out[pos++] = '}';
    if (pos >= cap)
    {
        AuditLogV.n = 0;
        return;
    }
    out[pos] = '\0';
    AuditLogV.n = (int)pos;
    return;
}

void protocore_audit_log_dump_json(embed_u8 *work)
{
    (void)work;
    AuditLogV.n = 0;
    char *out = AuditLogV.dump_json_args.out;
    embed_word cap = AuditLogV.dump_json_args.cap;

    if (!out || cap == 0)
    {
        AuditLogV.n = 0;
        return;
    }
    embed_u32 broken = 0;
    AuditLogV.verify_args.first_broken_seq = &broken;
    protocore_audit_log_verify(work);
    embed_bool intact = AuditLogV.ok;

    int head;
    if (intact)
    {
        embed_word sb_out2 = 0;
        sb_out2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out2,
                             .text = "{\"intact\":true,\"count\":");
        sb_out2 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out2,
                             .val = (embed_u32)((unsigned)AUDIT_LOG_CTX(work)->count));
        sb_out2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out2,
                             .text = ",\"entries\":[");
        head = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out2);
    }
    else
    {
        embed_word sb_out3 = 0;
        sb_out3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out3,
                             .text = "{\"intact\":false,\"first_broken\":");
        sb_out3 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out3,
                             .val = (embed_u32)((unsigned long)broken));
        sb_out3 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out3, .text = ",\"count\":");
        sb_out3 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out3,
                             .val = (embed_u32)((unsigned)AUDIT_LOG_CTX(work)->count));
        sb_out3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out3,
                             .text = ",\"entries\":[");
        head = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out3);
    }
    // Only head<0 is unreachable here, for the same reason as protocore_audit_format's identical guard:
    // both snprintf formats above are fixed ("%s...:[" with %u/%lu, no floating point, no wide
    // chars), the args are always valid, and the produced text is bounded by AUDIT_LOG_CTX(work)->count's small
    // fixed max (PROTOCORE_AUDIT_LOG_ENTRIES). Thus it can never approach 2147483647. The (embed_word)head>=cap
    // arm IS reachable and tested (test_dump_fails_closed_all_stages's cap sweep); gcovr has no
    // sub-line exclusion granularity. Thus silencing the dead head<0 arm means excluding the whole
    // line's branch data.
    if (head < 0 || (embed_word)head >= cap)
    {
        AuditLogV.n = 0;
        return;
    }
    embed_word pos = (embed_word)head;

    for (embed_u16 i = 0; i < AUDIT_LOG_CTX(work)->count; i++)
    {
        if (i > 0)
        {
            if (pos + 1 > cap)
            {
                AuditLogV.n = 0;
                return;
            }
            out[pos++] = ',';
        }
        AuditLogV.format_args.entry = &AUDIT_LOG_CTX(work)->ring[idx(AUDIT_LOG_CTX(work), i)];
        AuditLogV.format_args.out = out + pos;
        AuditLogV.format_args.cap = cap - pos;
        protocore_audit_log_format(work);
        int n = AuditLogV.n;
        if (n <= 0)
        {
            AuditLogV.n = 0;
            return;
        }
        pos += (embed_word)n;
    }
    if (pos + 2 > cap)
    {
        AuditLogV.n = 0;
        return;
    }
    out[pos++] = ']';
    out[pos++] = '}';
    if (pos >= cap)
    {
        AuditLogV.n = 0;
        return;
    }
    out[pos] = '\0';
    AuditLogV.n = (int)pos;
    return;
}

/** @brief The operands and the outcome. */
AuditLogVars AuditLogV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_AUDIT_LOG
