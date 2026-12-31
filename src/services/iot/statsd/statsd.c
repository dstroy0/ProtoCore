// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file statsd.c
 * @brief The StatsD metrics client: the line framer and the send. See statsd.h.
 *
 * format() builds `<metricname>:<value>|<type>[|@<rate>][|#<tags>]` into the caller's buffer and
 * touches no socket. Every other metric call renders its value into the client's scratch, formats
 * into the client's line storage, and hands those octets to the UDP sending side as one datagram.
 *
 * The value and the sample rate are rendered digit by digit. Thus nothing here needs the C runtime's
 * 64-bit or floating-point conversion.
 */

#include "services/iot/statsd/statsd.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#if PROTOCORE_ENABLE_STATSD

#include "cellularum_laboro/cellularum_laboro.h"         // cellul.copy / cellul.len: the bounded field moves
#include "memoria_operor/memoria_operor.h"               // memor.cpy: the spans a line is assembled from
#include "network_drivers/transport/udp/client/client.h" // UdpClient.sendto: one metric, one datagram
#include "shared/ip/ip.h"                                // Ip.parse: the daemon address, once

EMBED_BEGIN_DECLS

/** @brief Bytes the stored DogStatsD tag list occupies, the NUL included. */
#ifndef PROTOCORE_STATSD_TAGS_MAX
#define PROTOCORE_STATSD_TAGS_MAX 96
#endif

/** @brief Bytes one rendered value occupies: 20 digits, a sign, and the NUL. */
#ifndef PROTOCORE_STATSD_VALUE_MAX
#define PROTOCORE_STATSD_VALUE_MAX 24
#endif

/** @brief Bytes one rendered sample rate occupies: "0." and three digits, and the NUL. */
#define PROTOCORE_STATSD_RATE_MAX 8

/**
 * @brief The client's compile-time storage: the daemon, the stored tags, and the two scratches.
 *
 * All of it BSS. Thus a metric costs no heap.
 */
struct StatsdStorage
{
    protocore_ip server;                  ///< the daemon address, parsed by an init
    embed_u16 port;                       ///< its UDP port
    char tags[PROTOCORE_STATSD_TAGS_MAX]; ///< the DogStatsD list every metric carries
    embed_bool ready;                     ///< the daemon address parsed; every send is gated on it
    char val[PROTOCORE_STATSD_VALUE_MAX]; ///< the value a metric call renders
    char buf[PROTOCORE_STATSD_LINE_MAX];  ///< the line a metric call builds
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define STATSD_OFF_CTX 0u
EMBED_STATIC_ASSERT(STATSD_OFF_CTX + EMBED_SIZEOF(struct StatsdStorage) <= PROTOCORE_STATSD_BORROW,
                    "PROTOCORE_STATSD_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define STATSD_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct StatsdStorage *)(const void *)((w) + STATSD_OFF_CTX),                          \
        default: (struct StatsdStorage *)(void *)((w) + STATSD_OFF_CTX))

// Unsigned to decimal, most significant digit first, no terminator. Returns the digit count.
static embed_word u64_str(char *b, embed_u64 v)
{
    if (v == 0)
    {
        b[0] = '0';
        return 1;
    }
    char tmp[20];
    embed_word n = 0;
    while (v)
    {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    }
    for (embed_word i = 0; i < n; i++)
    {
        b[i] = tmp[n - 1 - i];
    }
    return n;
}

// Signed to decimal. The most negative value negates through -(v+1)+1, which stays in range.
static embed_word i64_str(char *b, embed_i64 v)
{
    if (v < 0)
    {
        b[0] = '-';
        return 1 + u64_str(b + 1, (embed_u64)(-(v + 1)) + 1);
    }
    return u64_str(b, (embed_u64)v);
}

// Signed to "+N" or "-N", the signed gauge value that adjusts and not assigns.
static embed_word i64_delta_str(char *b, embed_i64 v)
{
    if (v >= 0)
    {
        b[0] = '+';
        return 1 + u64_str(b + 1, (embed_u64)v);
    }
    return i64_str(b, v); // already carries the '-'
}

// A rate in (0,1) to "0.xxx", thousandths, trailing zeros dropped. 0 or >= 1 renders nothing.
static embed_word rate_str(char *b, float r)
{
    if (r >= 1.0f || r <= 0.0f)
    {
        return 0;
    }
    int m = (int)(r * 1000.0f + 0.5f);
    if (m <= 0)
    {
        m = 1;
    }
    if (m > 999)
    {
        m = 999;
    }
    b[0] = '0';
    b[1] = '.';
    b[2] = (char)('0' + (m / 100) % 10);
    b[3] = (char)('0' + (m / 10) % 10);
    b[4] = (char)('0' + m % 10);
    embed_word len = 5;
    while (len > 3 && b[len - 1] == '0')
    {
        len--; // "0.100" to "0.1"
    }
    return len;
}

// Append len bytes at *pos while the line still leaves room for a trailing NUL. False the moment it
// would not fit. Thus an over-long line reports 0 and not a truncated metric.
static inline embed_bool line_append(char *out, embed_word cap, embed_word *pos, const char *src, embed_word len)
{
    if (*pos + len >= cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + *pos, .src = src, .bytes = len);
    *pos += len;
    return EMBED_TRUE;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_STATSD_BORROW persistent bytes
} StatsdOwnCtx;
static StatsdOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(statsd_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_STATSD_BORROW));
LocusCarcerum(statsd_span_site, MMGR_MINIMUM_SECURITY(statsd_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_statsd_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&statsd_span_site.statsd_span_cells, PROTOCORE_STATSD_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        STATSD_CTX(s_own.borrow)->port = PROTOCORE_STATSD_PORT;
    }
    return s_own.borrow;
}

// Parse the daemon address and store the port and the tag list every later line carries.
void protocore_statsd_init(embed_u8 *work)
{
    STATSD_CTX(work)->ready = EMBED_FALSE;
    StatsdV.ok = EMBED_FALSE;
    STATSD_CTX(work)->port = StatsdV.server.port ? StatsdV.server.port : PROTOCORE_STATSD_PORT;
    if (StatsdV.tags.global && StatsdV.tags.global[0])
    {
        (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = STATSD_CTX(work)->tags, .src = StatsdV.tags.global,
                         .cap = EMBED_SIZEOF(STATSD_CTX(work)->tags));
    }
    else
    {
        STATSD_CTX(work)->tags[0] = '\0';
    }
    if (!StatsdV.server.addr)
    {
        return;
    }
    IpV.args.text = StatsdV.server.addr;
    IpV.args.out = &STATSD_CTX(work)->server;
    Ip.parse(work);
    STATSD_CTX(work)->ready = IpV.ok;
    StatsdV.ok = IpV.ok;
}

// Build one metric line into ns->line, and report its length in ns->n.
void protocore_statsd_format(const embed_u8 *work)
{
    (void)work;
    char *out = StatsdV.line.out;
    const embed_word cap = StatsdV.line.cap;
    const char *name = StatsdV.metric.name;
    const char *value = StatsdV.value.text;
    const StatsdType type = StatsdV.metric.type;
    const char *tags = StatsdV.tags.metric;
    StatsdV.n = 0;
    StatsdV.ok = EMBED_FALSE;
    if (!out || cap == 0 || !name || !name[0] || !value)
    {
        return;
    }
    if (type != STATSD_COUNTER && type != STATSD_GAUGE && type != STATSD_TIMING && type != STATSD_SET)
    {
        return;
    }

    // `<metricname>:<value>|`, then the type token: a timing writes "ms", the other three write the
    // one character their selector holds.
    const char t = (char)type;
    embed_word pos = 0;
    if (!line_append(out, cap, &pos, name, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = cap)) ||
        !line_append(out, cap, &pos, ":", 1) ||
        !line_append(out, cap, &pos, value, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = cap)) ||
        !line_append(out, cap, &pos, "|", 1))
    {
        return;
    }
    if (type == STATSD_TIMING)
    {
        if (!line_append(out, cap, &pos, "ms", 2))
        {
            return;
        }
    }
    else if (!line_append(out, cap, &pos, &t, 1))
    {
        return;
    }

    // `|@<rate>` then `|#<tags>`, each written only when it renders to something.
    char rbuf[PROTOCORE_STATSD_RATE_MAX];
    const embed_word rn = rate_str(rbuf, StatsdV.metric.rate);
    if (rn && (!line_append(out, cap, &pos, "|@", 2) || !line_append(out, cap, &pos, rbuf, rn)))
    {
        return;
    }
    if (tags && tags[0] &&
        (!line_append(out, cap, &pos, "|#", 2) ||
         !line_append(out, cap, &pos, tags, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = tags, .cap = cap))))
    {
        return;
    }

    out[pos] = '\0'; // pos <= cap-1 by construction
    StatsdV.n = pos;
    StatsdV.ok = EMBED_TRUE;
}

// Stamp the stored tag list, format into the client's line storage, and send it as one datagram.
static void statsd_emit(embed_u8 *work)
{
    StatsdV.ok = EMBED_FALSE;
    StatsdV.n = 0;
    if (!STATSD_CTX(work)->ready)
    {
        return;
    }
    StatsdV.tags.metric = STATSD_CTX(work)->tags[0] ? STATSD_CTX(work)->tags : EMBED_NULL;
    StatsdV.line.out = STATSD_CTX(work)->buf;
    StatsdV.line.cap = EMBED_SIZEOF(STATSD_CTX(work)->buf);
    protocore_statsd_format(work);
    if (StatsdV.n == 0)
    {
        return;
    }
    // Nothing acknowledges a datagram. Thus ok reports only that the stack took the octets.
    UdpClientV.dst = &STATSD_CTX(work)->server;
    UdpClientV.dst_port = STATSD_CTX(work)->port;
    UdpClientV.data = (const embed_u8 *)STATSD_CTX(work)->buf;
    UdpClientV.len = StatsdV.n;
    UdpClient.sendto(protocore_udp_client_span());
    StatsdV.ok = UdpClientV.ok;
}

// Add value.i64 to the bucket, annotated with metric.rate.
void protocore_statsd_count(embed_u8 *work)
{
    STATSD_CTX(work)->val[i64_str(STATSD_CTX(work)->val, StatsdV.value.i64)] = '\0';
    StatsdV.value.text = STATSD_CTX(work)->val;
    StatsdV.metric.type = STATSD_COUNTER;
    statsd_emit(work);
}

// Assign value.i64 to the bucket.
void protocore_statsd_gauge(embed_u8 *work)
{
    STATSD_CTX(work)->val[i64_str(STATSD_CTX(work)->val, StatsdV.value.i64)] = '\0';
    StatsdV.value.text = STATSD_CTX(work)->val;
    StatsdV.metric.type = STATSD_GAUGE;
    StatsdV.metric.rate = 1.0f;
    statsd_emit(work);
}

// Adjust the bucket by value.i64, the sign written so the daemon adds and not assigns.
void protocore_statsd_gauge_delta(embed_u8 *work)
{
    STATSD_CTX(work)->val[i64_delta_str(STATSD_CTX(work)->val, StatsdV.value.i64)] = '\0';
    StatsdV.value.text = STATSD_CTX(work)->val;
    StatsdV.metric.type = STATSD_GAUGE;
    StatsdV.metric.rate = 1.0f;
    statsd_emit(work);
}

// Record value.ms milliseconds.
void protocore_statsd_timing(embed_u8 *work)
{
    STATSD_CTX(work)->val[u64_str(STATSD_CTX(work)->val, StatsdV.value.ms)] = '\0';
    StatsdV.value.text = STATSD_CTX(work)->val;
    StatsdV.metric.type = STATSD_TIMING;
    StatsdV.metric.rate = 1.0f;
    statsd_emit(work);
}

// Count value.member as one unique occurrence. The member is sent where it lies, not copied.
void protocore_statsd_set(embed_u8 *work)
{
    StatsdV.value.text = StatsdV.value.member ? StatsdV.value.member : "";
    StatsdV.metric.type = STATSD_SET;
    StatsdV.metric.rate = 1.0f;
    statsd_emit(work);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
StatsdVars StatsdV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_STATSD
