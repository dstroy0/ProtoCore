// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_telemetry.c
 * @brief The line protocol builder (InfluxData "Line protocol") and the RFC 768 send.
 *
 * The build calls append the four elements into the caller's buffer in order - measurement, tag
 * set, field set, timestamp - and touch no socket. A write hands those octets to the UDP sending
 * side as one datagram. A build without a network stack keeps the builder and refuses every send.
 */

#include "services/iot/udp_telemetry/udp_telemetry.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#if PROTOCORE_ENABLE_UDP_TELEMETRY

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded measure of an appended span
#include "memoria_operor/memoria_operor.h"       // memor.cpy: the spans a line is assembled from
#include "verba_scribo/verba_scribo.h"           // Sb: the field set's numeric renderings

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/transport/udp/client/client.h" // UdpClient.sendto: one line, one datagram
#include "shared/ip/ip.h"                                // Ip.parse: the collector address, once
#endif

/**
 * @brief The caster's compile-time storage: the collector, and the line being built.
 *
 * All of it BSS, and the line itself lives in the caller's buffer. Thus a point costs no heap.
 *
 * @var UdpTelemetryStorage::collector   the collector address, parsed by a begin
 * @var UdpTelemetryStorage::port        its UDP port
 * @var UdpTelemetryStorage::ready       the address parsed; every send is gated on it
 * @var UdpTelemetryStorage::buf         the caller's buffer the current line is built in
 * @var UdpTelemetryStorage::cap         how much room it has, the NUL included
 * @var UdpTelemetryStorage::pos         octets built so far, the NUL excluded
 * @var UdpTelemetryStorage::overflow    an append did not fit; every later append is a no-op
 * @var UdpTelemetryStorage::have_field  the field set holds at least one entry
 */
struct UdpTelemetryStorage
{
#if PROTOCORE_HAS_NET_STACK
    protocore_ip collector;
    embed_u16 port;
    embed_bool ready;
#endif
    char *buf;
    embed_word cap;
    embed_word pos;
    embed_bool overflow;
    embed_bool have_field;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define UDP_TELEMETRY_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    UDP_TELEMETRY_OFF_CTX + EMBED_SIZEOF(struct UdpTelemetryStorage) <= PROTOCORE_UDP_TELEMETRY_BORROW,
    "PROTOCORE_UDP_TELEMETRY_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define UDP_TELEMETRY_CTX(w)                                                                                           \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct UdpTelemetryStorage *)(const void *)((w) + UDP_TELEMETRY_OFF_CTX),             \
        default: (struct UdpTelemetryStorage *)(void *)((w) + UDP_TELEMETRY_OFF_CTX))

// Append s while the line still leaves room for a trailing NUL, latching overflow the first time it
// does not. Thus every later append is a no-op.
static void line_append(embed_u8 *work, const char *s)
{
    struct UdpTelemetryStorage *store = UDP_TELEMETRY_CTX(work);
    if (store->overflow)
    {
        return;
    }
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = store->cap + 1);
    if (store->pos + n >= store->cap)
    {
        store->overflow = EMBED_TRUE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = store->buf + store->pos, .src = s, .bytes = n);
    store->pos += n;
    store->buf[store->pos] = '\0';
}

// Append s with the tag set escaping ("Special characters"): comma, equals and space each take a
// leading backslash. A EMBED_NULL s appends nothing.
static void line_append_escaped(embed_u8 *work, const char *s)
{
    if (!s)
    {
        return;
    }
    for (const char *p = s; *p; p++)
    {
        if (*p == ',' || *p == '=' || *p == ' ')
        {
            char esc[3] = {'\\', *p, '\0'};
            line_append(work, esc);
        }
        else
        {
            char one[2] = {*p, '\0'};
            line_append(work, one);
        }
    }
}

// The separator before a field set entry: a space before the first, a comma before the rest.
static void line_sep(embed_u8 *work)
{
    line_append(work, UDP_TELEMETRY_CTX(work)->have_field ? "," : " ");
    UDP_TELEMETRY_CTX(work)->have_field = EMBED_TRUE;
}

// Publish the line's state on the handle: its octet count, its overflow latch, and whether it is a
// complete point - nothing overflowed and the field set holds at least one entry.
static void line_result(embed_u8 *work)
{
    UdpTelemetryV.n = UDP_TELEMETRY_CTX(work)->pos;
    UdpTelemetryV.overflow = UDP_TELEMETRY_CTX(work)->overflow;
    UdpTelemetryV.ok = !UDP_TELEMETRY_CTX(work)->overflow && UDP_TELEMETRY_CTX(work)->have_field;
}

// Terminate the number built in b, and empty num when that build overflowed.
static void num_finish(char *num, embed_word cap, embed_word at)
{
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = num, .cap = cap, .at = at) == 0)
    {
        num[0] = '\0';
    }
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_UDP_TELEMETRY_BORROW persistent bytes
} UdpTelemetryOwnCtx;
static UdpTelemetryOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(udp_telemetry_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_UDP_TELEMETRY_BORROW));
LocusCarcerum(udp_telemetry_span_site, MMGR_MINIMUM_SECURITY(udp_telemetry_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_udp_telemetry_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&udp_telemetry_span_site.udp_telemetry_span_cells,
                                                                PROTOCORE_UDP_TELEMETRY_BORROW);
    }
    return s_own.borrow;
}

// Parse the collector address and store it with its port. Without a network stack nothing parses and
// every send refuses.
void protocore_udp_telemetry_begin(embed_u8 *work)
{
#if PROTOCORE_HAS_NET_STACK
    IpV.args.text = UdpTelemetryV.collector.addr;
    IpV.args.out = &UDP_TELEMETRY_CTX(work)->collector;
    Ip.parse(work);
    UDP_TELEMETRY_CTX(work)->ready = IpV.ok;
    UDP_TELEMETRY_CTX(work)->port = UdpTelemetryV.collector.port;
    UdpTelemetryV.ok = UDP_TELEMETRY_CTX(work)->ready;
#else
    UdpTelemetryV.ok = EMBED_FALSE;
#endif
}

// Bind the caller's buffer and open the line with the measurement (line protocol element 1).
void protocore_udp_telemetry_measurement(embed_u8 *work)
{
    struct UdpTelemetryStorage *store = UDP_TELEMETRY_CTX(work);
    store->buf = UdpTelemetryV.line.buf;
    store->cap = UdpTelemetryV.line.cap;
    store->pos = 0;
    store->have_field = EMBED_FALSE;
    store->overflow = (store->buf == EMBED_NULL);
    if (!store->overflow && store->cap)
    {
        store->buf[0] = '\0';
    }
    line_append(work, UdpTelemetryV.line.measurement ? UdpTelemetryV.line.measurement : "");
    line_result(work);
}

// Append `,tag_key=tag_value` (line protocol element 2).
void protocore_udp_telemetry_tag(embed_u8 *work)
{
    // The tag set is comma separated and sits between the measurement and the space that opens the
    // field set. Thus an entry appended after a field would read as a field. The line latches
    // overflow instead.
    if (UDP_TELEMETRY_CTX(work)->have_field)
    {
        UDP_TELEMETRY_CTX(work)->overflow = EMBED_TRUE;
    }
    else
    {
        line_append(work, ",");
        line_append_escaped(work, UdpTelemetryV.tags.key);
        line_append(work, "=");
        line_append_escaped(work, UdpTelemetryV.tags.value);
    }
    line_result(work);
}

// Append `field_key=<i64>i`, the signed integer field value (line protocol element 3).
void protocore_udp_telemetry_field_int(embed_u8 *work)
{
    char num[24];
    embed_word b = 0;
    b = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = num, .cap = EMBED_SIZEOF(num), .at = b,
                   .sval = UdpTelemetryV.fields.i64);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = num, .cap = EMBED_SIZEOF(num), .at = b, .text = "i");
    num_finish(num, EMBED_SIZEOF(num), b);
    line_sep(work);
    line_append(work, UdpTelemetryV.fields.key ? UdpTelemetryV.fields.key : "");
    line_append(work, "=");
    line_append(work, num);
    line_result(work);
}

// Append `field_key=<u64>u`, the unsigned integer field value.
void protocore_udp_telemetry_field_uint(embed_u8 *work)
{
    char num[24];
    embed_word b = 0;
    b = EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = num, .cap = EMBED_SIZEOF(num), .at = b,
                   .val = UdpTelemetryV.fields.u64);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = num, .cap = EMBED_SIZEOF(num), .at = b, .text = "u");
    num_finish(num, EMBED_SIZEOF(num), b);
    line_sep(work);
    line_append(work, UdpTelemetryV.fields.key ? UdpTelemetryV.fields.key : "");
    line_append(work, "=");
    line_append(work, num);
    line_result(work);
}

// Append `field_key=<f32>` to decimals places, the unsuffixed float field value.
void protocore_udp_telemetry_field_float(embed_u8 *work)
{
    char num[32];
    embed_word b = 0;
    b = EMBED_CALL(verba_fractio.fixed, VerbaFractioCfg, .out = num, .cap = EMBED_SIZEOF(num), .at = b,
                   .real = (double)UdpTelemetryV.fields.f32, .decimals = (embed_u8)UdpTelemetryV.fields.decimals);
    num_finish(num, EMBED_SIZEOF(num), b);
    line_sep(work);
    line_append(work, UdpTelemetryV.fields.key ? UdpTelemetryV.fields.key : "");
    line_append(work, "=");
    line_append(work, num);
    line_result(work);
}

// Append ` <timestamp>` (line protocol element 4), Unix nanoseconds.
void protocore_udp_telemetry_timestamp(embed_u8 *work)
{
    // The timestamp trails the field set, one space between them. Thus a line with no field has no
    // point to stamp. The line latches overflow instead.
    if (!UDP_TELEMETRY_CTX(work)->have_field)
    {
        UDP_TELEMETRY_CTX(work)->overflow = EMBED_TRUE;
    }
    else
    {
        char num[24];
        embed_word b = 0;
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = num, .cap = EMBED_SIZEOF(num), .at = b, .text = " ");
        b = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = num, .cap = EMBED_SIZEOF(num), .at = b,
                       .sval = UdpTelemetryV.time.unix_ns);
        num_finish(num, EMBED_SIZEOF(num), b);
        line_append(work, num);
    }
    line_result(work);
}

// Send the payload to the collector as one datagram (RFC 768 "User Interface": the data, and the
// destination port and address). Nothing is acknowledged (RFC 768 "Introduction": delivery and
// duplicate protection are not guaranteed). Thus ok reports only that the stack took the octets.
void protocore_udp_telemetry_send(embed_u8 *work)
{
    UdpTelemetryV.ok = EMBED_FALSE;
#if PROTOCORE_HAS_NET_STACK
    if (!UDP_TELEMETRY_CTX(work)->ready || !UdpTelemetryV.payload.data)
    {
        return;
    }
    UdpClientV.dst = &UDP_TELEMETRY_CTX(work)->collector;
    UdpClientV.dst_port = UDP_TELEMETRY_CTX(work)->port;
    UdpClientV.data = (const embed_u8 *)UdpTelemetryV.payload.data;
    UdpClientV.len = UdpTelemetryV.payload.len;
    UdpClient.sendto(protocore_udp_client_span());
    UdpTelemetryV.ok = UdpClientV.ok;
#endif
}

// Send the built line as one datagram. A line that overflowed, or whose field set is empty, is not a
// point, and nothing leaves.
void protocore_udp_telemetry_write(embed_u8 *work)
{
    if (UDP_TELEMETRY_CTX(work)->overflow || !UDP_TELEMETRY_CTX(work)->have_field)
    {
        UdpTelemetryV.ok = EMBED_FALSE;
        return;
    }
    UdpTelemetryV.payload.data = UDP_TELEMETRY_CTX(work)->buf;
    UdpTelemetryV.payload.len = UDP_TELEMETRY_CTX(work)->pos;
    protocore_udp_telemetry_send(work);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
UdpTelemetryVars UdpTelemetryV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_UDP_TELEMETRY
