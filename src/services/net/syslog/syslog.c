// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file syslog.c
 * @brief The syslog originator: the RFC 5424 sec 6 line framer and the RFC 5426 sec 3.1 send.
 *
 * format() builds `<PRIVAL>1 - HOSTNAME APP-NAME - - - MSG` into the caller's buffer and touches no
 * socket. log() stamps the fields init stored, formats into the client's scratch, and hands those
 * octets to the UDP sending side as one datagram.
 */

#include "services/net/syslog/syslog.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#if PROTOCORE_ENABLE_SYSLOG

#include "cellularum_laboro/cellularum_laboro.h"         // cellul.copy / cellul.len: the bounded field moves
#include "memoria_operor/memoria_operor.h"               // memor.cpy: the spans a line is assembled from
#include "network_drivers/transport/udp/client/client.h" // UdpClient.sendto: one message, one datagram
#include "shared/ip/ip.h"                                // Ip.parse: the collector address, once

EMBED_BEGIN_DECLS

/**
 * @brief The originator's compile-time storage: the collector, the stored HEADER, and the line scratch.
 *
 * All of it BSS. Thus a log line costs no heap.
 */
struct SyslogStorage
{
    protocore_ip collector;                    ///< the collector address (RFC 5424 sec 3), parsed by an init
    embed_u16 port;                            ///< its UDP port (RFC 5426 sec 3.3)
    char hostname[PROTOCORE_SYSLOG_FIELD_MAX]; ///< HOSTNAME (RFC 5424 sec 6.2.4)
    char app_name[PROTOCORE_SYSLOG_FIELD_MAX]; ///< APP-NAME (RFC 5424 sec 6.2.5)
    SyslogFacility facility;                   ///< the Facility half of PRIVAL (RFC 5424 sec 6.2.1)
    embed_bool ready;                          ///< the collector address parsed; every send is gated on it
    char buf[PROTOCORE_SYSLOG_MSG_MAX];        ///< the SYSLOG-MSG a log builds
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SYSLOG_OFF_CTX 0u
EMBED_STATIC_ASSERT(SYSLOG_OFF_CTX + EMBED_SIZEOF(struct SyslogStorage) <= PROTOCORE_SYSLOG_BORROW,
                    "PROTOCORE_SYSLOG_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SYSLOG_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SyslogStorage *)(const void *)((w) + SYSLOG_OFF_CTX),                          \
        default: (struct SyslogStorage *)(void *)((w) + SYSLOG_OFF_CTX))

// Copy a NUL-terminated field into a fixed slot, truncating at cap-1, or empty the slot when the
// source is absent. An empty slot emits the NILVALUE "-" (RFC 5424 sec 6).
static void copy_field(char *dst, embed_word cap, const char *src)
{
    if (!src || !src[0])
    {
        dst[0] = '\0';
        return;
    }
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = dst, .src = src, .cap = cap);
}

// Append len bytes at *pos while the line still leaves room for a trailing NUL. False the moment it
// would not fit. Thus an over-long line reports 0 and not a truncated SYSLOG-MSG.
static inline embed_bool line_append(char *out, embed_word cap, embed_word *pos, const char *src, embed_word len)
{
    if (*pos + len > cap - 1)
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
    embed_u8 *borrow; ///< PROTOCORE_SYSLOG_BORROW persistent bytes
} SyslogOwnCtx;
static SyslogOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(syslog_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SYSLOG_BORROW));
LocusCarcerum(syslog_span_site, MMGR_MINIMUM_SECURITY(syslog_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_syslog_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&syslog_span_site.syslog_span_cells, PROTOCORE_SYSLOG_BORROW);
    }
    return s_own.borrow;
}

// Parse the collector address and store the HEADER fields every later line carries.
void protocore_syslog_init(embed_u8 *work)
{
    IpV.args.text = SyslogV.collector.addr;
    IpV.args.out = &SYSLOG_CTX(work)->collector;
    Ip.parse(work);
    SYSLOG_CTX(work)->ready = IpV.ok;
    SYSLOG_CTX(work)->port = SyslogV.collector.port;
    copy_field(SYSLOG_CTX(work)->hostname, EMBED_SIZEOF(SYSLOG_CTX(work)->hostname), SyslogV.header.hostname);
    copy_field(SYSLOG_CTX(work)->app_name, EMBED_SIZEOF(SYSLOG_CTX(work)->app_name), SyslogV.header.app_name);
    SYSLOG_CTX(work)->facility = SyslogV.header.facility;
    SyslogV.ok = SYSLOG_CTX(work)->ready;
}

// Build one SYSLOG-MSG (RFC 5424 sec 6) into ns->line, and report its length in ns->n.
void protocore_syslog_format(const embed_u8 *work)
{
    (void)work;
    char *out = SyslogV.line.out;
    const embed_word cap = SyslogV.line.cap;
    SyslogV.n = 0;
    if (!out || cap == 0)
    {
        return;
    }
    // RFC 5424 sec 6.2.1: PRIVAL = Facility * 8 + Severity, 1*3DIGIT over 0..191. Both enums are
    // unsigned. Thus only the top is clamped.
    int pri = (int)SyslogV.header.facility * 8 + (int)SyslogV.record.severity;
    if (pri > 191)
    {
        pri = 191;
    }
    const char *h = (SyslogV.header.hostname && SyslogV.header.hostname[0]) ? SyslogV.header.hostname : "-";
    const char *a = (SyslogV.header.app_name && SyslogV.header.app_name[0]) ? SyslogV.header.app_name : "-";
    const char *m = SyslogV.record.msg ? SyslogV.record.msg : "";

    // PRIVAL as 1..3 decimal digits, the leading digit dropped below its decade: RFC 5424 sec 6.2.1
    // allows a '0' after '<' only for the Priority value 0, and forbids leading '0's otherwise.
    char prib[3];
    embed_word pl = 0;
    if (pri >= 100)
    {
        prib[pl++] = (char)('0' + pri / 100);
    }
    if (pri >= 10)
    {
        prib[pl++] = (char)('0' + (pri / 10) % 10);
    }
    prib[pl++] = (char)('0' + pri % 10);

    // HEADER SP STRUCTURED-DATA SP MSG, with TIMESTAMP, PROCID, MSGID and STRUCTURED-DATA as the
    // NILVALUE: "<" PRIVAL ">1 - " HOSTNAME " " APP-NAME " - - - " MSG. cellul.len bounds each field to
    // cap. Thus a field longer than the buffer fails the append and the whole line reports 0.
    embed_word pos = 0;
    if (!line_append(out, cap, &pos, "<", 1) || !line_append(out, cap, &pos, prib, pl) ||
        !line_append(out, cap, &pos, ">1 - ", 5) ||
        !line_append(out, cap, &pos, h, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = h, .cap = cap)) ||
        !line_append(out, cap, &pos, " ", 1) ||
        !line_append(out, cap, &pos, a, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = a, .cap = cap)) ||
        !line_append(out, cap, &pos, " - - - ", 7) ||
        !line_append(out, cap, &pos, m, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = m, .cap = cap)))
    {
        return;
    }
    out[pos] = '\0'; // pos <= cap-1 by construction
    SyslogV.n = pos;
}

// Format one record with the stored HEADER fields and send it as one datagram (RFC 5426 sec 3.1).
void protocore_syslog_log(embed_u8 *work)
{
    SyslogV.ok = EMBED_FALSE;
    SyslogV.n = 0;
    if (!SYSLOG_CTX(work)->ready)
    {
        return;
    }
    SyslogV.header.hostname = SYSLOG_CTX(work)->hostname;
    SyslogV.header.app_name = SYSLOG_CTX(work)->app_name;
    SyslogV.header.facility = SYSLOG_CTX(work)->facility;
    SyslogV.line.out = SYSLOG_CTX(work)->buf;
    SyslogV.line.cap = EMBED_SIZEOF(SYSLOG_CTX(work)->buf);
    protocore_syslog_format(work);
    if (SyslogV.n == 0)
    {
        return;
    }
    // The datagram payload is the message and nothing else (RFC 5426 sec 3.1). Nothing acknowledges
    // it (RFC 5426 sec 4.1). Thus ok reports only that the stack took the octets.
    UdpClientV.dst = &SYSLOG_CTX(work)->collector;
    UdpClientV.dst_port = SYSLOG_CTX(work)->port;
    UdpClientV.data = (const embed_u8 *)SYSLOG_CTX(work)->buf;
    UdpClientV.len = SyslogV.n;
    UdpClient.sendto(protocore_udp_client_span());
    SyslogV.ok = UdpClientV.ok;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SyslogVars SyslogV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SYSLOG
