// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntp_service.c
 * @brief SNTP wall-clock time sync implementation (PROTOCORE_ENABLE_NTP).
 *
 * One client, ours: it asks a server over the UDP listener, checks the reply answers the request it
 * sent, and keeps the epoch in its own state.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_NTP

// Both arms of the gate below format the HTTP Date header. Thus the formatter and the borrow its
// entry takes sit above the gate and not inside one arm.
#include "shared/http_date/http_date.h" // HttpDate.format - the shared IMF-fixdate formatter
static embed_u8 http_date_work[16];     // the borrow an entry takes; HttpDate never reads it

#if PROTOCORE_ENABLE_NTP

#include "network_drivers/application/ntp_service/ntp_service.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#include "config/platform/platform.h"                    // protocore_net_ntp_server_get: the time server of the lease
#include "endian/endian.h"                               // endian.rd32be / endian.wr32be: the timestamp fields
#include "network_drivers/application/ntp/ntp.h"         // the packet this role asks with
#include "network_drivers/transport/udp/server/server.h" // UdpListener: the client port and the ask
#include "server/clock/clock.h"                          // Clock.millis: how the epoch advances between syncs
#include "shared/ip/ip.h"                                // Ip.parse: a server given as a literal address

EMBED_BEGIN_DECLS

// A successful sync moves the clock well past this sentinel (2021-01-01 UTC);
// a cold-booted RTC sits near the Unix epoch.
static const embed_i64 PROTOCORE_NTP_PLAUSIBLE_EPOCH = 1609459200;

// All SNTP client state, owned by one instance (internal linkage): the epoch the last reply
// carried, the millisecond it arrived so the clock can advance between syncs, the cookie that
// reply had to echo, and the request buffer. One named owner, unreachable cross-TU.
typedef struct
{
    embed_i64 epoch;   ///< Unix seconds at the moment of the last accepted reply, 0 when never synced
    embed_u32 sync_ms; ///< protocore_millis() when that reply arrived
    embed_u32 cookie;  ///< the transmit stamp the reply must echo as its origin
    mmgr_span req;     ///< the request in flight, borrowed once and held
} NtpSvcCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define NTP_SERVICE_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    NTP_SERVICE_OFF_CTX + EMBED_SIZEOF(NtpSvcCtx) <= PROTOCORE_NTP_SERVICE_BORROW,
    "PROTOCORE_NTP_SERVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    NTP_SERVICE_OFF_CTX % EMBED_ALIGNOF(NtpSvcCtx) == 0,
    "NTP_SERVICE_OFF_CTX is not a multiple of alignof(NtpSvcCtx) - NTP_SERVICE_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define NTP_SERVICE_CTX(w)                                                                                             \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const NtpSvcCtx *)(const void *)((w) + NTP_SERVICE_OFF_CTX),                                \
        default: (NtpSvcCtx *)(void *)((w) + NTP_SERVICE_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_NTP_SERVICE_BORROW persistent bytes
} NtpServiceOwnCtx;
static NtpServiceOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ntp_service_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_NTP_SERVICE_BORROW));
LocusCarcerum(ntp_service_span_site, MMGR_MINIMUM_SECURITY(ntp_service_span_cells));

// The cellblock of the secure texts, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ntp_service_text_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_NTP_PACKET_LEN));
LocusCarcerum(ntp_service_text_site, MMGR_MAXIMUM_SECURITY(ntp_service_text_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ntp_service_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&ntp_service_span_site.ntp_service_span_cells,
                                                              PROTOCORE_NTP_SERVICE_BORROW);
    }
    return s_own.span;
}

// Take the request borrow on first use and hold it for the life of the program. The cookie it
// carries is what authenticates the reply. Thus the bytes come from the secure pool, whose release
// wipes. False when the pool cannot cover it, and begin() fails closed on that.
static embed_bool ntp_mem_bind(embed_u8 *work)
{
    if (EMBED_CALL(spat.has_storage, SpatiumCfg, .span = NTP_SERVICE_CTX(work)->req))
    {
        return EMBED_TRUE;
    }
    NTP_SERVICE_CTX(work)->req =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_persist_from(&ntp_service_text_site.ntp_service_text_cells,
                                                                    PROTOCORE_NTP_PACKET_LEN),
                   .cap = PROTOCORE_NTP_PACKET_LEN);
    return EMBED_CALL(spat.has_storage, SpatiumCfg, .span = NTP_SERVICE_CTX(work)->req);
}

/**
 * @brief Take one server reply.
 *
 * Refuses anything that is not a mode-4 answer to the question this client asked: the origin field
 * has to carry the cookie the request went out with, which is what stops an off-path packet setting
 * the clock (RFC 4330 sec 5). Stratum 0 is a kiss-o'-death and not a time.
 */
// The one time source (server/clock/clock.h). Clock.ms is where the last reading landed. Thus a
// caller that only reads it measures against whichever instant something else stamped. Take the
// reading, then report it.
static embed_u32 ntp_now(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

static void ntp_reply(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *ctx)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_ntp_service_span();

    (void)peer;
    (void)ctx;
    if (len < PROTOCORE_NTP_PACKET_LEN)
    {
        return;
    }
    if (PROTOCORE_NTP_MODE_OF(data[0]) != PROTOCORE_NTP_MODE_SERVER)
    {
        return;
    }
    if (data[1] == PROTOCORE_NTP_STRATUM_KOD || data[1] > PROTOCORE_NTP_STRATUM_MAX)
    {
        return; // stratum 0 is a kiss-o'-death; past 15 is unsynchronized
    }
    if ((embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = data + PROTOCORE_NTP_OFF_ORIGIN_SEC,
                              .width = MMGR_ENDIAN_32) != NTP_SERVICE_CTX(work)->cookie)
    {
        return; // not an answer to what this client asked
    }
    embed_u32 secs = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = data + PROTOCORE_NTP_OFF_TX_SEC,
                                           .width = MMGR_ENDIAN_32);
    if (secs <= PROTOCORE_NTP_UNIX_OFFSET)
    {
        return;
    }
    const embed_i64 epoch = (embed_i64)(secs - PROTOCORE_NTP_UNIX_OFFSET);
    if (epoch <= PROTOCORE_NTP_PLAUSIBLE_EPOCH)
    {
        return; // a server that answers with a pre-2021 clock is not one to follow
    }
    NTP_SERVICE_CTX(work)->epoch = epoch;
    NTP_SERVICE_CTX(work)->sync_ms = ntp_now();
}

// The entries that this file calls before their definitions.
void protocore_ntp_service_epoch(embed_u8 *work);

void protocore_ntp_service_begin(embed_u8 *work)
{
    const char *tz = NtpServiceV.begin_args.tz;
    const char *server1 = NtpServiceV.begin_args.server1;
    const char *server2 = NtpServiceV.begin_args.server2;

    (void)tz; // the epoch this client reports is UTC; nothing here formats a local time
    (void)server2;
    const char *host = PROTOCORE_NTP_SERVER1;
    if (server1 != EMBED_NULL)
    {
        host = server1;
    }
    protocore_ip dst = {PROTOCORE_IP_NONE, {0}};
    if (!ntp_mem_bind(work))
    {
        NtpServiceV.ok = EMBED_FALSE; // no storage
        return;
    }
    // RFC 2132 sec 8.3 and RFC 5908 sec 4: with no server named, the time server of the lease goes before
    // PROTOCORE_NTP_SERVER1.
    if (server1 != EMBED_NULL || !protocore_net_ntp_server_get(&dst))
    {
        IpV.args.text = host;
        IpV.args.out = &dst;
        Ip.parse(work);
        if (!IpV.ok)
        {
            NtpServiceV.ok = EMBED_FALSE; // a name, and this client has no resolver of its own
            return;
        }
    }
    // Bind every time and not remembering: the listener rebinds a port it already holds, and a
    // port closed underneath this client is exactly the case a remembered flag would send a datagram
    // from a slot that no longer exists.
    UdpListenerV.port = PROTOCORE_NTP_CLIENT_PORT;
    UdpListenerV.bind.handler = ntp_reply;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListenerV.bind.group_ip = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());
    if (!UdpListenerV.ok)
    {
        NtpServiceV.ok = EMBED_FALSE;
        return;
    }
    // The transmit stamp doubles as the cookie the reply has to echo. Ticks, not a clock: this runs
    // before there is one.
    NTP_SERVICE_CTX(work)->cookie = ntp_now() | 1u;
    embed_u8 *req = NTP_SERVICE_CTX(work)->req.buf;
    for (embed_word i = 0; i < PROTOCORE_NTP_PACKET_LEN; i++)
    {
        req[i] = 0;
    }
    req[0] = PROTOCORE_NTP_LI_VN_MODE(PROTOCORE_NTP_LI_NONE, PROTOCORE_NTP_VERSION, PROTOCORE_NTP_MODE_CLIENT);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = req + PROTOCORE_NTP_OFF_TX_SEC,
               .val = NTP_SERVICE_CTX(work)->cookie, .width = MMGR_ENDIAN_32);
    UdpListenerV.send_args.dst = &dst;
    UdpListenerV.send_args.dst_port = PROTOCORE_NTP_PORT;
    UdpListenerV.send_args.data = req;
    UdpListenerV.send_args.len = PROTOCORE_NTP_PACKET_LEN;
    UdpListener.sendto(protocore_udp_listener_span());
    NtpServiceV.ok = UdpListenerV.ok;
}

void protocore_ntp_service_synced(embed_u8 *work)
{
    NtpServiceV.ok = NTP_SERVICE_CTX(work)->epoch != 0;
}

void protocore_ntp_service_epoch(embed_u8 *work)
{
    if (NTP_SERVICE_CTX(work)->epoch == 0)
    {
        NtpServiceV.value = 0;
        return;
    }
    // The reply fixed one instant; the monotonic clock carries it forward from there.
    embed_u32 elapsed = ntp_now() - NTP_SERVICE_CTX(work)->sync_ms;
    NtpServiceV.value = NTP_SERVICE_CTX(work)->epoch + (embed_i64)(elapsed / 1000u);
}

void protocore_ntp_service_set_test_epoch(embed_u8 *work)
{
    const embed_i64 epoch = NtpServiceV.set_test_epoch_args.epoch;

    NTP_SERVICE_CTX(work)->epoch = epoch;
    NTP_SERVICE_CTX(work)->sync_ms = ntp_now();
}

#endif // PROTOCORE_ENABLE_NTP

#if PROTOCORE_ENABLE_NTP
// NTP as a registry time source (protocore_ntp_epoch is 0 until a reply lands). Register it with
// protocore_time_source_add() so the aggregated protocore_time_now() - and the HTTP Date header - can be fed by
// NTP alongside an RTC / GPS.
void protocore_ntp_service_time_source(embed_u8 *work)
{
    protocore_ntp_service_epoch(work);
    NtpServiceV.ms = (embed_u32)NtpServiceV.value;
}
/** @brief The operands and the outcome. */
NtpServiceVars NtpServiceV;

EMBED_END_DECLS

#endif

#endif // PROTOCORE_ENABLE_NTP
