// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntp_server.c
 * @brief NTP server (RFC 5905 server mode) - implementation. See ntp_server.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NTP_SERVER

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ntp_server/ntp_server.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#include "endian/endian.h"
EMBED_BEGIN_DECLS

// memset, memcpy

#include "network_drivers/transport/udp/server/server.h" // UdpListener: the port 123 bind and the reply
#include "server/clock/clock.h"                          // Clock.millis: the sub-second fraction
#include "server/clock/time_source/time_source.h"        // protocore_time_now: the seconds we serve

void protocore_ntp_server_build_response(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *req = NtpServerV.build_response_args.req;
    embed_word req_len = NtpServerV.build_response_args.req_len;
    embed_u8 stratum = NtpServerV.build_response_args.stratum;
    embed_u32 refid = NtpServerV.build_response_args.refid;
    embed_u32 protocore_ntp_secs = NtpServerV.build_response_args.protocore_ntp_secs;
    embed_u32 protocore_ntp_frac = NtpServerV.build_response_args.protocore_ntp_frac;
    embed_u8 *out = NtpServerV.build_response_args.out;
    embed_word out_cap = NtpServerV.build_response_args.out_cap;

    if (req == EMBED_NULL || out == EMBED_NULL || req_len < PROTOCORE_NTP_PACKET_LEN ||
        out_cap < PROTOCORE_NTP_PACKET_LEN)
    {
        NtpServerV.n = 0;
        return;
    }

    // LI (2 bits) | VN (3 bits) | Mode (3 bits). Client (3) is answered server (4) and symmetric
    // active (1) symmetric passive (2); every other mode returns no reply.
    embed_u8 vn = (embed_u8)((req[0] >> 3) & 0x7);
    embed_u8 mode = (embed_u8)(req[0] & 0x7);
    embed_u8 reply_mode;
    if (mode == 3u)
    {
        reply_mode = 4u;
    }
    else if (mode == 1u)
    {
        reply_mode = 2u;
    }
    else
    {
        NtpServerV.n = 0;
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = PROTOCORE_NTP_PACKET_LEN);
    out[0] = (embed_u8)((0u << 6) | ((embed_u32)vn << 3) | reply_mode); // LI = 0 (in sync), VN echoed
    out[1] = stratum;
    out[2] = req[2];         // poll interval: the request's, intact
    out[3] = (embed_u8)(-6); // precision: ~2^-6 s (16 ms), the clock's granularity
    // Root delay (4..7) stays 0. Root dispersion (8..11) is 0 for a primary server; a higher
    // stratum advertises ~1 s.
    if (stratum != 1u)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 8, .val = 0x00010000u, .width = MMGR_ENDIAN_32);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 12, .val = refid, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 16, .val = protocore_ntp_secs,
               .width = MMGR_ENDIAN_32); // reference timestamp (when our clock was last good = now)
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 20, .val = protocore_ntp_frac, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 24, .src = req + 40,
               .bytes = 8); // origin timestamp = the client's transmit timestamp
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 32, .val = protocore_ntp_secs,
               .width = MMGR_ENDIAN_32); // receive timestamp
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 36, .val = protocore_ntp_frac, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 40, .val = protocore_ntp_secs,
               .width = MMGR_ENDIAN_32); // transmit timestamp
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 44, .val = protocore_ntp_frac, .width = MMGR_ENDIAN_32);
    NtpServerV.n = PROTOCORE_NTP_PACKET_LEN;
}

// All NTP-server binding state, owned by one instance (internal linkage): the advertised
// stratum and reference id, grouped so it is one named owner, unreachable cross-TU.
typedef struct
{
    embed_u8 stratum;
    embed_u32 refid;
} NtpServerCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define NTP_SERVER_OFF_CTX 0u
EMBED_STATIC_ASSERT(NTP_SERVER_OFF_CTX + EMBED_SIZEOF(NtpServerCtx) <= PROTOCORE_NTP_SERVER_BORROW,
                    "PROTOCORE_NTP_SERVER_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    NTP_SERVER_OFF_CTX % EMBED_ALIGNOF(NtpServerCtx) == 0,
    "NTP_SERVER_OFF_CTX is not a multiple of alignof(NtpServerCtx) - NTP_SERVER_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define NTP_SERVER_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const NtpServerCtx *)(const void *)((w) + NTP_SERVER_OFF_CTX),                              \
        default: (NtpServerCtx *)(void *)((w) + NTP_SERVER_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_NTP_SERVER_BORROW persistent bytes
} NtpServerOwnCtx;
static NtpServerOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ntp_server_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_NTP_SERVER_BORROW));
LocusCarcerum(ntp_server_span_site, MMGR_MINIMUM_SECURITY(ntp_server_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ntp_server_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&ntp_server_span_site.ntp_server_span_cells,
                                                                PROTOCORE_NTP_SERVER_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        NTP_SERVER_CTX(s_own.borrow)->refid = PROTOCORE_NTP_REFID_LOCL;
        NTP_SERVER_CTX(s_own.borrow)->stratum = PROTOCORE_NTP_SERVER_STRATUM;
    }
    return s_own.borrow;
}

// UDP handler: answer each request from the current time (silent if we have none).
static void protocore_ntp_server_udp_handler(const embed_u8 *data, embed_word len,
                                             const struct protocore_udp_peer *peer, void *ctx)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_ntp_server_span();

    (void)ctx;
    embed_u32 unix_secs = protocore_time_now();
    if (unix_secs == 0) // no valid time - do not serve a wrong clock
    {
        return;
    }
    // Sub-second fraction from the monotonic ms clock (best-effort; not phase-locked to the
    // 1 Hz second boundary. Thus the sub-second component is approximate on this class of clock).
    embed_u32 frac = (embed_u32)(((embed_u64)(Clock.ms % 1000u) << 32) / 1000u);

    embed_u8 resp[PROTOCORE_NTP_PACKET_LEN];
    NtpServerV.build_response_args.req = data;
    NtpServerV.build_response_args.req_len = len;
    NtpServerV.build_response_args.stratum = NTP_SERVER_CTX(work)->stratum;
    NtpServerV.build_response_args.refid = NTP_SERVER_CTX(work)->refid;
    NtpServerV.build_response_args.protocore_ntp_secs = unix_secs + PROTOCORE_NTP_UNIX_OFFSET;
    NtpServerV.build_response_args.protocore_ntp_frac = frac;
    NtpServerV.build_response_args.out = resp;
    NtpServerV.build_response_args.out_cap = EMBED_SIZEOF(resp);
    NtpServer.build_response(work);
    const embed_word n = NtpServerV.n;
    if (n)
    {
        UdpListenerV.peer_args.peer = peer;
        UdpListenerV.send_args.data = resp;
        UdpListenerV.send_args.len = n;
        UdpListener.reply(protocore_udp_listener_span());
    }
}

void protocore_ntp_server_begin(embed_u8 *work)
{
    embed_u8 stratum = NtpServerV.begin_args.stratum;
    embed_u32 refid = NtpServerV.begin_args.refid;

    NTP_SERVER_CTX(work)->stratum = stratum;
    NTP_SERVER_CTX(work)->refid = refid;
    UdpListenerV.port = PROTOCORE_NTP_PORT;
    UdpListenerV.bind.handler = protocore_ntp_server_udp_handler;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListenerV.bind.group_ip = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());
    NtpServerV.ok = UdpListenerV.ok;
}

/** @brief The operands and the outcome. */
NtpServerVars NtpServerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTP_SERVER
