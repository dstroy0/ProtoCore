// idemIP v0.2.0 - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file tcp_in.c
 * @brief RFC 9293 sec 3.10.7 SEGMENT ARRIVES, over the connection variables in the caller's borrow.
 *
 * The operand block and the context are regions of the one pointer each entry is handed, at
 * compile-time offsets, and no entry reads or writes a byte outside it or the segment the operand
 * block names. Two borrows therefore share nothing, and the same call on the same borrow does the
 * same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ip/pseudo.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_in.h"

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it. The two counters are RFC 5961 sec 7's throttle, which that section says needs "no
// timer ... instead a timestamp and a counter can be used".
typedef struct
{
    uint32_t ready;
    uint32_t challenge_at;
    uint32_t challenges;
} TcpInCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_TCP_IN_OFF_CTX, sizeof(TcpInCtx), IDEMIP_TCP_IN_BORROW, "tcp_in's context");

// The mark clear leaves.
#define TCP_IN_READY 0x54435049u

// The caller's borrow, split: the operand block, then the context. tcp_in.h publishes the offsets;
// the assert below proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_TCP_IN_OFF_CTX + sizeof(TcpInCtx) <= IDEMIP_TCP_IN_BORROW,
                    "IDEMIP_TCP_IN_BORROW is short of the operand block and the context - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define TCP_IN_CTX(w) ((TcpInCtx *)(void *)((w) + IDEMIP_TCP_IN_OFF_CTX))
#define TCP_IN_IO(w) IDEMIP_TCP_IN_IO(w)

// --- the sequence space ----------------------------------------------------

// RFC 9293 sec 3.4: "all arithmetic dealing with sequence numbers must be performed modulo 2^32. This
// unsigned arithmetic preserves the relationship of sequence numbers as they cycle from 2^32 - 1 to 0
// again." A number's distance forward from an edge is that subtraction, and those distances order the
// whole space from that edge with no wrap ambiguity.
static uint32_t tcp_in_from(uint32_t seq, uint32_t edge)
{
    return seq - edge;
}

// RFC 9293 sec 3.4's "acceptable ack": "SND.UNA < SEG.ACK =< SND.NXT".
static embed_bool tcp_in_ack_new(uint32_t ack, uint32_t una, uint32_t nxt)
{
    uint32_t at = tcp_in_from(ack, una);
    return (at != 0u && at <= tcp_in_from(nxt, una)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 9293 sec 3.10.7.4 fifth's window-update guard, "SND.UNA =< SEG.ACK =< SND.NXT".
static embed_bool tcp_in_ack_within(uint32_t ack, uint32_t una, uint32_t nxt)
{
    return (tcp_in_from(ack, una) <= tcp_in_from(nxt, una)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 5961 sec 5.2: "The ACK value is considered acceptable only if it is in the range of
// ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT)", MAX.SND.WND being "the largest window that the
// local sender has ever received from its peer". The left edge is that subtraction modulo 2^32, and
// every comparison is a distance from it.
static embed_bool tcp_in_ack_in_range(uint32_t ack, uint32_t una, uint32_t nxt, uint32_t max_snd_wnd)
{
    uint32_t left = una - max_snd_wnd;
    return (tcp_in_from(ack, left) <= tcp_in_from(nxt, left)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 9293 sec 3.10.7.4 Table 6, all four cases of "the acceptability test for an incoming segment".
// SEG.LEN counts the SYN and FIN that occupy sequence space (sec 3.4).
static embed_bool tcp_in_seg_acceptable(uint32_t seq, uint32_t len, uint32_t rcv_nxt, uint32_t rcv_wnd)
{
    if (len == 0u)
    {
        if (rcv_wnd == 0u)
        {
            return (seq == rcv_nxt) ? EMBED_TRUE : EMBED_FALSE; // SEG.SEQ = RCV.NXT
        }
        return (tcp_in_from(seq, rcv_nxt) < rcv_wnd) ? EMBED_TRUE : EMBED_FALSE;
    }
    if (rcv_wnd == 0u)
    {
        return EMBED_FALSE; // "not acceptable"
    }
    if (tcp_in_from(seq, rcv_nxt) < rcv_wnd)
    {
        return EMBED_TRUE; // RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND
    }
    // RCV.NXT =< SEG.SEQ+SEG.LEN-1 < RCV.NXT+RCV.WND
    return (tcp_in_from(seq + len - 1u, rcv_nxt) < rcv_wnd) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 7323 sec 5.2: "the 'timestamps' are 32-bit unsigned integers in a modular 32-bit space. Thus,
// 'less than' is defined the same way it is for TCP sequence numbers ... s < t if 0 < (t - s) < 2^31".
static embed_bool tcp_in_ts_lt(uint32_t s, uint32_t t)
{
    uint32_t d = tcp_in_from(t, s);
    return (d != 0u && d < 0x80000000u) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 5961 sec 3.2 step 3's "within the current receive window (RCV.NXT < SEG.SEQ <
// RCV.NXT+RCV.WND)", which is the span that earns a challenge ACK rather than a reset.
//
// The open end is written out because sec 3.2's span is open at both ends, and it is not measured:
// the only caller has already refused SEG.SEQ == RCV.NXT, which is the one sequence number the
// distance can be zero for.
static embed_bool tcp_in_rst_in_window(uint32_t seq, uint32_t rcv_nxt, uint32_t rcv_wnd)
{
    uint32_t at = tcp_in_from(seq, rcv_nxt);
    return (at != 0u && at < rcv_wnd) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
}

// --- the replies -----------------------------------------------------------

// RFC 9293 sec 3.10.7.4 first: "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>". The same three fields carry
// sec 3.5.2 group 3's "empty acknowledgment segment ... containing the current send sequence number
// and an acknowledgment indicating the next sequence number expected to be received", RFC 5961 sec
// 3.2's challenge ACK and RFC 5961 sec 4.2's.
static void tcp_in_put_ack(TcpInIo *io)
{
    io->reply.seq = io->vars.snd_nxt;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (uint16_t)IDEMIP_TCP_ACK;
    io->res.act |= IDEMIP_TCP_IN_ACT_ACK;
    // RFC 7323 sec 4.3: "Last.ACK.sent holds the ACK field from the last segment sent."
    io->ctl.last_ack_sent = io->reply.ack;
}

// RFC 9293 sec 3.5.2 group 2: "If the incoming segment has an ACK field, the reset takes its sequence
// number from the ACK field of the segment; otherwise, the reset has sequence number zero and the ACK
// field is set to the sum of the sequence number and segment length of the incoming segment."
static void tcp_in_put_rst(TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_ACK) != 0u)
    {
        io->reply.seq = io->seg.ack;
        io->reply.ack = 0u;
        io->reply.flags = (uint16_t)IDEMIP_TCP_RST;
    }
    else
    {
        io->reply.seq = 0u;
        io->reply.ack = io->seg.seq + io->seg.len;
        io->reply.flags = (uint16_t)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK);
    }
    io->res.act |= IDEMIP_TCP_IN_ACT_RST;
}

// RFC 5961 sec 7: "in any 5 second window, no more than 10 challenge ACKs should be sent", counted
// with "a timestamp and a counter". A challenge past the limit is reported and not sent, so the
// segment is still dropped and the exchange sec 10 warns about is bounded.
static void tcp_in_put_challenge(uint8_t *work, TcpInIo *io)
{
    TcpInCtx *ctx = TCP_IN_CTX(work);
    io->res.act |= IDEMIP_TCP_IN_ACT_CHALLENGE;
    if (tcp_in_from(io->now_ms, ctx->challenge_at) >= (uint32_t)IDEMIP_TCP_CHALLENGE_WINDOW_MS)
    {
        ctx->challenge_at = io->now_ms;
        ctx->challenges = 0u;
    }
    if (ctx->challenges >= (uint32_t)IDEMIP_TCP_CHALLENGE_ACKS)
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_THROTTLED;
        return;
    }
    ctx->challenges++;
    tcp_in_put_ack(io);
}

// RFC 9293 sec 3.6 MUST-13: "When a connection is closed actively, it MUST linger in the TIME-WAIT
// state for a time 2xMSL (Maximum Segment Lifetime)", and Figure 5 leaves TIME-WAIT on
// "Timeout=2MSL". The instant that timeout falls at is the TCB's, so a restart moves it.
static void tcp_in_put_2msl(TcpInIo *io)
{
    io->res.act |= IDEMIP_TCP_IN_ACT_2MSL;
    io->ctl.time_wait_deadline = io->now_ms + (2u * (uint32_t)IDEMIP_TCP_MSL_MS);
}

// The operand block's result members, before a call decides anything.
static void tcp_in_result_clear(TcpInIo *io)
{
    io->reply.seq = 0u;
    io->reply.ack = 0u;
    io->reply.flags = 0u;
    io->res.act = 0u;
    io->res.acked = 0u;
    io->res.text_seq = 0u;
    io->res.text_off = 0u;
    io->res.text_len = 0u;
    io->res.acceptable = EMBED_FALSE;
}

// --- the entries -----------------------------------------------------------

// The context is the whole borrow past the operand block, so one store covers it. The operand block
// is the caller's and is left as it was found, except for the members a call reports through.
void idemip_tcp_in_clear(uint8_t *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    TcpInIo *io = TCP_IN_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_IN_OFF_CTX, .val = 0,
               .bytes = (size_t)IDEMIP_TCP_IN_BORROW - IDEMIP_TCP_IN_OFF_CTX);
    TCP_IN_CTX(work)->ready = TCP_IN_READY;
    io->seg = (TcpInSegArgs){0};
    io->opts = (TcpInOpts){0};
    tcp_in_result_clear(io);
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.1's header and sec 3.2's options, read where they lie. The checksum covers the
// pseudo-header of sec 3.1 over IPv4 and of RFC 8200 sec 8.1 over IPv6, and RFC 1071 sec 1 makes a
// span that already carries its checksum sum to all ones, so the verify is that sum against zero.
// SEG.LEN is the data octets "counting SYN and FIN" (sec 3.4). RFC 7323 sec 2.3: "The window field
// (SEG.WND) in the header of every incoming segment, with the exception of <SYN> segments, MUST be
// left-shifted by Snd.Wind.Shift bits."
void idemip_tcp_in_parse(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    io->seg = (TcpInSegArgs){0};
    io->opts = (TcpInOpts){0};
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY || io->parse_args.seg == NULL || io->parse_args.local_ip == NULL ||
        io->parse_args.remote_ip == NULL)
    {
        return;
    }
    if (io->parse_args.len < (uint16_t)IDEMIP_TCP_HDR_LEN)
    {
        return;
    }
    const uint8_t *h = io->parse_args.seg;
    size_t hdr = idemip_tcp_hdr_len(h);
    if (hdr < (size_t)IDEMIP_TCP_HDR_LEN || hdr > (size_t)io->parse_args.len)
    {
        return;
    }
    uint32_t sum = 0u;
    if (!idemip_pseudo_accum(&sum, io->parse_args.ip_version, (uint8_t)IDEMIP_TCP_PROTO, io->parse_args.remote_ip,
                             io->parse_args.local_ip, (uint32_t)io->parse_args.len))
    {
        return; // a version that names no pseudo-header
    }
    if (idemip_cksum_final(idemip_cksum_accum(sum, h, (size_t)io->parse_args.len)) != 0u)
    {
        return;
    }

    uint8_t flags = idemip_tcp_flags(h);
    uint16_t data = (uint16_t)((size_t)io->parse_args.len - hdr);
    uint32_t len = (uint32_t)data;
    if ((flags & IDEMIP_TCP_SYN) != 0u)
    {
        len++;
    }
    if ((flags & IDEMIP_TCP_FIN) != 0u)
    {
        len++;
    }
    io->seg.seq = idemip_tcp_seq(h);
    io->seg.ack = idemip_tcp_ack(h);
    io->seg.len = len;
    io->seg.data_len = data;
    io->seg.up = idemip_tcp_urgent(h);
    io->seg.flags = flags;
    io->seg.wnd = (uint32_t)idemip_tcp_window(h);
    if ((flags & IDEMIP_TCP_SYN) == 0u)
    {
        uint8_t shift = io->parse_args.snd_scale;
        if (shift > (uint8_t)IDEMIP_TCP_WS_MAX)
        {
            shift = (uint8_t)IDEMIP_TCP_WS_MAX;
        }
        io->seg.wnd <<= shift;
    }
    io->opts.hdr_len = (uint16_t)hdr;

    IdemIpTcpOptWalk w;
    idemip_tcp_opt_walk(&w, h);
    while (idemip_tcp_opt_next(&w))
    {
        if (w.kind == (uint8_t)IDEMIP_TCP_OPT_MSS && w.len == (uint8_t)IDEMIP_TCP_OPT_MSS_LEN)
        {
            io->opts.mss = idemip_tcp_opt_mss(w.opt);
            io->opts.present |= (uint8_t)IDEMIP_TCP_IN_OPT_MSS;
        }
        else if (w.kind == (uint8_t)IDEMIP_TCP_OPT_WS && w.len == (uint8_t)IDEMIP_TCP_OPT_WS_LEN &&
                 (flags & IDEMIP_TCP_SYN) != 0u)
        {
            // RFC 7323 sec 2.2: "A Window Scale option in a segment without a SYN bit MUST be
            // ignored."
            io->opts.ws = idemip_tcp_opt_ws(w.opt);
            io->opts.present |= (uint8_t)IDEMIP_TCP_IN_OPT_WS;
        }
        else if (w.kind == (uint8_t)IDEMIP_TCP_OPT_TS && w.len == (uint8_t)IDEMIP_TCP_OPT_TS_LEN)
        {
            io->opts.tsval = idemip_tcp_opt_tsval(w.opt);
            io->opts.tsecr = idemip_tcp_opt_tsecr(w.opt);
            io->opts.present |= (uint8_t)IDEMIP_TCP_IN_OPT_TS;
        }
        else if (w.kind == (uint8_t)IDEMIP_TCP_OPT_SACK_PERM && w.len == (uint8_t)IDEMIP_TCP_OPT_SACK_PERM_LEN)
        {
            io->opts.present |= (uint8_t)IDEMIP_TCP_IN_OPT_SACK_PERM;
        }
    }
    // RFC 9293 sec 3.1 MUST-7: "TCP implementations MUST be prepared to handle an illegal option
    // length (e.g., zero)". The walk stops on one and says so, and the options read before it stand.
    io->status = w.bad ? IDEMIP_ERR : IDEMIP_OK;
}

// RFC 9293 sec 3.4's "A segment is judged to occupy a portion of valid receive sequence space", in
// the four cases sec 3.10.7.4 Table 6 lays out.
void idemip_tcp_in_acceptable(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY)
    {
        return;
    }
    io->res.acceptable = tcp_in_seg_acceptable(io->seg.seq, io->seg.len, io->vars.rcv_nxt, io->vars.rcv_wnd);
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.10.7.1: "If the state is CLOSED (i.e., TCB does not exist) ... An incoming segment
// containing a RST is discarded. An incoming segment not containing a RST causes a RST to be sent in
// response."
void idemip_tcp_in_closed(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
    {
        return;
    }
    tcp_in_put_rst(io);
}

// RFC 9293 sec 3.7.1 sets the send MSS from the MSS Option of the SYN. MUST-15 gives the default where
// the SYN carries none: 536 octets for IPv4 and 1220 octets for IPv6. An option value of zero names no
// segment size. The default thus applies to it too.
static void tcp_in_take_mss(TcpInIo *io)
{
    if ((io->opts.present & IDEMIP_TCP_IN_OPT_MSS) != 0u && io->opts.mss != 0u)
    {
        io->ctl.mss = io->opts.mss;
        return;
    }
    io->ctl.mss =
        (io->parse_args.ip_version == 6u) ? (uint16_t)IDEMIP_TCP_MSS_DEFAULT_IP6 : (uint16_t)IDEMIP_TCP_MSS_DEFAULT_IP4;
}

// RFC 9293 sec 3.10.7.2 LISTEN STATE, its four checks in order. The ISS the third needs is
// @ref IdemIpTcpVars::iss, which the caller draws through tcp_isn.h before the call.
void idemip_tcp_in_listen(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY || io->state != IDEMIP_TCP_STATE_LISTEN)
    {
        return;
    }
    io->status = IDEMIP_OK;

    // First: "An incoming RST should be ignored. Return."
    if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
    {
        return;
    }
    // Second: "Any acknowledgment is bad if it arrives on a connection still in the LISTEN state."
    if ((io->seg.flags & IDEMIP_TCP_ACK) != 0u)
    {
        io->reply.seq = io->seg.ack;
        io->reply.ack = 0u;
        io->reply.flags = (uint16_t)IDEMIP_TCP_RST;
        io->res.act |= IDEMIP_TCP_IN_ACT_RST;
        return;
    }
    // Fourth: "This should not be reached. Drop the segment and return."
    if ((io->seg.flags & IDEMIP_TCP_SYN) == 0u)
    {
        return;
    }
    // Third: "Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ ... SND.NXT is set to ISS+1 and SND.UNA
    // to ISS. The connection state should be changed to SYN-RECEIVED."
    io->vars.rcv_nxt = io->seg.seq + 1u;
    io->vars.irs = io->seg.seq;
    io->vars.snd_nxt = io->vars.iss + 1u;
    io->vars.snd_una = io->vars.iss;
    io->vars.snd_wnd = io->seg.wnd;
    io->vars.snd_wl1 = io->seg.seq;
    io->vars.snd_wl2 = io->vars.iss;
    // RFC 5961 sec 5.2 defines MAX.SND.WND as "the largest window that the local sender has ever
    // received from its peer", so every window this connection takes raises it.
    if (io->seg.wnd > io->ctl.max_snd_wnd)
    {
        io->ctl.max_snd_wnd = io->seg.wnd;
    }
    io->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    tcp_in_take_mss(io);
    io->reply.seq = io->vars.iss;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK);
    io->res.act |= IDEMIP_TCP_IN_ACT_ACK;
    // RFC 7323 Appendix A, the SYN,ACK of the second and fourth checks: "Last.ACK.sent is set to
    // RCV.NXT."
    io->ctl.last_ack_sent = io->reply.ack;
}

// RFC 7323 sec 5.3's rules R1 and R3, in the order Appendix A puts them at the head of SEGMENT
// ARRIVES: "Check whether the segment contains a Timestamps option and if bit Snd.TS.OK is on. If so:
// If SEG.TSval < TS.Recent and the RST bit is off: If the connection has been idle more than 24 days,
// save SEG.TSval in variable TS.Recent, else the segment is not acceptable ... If SEG.TSval >=
// TS.Recent and SEG.SEQ <= Last.ACK.sent, then save SEG.TSval in variable TS.Recent." Reports true
// when R1 rejects the segment, which sec 5.3 says "MUST take precedence over the regular TCP
// acceptability check".
static embed_bool tcp_in_paws(TcpInIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) == 0u || (io->opts.present & IDEMIP_TCP_IN_OPT_TS) == 0u)
    {
        return EMBED_FALSE;
    }
    if (tcp_in_ts_lt(io->opts.tsval, io->ctl.ts_recent) && (io->seg.flags & IDEMIP_TCP_RST) == 0u)
    {
        // sec 5.5: "The validity of TS.Recent needs to be checked only if the basic PAWS timestamp
        // check fails ... If TS.Recent is found to be invalid, then the segment is accepted."
        if (tcp_in_from(io->now_ms, io->ctl.ts_recent_ms) <= (uint32_t)IDEMIP_TCP_TS_RECENT_MAX_MS)
        {
            return EMBED_TRUE;
        }
        io->ctl.ts_recent = io->opts.tsval;
        io->ctl.ts_recent_ms = io->now_ms;
        return EMBED_FALSE;
    }
    // R3, over the sec 5.2 comparison. "SEG.SEQ <= Last.ACK.sent" is a distance forward from SEG.SEQ.
    if (!tcp_in_ts_lt(io->opts.tsval, io->ctl.ts_recent) &&
        tcp_in_from(io->ctl.last_ack_sent, io->seg.seq) < 0x80000000u)
    {
        io->ctl.ts_recent = io->opts.tsval;
        io->ctl.ts_recent_ms = io->now_ms;
    }
    return EMBED_FALSE;
}

// sec 3.10.7.4's sixth, seventh and eighth checks, which sec 3.10.7.3's fourth continues into.
static void tcp_in_check_urg(TcpInIo *io);
static void tcp_in_check_text(TcpInIo *io);
static void tcp_in_check_fin(TcpInIo *io);

// RFC 9293 sec 3.10.7.3 SYN-SENT STATE, its five checks in order. The third, the security and
// compartment of Appendix A.1, has nothing in a TCB here to compare and is not made.
void idemip_tcp_in_syn_sent(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY || io->state != IDEMIP_TCP_STATE_SYN_SENT)
    {
        return;
    }
    io->status = IDEMIP_OK;

    embed_bool ack_ok = EMBED_FALSE;
    // First: "If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit is set, if so
    // drop the segment and return) ... If SND.UNA < SEG.ACK =< SND.NXT, then the ACK is acceptable."
    if ((io->seg.flags & IDEMIP_TCP_ACK) != 0u)
    {
        if (tcp_in_from(io->seg.ack, io->vars.iss) == 0u ||
            tcp_in_from(io->seg.ack, io->vars.iss) > tcp_in_from(io->vars.snd_nxt, io->vars.iss))
        {
            if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
            {
                return;
            }
            io->reply.seq = io->seg.ack;
            io->reply.ack = 0u;
            io->reply.flags = (uint16_t)IDEMIP_TCP_RST;
            io->res.act |= IDEMIP_TCP_IN_ACT_RST;
            return;
        }
        ack_ok = tcp_in_ack_new(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt);
    }
    // Second: "If the ACK was acceptable, then signal to the user 'error: connection reset', drop the
    // segment, enter CLOSED state, delete TCB, and return. Otherwise (no ACK), drop the segment and
    // return." RFC 5961 sec 3.2's exact-RCV.NXT check is the synchronized-state rule and does not
    // apply here: in SYN-SENT no IRS has been taken, so RCV.NXT names nothing to match.
    if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
    {
        if (ack_ok)
        {
            io->state = IDEMIP_TCP_STATE_CLOSED;
            io->res.act |= IDEMIP_TCP_IN_ACT_RESET | IDEMIP_TCP_IN_ACT_FLUSH | IDEMIP_TCP_IN_ACT_DELETE;
        }
        return;
    }
    // Fifth: "if neither of the SYN or RST bits is set, then drop the segment and return."
    if ((io->seg.flags & IDEMIP_TCP_SYN) == 0u)
    {
        return;
    }
    // Fourth: "RCV.NXT is set to SEG.SEQ+1, IRS is set to SEG.SEQ. SND.UNA should be advanced to
    // equal SEG.ACK (if there is an ACK), and any segments on the retransmission queue that are
    // thereby acknowledged should be removed."
    io->vars.rcv_nxt = io->seg.seq + 1u;
    io->vars.irs = io->seg.seq;
    tcp_in_take_mss(io);
    if (ack_ok)
    {
        io->res.acked = tcp_in_from(io->seg.ack, io->vars.snd_una);
        io->vars.snd_una = io->seg.ack;
        io->res.act |= IDEMIP_TCP_IN_ACT_ACKED;
    }
    io->vars.snd_wnd = io->seg.wnd;
    io->vars.snd_wl1 = io->seg.seq;
    io->vars.snd_wl2 = io->seg.ack;
    if (io->seg.wnd > io->ctl.max_snd_wnd)
    {
        io->ctl.max_snd_wnd = io->seg.wnd;
    }
    // "If SND.UNA > ISS (our SYN has been ACKed), change the connection state to ESTABLISHED, form an
    // ACK segment <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK> and send it."
    if (tcp_in_from(io->vars.snd_una, io->vars.iss) != 0u)
    {
        io->state = IDEMIP_TCP_STATE_ESTABLISHED;
        io->res.act |= IDEMIP_TCP_IN_ACT_ESTABLISHED;
        tcp_in_put_ack(io);
        // "If there are other controls or text in the segment, then continue processing at the sixth
        // step under Section 3.10.7.4 where the URG bit is checked; otherwise, return." sec 3.10.7.3
        // adds "it is legal to send and receive application data on SYN segments".
        if (io->seg.data_len != 0u || (io->seg.flags & (IDEMIP_TCP_FIN | IDEMIP_TCP_URG)) != 0u)
        {
            tcp_in_check_urg(io);
            tcp_in_check_text(io);
            // The seventh check holds the "Segments with higher beginning sequence numbers", and
            // one arriving here has none: RCV.NXT was set to SEG.SEQ+1 four lines above, which is
            // exactly where this segment's text begins. The guard is written because the eighth check must
            // not run on a held segment wherever it is called from, and its held arm is not measured
            // from here, because sec 3.10.7.3 leaves nothing for the seventh check to hold.
            if ((io->res.act & IDEMIP_TCP_IN_ACT_HOLD) == 0u) // GCOVR_EXCL_BR_LINE
            {
                tcp_in_check_fin(io);
            }
        }
        return;
    }
    // "Otherwise, enter SYN-RECEIVED, form a SYN,ACK segment <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK> and
    // send it."
    io->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    io->reply.seq = io->vars.iss;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK);
    io->res.act |= IDEMIP_TCP_IN_ACT_ACK;
    // RFC 7323 Appendix A, the SYN,ACK of the second and fourth checks: "Last.ACK.sent is set to
    // RCV.NXT."
    io->ctl.last_ack_sent = io->reply.ack;
}

// RFC 9293 sec 3.10.7.4 second, in the three steps that section takes from RFC 5961 sec 3.2.
// Reports true when processing stops here.
static embed_bool tcp_in_check_rst(uint8_t *work, TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_RST) == 0u)
    {
        return EMBED_FALSE;
    }
    // 1) "If the RST bit is set and the sequence number is outside the current receive window,
    // silently drop the segment."
    if (io->seg.seq != io->vars.rcv_nxt && !tcp_in_rst_in_window(io->seg.seq, io->vars.rcv_nxt, io->vars.rcv_wnd))
    {
        return EMBED_TRUE;
    }
    // 3) "If the RST bit is set and the sequence number does not exactly match the next expected
    // sequence value, yet is within the current receive window, TCP endpoints MUST send an
    // acknowledgment (challenge ACK) ... After sending the challenge ACK, TCP endpoints MUST drop the
    // unacceptable segment and stop processing the incoming packet further."
    if (io->seg.seq != io->vars.rcv_nxt)
    {
        tcp_in_put_challenge(work, io);
        return EMBED_TRUE;
    }
    // 2) "If the RST bit is set and the sequence number exactly matches the next expected sequence
    // number (RCV.NXT), then TCP endpoints MUST reset the connection in the manner prescribed below
    // according to the connection state."
    //
    // The arms are not measured on this line: gcov counts them here rather than at their labels, and
    // the default below is unreachable for the reason written beside it. Every arm keeps its own
    // line count.
    switch (io->state) // GCOVR_EXCL_BR_LINE
    {
    case IDEMIP_TCP_STATE_SYN_RECEIVED:
        // "If this connection was initiated with a passive OPEN (i.e., came from the LISTEN state),
        // then return this connection to LISTEN state and return ... If this connection was initiated
        // with an active OPEN ... signal the user 'connection refused'. In either case, the
        // retransmission queue should be flushed. And in the active OPEN case, enter the CLOSED state
        // and delete the TCB, and return."
        io->res.act |= IDEMIP_TCP_IN_ACT_FLUSH;
        if (io->listener != IDEMIP_TCP_PCB_NONE)
        {
            io->state = IDEMIP_TCP_STATE_LISTEN;
            io->res.act |= IDEMIP_TCP_IN_ACT_LISTEN;
        }
        else
        {
            io->state = IDEMIP_TCP_STATE_CLOSED;
            io->res.act |= IDEMIP_TCP_IN_ACT_REFUSED | IDEMIP_TCP_IN_ACT_DELETE;
        }
        return EMBED_TRUE;
    case IDEMIP_TCP_STATE_ESTABLISHED:
    case IDEMIP_TCP_STATE_FIN_WAIT_1:
    case IDEMIP_TCP_STATE_FIN_WAIT_2:
    case IDEMIP_TCP_STATE_CLOSE_WAIT:
        // "any outstanding RECEIVEs and SEND should receive 'reset' responses. All segment queues
        // should be flushed. Users should also receive an unsolicited general 'connection reset'
        // signal. Enter the CLOSED state, delete the TCB, and return."
        io->state = IDEMIP_TCP_STATE_CLOSED;
        io->res.act |= IDEMIP_TCP_IN_ACT_RESET | IDEMIP_TCP_IN_ACT_FLUSH | IDEMIP_TCP_IN_ACT_DELETE;
        return EMBED_TRUE;
    case IDEMIP_TCP_STATE_CLOSING:
    case IDEMIP_TCP_STATE_LAST_ACK:
    case IDEMIP_TCP_STATE_TIME_WAIT:
        // "If the RST bit is set, then enter the CLOSED state, delete the TCB, and return."
        io->state = IDEMIP_TCP_STATE_CLOSED;
        io->res.act |= IDEMIP_TCP_IN_ACT_FLUSH | IDEMIP_TCP_IN_ACT_DELETE;
        return EMBED_TRUE;
    // The eight arms above are the eight states this entry accepts; sec 3.10.7.1, sec 3.10.7.2 and
    // sec 3.10.7.3 hold CLOSED, LISTEN and SYN-SENT and are refused at the door. The arm stays so
    // that a state added later stops here rather than falling out of the switch, and it is not
    // measured, because no call can arrive in a state the guard did not already pass.
    default:               // GCOVR_EXCL_LINE
        return EMBED_TRUE; // GCOVR_EXCL_LINE
    }
}

// RFC 9293 sec 3.10.7.4 fourth, which takes RFC 5961 sec 4.2's rule: "If the SYN bit is set,
// irrespective of the sequence number, TCP MUST send an ACK (also referred to as challenge ACK) to
// the remote peer ... After sending the acknowledgment, TCP MUST drop the unacceptable segment and
// stop processing further." Reports true when processing stops here.
static embed_bool tcp_in_check_syn(uint8_t *work, TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_SYN) == 0u)
    {
        return EMBED_FALSE;
    }
    // RFC 9293 sec 3.10.7.4: "SYN-RECEIVED STATE: If the connection was initiated with a passive
    // OPEN, then return this connection to the LISTEN state and return. Otherwise, handle per the
    // directions for synchronized states below."
    //
    // That bullet sits under sec 3.10.7.4 fourth, which sec 3.10.7.4 first reaches only for a segment
    // that passed Table 6: "After sending the acknowledgment, drop the unacceptable segment and
    // return." RFC 5961 sec 4.2's "irrespective of the sequence number" is written for the
    // synchronized states, and SYN-RECEIVED is not one, so an out-of-window SYN takes the challenge
    // below and leaves the connection where it is.
    if (io->state == IDEMIP_TCP_STATE_SYN_RECEIVED && io->listener != IDEMIP_TCP_PCB_NONE && io->res.acceptable)
    {
        io->state = IDEMIP_TCP_STATE_LISTEN;
        io->res.act |= IDEMIP_TCP_IN_ACT_LISTEN;
        return EMBED_TRUE;
    }
    tcp_in_put_challenge(work, io);
    return EMBED_TRUE;
}

// RFC 9293 sec 3.10.7.4 fifth, the ACK field, with RFC 5961 sec 5.2's range check ahead of it.
// Reports true when processing stops here.
static embed_bool tcp_in_check_ack(TcpInIo *io)
{
    // "if the ACK bit is off, drop the segment and return"
    if ((io->seg.flags & IDEMIP_TCP_ACK) == 0u)
    {
        return EMBED_TRUE;
    }
    // RFC 5961 sec 5.2: "The ACK value is considered acceptable only if it is in the range of
    // ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT). All incoming segments whose ACK value doesn't
    // satisfy the above condition MUST be discarded and an ACK sent back."
    if (!tcp_in_ack_in_range(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt, io->ctl.max_snd_wnd))
    {
        tcp_in_put_ack(io);
        return EMBED_TRUE;
    }
    if (io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        // "If SND.UNA < SEG.ACK =< SND.NXT, then enter ESTABLISHED state and continue processing with
        // the variables below set to: SND.WND <- SEG.WND, SND.WL1 <- SEG.SEQ, SND.WL2 <- SEG.ACK"
        if (!tcp_in_ack_new(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt))
        {
            // "If the segment acknowledgment is not acceptable, form a reset segment
            // <SEQ=SEG.ACK><CTL=RST> and send it."
            io->reply.seq = io->seg.ack;
            io->reply.ack = 0u;
            io->reply.flags = (uint16_t)IDEMIP_TCP_RST;
            io->res.act |= IDEMIP_TCP_IN_ACT_RST;
            return EMBED_TRUE;
        }
        io->state = IDEMIP_TCP_STATE_ESTABLISHED;
        io->vars.snd_wnd = io->seg.wnd;
        io->vars.snd_wl1 = io->seg.seq;
        io->vars.snd_wl2 = io->seg.ack;
        if (io->seg.wnd > io->ctl.max_snd_wnd)
        {
            io->ctl.max_snd_wnd = io->seg.wnd;
        }
        io->res.act |= IDEMIP_TCP_IN_ACT_ESTABLISHED | IDEMIP_TCP_IN_ACT_WND;
    }

    // "ESTABLISHED STATE: If SND.UNA < SEG.ACK =< SND.NXT, then set SND.UNA <- SEG.ACK. Any segments
    // on the retransmission queue that are thereby entirely acknowledged are removed ... If the ACK
    // is a duplicate (SEG.ACK =< SND.UNA), it can be ignored. If the ACK acks something not yet sent
    // (SEG.ACK > SND.NXT), then send an ACK, drop the segment, and return." The last of the three is
    // reached above: RFC 5961 sec 5.2's range ends at SND.NXT, so an ACK past it fails that check and
    // draws the same acknowledgment.
    if (tcp_in_ack_new(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt))
    {
        io->res.acked = tcp_in_from(io->seg.ack, io->vars.snd_una);
        io->vars.snd_una = io->seg.ack;
        io->res.act |= IDEMIP_TCP_IN_ACT_ACKED;
    }
    else
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_DUPACK;
    }

    // "If SND.UNA =< SEG.ACK =< SND.NXT, the send window should be updated. If (SND.WL1 < SEG.SEQ or
    // (SND.WL1 = SEG.SEQ and SND.WL2 =< SEG.ACK)), set SND.WND <- SEG.WND, set SND.WL1 <- SEG.SEQ,
    // and set SND.WL2 <- SEG.ACK." RFC 7323 sec 2.3 puts the two ends of a connection within 2^31 of
    // each other, so "less than" over the sequence space is a distance below that half.
    if (tcp_in_ack_within(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt))
    {
        uint32_t at = tcp_in_from(io->seg.seq, io->vars.snd_wl1);
        embed_bool newer = (at != 0u && at < 0x80000000u) ? EMBED_TRUE : EMBED_FALSE;
        embed_bool same = (io->seg.seq == io->vars.snd_wl1 && tcp_in_from(io->seg.ack, io->vars.snd_wl2) < 0x80000000u)
                              ? EMBED_TRUE
                              : EMBED_FALSE;
        if (newer || same)
        {
            io->vars.snd_wnd = io->seg.wnd;
            io->vars.snd_wl1 = io->seg.seq;
            io->vars.snd_wl2 = io->seg.ack;
            if (io->seg.wnd > io->ctl.max_snd_wnd)
            {
                io->ctl.max_snd_wnd = io->seg.wnd;
            }
            io->res.act |= IDEMIP_TCP_IN_ACT_WND;
        }
    }

    // Our FIN occupies the last sequence number this side sent, so it is acknowledged exactly when
    // SND.UNA has reached SND.NXT.
    embed_bool fin_acked = (io->vars.snd_una == io->vars.snd_nxt) ? EMBED_TRUE : EMBED_FALSE;
    switch (io->state)
    {
    case IDEMIP_TCP_STATE_FIN_WAIT_1:
        // "In addition to the processing for the ESTABLISHED state, if the FIN segment is now
        // acknowledged, then enter FIN-WAIT-2 and continue processing in that state."
        if (fin_acked)
        {
            io->state = IDEMIP_TCP_STATE_FIN_WAIT_2;
        }
        return EMBED_FALSE;
    case IDEMIP_TCP_STATE_CLOSING:
        // "if the ACK acknowledges our FIN, then enter the TIME-WAIT state; otherwise, ignore the
        // segment."
        if (fin_acked)
        {
            io->state = IDEMIP_TCP_STATE_TIME_WAIT;
            tcp_in_put_2msl(io);
        }
        return EMBED_TRUE;
    case IDEMIP_TCP_STATE_LAST_ACK:
        // "The only thing that can arrive in this state is an acknowledgment of our FIN. If our FIN
        // is now acknowledged, delete the TCB, enter the CLOSED state, and return."
        if (fin_acked)
        {
            io->state = IDEMIP_TCP_STATE_CLOSED;
            io->res.act |= IDEMIP_TCP_IN_ACT_DELETE;
        }
        return EMBED_TRUE;
    case IDEMIP_TCP_STATE_TIME_WAIT:
        // "The only thing that can arrive in this state is a retransmission of the remote FIN.
        // Acknowledge it, and restart the 2 MSL timeout."
        tcp_in_put_ack(io);
        tcp_in_put_2msl(io);
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

// RFC 9293 sec 3.10.7.4 sixth, the URG bit. sec 3.1 makes the Urgent Pointer "a positive offset from
// the sequence number in this segment", so the sequence number it names is SEG.SEQ+SEG.UP and
// "RCV.UP <- max(RCV.UP,SEG.UP)" is a comparison in that space.
static void tcp_in_check_urg(TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_URG) == 0u)
    {
        return;
    }
    if (io->state != IDEMIP_TCP_STATE_ESTABLISHED && io->state != IDEMIP_TCP_STATE_FIN_WAIT_1 &&
        io->state != IDEMIP_TCP_STATE_FIN_WAIT_2)
    {
        return; // "This should not occur since a FIN has been received from the remote side."
    }
    uint32_t up = io->seg.seq + (uint32_t)io->seg.up;
    uint32_t cur = tcp_in_from(io->vars.rcv_up, io->vars.rcv_nxt);
    uint32_t at = tcp_in_from(up, io->vars.rcv_nxt);
    // sec 3.8.5: "the urgent pointer cannot 'recede' in the sequence space". A pointer at or behind
    // RCV.NXT is not "in advance of the data consumed", so it neither replaces RCV.UP nor signals.
    // RFC 7323 sec 2.3 puts the two ends within 2^31 of each other, so behind is a distance above
    // that half.
    if (at == 0u || at >= 0x80000000u)
    {
        return;
    }
    // An RCV.UP behind RCV.NXT names data already consumed, so this segment's pointer takes its
    // place; otherwise "RCV.UP <- max(RCV.UP,SEG.UP)" keeps the further of the two. sec 3.8.5
    // MUST-32 signals on the pointer arriving with no pending urgent data and on it advancing, and
    // sec 3.10.7.4 sixth says "If the user has already been signaled ... do not signal the user
    // again", which is the equal case.
    if (cur >= 0x80000000u || at > cur)
    {
        io->vars.rcv_up = up;
        io->res.act |= IDEMIP_TCP_IN_ACT_URGENT;
    }
}

// RFC 9293 sec 3.4: "For sequence number purposes, the SYN is considered to occur before the first
// actual data octet of the segment in which it occurs, while the FIN is considered to occur after the
// last actual data octet in a segment in which it occurs." So on a SYN segment the first data octet
// sits at SEG.SEQ+1.
static uint32_t tcp_in_text_seq(const TcpInIo *io)
{
    return io->seg.seq + (((io->seg.flags & IDEMIP_TCP_SYN) != 0u) ? 1u : 0u);
}

// RFC 9293 sec 3.10.7.4 seventh, the segment text. "In the following it is assumed that the segment
// is the idealized segment that begins at RCV.NXT and does not exceed the window. One could tailor
// actual segments to fit this assumption by trimming off any portions that lie outside the window
// (including SYN and FIN) and only processing further if the segment then begins at RCV.NXT. Segments
// with higher beginning sequence numbers SHOULD be held for later processing (SHLD-31)."
static void tcp_in_check_text(TcpInIo *io)
{
    if (io->seg.data_len == 0u)
    {
        return;
    }
    if (io->state != IDEMIP_TCP_STATE_ESTABLISHED && io->state != IDEMIP_TCP_STATE_FIN_WAIT_1 &&
        io->state != IDEMIP_TCP_STATE_FIN_WAIT_2)
    {
        return; // "This should not occur since a FIN has been received from the remote side."
    }
    uint32_t seq = tcp_in_text_seq(io);
    uint32_t off = tcp_in_from(io->vars.rcv_nxt, seq);
    if (off >= (uint32_t)io->seg.data_len)
    {
        // Every octet is older than RCV.NXT, or the segment begins past it. A segment that begins
        // past RCV.NXT is held; one entirely behind it is an old duplicate and only draws an ACK.
        //
        // Neither end of that span is measured. This entry is reached only for a segment sec 3.4
        // Table 6 accepted, and with SEG.LEN > 0 that test is "RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND"
        // -- the same two ends. A segment failing either was answered and dropped before the seventh
        // check. The test is written out because this function must hold on its own arguments.
        // GCOVR_EXCL_BR_START
        if (tcp_in_from(seq, io->vars.rcv_nxt) != 0u && tcp_in_from(seq, io->vars.rcv_nxt) < io->vars.rcv_wnd)
        {
            io->res.text_seq = seq;
            io->res.text_off = 0u;
            io->res.text_len = io->seg.data_len;
            io->res.act |= IDEMIP_TCP_IN_ACT_HOLD;
        }
        // GCOVR_EXCL_BR_STOP
        tcp_in_put_ack(io);
        return;
    }
    uint32_t avail = (uint32_t)io->seg.data_len - off;
    if (avail > io->vars.rcv_wnd)
    {
        avail = io->vars.rcv_wnd;
    }
    io->res.text_seq = io->vars.rcv_nxt;
    io->res.text_off = (uint16_t)off;
    io->res.text_len = (uint16_t)avail;
    // "Once the TCP endpoint takes responsibility for the data, it advances RCV.NXT over the data
    // accepted, and adjusts RCV.WND as appropriate to the current buffer availability. The total of
    // RCV.NXT and RCV.WND should not be reduced."
    io->vars.rcv_nxt += avail;
    io->vars.rcv_wnd -= avail;
    io->res.act |= IDEMIP_TCP_IN_ACT_TEXT;
    if ((io->seg.flags & IDEMIP_TCP_PSH) != 0u)
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_PUSH;
    }
    // "Send an acknowledgment of the form: <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>"
    tcp_in_put_ack(io);
}

// RFC 9293 sec 3.10.7.4 eighth, the FIN bit. "If the FIN bit is set, signal the user 'connection
// closing' ... advance RCV.NXT over the FIN, and send an acknowledgment for the FIN."
static void tcp_in_check_fin(TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_FIN) == 0u)
    {
        return;
    }
    // The FIN occupies the sequence number after the segment's last data octet, so it is processed
    // only once every octet before it has been taken.
    if (io->vars.rcv_nxt != tcp_in_text_seq(io) + (uint32_t)io->seg.data_len)
    {
        return;
    }
    io->vars.rcv_nxt++;
    io->res.act |= IDEMIP_TCP_IN_ACT_CLOSING;
    tcp_in_put_ack(io);
    // Not measured on this line, for the reason written beside the TIME-WAIT arm below: gcov counts
    // the arms here rather than at their labels. Every arm keeps its own line count.
    switch (io->state) // GCOVR_EXCL_BR_LINE
    {
    case IDEMIP_TCP_STATE_SYN_RECEIVED:
    case IDEMIP_TCP_STATE_ESTABLISHED:
        io->state = IDEMIP_TCP_STATE_CLOSE_WAIT; // "Enter the CLOSE-WAIT state."
        return;
    case IDEMIP_TCP_STATE_FIN_WAIT_1:
        // "If our FIN has been ACKed (perhaps in this segment), then enter TIME-WAIT, start the
        // time-wait timer, turn off the other timers; otherwise, enter the CLOSING state."
        //
        // The first half is written because the RFC writes it, and it is not measured, because the
        // fifth check reached it first: sec 3.10.7.4 fifth reads the same SND.UNA == SND.NXT and
        // says "if the FIN segment is now acknowledged, then enter FIN-WAIT-2 and continue
        // processing in that state", so a connection still in FIN-WAIT-1 here is one whose FIN is
        // not acknowledged. Nothing between the fifth check and this one writes either variable.
        // The TIME-WAIT half of the sentence is taken through the FIN-WAIT-2 arm below.
        if (io->vars.snd_una == io->vars.snd_nxt) // GCOVR_EXCL_BR_LINE
        {
            // GCOVR_EXCL_START
            io->state = IDEMIP_TCP_STATE_TIME_WAIT;
            tcp_in_put_2msl(io);
            // GCOVR_EXCL_STOP
        }
        else
        {
            io->state = IDEMIP_TCP_STATE_CLOSING;
        }
        return;
    case IDEMIP_TCP_STATE_FIN_WAIT_2:
        // "Enter the TIME-WAIT state. Start the time-wait timer, turn off the other timers."
        io->state = IDEMIP_TCP_STATE_TIME_WAIT;
        tcp_in_put_2msl(io);
        return;
    // "Remain in the TIME-WAIT state. Restart the 2 MSL time-wait timeout." The arm is written
    // because sec 3.10.7.4 eighth writes it, and it is not measured, because sec 3.10.7.4 fifth
    // answers TIME-WAIT itself -- "the only thing that can arrive in this state is a retransmission
    // of the remote FIN. Acknowledge it, and restart the 2 MSL timeout." -- and stops processing
    // there, which is where this build's restart is measured.
    // GCOVR_EXCL_START
    case IDEMIP_TCP_STATE_TIME_WAIT:
        tcp_in_put_2msl(io);
        return;
    // GCOVR_EXCL_STOP
    default:
        return; // CLOSE-WAIT, CLOSING and LAST-ACK each "Remain in the" state they are in.
    }
}

// RFC 9293 sec 3.10.7.4 Other States, its eight checks in the order that section lists them. The
// third, the security and compartment of Appendix A.1, has nothing in a TCB here to compare and is
// not made; every other check is.
void idemip_tcp_in_segment(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY)
    {
        return;
    }
    if (io->state < IDEMIP_TCP_STATE_SYN_RECEIVED || io->state > IDEMIP_TCP_STATE_TIME_WAIT)
    {
        return; // sec 3.10.7.1, sec 3.10.7.2 and sec 3.10.7.3 hold the other three states
    }
    io->status = IDEMIP_OK;

    // RFC 7323 sec 5.3: "PAWS processing MUST take precedence over the regular TCP acceptability
    // check", and R1's reject "Send an acknowledgment in reply ... and drop the segment."
    if (tcp_in_paws(io))
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_PAWS;
        tcp_in_put_ack(io);
        return;
    }

    // First: the sec 3.4 Table 6 acceptability test. "If an incoming segment is not acceptable, an
    // acknowledgment should be sent in reply (unless the RST bit is set, if so drop the segment and
    // return) ... After sending the acknowledgment, drop the unacceptable segment and return."
    io->res.acceptable = tcp_in_seg_acceptable(io->seg.seq, io->seg.len, io->vars.rcv_nxt, io->vars.rcv_wnd);
    if (!io->res.acceptable)
    {
        if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
        {
            (void)tcp_in_check_rst(work, io);
            return;
        }
        // sec 3.10.7.4 fourth takes RFC 5961 sec 4.2's rule "irrespective of the sequence number", so
        // a SYN outside the window is the challenge ACK rather than the plain one.
        if ((io->seg.flags & IDEMIP_TCP_SYN) != 0u)
        {
            (void)tcp_in_check_syn(work, io);
            return;
        }
        // sec 3.4 MUST-66: "A TCP receiver MUST process the RST and URG fields of all incoming
        // segments, even when the receive window is zero."
        tcp_in_check_urg(io);
        // "If the RCV.WND is zero, no segments will be acceptable, but special allowance should be
        // made to accept valid ACKs, URGs, and RSTs." The fifth check runs on the ACK a zero-window
        // probe carries, so SND.UNA advances while the receive window stays shut.
        if (io->vars.rcv_wnd == 0u && tcp_in_check_ack(io))
        {
            return; // the fifth check stopped, on the reply it formed
        }
        tcp_in_put_ack(io);
        return;
    }

    // Second: the RST bit.
    if (tcp_in_check_rst(work, io))
    {
        return;
    }
    // Fourth: the SYN bit.
    if (tcp_in_check_syn(work, io))
    {
        return;
    }
    // Fifth: the ACK field.
    if (tcp_in_check_ack(io))
    {
        return;
    }
    // Sixth, seventh and eighth: the URG bit, the segment text, the FIN bit.
    tcp_in_check_urg(io);
    tcp_in_check_text(io);
    if ((io->res.act & IDEMIP_TCP_IN_ACT_HOLD) == 0u)
    {
        tcp_in_check_fin(io);
    }
}

EMBED_END_DECLS
