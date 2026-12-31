// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ftp_session.c
 * @brief Drive a real FTP control + data connection pair with the ftp.h codec (see ftp_session.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FTP_SESSION

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "services/file_transfer/ftp/ftp_session/ftp_session.h"
#include "verba_scribo/verba_scribo.h" // verba_scribo frame builder

#include "cellularum_laboro/cellularum_laboro.h" // cellul.copy: the bounded host copy
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h" // TcpClient: both connections
#include "numeros_scribo/numeros_scribo.h"               // mmgr_field / mmgr_fval: the log frames
#include "server/clock/clock.h"                          // Clock.ms: the reply deadline
#include "services/file_transfer/ftp/ftp/ftp.h"
#include "shared/log/log.h"

EMBED_BEGIN_DECLS

/** @brief Owned session state. One transfer at a time; the buffers are too big for the stack. */
typedef struct
{
    int ctrl;                            ///< control-connection id, or -1
    int data;                            ///< data-connection id, or -1
    embed_u32 ctrl_ipv4;                 ///< the address of the control connection, in host order (RFC 2428 sec 3)
    char rx[PROTOCORE_FTP_REPLY_BUF];    ///< control-reply accumulator
    embed_word rx_len;                   ///< bytes held in rx
    embed_word rx_consumed;              ///< bytes of rx the last reply occupied, shifted out on the next read
    char cmd[PROTOCORE_FTP_CMD_MAX];     ///< command being built
    embed_u8 chunk[PROTOCORE_FTP_CHUNK]; ///< payload staging
    embed_u32 deadline;                  ///< Clock.ms the reply in flight gives up at
    embed_u8 step;                       ///< which FtpStep the sequence is resuming at
    embed_word off;                      ///< payload bytes already sent
    char data_host[48];                  ///< the host of the data connection, as text for the log
    embed_u8 pasv_ip[4];                 ///< the address that a PASV reply names
} FtpSessionCtx;

/** @brief The reply the sequence is waiting on, and so where the next call resumes. */
EMBED_ENUM_BYTE(FtpStep,
                FTP_STEP_IDLE = 0, ///< nothing in flight
                FTP_STEP_DIAL,     ///< the name of the server resolves; each call asks the dial again
                FTP_STEP_GREETING, ///< the server's 220
                FTP_STEP_USER,     ///< the answer to USER
                FTP_STEP_PASS,     ///< the answer to PASS
                FTP_STEP_TYPE,     ///< the answer to TYPE I
                FTP_STEP_EPSV,     ///< the answer to EPSV
                FTP_STEP_PASV,     ///< the answer to PASV
                FTP_STEP_STOR,     ///< the preliminary 1xx
                FTP_STEP_STREAM,   ///< the payload is going out
                FTP_STEP_DONE,     ///< the completion 226
);
// Designated. Thus a member's position in the struct does not decide what it binds to.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define FTP_SESSION_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    FTP_SESSION_OFF_CTX + EMBED_SIZEOF(FtpSessionCtx) <= PROTOCORE_FTP_SESSION_BORROW,
    "PROTOCORE_FTP_SESSION_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    FTP_SESSION_OFF_CTX % EMBED_ALIGNOF(FtpSessionCtx) == 0,
    "FTP_SESSION_OFF_CTX is not a multiple of alignof(FtpSessionCtx) - FTP_SESSION_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define FTP_SESSION_CTX(w)                                                                                             \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const FtpSessionCtx *)(const void *)((w) + FTP_SESSION_OFF_CTX),                            \
        default: (FtpSessionCtx *)(void *)((w) + FTP_SESSION_OFF_CTX))

// Log frames. Each is the shape of one message, fixed when the code was written. Thus the logger
// builds it without parsing anything and a level that is compiled out costs the spec nothing.
static const mmgr_field LOG_BUILD_FAILED[] = {{MMGR_FK_LIT, 0, 18, "ftp: cannot build "}, MMGR_STR, MMGR_END};
static const mmgr_field LOG_SENT[] = {{MMGR_FK_LIT, 0, 5, "ftp> "}, MMGR_STR, MMGR_END};
static const mmgr_field LOG_REPLY[] = {{MMGR_FK_LIT, 0, 5, "ftp< "}, MMGR_U32, MMGR_END};
static const mmgr_field LOG_REPLY_TOO_BIG[] = {{MMGR_FK_LIT, 0, 48, "ftp: reply larger than PROTOCORE_FTP_REPLY_BUF ("},
                                               MMGR_U32,
                                               {MMGR_FK_LIT, 0, 1, ")"},
                                               MMGR_END};
static const mmgr_field LOG_CTRL_CLOSED[] = {
    {MMGR_FK_LIT, 0, 25, "ftp: control closed with "}, MMGR_U32, {MMGR_FK_LIT, 0, 15, " bytes buffered"}, MMGR_END};
static const mmgr_field LOG_REPLY_TIMEOUT[] = {
    {MMGR_FK_LIT, 0, 20, "ftp: reply timeout, "}, MMGR_U32, {MMGR_FK_LIT, 0, 15, " bytes buffered"}, MMGR_END};
static const mmgr_field LOG_DATA_CONNECT_FAILED[] = {{MMGR_FK_LIT, 0, 21, "ftp: data connect to "},
                                                     MMGR_STR,
                                                     {MMGR_FK_LIT, 0, 1, ":"},
                                                     MMGR_U32,
                                                     {MMGR_FK_LIT, 0, 7, " failed"},
                                                     MMGR_END};
static const mmgr_field LOG_CTRL_CONNECT_FAILED[] = {{MMGR_FK_LIT, 0, 24, "ftp: control connect to "},
                                                     MMGR_STR,
                                                     {MMGR_FK_LIT, 0, 1, ":"},
                                                     MMGR_U32,
                                                     {MMGR_FK_LIT, 0, 7, " failed"},
                                                     MMGR_END};

// ---------------------------------------------------------------------------
// Control channel
// ---------------------------------------------------------------------------

/** @brief Send one command line on the control connection and arm its reply deadline. */
static embed_bool ftp_send(embed_u8 *work, const char *verb, const char *arg)
{
    FtpV.build_command_args.buf = FTP_SESSION_CTX(work)->cmd;
    FtpV.build_command_args.cap = EMBED_SIZEOF(FTP_SESSION_CTX(work)->cmd);
    FtpV.build_command_args.verb = verb;
    FtpV.build_command_args.arg = arg;
    Ftp.build_command(work);
    embed_word n = FtpV.n;
    if (n == 0)
    {
        PROTOCORE_LOGW(LOG_BUILD_FAILED, ((const mmgr_fval[]){MMGR_VSTR(verb)}), 1);
        return EMBED_FALSE;
    }
    PROTOCORE_LOGD(LOG_SENT, ((const mmgr_fval[]){MMGR_VSTR(verb)}), 1);
    TcpClientV.cid = FTP_SESSION_CTX(work)->ctrl;
    TcpClientV.io.data = (const embed_u8 *)FTP_SESSION_CTX(work)->cmd;
    TcpClientV.io.len = n;
    TcpClient.send(protocore_tcp_client_span());
    FTP_SESSION_CTX(work)->deadline = Clock.ms + PROTOCORE_FTP_TIMEOUT_MS;
    return TcpClientV.ok;
}

/**
 * @brief Read until a complete reply is buffered.
 *
 * The reply text is left at the head of rx (length in @p rlen) so a caller can hand it straight to
 * protocore_ftp_parse_pasv / _epsv. It is shifted out at the start of the next call, which keeps any
 * bytes the server pipelined behind it.
 */
static protocore_ftp_state ftp_await(embed_u8 *work, int *code, embed_word *rlen)
{
    if (FTP_SESSION_CTX(work)->rx_consumed > 0)
    {
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = FTP_SESSION_CTX(work)->rx,
                   .src = FTP_SESSION_CTX(work)->rx + FTP_SESSION_CTX(work)->rx_consumed,
                   .bytes = FTP_SESSION_CTX(work)->rx_len - FTP_SESSION_CTX(work)->rx_consumed);
        FTP_SESSION_CTX(work)->rx_len -= FTP_SESSION_CTX(work)->rx_consumed;
        FTP_SESSION_CTX(work)->rx_consumed = 0;
    }

    // Take every byte the control socket holds now; a zero read is what says it has no more.
    for (;;)
    {
        const embed_word room = EMBED_SIZEOF(FTP_SESSION_CTX(work)->rx) - FTP_SESSION_CTX(work)->rx_len;
        if (room == 0)
        {
            break;
        }
        TcpClientV.cid = FTP_SESSION_CTX(work)->ctrl;
        TcpClientV.io.buf = (embed_u8 *)FTP_SESSION_CTX(work)->rx + FTP_SESSION_CTX(work)->rx_len;
        TcpClientV.io.cap = room;
        TcpClient.read(protocore_tcp_client_span());
        if (TcpClientV.n == 0)
        {
            break;
        }
        FTP_SESSION_CTX(work)->rx_len += TcpClientV.n;
    }

    embed_word consumed = 0;
    FtpV.parse_reply_args.buf = FTP_SESSION_CTX(work)->rx;
    FtpV.parse_reply_args.len = FTP_SESSION_CTX(work)->rx_len;
    FtpV.parse_reply_args.code = code;
    FtpV.parse_reply_args.consumed = &consumed;
    Ftp.parse_reply(work);
    if (FtpV.ok)
    {
        FTP_SESSION_CTX(work)->rx_consumed = consumed;
        if (rlen)
        {
            *rlen = consumed;
        }
        PROTOCORE_LOGD(LOG_REPLY, ((const mmgr_fval[]){MMGR_VU32((embed_u32)*code)}), 1);
        return PROTOCORE_FTP_READY;
    }
    if (FTP_SESSION_CTX(work)->rx_len == EMBED_SIZEOF(FTP_SESSION_CTX(work)->rx))
    {
        PROTOCORE_LOGW(LOG_REPLY_TOO_BIG,
                       ((const mmgr_fval[]){MMGR_VU32((embed_u32)EMBED_SIZEOF(FTP_SESSION_CTX(work)->rx))}), 1);
        return PROTOCORE_FTP_FAILED; // a reply that cannot fit is malformed, not incomplete
    }
    TcpClientV.cid = FTP_SESSION_CTX(work)->ctrl;
    TcpClient.is_closed(protocore_tcp_client_span());
    if (TcpClientV.ok)
    {
        TcpClientV.cid = FTP_SESSION_CTX(work)->ctrl;
        TcpClient.available(protocore_tcp_client_span());
        if (TcpClientV.n == 0)
        {
            PROTOCORE_LOGW(LOG_CTRL_CLOSED, ((const mmgr_fval[]){MMGR_VU32((embed_u32)FTP_SESSION_CTX(work)->rx_len)}),
                           1);
            return PROTOCORE_FTP_FAILED;
        }
    }
    // Clock.ms is monotonic. Thus the subtraction is wrap-safe across a rollover.
    if ((embed_i32)(Clock.ms - FTP_SESSION_CTX(work)->deadline) >= 0)
    {
        PROTOCORE_LOGW(LOG_REPLY_TIMEOUT, ((const mmgr_fval[]){MMGR_VU32((embed_u32)FTP_SESSION_CTX(work)->rx_len)}),
                       1);
        return PROTOCORE_FTP_FAILED;
    }
    return PROTOCORE_FTP_BUSY;
}

/** @brief Connect the data connection to the address that the server named. @p host is the same address, for the log.
 */
static embed_bool ftp_data_connect(embed_u8 *work, const char *host, embed_u32 ipv4, embed_u16 port)
{
    if (port == 0)
    {
        return EMBED_FALSE;
    }
    TcpClientV.dial.ipv4 = ipv4;
    TcpClientV.dial.port = port;
    TcpClientV.dial.timeout_ms = PROTOCORE_FTP_TIMEOUT_MS;
    TcpClient.open(protocore_tcp_client_span());
    FTP_SESSION_CTX(work)->data = TcpClientV.i32;
    if (FTP_SESSION_CTX(work)->data < 0)
    {
        PROTOCORE_LOGW(LOG_DATA_CONNECT_FAILED, ((const mmgr_fval[]){MMGR_VSTR(host), MMGR_VU32((embed_u32)port)}), 2);
    }
    return FTP_SESSION_CTX(work)->data >= 0;
}

/** @brief The dotted quad a PASV reply names, written into @p host. */
static void ftp_pasv_host(const embed_u8 ip[4], char *host, embed_word cap)
{
    embed_word sb_host = 0;
    sb_host = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = host, .cap = cap, .at = sb_host,
                         .val = (embed_u32)((unsigned)ip[0]));
    sb_host = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = host, .cap = cap, .at = sb_host, .text = ".");
    sb_host = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = host, .cap = cap, .at = sb_host,
                         .val = (embed_u32)((unsigned)ip[1]));
    sb_host = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = host, .cap = cap, .at = sb_host, .text = ".");
    sb_host = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = host, .cap = cap, .at = sb_host,
                         .val = (embed_u32)((unsigned)ip[2]));
    sb_host = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = host, .cap = cap, .at = sb_host, .text = ".");
    sb_host = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = host, .cap = cap, .at = sb_host,
                         .val = (embed_u32)((unsigned)ip[3]));
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = host, .cap = cap, .at = sb_host) == 0)
    {
        host[0] = '\0';
    }
}

// ---------------------------------------------------------------------------
// Data channel
// ---------------------------------------------------------------------------

/** @brief Drop both connections and reset the accumulator for the next transfer. */
static void ftp_teardown(embed_u8 *work)
{
    if (FTP_SESSION_CTX(work)->data >= 0)
    {
        TcpClientV.cid = FTP_SESSION_CTX(work)->data;
        TcpClient.close(protocore_tcp_client_span());
        FTP_SESSION_CTX(work)->data = -1;
    }
    if (FTP_SESSION_CTX(work)->ctrl >= 0)
    {
        TcpClientV.cid = FTP_SESSION_CTX(work)->ctrl;
        TcpClient.close(protocore_tcp_client_span());
        FTP_SESSION_CTX(work)->ctrl = -1;
    }
    FTP_SESSION_CTX(work)->rx_len = 0;
    FTP_SESSION_CTX(work)->rx_consumed = 0;
    FTP_SESSION_CTX(work)->off = 0;
    FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_IDLE;
}

// ---------------------------------------------------------------------------
// STOR
// ---------------------------------------------------------------------------

// One chunk of the payload, which has @p left octets to go. READY: the chunk went out. BUSY: the send buffer has no
// room, and the next call tries again. FAILED: the server closed the data connection, the source gave fewer octets than
// the caller promised, or no octet went out before the deadline.
static protocore_ftp_state ftp_stream_step(embed_u8 *work, protocore_ftp_source src, void *ctx, embed_word left)
{
    FtpSessionCtx *const s = FTP_SESSION_CTX(work);
    TcpClientV.cid = s->data;
    TcpClient.is_closed(protocore_tcp_client_span());
    if (TcpClientV.ok)
    {
        return PROTOCORE_FTP_FAILED;
    }
    TcpClientV.cid = s->data;
    TcpClient.sndbuf(protocore_tcp_client_span());
    const embed_word room = TcpClientV.n;
    embed_word want = left < EMBED_SIZEOF(s->chunk) ? left : EMBED_SIZEOF(s->chunk);
    want = room < want ? room : want;
    if (want != 0u)
    {
        if (src(ctx, s->off, s->chunk, want) != want)
        {
            return PROTOCORE_FTP_FAILED;
        }
        TcpClientV.cid = s->data;
        TcpClientV.io.data = s->chunk;
        TcpClientV.io.len = want;
        TcpClient.send(protocore_tcp_client_span());
        if (TcpClientV.ok)
        {
            s->off += want;
            s->deadline = Clock.ms + PROTOCORE_FTP_TIMEOUT_MS;
            return PROTOCORE_FTP_READY;
        }
    }
    // Clock.ms is monotonic. Thus the subtraction is wrap-safe across a rollover.
    return (embed_i32)(Clock.ms - s->deadline) >= 0 ? PROTOCORE_FTP_FAILED : PROTOCORE_FTP_BUSY;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_FTP_SESSION_BORROW persistent bytes
} FtpSessionOwnCtx;
static FtpSessionOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ftp_session_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_FTP_SESSION_BORROW));
LocusCarcerum(ftp_session_span_site, MMGR_MINIMUM_SECURITY(ftp_session_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ftp_session_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&ftp_session_span_site.ftp_session_span_cells,
                                                                PROTOCORE_FTP_SESSION_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        FTP_SESSION_CTX(s_own.borrow)->ctrl = -1;
        FTP_SESSION_CTX(s_own.borrow)->data = -1;
    }
    return s_own.borrow;
}

void protocore_ftp_session_store(embed_u8 *work)
{
    const FtpTarget *target = FtpSessionV.store_args.target;
    const char *remote_path = FtpSessionV.store_args.remote_path;
    embed_word total = FtpSessionV.store_args.total;
    protocore_ftp_source src = FtpSessionV.store_args.src;
    void *ctx = FtpSessionV.store_args.ctx;

    if (!target || !target->host || !remote_path || remote_path[0] == '\0' || !src)
    {
        FtpSessionV.value = PROTOCORE_FTP_FAILED;
        return;
    }

    embed_u16 ctrl_port = 21u; // a port of zero takes the FTP control port (RFC 959 sec 3.2)
    if (target->port != 0u)
    {
        ctrl_port = target->port;
    }
    Clock.millis(Clock.internal);
    if ((FtpStep)FTP_SESSION_CTX(work)->step == FTP_STEP_IDLE)
    {
        FTP_SESSION_CTX(work)->rx_len = 0;
        FTP_SESSION_CTX(work)->rx_consumed = 0;
        FTP_SESSION_CTX(work)->off = 0;
        FTP_SESSION_CTX(work)->deadline = Clock.ms + PROTOCORE_FTP_TIMEOUT_MS;
        FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_DIAL;
    }

    // The name of the server resolves, then the control connection opens. While the query is out, the call reports
    // busy, and the next call asks again. The deadline of the reply bounds the query too.
    if ((FtpStep)FTP_SESSION_CTX(work)->step == FTP_STEP_DIAL)
    {
        DialV.dial.host = target->host;
        DialV.dial.port = ctrl_port;
        DialV.dial.timeout_ms = PROTOCORE_FTP_TIMEOUT_MS;
        Dial.open(protocore_tcp_client_span());
        if (DialV.state == PROTOCORE_DNS_BUSY && (embed_i32)(Clock.ms - FTP_SESSION_CTX(work)->deadline) < 0)
        {
            FtpSessionV.value = PROTOCORE_FTP_BUSY;
            return;
        }
        FTP_SESSION_CTX(work)->ctrl = -1; // a name that did not resolve gives no connection
        if (DialV.state == PROTOCORE_DNS_READY)
        {
            FTP_SESSION_CTX(work)->ctrl = DialV.i32;
        }
        if (FTP_SESSION_CTX(work)->ctrl < 0)
        {
            PROTOCORE_LOGW(LOG_CTRL_CONNECT_FAILED,
                           ((const mmgr_fval[]){MMGR_VSTR(target->host), MMGR_VU32((embed_u32)ctrl_port)}), 2);
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_IDLE;
            FtpSessionV.value = PROTOCORE_FTP_FAILED;
            return;
        }
        FTP_SESSION_CTX(work)->ctrl_ipv4 = DialV.ipv4;
        FTP_SESSION_CTX(work)->deadline = Clock.ms + PROTOCORE_FTP_TIMEOUT_MS;
        FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_GREETING;
    }

    // Every arm either advances the sequence and continues, or reports what it is still waiting on.
    // A break leaves the switch for the failure tail.
    const char *user = "anonymous"; // RFC 1635: a target with no user logs in as anonymous
    if (target->user)
    {
        user = target->user;
    }
    const char *pass = ""; // a target with no password sends an empty one
    if (target->pass)
    {
        pass = target->pass;
    }
    char *const host = FTP_SESSION_CTX(work)->data_host;
    for (;;)
    {
        int code = 0;
        embed_word rlen = 0;
        embed_u16 port = 0;
        protocore_ftp_state st;

        switch ((FtpStep)FTP_SESSION_CTX(work)->step)
        {
        case FTP_STEP_GREETING:
            st = ftp_await(work, &code, EMBED_NULL);
            if (st == PROTOCORE_FTP_BUSY)
            {
                FtpSessionV.value = PROTOCORE_FTP_BUSY;
                return;
            }
            if (st == PROTOCORE_FTP_FAILED || code != 220)
            {
                break;
            }
            // USER answers 331 (password wanted) or 230 (already logged in, e.g. anonymous).
            if (!ftp_send(work, "USER", user))
            {
                break;
            }
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_USER;
            continue;

        case FTP_STEP_USER:
            st = ftp_await(work, &code, EMBED_NULL);
            if (st == PROTOCORE_FTP_BUSY)
            {
                FtpSessionV.value = PROTOCORE_FTP_BUSY;
                return;
            }
            if (st == PROTOCORE_FTP_FAILED)
            {
                break;
            }
            if (code == 331 && !ftp_send(work, "PASS", pass))
            {
                break;
            }
            if (code == 331)
            {
                FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_PASS;
                continue;
            }
            if (!protocore_ftp_reply_ok(code))
            {
                break;
            }
            // Binary: ASCII mode would rewrite CRLF and corrupt a core dump or any other blob.
            if (!ftp_send(work, "TYPE", "I"))
            {
                break;
            }
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_TYPE;
            continue;

        case FTP_STEP_PASS:
            st = ftp_await(work, &code, EMBED_NULL);
            if (st == PROTOCORE_FTP_BUSY)
            {
                FtpSessionV.value = PROTOCORE_FTP_BUSY;
                return;
            }
            if (st == PROTOCORE_FTP_FAILED || !protocore_ftp_reply_ok(code) || !ftp_send(work, "TYPE", "I"))
            {
                break;
            }
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_TYPE;
            continue;

        case FTP_STEP_TYPE:
            st = ftp_await(work, &code, EMBED_NULL);
            if (st == PROTOCORE_FTP_BUSY)
            {
                FtpSessionV.value = PROTOCORE_FTP_BUSY;
                return;
            }
            // EPSV first (RFC 2428): it carries only a port. Thus it survives the NAT that makes
            // PASV's advertised address wrong.
            if (st == PROTOCORE_FTP_FAILED || !protocore_ftp_reply_ok(code) || !ftp_send(work, "EPSV", EMBED_NULL))
            {
                break;
            }
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_EPSV;
            continue;

        case FTP_STEP_EPSV:
            st = ftp_await(work, &code, &rlen);
            if (st == PROTOCORE_FTP_BUSY)
            {
                FtpSessionV.value = PROTOCORE_FTP_BUSY;
                return;
            }
            if (st == PROTOCORE_FTP_FAILED)
            {
                break;
            }
            FtpV.ok = EMBED_FALSE;
            if (code == 229)
            {
                FtpV.parse_epsv_args.buf = FTP_SESSION_CTX(work)->rx;
                FtpV.parse_epsv_args.len = rlen;
                FtpV.parse_epsv_args.port = &port;
                Ftp.parse_epsv(work);
            }
            if (FtpV.ok)
            {
                // Extended passive mode reuses the network address of the control connection (RFC 2428 sec 3).
                EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = host, .src = target->host,
                           .cap = EMBED_SIZEOF(FTP_SESSION_CTX(work)->data_host));
            }
            if (FtpV.ok && (!ftp_data_connect(work, host, FTP_SESSION_CTX(work)->ctrl_ipv4, port) ||
                            !ftp_send(work, "STOR", remote_path)))
            {
                break;
            }
            if (FtpV.ok)
            {
                FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_STOR;
                continue;
            }
            // PASV is the fallback for servers that answer 500 to EPSV.
            if (!ftp_send(work, "PASV", EMBED_NULL))
            {
                break;
            }
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_PASV;
            continue;

        case FTP_STEP_PASV: {
            embed_u8 *const ip = FTP_SESSION_CTX(work)->pasv_ip;
            EMBED_CALL(memor.set, MemoriaCfg, .dst = ip, .val = 0u,
                       .bytes = EMBED_SIZEOF(FTP_SESSION_CTX(work)->pasv_ip));
            st = ftp_await(work, &code, &rlen);
            if (st == PROTOCORE_FTP_BUSY)
            {
                FtpSessionV.value = PROTOCORE_FTP_BUSY;
                return;
            }
            FtpV.ok = EMBED_FALSE;
            if (st != PROTOCORE_FTP_FAILED && code == 227)
            {
                FtpV.parse_pasv_args.buf = FTP_SESSION_CTX(work)->rx;
                FtpV.parse_pasv_args.len = rlen;
                FtpV.parse_pasv_args.ip = ip;
                FtpV.parse_pasv_args.port = &port;
                Ftp.parse_pasv(work);
            }
            if (!FtpV.ok)
            {
                break;
            }
            ftp_pasv_host(ip, host, EMBED_SIZEOF(FTP_SESSION_CTX(work)->data_host));
            const embed_u32 pasv_ipv4 =
                ((embed_u32)ip[0] << 24) | ((embed_u32)ip[1] << 16) | ((embed_u32)ip[2] << 8) | (embed_u32)ip[3];
            if (!ftp_data_connect(work, host, pasv_ipv4, port) || !ftp_send(work, "STOR", remote_path))
            {
                break;
            }
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_STOR;
            continue;
        }

        case FTP_STEP_STOR:
            // The preliminary 1xx must arrive before any payload; a 5xx means the path was rejected.
            st = ftp_await(work, &code, EMBED_NULL);
            if (st == PROTOCORE_FTP_BUSY)
            {
                FtpSessionV.value = PROTOCORE_FTP_BUSY;
                return;
            }
            if (st == PROTOCORE_FTP_FAILED || protocore_ftp_reply_class(code) != 1)
            {
                break;
            }
            FTP_SESSION_CTX(work)->deadline = Clock.ms + PROTOCORE_FTP_TIMEOUT_MS;
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_STREAM;
            continue;

        case FTP_STEP_STREAM: {
            const embed_word left = total - FTP_SESSION_CTX(work)->off;
            embed_bool sent = EMBED_TRUE;
            if (left != 0u)
            {
                st = ftp_stream_step(work, src, ctx, left);
                if (st == PROTOCORE_FTP_BUSY)
                {
                    FtpSessionV.value = PROTOCORE_FTP_BUSY;
                    return;
                }
                if (st == PROTOCORE_FTP_READY)
                {
                    continue; // a chunk went out: the next turn has the rest, or the end
                }
                sent = EMBED_FALSE;
            }
            // Closing the data connection is what marks end-of-file for a STOR. Thus it happens
            // before the completion reply is read - and on failure too. Thus the server stops waiting.
            TcpClientV.cid = FTP_SESSION_CTX(work)->data;
            TcpClient.close(protocore_tcp_client_span());
            FTP_SESSION_CTX(work)->data = -1;
            if (!sent)
            {
                break;
            }
            FTP_SESSION_CTX(work)->deadline = Clock.ms + PROTOCORE_FTP_TIMEOUT_MS;
            FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_DONE;
            continue;
        }

        case FTP_STEP_DONE:
            st = ftp_await(work, &code, EMBED_NULL);
            if (st == PROTOCORE_FTP_BUSY)
            {
                FtpSessionV.value = PROTOCORE_FTP_BUSY;
                return;
            }
            // RFC 959 sec 5.4: 226 and 250 are the two answers of a STOR that is complete
            if (st == PROTOCORE_FTP_FAILED || (code != 226 && code != 250))
            {
                break;
            }
            ftp_send(work, "QUIT", EMBED_NULL); // best effort; the transfer is already decided
            ftp_teardown(work);
            FtpSessionV.value = PROTOCORE_FTP_READY;
            return;

        case FTP_STEP_IDLE:
        default:
            break;
        }

        ftp_send(work, "QUIT", EMBED_NULL); // best effort; the transfer is already decided
        ftp_teardown(work);
        FtpSessionV.value = PROTOCORE_FTP_FAILED;
        return;
    }
}

/** @brief The operands and the outcome. */
FtpSessionVars FtpSessionV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FTP_SESSION
