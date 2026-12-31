// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file simatic.c
 * @brief Siemens SIMATIC serial: 3964R link protocol + RK512 telegrams. See simatic.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SIMATIC

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "services/fieldbus/simatic/simatic.h"

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Big-endian word helpers (Siemens words are big-endian; no stdlib)
// ---------------------------------------------------------------------------

static inline void wr_u16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)(v & 0xFF);
}

static inline embed_u16 rd_u16(const embed_u8 *p)
{
    return (embed_u16)((embed_u16)p[0] << 8 | p[1]);
}

// ---------------------------------------------------------------------------
// 3964R block framing
// ---------------------------------------------------------------------------

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SIMATIC_BORROW persistent bytes
} SimaticOwnCtx;
static SimaticOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(simatic_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SIMATIC_BORROW));
LocusCarcerum(simatic_span_site, MMGR_MINIMUM_SECURITY(simatic_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_simatic_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&simatic_span_site.simatic_span_cells, PROTOCORE_SIMATIC_BORROW);
    }
    return s_own.borrow;
}

void protocore_simatic_bcc_3964r(const embed_u8 *work);
void protocore_simatic_build_block_3964r(const embed_u8 *work);

void protocore_simatic_bcc_3964r(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = SimaticV.bcc_3964r_args.data;
    embed_word len = SimaticV.bcc_3964r_args.len;

    embed_u8 x = 0;
    for (embed_word i = 0; i < len; i++)
    {
        x ^= data[i];
    }
    SimaticV.value = x;
}

void protocore_simatic_build_block_3964r(const embed_u8 *work)
{
    embed_u8 *buf = SimaticV.build_block_3964r_args.buf;
    embed_word cap = SimaticV.build_block_3964r_args.cap;
    const embed_u8 *data = SimaticV.build_block_3964r_args.data;
    embed_word len = SimaticV.build_block_3964r_args.len;
    embed_bool with_bcc = SimaticV.build_block_3964r_args.with_bcc;

    if (!buf || (!data && len))
    {
        SimaticV.n = 0;
        return;
    }
    embed_word o = 0;
    for (embed_word i = 0; i < len; i++)
    {
        if (o >= cap)
        {
            SimaticV.n = 0;
            return;
        }
        buf[o++] = data[i];
        if (data[i] == SIMATIC_DLE) // transparency: a DLE of the payload goes out two times
        {
            if (o >= cap)
            {
                SimaticV.n = 0;
                return;
            }
            buf[o++] = SIMATIC_DLE;
        }
    }
    if (o + 2 > cap)
    {
        SimaticV.n = 0;
        return;
    }
    buf[o++] = SIMATIC_DLE;
    buf[o++] = SIMATIC_ETX;
    if (with_bcc)
    {
        if (o >= cap)
        {
            SimaticV.n = 0;
            return;
        }
        SimaticV.bcc_3964r_args.data = buf;
        SimaticV.bcc_3964r_args.len = o;
        protocore_simatic_bcc_3964r(work);
        buf[o] = SimaticV.value; // XOR over the stuffed data + DLE ETX
        o++;
    }
    SimaticV.n = o;
}

// Append one destuffed payload byte; false when the caller's buffer is full.
static embed_bool put_byte(embed_u8 *out, embed_word out_cap, embed_word *oo, embed_u8 b)
{
    if (*oo >= out_cap)
    {
        return EMBED_FALSE;
    }
    out[(*oo)++] = b;
    return EMBED_TRUE;
}

// The operands the private helpers below read, all of them: the widest set any one caller supplies.
typedef struct
{
    const embed_u8 *buf;  ///< the block that the parse walks
    Simatic3964Ctx *link; ///< the caller's link, for the receive-side chain
    embed_word i;         ///< the position of the walk after the DLE ETX
    embed_word len;       ///< the block length
    embed_u32 now_ms;     ///< the instant a received byte arrived
    embed_bool with_bcc;  ///< the "R" (BCC) variant
    embed_u8 b;           ///< the received byte
} SimaticCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SIMATIC_OFF_CTX 0u
EMBED_STATIC_ASSERT(SIMATIC_OFF_CTX + EMBED_SIZEOF(SimaticCtx) <= PROTOCORE_SIMATIC_BORROW,
                    "PROTOCORE_SIMATIC_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    SIMATIC_OFF_CTX % EMBED_ALIGNOF(SimaticCtx) == 0,
    "SIMATIC_OFF_CTX is not a multiple of alignof(SimaticCtx) - SIMATIC_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SIMATIC_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SimaticCtx *)(const void *)((w) + SIMATIC_OFF_CTX),                                   \
        default: (SimaticCtx *)(void *)((w) + SIMATIC_OFF_CTX))

// The walk is past the DLE ETX. The BCC must be the next octet, and it must match the XOR over the stuffed data and the
// DLE ETX.
static embed_bool bcc_ok(embed_u8 *work)
{
    if (!SIMATIC_CTX(work)->with_bcc)
    {
        return EMBED_TRUE;
    }
    if (SIMATIC_CTX(work)->i >= SIMATIC_CTX(work)->len)
    {
        return EMBED_FALSE; // no BCC
    }
    SimaticV.bcc_3964r_args.data = SIMATIC_CTX(work)->buf;
    SimaticV.bcc_3964r_args.len = SIMATIC_CTX(work)->i;
    protocore_simatic_bcc_3964r(work);
    return SimaticV.value == SIMATIC_CTX(work)->buf[SIMATIC_CTX(work)->i];
}

void protocore_simatic_parse_block_3964r(embed_u8 *work)
{
    const embed_u8 *buf = SimaticV.parse_block_3964r_args.buf;
    embed_word len = SimaticV.parse_block_3964r_args.len;
    embed_bool with_bcc = SimaticV.parse_block_3964r_args.with_bcc;
    embed_u8 *out = SimaticV.parse_block_3964r_args.out;
    embed_word out_cap = SimaticV.parse_block_3964r_args.out_cap;
    embed_word *out_len = SimaticV.parse_block_3964r_args.out_len;

    if (!buf || !out || !out_len)
    {
        SimaticV.ok = EMBED_FALSE;
        return;
    }
    embed_word oo = 0;
    embed_word i = 0;
    while (i < len)
    {
        embed_u8 b = buf[i];
        if (b != SIMATIC_DLE)
        {
            if (!put_byte(out, out_cap, &oo, b))
            {
                SimaticV.ok = EMBED_FALSE;
                return;
            }
            i++;
            continue;
        }
        if (i + 1 >= len)
        {
            SimaticV.ok = EMBED_FALSE; // the block ends after a DLE
            return;
        }
        embed_u8 n = buf[i + 1];
        if (n == SIMATIC_DLE) // doubled -> one literal DLE
        {
            if (!put_byte(out, out_cap, &oo, SIMATIC_DLE))
            {
                SimaticV.ok = EMBED_FALSE;
                return;
            }
            i += 2;
            continue;
        }
        if (n != SIMATIC_ETX)
        {
            SimaticV.ok = EMBED_FALSE; // DLE + illegal control byte
            return;
        }
        i += 2; // terminator
        SIMATIC_CTX(work)->buf = buf;
        SIMATIC_CTX(work)->i = i;
        SIMATIC_CTX(work)->len = len;
        SIMATIC_CTX(work)->with_bcc = with_bcc;
        if (!bcc_ok(work))
        {
            SimaticV.ok = EMBED_FALSE;
            return;
        }
        *out_len = oo;
        SimaticV.ok = EMBED_TRUE;
        return;
    }
    SimaticV.ok = EMBED_FALSE; // no DLE ETX terminator
}

// ---------------------------------------------------------------------------
// 3964R link state machine
// ---------------------------------------------------------------------------

static inline void emit(Simatic3964Ctx *ctx, embed_u8 b)
{
    if (ctx->tx)
    {
        ctx->tx(ctx->user, b);
    }
}

static void send_stx_await_conn(Simatic3964Ctx *ctx, embed_u32 now_ms)
{
    emit(ctx, SIMATIC_STX);
    ctx->state = SIMATIC3964_STATE_TX_AWAIT_CONN;
    ctx->deadline_ms = now_ms + PROTOCORE_SIMATIC_QVZ_MS;
}

static void send_block(Simatic3964Ctx *ctx, embed_u32 now_ms)
{
    for (embed_word i = 0; i < ctx->txlen; i++)
    {
        emit(ctx, ctx->txbuf[i]);
    }
    ctx->state = SIMATIC3964_STATE_TX_AWAIT_END;
    ctx->deadline_ms = now_ms + PROTOCORE_SIMATIC_QVZ_MS;
}

static void begin_receive(Simatic3964Ctx *ctx, embed_u32 now_ms)
{
    emit(ctx, SIMATIC_DLE); // ready
    ctx->state = SIMATIC3964_STATE_RX_COLLECT;
    ctx->rxpos = 0;
    ctx->prev_dle = EMBED_FALSE;
    ctx->await_bcc = EMBED_FALSE;
    ctx->deadline_ms = now_ms + PROTOCORE_SIMATIC_ZVZ_MS;
}

// The receive ends. CP 341 "Initialization Conflict": the device with the lower priority withdraws its send request,
// and it can execute the request once the connection ends. Thus a withdrawn block starts again here, with no call of
// the user.
static void end_receive(Simatic3964Ctx *ctx, embed_u32 now_ms)
{
    ctx->state = SIMATIC3964_STATE_IDLE;
    if (ctx->withdrawn)
    {
        ctx->withdrawn = EMBED_FALSE;
        send_stx_await_conn(ctx, now_ms);
    }
}

void protocore_simatic_init_3964r(const embed_u8 *work)
{
    (void)work;
    Simatic3964Ctx *ctx = SimaticV.init_3964r_args.ctx;
    embed_bool high_priority = SimaticV.init_3964r_args.high_priority;
    embed_bool with_bcc = SimaticV.init_3964r_args.with_bcc;
    Simatic3964TxFn tx = SimaticV.init_3964r_args.tx;
    Simatic3964RxFn rx = SimaticV.init_3964r_args.rx;
    void *user = SimaticV.init_3964r_args.user;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx, .val = 0, .bytes = EMBED_SIZEOF(*ctx));
    ctx->state = SIMATIC3964_STATE_IDLE;
    ctx->high_priority = high_priority;
    ctx->with_bcc = with_bcc;
    ctx->tx = tx;
    ctx->rx = rx;
    ctx->user = user;
}

void protocore_simatic_send_3964r(const embed_u8 *work)
{
    Simatic3964Ctx *ctx = SimaticV.send_3964r_args.ctx;
    const embed_u8 *data = SimaticV.send_3964r_args.data;
    embed_word len = SimaticV.send_3964r_args.len;
    embed_u32 now_ms = SimaticV.send_3964r_args.now_ms;

    if (ctx->state != SIMATIC3964_STATE_IDLE)
    {
        SimaticV.ok = EMBED_FALSE;
        return;
    }
    SimaticV.build_block_3964r_args.buf = ctx->txbuf;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(ctx->txbuf);
    SimaticV.build_block_3964r_args.data = data;
    SimaticV.build_block_3964r_args.len = len;
    SimaticV.build_block_3964r_args.with_bcc = ctx->with_bcc;
    protocore_simatic_build_block_3964r(work);
    embed_word n = SimaticV.n;
    if (n == 0)
    {
        SimaticV.ok = EMBED_FALSE;
        return;
    }
    ctx->txlen = n;
    ctx->block_retries = 0;
    ctx->conn_retries = 0;
    send_stx_await_conn(ctx, now_ms);
    SimaticV.ok = EMBED_TRUE;
}

static void deliver_or_nak(embed_u8 *work)
{
    Simatic3964Ctx *ctx = SIMATIC_CTX(work)->link;
    embed_u8 out[PROTOCORE_SIMATIC_BLOCK_MAX];
    embed_word olen = 0;
    SimaticV.parse_block_3964r_args.buf = ctx->rxbuf;
    SimaticV.parse_block_3964r_args.len = ctx->rxpos;
    SimaticV.parse_block_3964r_args.with_bcc = ctx->with_bcc;
    SimaticV.parse_block_3964r_args.out = out;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    protocore_simatic_parse_block_3964r(work);
    SimaticV.parse_block_3964r_args.out_len = EMBED_NULL;
    SimaticV.parse_block_3964r_args.out = EMBED_NULL;
    if (SimaticV.ok)
    {
        emit(ctx, SIMATIC_DLE); // ack the received block
        // The receive ends before the callback. A user answers a request from inside rx, as an RK512 FETCH with its
        // reaction, and Simatic.send_3964r needs an idle link. It refuses the answer while a withdrawn block goes.
        end_receive(ctx, SIMATIC_CTX(work)->now_ms);
        if (ctx->rx)
        {
            ctx->rx(ctx->user, out, olen);
        }
    }
    else
    {
        emit(ctx, SIMATIC_NAK); // bad framing / BCC
        end_receive(ctx, SIMATIC_CTX(work)->now_ms);
    }
}

static void rx_collect_byte(embed_u8 *work)
{
    Simatic3964Ctx *ctx = SIMATIC_CTX(work)->link;
    embed_u8 b = SIMATIC_CTX(work)->b;
    embed_u32 now_ms = SIMATIC_CTX(work)->now_ms;
    if (ctx->rxpos >= EMBED_SIZEOF(ctx->rxbuf))
    {
        emit(ctx, SIMATIC_NAK); // overflow -> reject
        end_receive(ctx, now_ms);
        return;
    }
    ctx->rxbuf[ctx->rxpos++] = b;
    ctx->deadline_ms = now_ms + PROTOCORE_SIMATIC_ZVZ_MS;

    if (ctx->await_bcc) // this byte was the BCC that follows DLE ETX
    {
        SIMATIC_CTX(work)->link = ctx;
        deliver_or_nak(work);
        return;
    }
    if (ctx->prev_dle)
    {
        ctx->prev_dle = EMBED_FALSE;
        if (b == SIMATIC_DLE)
        {
            return; // doubled literal DLE
        }
        if (b == SIMATIC_ETX)
        {
            if (ctx->with_bcc)
            {
                ctx->await_bcc = EMBED_TRUE; // one more byte (BCC) then finalize
            }
            else
            {
                SIMATIC_CTX(work)->link = ctx;
                deliver_or_nak(work);
            }
            return;
        }
        // DLE + illegal control byte -> framing error
        emit(ctx, SIMATIC_NAK);
        end_receive(ctx, now_ms);
        return;
    }
    if (b == SIMATIC_DLE)
    {
        ctx->prev_dle = EMBED_TRUE;
    }
}

void protocore_simatic_rx_byte_3964r(embed_u8 *work)
{
    Simatic3964Ctx *ctx = SimaticV.rx_byte_3964r_args.ctx;
    embed_u8 b = SimaticV.rx_byte_3964r_args.b;
    embed_u32 now_ms = SimaticV.rx_byte_3964r_args.now_ms;

    switch (ctx->state)
    {
    case SIMATIC3964_STATE_IDLE:
        if (b == SIMATIC_STX)
        {
            begin_receive(ctx, now_ms);
        }
        break;
    case SIMATIC3964_STATE_TX_AWAIT_CONN:
        if (b == SIMATIC_DLE) // connect acknowledged
        {
            send_block(ctx, now_ms);
        }
        else if (b == SIMATIC_STX) // collision: low-priority station yields to receive
        {
            if (!ctx->high_priority)
            {
                ctx->withdrawn = EMBED_TRUE;
                begin_receive(ctx, now_ms);
            }
            // A station of high priority ignores it, and continues to expect its connect DLE. The partner yields.
        }
        else if (b == SIMATIC_NAK)
        {
            if (++ctx->conn_retries < SIMATIC_MAX_CONN_RETRY)
            {
                send_stx_await_conn(ctx, now_ms);
            }
            else
            {
                ctx->state = SIMATIC3964_STATE_IDLE; // give up
            }
        }
        break;
    case SIMATIC3964_STATE_TX_AWAIT_END:
        if (b == SIMATIC_DLE) // block acknowledged -> done
        {
            ctx->state = SIMATIC3964_STATE_IDLE;
        }
        else if (b == SIMATIC_NAK)
        {
            if (++ctx->block_retries < SIMATIC_MAX_BLOCK_RETRY)
            {
                send_stx_await_conn(ctx, now_ms); // repeat the block (from STX)
            }
            else
            {
                ctx->state = SIMATIC3964_STATE_IDLE;
            }
        }
        break;
    case SIMATIC3964_STATE_RX_COLLECT:
    default:
        SIMATIC_CTX(work)->link = ctx;
        SIMATIC_CTX(work)->b = b;
        SIMATIC_CTX(work)->now_ms = now_ms;
        rx_collect_byte(work);
        break;
    }
}

void protocore_simatic_tick_3964r(const embed_u8 *work)
{
    (void)work;
    Simatic3964Ctx *ctx = SimaticV.tick_3964r_args.ctx;
    embed_u32 now_ms = SimaticV.tick_3964r_args.now_ms;

    if (ctx->state == SIMATIC3964_STATE_IDLE)
    {
        return;
    }
    if ((embed_i32)(now_ms - ctx->deadline_ms) < 0)
    {
        return; // not yet expired
    }
    switch (ctx->state)
    {
    case SIMATIC3964_STATE_TX_AWAIT_CONN:
        if (++ctx->conn_retries < SIMATIC_MAX_CONN_RETRY)
        {
            send_stx_await_conn(ctx, now_ms);
        }
        else
        {
            ctx->state = SIMATIC3964_STATE_IDLE;
        }
        break;
    case SIMATIC3964_STATE_TX_AWAIT_END:
        if (++ctx->block_retries < SIMATIC_MAX_BLOCK_RETRY)
        {
            send_stx_await_conn(ctx, now_ms);
        }
        else
        {
            ctx->state = SIMATIC3964_STATE_IDLE;
        }
        break;
    case SIMATIC3964_STATE_RX_COLLECT:
    default:
        emit(ctx, SIMATIC_NAK); // ZVZ inter-char timeout -> abort receive
        end_receive(ctx, now_ms);
        break;
    }
}

void protocore_simatic_idle_3964r(const embed_u8 *work)
{
    (void)work;
    const Simatic3964Ctx *ctx = SimaticV.idle_3964r_args.ctx;

    SimaticV.ok = ctx->state == SIMATIC3964_STATE_IDLE;
}

// ---------------------------------------------------------------------------
// RK512 telegrams (big-endian words). Field ORDER + BE encoding are the spec invariants; the exact
// command / area byte values are verify-against-the-CP-manual (noted in the header + roadmap).
// ---------------------------------------------------------------------------

// Request header: [cmd, coord=0, area, dbnr, addr_hi, addr_lo, count_hi, count_lo]  (8 bytes)
#define RK512_HDR_LEN 8

void protocore_simatic_build_send_rk512(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = SimaticV.build_send_rk512_args.buf;
    embed_word cap = SimaticV.build_send_rk512_args.cap;
    Rk512Area area = SimaticV.build_send_rk512_args.area;
    embed_u8 dbnr = SimaticV.build_send_rk512_args.dbnr;
    embed_u16 addr = SimaticV.build_send_rk512_args.addr;
    const embed_u16 *words = SimaticV.build_send_rk512_args.words;
    embed_u16 wcount = SimaticV.build_send_rk512_args.wcount;

    if (!buf || (!words && wcount))
    {
        SimaticV.n = 0;
        return;
    }
    embed_word need = RK512_HDR_LEN + (embed_word)wcount * 2;
    if (need > cap)
    {
        SimaticV.n = 0;
        return;
    }
    buf[0] = (embed_u8)RK512_CMD_SEND;
    buf[1] = 0x00; // coordination / follow-up flag (single block)
    buf[2] = (embed_u8)area;
    buf[3] = dbnr;
    wr_u16(buf + 4, addr);
    wr_u16(buf + 6, wcount);
    for (embed_u16 i = 0; i < wcount; i++)
    {
        wr_u16(buf + RK512_HDR_LEN + (embed_word)i * 2, words[i]);
    }
    SimaticV.n = need;
}

void protocore_simatic_build_fetch_rk512(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = SimaticV.build_fetch_rk512_args.buf;
    embed_word cap = SimaticV.build_fetch_rk512_args.cap;
    Rk512Area area = SimaticV.build_fetch_rk512_args.area;
    embed_u8 dbnr = SimaticV.build_fetch_rk512_args.dbnr;
    embed_u16 addr = SimaticV.build_fetch_rk512_args.addr;
    embed_u16 wcount = SimaticV.build_fetch_rk512_args.wcount;

    if (!buf || cap < RK512_HDR_LEN)
    {
        SimaticV.n = 0;
        return;
    }
    buf[0] = (embed_u8)RK512_CMD_FETCH;
    buf[1] = 0x00;
    buf[2] = (embed_u8)area;
    buf[3] = dbnr;
    wr_u16(buf + 4, addr);
    wr_u16(buf + 6, wcount);
    SimaticV.n = RK512_HDR_LEN;
}

// Reaction: [cmd=REACTION, status_hi, status_lo]  (+ FETCH-response data words appended by the caller)
void protocore_simatic_build_reaction_rk512(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = SimaticV.build_reaction_rk512_args.buf;
    embed_word cap = SimaticV.build_reaction_rk512_args.cap;
    embed_u16 status = SimaticV.build_reaction_rk512_args.status;

    if (!buf || cap < 3)
    {
        SimaticV.n = 0;
        return;
    }
    buf[0] = (embed_u8)RK512_CMD_REACTION;
    wr_u16(buf + 1, status);
    SimaticV.n = 3;
}

static embed_bool area_valid(embed_u8 a)
{
    return a >= (embed_u8)RK512_AREA_DB && a <= (embed_u8)RK512_AREA_TB;
}

void protocore_simatic_parse_header_rk512(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = SimaticV.parse_header_rk512_args.buf;
    embed_word len = SimaticV.parse_header_rk512_args.len;
    Rk512Header *out = SimaticV.parse_header_rk512_args.out;

    if (!buf || !out || len < RK512_HDR_LEN)
    {
        SimaticV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 cmd = buf[0];
    if (cmd != (embed_u8)RK512_CMD_SEND && cmd != (embed_u8)RK512_CMD_FETCH)
    {
        SimaticV.ok = EMBED_FALSE;
        return;
    }
    if (!area_valid(buf[2]))
    {
        SimaticV.ok = EMBED_FALSE;
        return;
    }
    out->cmd = (Rk512Cmd)cmd;
    out->area = (Rk512Area)buf[2];
    out->dbnr = buf[3];
    out->addr = rd_u16(buf + 4);
    out->count = rd_u16(buf + 6);
    SimaticV.ok = EMBED_TRUE;
}

void protocore_simatic_parse_reaction_rk512(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = SimaticV.parse_reaction_rk512_args.buf;
    embed_word len = SimaticV.parse_reaction_rk512_args.len;
    embed_u16 *status = SimaticV.parse_reaction_rk512_args.status;
    const embed_u8 **data = SimaticV.parse_reaction_rk512_args.data;
    embed_word *dlen = SimaticV.parse_reaction_rk512_args.dlen;

    if (!buf || !status || len < 3)
    {
        SimaticV.ok = EMBED_FALSE;
        return;
    }
    if (buf[0] != (embed_u8)RK512_CMD_REACTION)
    {
        SimaticV.ok = EMBED_FALSE;
        return;
    }
    *status = rd_u16(buf + 1);
    if (data)
    {
        *data = (len > 3) ? buf + 3 : EMBED_NULL;
    }
    if (dlen)
    {
        *dlen = len - 3;
    }
    SimaticV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
SimaticVars SimaticV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SIMATIC
