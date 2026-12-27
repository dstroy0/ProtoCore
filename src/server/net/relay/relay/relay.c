// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file relay.c
 * @brief TCP and DNAT byte pump implementation. The header of this module gives the contract.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_RELAY

#include "memoria_operor/memoria_operor.h"
#include "server/net/relay/relay/relay.h"

EMBED_BEGIN_DECLS

// Read one chunk from src without a block, and forward it to dst. Sets *src_eof on a src seam error.
// Returns -1 on a dst send error, else 0. A zero-length read does not change the buffers.
static int pump_refill(protocore_relay_end *src, protocore_relay_end *dst, embed_u8 *buf, embed_u16 *len,
                       embed_u16 *off, embed_bool *src_eof, embed_u32 *counter)
{
    int r = src->recv(src->ctx, buf, PROTOCORE_RELAY_BUF);
    if (r < 0)
    {
        *src_eof = EMBED_TRUE;
        return 0;
    }
    if (r > 0)
    {
        *len = (embed_u16)r;
        int s = dst->send(dst->ctx, buf, *len);
        if (s < 0)
        {
            return -1;
        }
        *off = (embed_u16)s;
        *counter += (embed_u32)s;
    }
    return 0;
}

// Pump one direction (src -> dst) one pass without a block: flush pending bytes, then read more.
// @param dst_shut_sent  the "shutdown already called" flag for @p dst, the peer that receives no more
//                       after this direction stops. Returns -1 on a seam error, else 0.
static int pump(protocore_relay_end *src, protocore_relay_end *dst, embed_u8 *buf, embed_u16 *len, embed_u16 *off,
                embed_bool *src_eof, embed_bool *dir_done, embed_bool *dst_shut_sent, embed_u32 *counter)
{
    if (*dir_done)
    {
        return 0;
    }

    // 1. flush whatever is already buffered for dst
    if (*off < *len)
    {
        int s = dst->send(dst->ctx, buf + *off, (embed_word)(*len - *off));
        if (s < 0)
        {
            return -1;
        }
        *off = (embed_u16)(*off + s);
        *counter += (embed_u32)s;
    }

    // 2. The buffer is empty. Read more from src, unless src is at EOF. Then send it at once. Thus one
    //    step moves data end to end.
    if (*off >= *len)
    {
        *off = 0;
        *len = 0;
        if (!*src_eof && pump_refill(src, dst, buf, len, off, src_eof, counter) < 0)
        {
            return -1;
        }
    }

    // 3. This direction stops when src is at EOF and the buffer has nothing to flush.
    if (*src_eof && *off >= *len)
    {
        *dir_done = EMBED_TRUE;
        // This block runs once for each direction. The guard at the top of the pump returns when *dir_done is
        // true, and the line above sets it. Thus the shutdown seam of dst gets one call at most.
        if (dst->shutdown)
        {
            dst->shutdown(dst->ctx); // send the half-close on to the peer that receives no more
            *dst_shut_sent = EMBED_TRUE;
        }
    }
    return 0;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_relay_init(const embed_u8 *work)
{
    (void)work;
    protocore_relay *r = RelayV.init_args.r;
    const protocore_relay_end *client = RelayV.init_args.client;
    const protocore_relay_end *origin = RelayV.init_args.origin;

    if (!r || !client || !origin)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = r, .val = 0, .bytes = EMBED_SIZEOF(*r));
    r->a = *client;
    r->b = *origin;
}

void protocore_relay_step(const embed_u8 *work)
{
    (void)work;
    protocore_relay *r = RelayV.step_args.r;

    if (!r)
    {
        RelayV.status = PROTOCORE_RELAY_ERROR;
        return;
    }
    // a -> b: dst is b. Thus b's shutdown fires when this direction finishes
    if (pump(&r->a, &r->b, r->buf_a2b, &r->a2b_len, &r->a2b_off, &r->a_eof, &r->a2b_done, &r->b_shut_sent,
             &r->bytes_a2b) < 0)
    {
        RelayV.status = PROTOCORE_RELAY_ERROR;
        return;
    }
    // b -> a: dst is a
    if (pump(&r->b, &r->a, r->buf_b2a, &r->b2a_len, &r->b2a_off, &r->b_eof, &r->b2a_done, &r->a_shut_sent,
             &r->bytes_b2a) < 0)
    {
        RelayV.status = PROTOCORE_RELAY_ERROR;
        return;
    }

    RelayV.status = (r->a2b_done && r->b2a_done) ? PROTOCORE_RELAY_DONE : PROTOCORE_RELAY_RUNNING;
}

void protocore_relay_note_eof(const embed_u8 *work)
{
    (void)work;
    protocore_relay *r = RelayV.note_eof_args.r;
    embed_bool origin = RelayV.note_eof_args.origin;

    if (!r)
    {
        return;
    }
    // The next protocore_relay_step drains that source's buffered bytes, then finishes its direction.
    if (origin)
    {
        r->b_eof = EMBED_TRUE;
    }
    else
    {
        r->a_eof = EMBED_TRUE;
    }
}

/** @brief The operands and the outcome. */
RelayVars RelayV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_RELAY
