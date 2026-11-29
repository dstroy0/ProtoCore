// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file relay.c
 * @brief TCP relay / DNAT byte pump implementation (see relay.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_RELAY

#include "memoria_operor/memoria_operor.h"
#include "server/net/relay/relay/relay.h"

EMBED_BEGIN_DECLS

// Read one non-blocking chunk from src and forward it to dst. Sets *src_eof on a src seam error;
// returns -1 on a dst send error, else 0. A zero-length read leaves the buffers untouched.
static int pump_refill(protocore_relay_end *src, protocore_relay_end *dst, uint8_t *buf, uint16_t *len, uint16_t *off,
                       embed_bool *src_eof, uint32_t *counter)
{
    int r = src->recv(src->ctx, buf, PROTOCORE_RELAY_BUF);
    if (r < 0)
    {
        *src_eof = EMBED_TRUE;
        return 0;
    }
    if (r > 0)
    {
        *len = (uint16_t)r;
        int s = dst->send(dst->ctx, buf, *len);
        if (s < 0)
        {
            return -1;
        }
        *off = (uint16_t)s;
        *counter += (uint32_t)s;
    }
    return 0;
}

// Pump one direction (src -> dst) one non-blocking pass: flush pending bytes, then read more.
// @param dst_shut_sent  the "shutdown already called" flag for @p dst (the peer that stops receiving
//                       once this direction finishes). Returns -1 on a seam error, else 0.
static int pump(protocore_relay_end *src, protocore_relay_end *dst, uint8_t *buf, uint16_t *len, uint16_t *off,
                embed_bool *src_eof, embed_bool *dir_done, embed_bool *dst_shut_sent, uint32_t *counter)
{
    if (*dir_done)
    {
        return 0;
    }

    // 1. flush whatever is already buffered for dst
    if (*off < *len)
    {
        int s = dst->send(dst->ctx, buf + *off, (size_t)(*len - *off));
        if (s < 0)
        {
            return -1;
        }
        *off = (uint16_t)(*off + s);
        *counter += (uint32_t)s;
    }

    // 2. buffer drained: read more from src (unless it already hit EOF), then try to send it right
    //    away so one step moves data end to end
    if (*off >= *len)
    {
        *off = 0;
        *len = 0;
        if (!*src_eof && pump_refill(src, dst, buf, len, off, src_eof, counter) < 0)
        {
            return -1;
        }
    }

    // 3. this direction is finished once src is at EOF and nothing is left to flush
    if (*src_eof && *off >= *len)
    {
        *dir_done = EMBED_TRUE;
        // The `!*dst_shut_sent` == false side is unreachable: *dst_shut_sent is written only inside
        // this block (right below), which can execute at most once per direction over a protocore_relay's
        // lifetime - *dir_done just went true on the line above, and the guard at the top of this
        // function (`if (*dir_done) return 0;`) skips this whole block on every later call for that
        // direction. protocore_relay_init() zero-fills the struct. Thus *dst_shut_sent starts false, and
        // nothing outside this block (and outside protocore_relay_init's memset) ever writes it. So on
        // this - the only - entry, *dst_shut_sent cannot already be true.
        if (dst->shutdown && !*dst_shut_sent)
        {
            dst->shutdown(dst->ctx); // propagate the half-close to the peer that stops receiving
            *dst_shut_sent = EMBED_TRUE;
        }
    }
    return 0;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_relay_init(const uint8_t *work)
{
    (void)work;
    protocore_relay *r = RelayV.init_args.r;
    const protocore_relay_end *client = RelayV.init_args.client;
    const protocore_relay_end *origin = RelayV.init_args.origin;

    if (!r || !client || !origin)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = r, .val = 0, .bytes = sizeof(*r));
    r->a = *client;
    r->b = *origin;
}

void protocore_relay_step(const uint8_t *work)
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

void protocore_relay_note_eof(const uint8_t *work)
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
