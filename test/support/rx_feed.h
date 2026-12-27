// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// Feed bytes into a connection's rx ring, the way the wire would.

#ifndef PROTOCORE_TEST_RX_FEED_H
#define PROTOCORE_TEST_RX_FEED_H

// TcpConn, conn_pool and RX_BUF_SIZE, named here and not left to the includer: a suite that
// pulled them in through some other header broke the moment they moved to common.h.
#include "network_drivers/transport/tcp/common/common.h"
#include "rx_feed.h"

// Lay connection @p c's ring fresh and empty, with nothing owed to the window.
static inline void rx_reset(TcpConn *c)
{
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &c->rx, .buf = c->rx_buffer, .capacity = RX_BUF_SIZE,
                     .segment_count = 1u);
    c->rx_unacked = 0;
}

// Lay connection @p c's ring when no pool init reached it. A laid ring holds its buffer's
// address. Thus a ring of all zero bytes is one nothing has laid.
static inline void rx_ensure(TcpConn *c)
{
    for (embed_word i = 0; i < EMBED_SIZEOF(c->rx.opaque); i++)
    {
        if (c->rx.opaque[i] != 0u)
        {
            return;
        }
    }
    rx_reset(c);
}

// Append the byte @p b to connection @p c's ring, the way the wire would.
static inline void rx_put(TcpConn *c, embed_u8 b)
{
    rx_ensure(c);
    (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &c->rx, .src = &b, .bytes = 1u);
}

// The bytes waiting in connection @p c's ring.
static inline embed_word rx_used(TcpConn *c)
{
    rx_ensure(c);
    return EMBED_CALL(anularis.available, AnularisCfg, .ring = &c->rx);
}

// The bytes connection @p c's ring still has room for.
static inline embed_word rx_vacant(TcpConn *c)
{
    rx_ensure(c);
    return EMBED_CALL(anularis.vacant, AnularisCfg, .ring = &c->rx);
}

// Advance connection @p c's empty ring by @p n bytes. Thus the next bytes land @p n past where they would have.
static inline void rx_advance(TcpConn *c, embed_word n)
{
    for (embed_word i = 0; i < n; i++)
    {
        rx_put(c, 0u);
    }
    EMBED_CALL(anularis.consume, AnularisCfg, .ring = &c->rx, .bytes = n);
}

// Take the next byte from connection @p c's ring, or 0 when it is empty.
static inline embed_u8 rx_take(TcpConn *c)
{
    embed_u8 b = 0u;
    rx_ensure(c);
    (void)EMBED_CALL(anularis.read_byte, AnularisCfg, .ring = &c->rx, .dst = &b);
    return b;
}

// Append @p len bytes to slot @p slot's rx ring.
static inline void push_bytes(embed_u8 slot, const embed_u8 *b, embed_word len)
{
    TcpConn *c = &conn_pool[slot];
    for (embed_word i = 0; i < len; i++)
    {
        rx_put(c, b[i]);
    }
}

// Append the NUL-terminated @p s to slot @p slot's rx ring.
static inline void push_str(embed_u8 slot, const char *s)
{
    embed_word n = 0;
    while (s[n])
    {
        n++;
    }
    push_bytes(slot, (const embed_u8 *)s, n);
}

#endif
