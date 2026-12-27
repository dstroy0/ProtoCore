// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file conn_io.h
 * @brief Calls of the connection pool for a service that reads whole frames from a connection.
 *
 * The transport owns the receive ring. A service never indexes the ring and never moves its tail. Each function sets
 * the operands of one call of ::ConnPool, makes the call, and gives its outcome.
 */

#ifndef PROTOCORE_CONN_IO_H
#define PROTOCORE_CONN_IO_H

#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"

/** @brief The octets that wait in the receive ring of connection @p slot. */
static inline embed_word conn_io_available(embed_u8 slot)
{
    ConnPoolV.slot = slot;
    ConnPool.available(protocore_conn_pool_span());
    return ConnPoolV.n;
}

/** @brief Copies @p len octets of the ring at offset @p off to @p dst. The octets stay in the ring. */
static inline void conn_io_peek(embed_u8 slot, embed_word off, embed_u8 *dst, embed_word len)
{
    ConnPoolV.slot = slot;
    ConnPoolV.io.off = off;
    ConnPoolV.io.buf = dst;
    ConnPoolV.io.count = len;
    ConnPool.peek(protocore_conn_pool_span());
}

/** @brief Drops @p len octets from the front of the ring. */
static inline void conn_io_consume(embed_u8 slot, embed_word len)
{
    ConnPoolV.slot = slot;
    ConnPoolV.io.count = len;
    ConnPool.consume(protocore_conn_pool_span());
}

/** @brief Sends @p len octets of @p data on an active connection, and flushes them. */
static inline void conn_io_send(embed_u8 slot, const void *data, embed_word len)
{
    ConnPoolV.slot = slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok || len == 0)
    {
        return;
    }
    ConnPoolV.slot = slot;
    ConnPoolV.io.data = data;
    ConnPoolV.io.len = (embed_u16)len; // Explicit cast narrows a length that the frame buffer of the caller bounds
    ConnPool.send(protocore_conn_pool_span());
    ConnPoolV.slot = slot;
    ConnPool.flush(protocore_conn_pool_span());
}

/** @brief Closes connection @p slot. The transport detaches it and frees its entry. */
static inline void conn_io_close(embed_u8 slot)
{
    ConnPoolV.slot = slot;
    ConnPool.close(protocore_conn_pool_span());
}

#endif // PROTOCORE_CONN_IO_H
