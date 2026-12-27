// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_peer_conn.c
 * @brief The block that a host suite binds to the entries of the connection pool that it sets up by hand.
 *
 * The peer is below the TCP transport, and this file is the only part of the host setup that knows the
 * transport. Thus only an env that builds the transport takes it.
 */

#include "test/core_setup/hal/host/host_peer.h"

#include "network_drivers/transport/tcp/common/common.h"     // conn_pool: the entries that hold the block
#include "network_drivers/transport/tcp/protocol/protocol.h" // lowlevel_sent_cb: the sent callback of the transport

EMBED_BEGIN_DECLS

// The block that each entry set up by hand holds. The peer drops its connections at a reset, and the next call
// then finds no connection for it and opens one.
static protocore_pcb *s_shared;

// A case sets each entry of the pool up by hand, and no accept wires the callbacks of the transport on the block. The
// sent callback of the transport finishes a close on the ACK of the last octet. Thus the block gives each ACK to
// that callback, once for each entry that holds the block.
static protocore_net_err host_peer_conn_sent(void *arg, protocore_pcb *pcb, embed_u16 len)
{
    (void)arg;
    for (embed_u8 i = 0u; i < MAX_CONNS; i++)
    {
        if (conn_pool[i].pcb == pcb)
        {
            (void)lowlevel_sent_cb(&conn_pool[i], pcb, len);
        }
    }
    return PROTOCORE_NET_OK;
}

// A case binds each entry it sets up by hand to this one block, as the case needs only "this entry has a block".
// Thus the call gives one connection, and opens it again only when the one it gave went away.
protocore_pcb *protocore_net_host_pcb(void)
{
    host_peer_pump();
    const int open = host_peer_conn_of(s_shared);
    // The close of the transport clears the callbacks of the block before its FIN goes out. Thus a block that lost
    // the sent callback of this file had its close, also while the peer has no FIN from it yet.
    const embed_bool live = (embed_bool)(s_shared != EMBED_NULL && s_shared->on_sent == host_peer_conn_sent);
    if (open >= 0 && live && !host_peer_fin_seen(open))
    {
        return s_shared;
    }
    s_shared = host_peer_test_open();
    if (s_shared != EMBED_NULL)
    {
        protocore_net_on_sent(s_shared, host_peer_conn_sent);
#if PROTOCORE_TCP_NODELAY
        // The block carries what the accept of the transport gives a connection: the Nagle algorithm is off.
        protocore_net_nagle_disable(s_shared);
#endif
    }
    return s_shared;
}

EMBED_END_DECLS
