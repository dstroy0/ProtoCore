// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file server.c
 * @brief The server engine: accept a connection, drive it, tear it down.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h"

#if PROTOCORE_ENABLE_SSH

#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/server/server.h"
#include "network_drivers/presentation/ssh/ssh.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "network_drivers/transport/tcp/common/common.h"     // TcpConn, conn_pool: the sockets of the sessions
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the socket that a session closes
#include "network_drivers/transport/tcp/server/server.h"     // TcpListener: the port a forward binds
#include "network_drivers/transport/tcp/tcp.h"
#include "server/clock/clock.h"
#include "server/core/proto_handler/proto_handler.h"
#include "server/core/worker/worker.h"

#if PROTOCORE_ENABLE_SSH_ZLIB
#include "network_drivers/presentation/ssh/transport/comp/comp.h"
#endif

// The state of the listen role (RFC 4253 sec 4.1): a flag for each connection that closes when the
// current pass ends. The binding of a connection to its socket belongs to the network layer.
struct SshServerStorage
{
    volatile embed_bool close[MAX_SSH_CONNS];
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_SERVER_OFF_CTX 0u
EMBED_STATIC_ASSERT(SSH_SERVER_OFF_CTX + sizeof(struct SshServerStorage) <= PROTOCORE_SSH_SERVER_BORROW,
                    "PROTOCORE_SSH_SERVER_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SSH_SERVER_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct SshServerStorage *)(const void *)((w) + SSH_SERVER_OFF_CTX),                    \
        default: (struct SshServerStorage *)(void *)((w) + SSH_SERVER_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_SSH_SERVER_BORROW persistent bytes
} SshServerOwnCtx;
static SshServerOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_server_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_SERVER_BORROW));
LocusCarcerum(ssh_server_span_site, MMGR_MINIMUM_SECURITY(ssh_server_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_ssh_server_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&ssh_server_span_site.ssh_server_span_cells,
                                                             PROTOCORE_SSH_SERVER_BORROW);
    }
    return s_own.span;
}

// ssh_pkt_recv handler: dispatch one decrypted message, remember fatal results.
static void msg_handler(uint8_t i, uint8_t msg_type, const uint8_t *payload, size_t len)
{
    // One read can hold more packets after the one that ends the connection. The server drops each of them. Thus a
    // client gets no more logins from one read than the limit of RFC 4252 sec 4 gives.
    if (SSH_SERVER_CTX(protocore_ssh_server_span())->close[i])
    {
        return;
    }
    if (ssh_transport_dispatch(i, msg_type, payload, len) < 0)
    {
        SSH_SERVER_CTX(protocore_ssh_server_span())->close[i] = EMBED_TRUE;
    }
}

static void net_accept(uint8_t conn_slot);
static void net_rx(uint8_t conn_slot);
static void net_close(uint8_t conn_slot);
static void net_poll(uint8_t conn_slot);

// The SSH connection ProtoHandler (Layer 5 dispatch seam), installed by
// Session.proto->register_builtins() through the accessor. Thus this module carries no dependency on
// the session layer. Designated. Thus a member's position does not decide what it binds to.
static const ProtoHandler s_ssh_handler = {
    .on_accept = net_accept, .on_data = net_rx, .on_close = net_close, .on_poll = net_poll};

void protocore_ssh_server_proto_handler(const uint8_t *work)
{
    (void)work;
    SshServerV.handler = &s_ssh_handler;
}

// ---------------------------------------------------------------------------
// Connection lifecycle
// ---------------------------------------------------------------------------

static void net_accept(uint8_t conn_slot)
{
    TcpConn *conn = &conn_pool[conn_slot];

    // Take a free SSH session entry and bind this socket to it.
    SshNetwork.slot_free(protocore_ssh_network_span());
    const uint8_t j = SshNetworkV.u8;
    if (j != 0xFF)
    {
        SshNetworkV.ssh_slot = j;
        SshNetworkV.handle = (int)conn_slot;
        SshNetworkV.stream.kind = SSH_STREAM_ACCEPTED;
        SshNetwork.claim(protocore_ssh_network_span());
    }
    if (j == 0xFF || SshNetworkV.i32 != 0)
    {
        // No SSH capacity: drop the connection (transport owns the teardown).
        ConnPoolV.slot = conn->id;
        ConnPool.close(protocore_conn_pool_span());
        return;
    }

    conn->proto_slot = j;
    SSH_SERVER_CTX(protocore_ssh_server_span())->close[j] = EMBED_FALSE;

    ssh_transport_init(j);
    ssh_pkt_init(j);
    // An inbound accept took this entry. Thus it is the server end. The role selects the keys of the
    // direction that each cipher and MAC site reads. `ssh_pkt_init` set it, because the accept role
    // is the default of the codec.
    SshConnectionV.chan.slot = j;
    SshConnection.channel_init(protocore_ssh_connection_span());
#if PROTOCORE_ENABLE_SSH_ZLIB
    Comp.reset(protocore_ssh_comp_span(), j); // clear compression state for the new connection (not run on a re-key)
#endif

    ssh_net_version_exchange_send(j, conn_slot);
}

// Each close by the server goes through here. A close of the pool posts no event. Thus the session calls no on_close,
// and without net_close the SSH entry and its keys would stay for good.
static void close_conn(uint8_t conn_slot)
{
    ConnPoolV.slot = conn_slot;
    ConnPool.close(protocore_conn_pool_span()); // the transport does the detach, the reset and the close
    net_close(conn_slot);
}

// True when the server can process one more packet of connection @p j. The answers of a packet need room in the wire,
// and a message that waits goes before each later one. A key exchange of this end stops only the channel answers (RFC
// 4253 sec 7.1). Thus the server reads its packets, or the exchange does not end.
static embed_bool takes_packet(uint8_t j)
{
    PhaseMachineV.window_open_args.i = j;
    PhaseMachine.window_open(protocore_ssh_server_span());
    if (PhaseMachineV.ok)
    {
        return EMBED_TRUE;
    }
    if (ssh_sess[j].held_len != 0u)
    {
        return EMBED_FALSE;
    }
    SshNetworkV.ssh_slot = j;
    SshNetwork.wire_busy(protocore_ssh_network_span());
    return (embed_bool)!SshNetworkV.ok;
}

// Process each packet that arrived, while the wire takes the answers. The rest stays in the ring, and the window of the
// stream closes. The poll of the connection comes here again.
static void net_rx(uint8_t conn_slot)
{
    const TcpConn *conn = &conn_pool[conn_slot];
    uint8_t j = conn->proto_slot;
    SshNetworkV.ssh_slot = j;
    SshNetworkV.conn_slot = conn_slot;
    SshNetwork.owns(protocore_ssh_network_span());
    if (!SshNetworkV.ok)
    {
        return;
    }

    // Move the ring into the read scratch of this connection through the transport read API, and from there into the
    // receive buffer. Each read takes what that buffer has room for.
    uint8_t *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), j);
    uint8_t *buf = ssh_ptr + SSH_OFF_RX_READ;
    while (!SSH_SERVER_CTX(protocore_ssh_server_span())->close[j] && takes_packet(j))
    {
        const int received = ssh_pkt_next(j, msg_handler, &ssh_sess[j].in);
        if (received < 0)
        {
            // RFC 4253 sec 6.4: a packet whose MAC does not check ends the connection.
            SSH_SERVER_CTX(protocore_ssh_server_span())->close[j] = EMBED_TRUE;
        }
        if (received != 0)
        {
            continue;
        }
        const size_t room = ssh_pkt_room(j);
        ConnPoolV.slot = conn_slot;
        ConnPoolV.io.buf = buf;
        ConnPoolV.io.cap = room < RX_BUF_SIZE ? room : RX_BUF_SIZE;
        ConnPool.read(protocore_conn_pool_span());
        const size_t n = ConnPoolV.n;
        if (n == 0)
        {
            break;
        }
        size_t off = 0;
        // A 0 needs more bytes of the identification string, and a 1 leaves the bytes of the packets after it.
        const int ident = ssh_transport_version_exchange_recv(j, buf, n, &off);
        if (ident < 0)
        {
            close_conn(conn_slot);
            return;
        }
        if (ident > 0)
        {
            (void)ssh_pkt_append(j, buf + off, n - off);
        }
        mmgr_buf_zero(buf, n);
    }

    SshNetworkV.conn_slot = conn_slot;
    SshNetworkV.ssh_slot = j;
    SshNetwork.tx_drain(protocore_ssh_network_span()); // the reply the dispatch framed leaves on this pass

    if (SSH_SERVER_CTX(protocore_ssh_server_span())->close[j])
    {
        close_conn(conn_slot);
    }
}

static void net_close(uint8_t conn_slot)
{
    TcpConn *conn = &conn_pool[conn_slot];
    uint8_t j = conn->proto_slot;
    if (j < MAX_SSH_CONNS)
    {
        // Each file transfer on this SSH index closes its file now. The release below gives the index to a new
        // connection, and the file must not go with it.
#if PROTOCORE_ENABLE_SSH_SCP
        const SshScpCloseCb scp_close = protocore_ssh_channel_scp_close_cb();
        if (scp_close != NULL)
        {
            scp_close(j);
        }
#endif
#if PROTOCORE_ENABLE_SSH_SFTP
        const SshSftpCloseCb sftp_close = protocore_ssh_channel_sftp_close_cb();
        if (sftp_close != NULL)
        {
            sftp_close(j);
        }
#endif
#if PROTOCORE_SSH_PORT_FORWARD
        SshConnectionV.fwd.slot = j;
        SshConnection.forward_reset(
            protocore_ssh_connection_span()); // close any forwarded TCP sockets this connection owned
#endif
        // Zero all key material and session state of this connection. The span holds every byte that
        // the connection used. Thus one wipe of it covers all four regions in one pass.
        ssh_keymat_wipe(j);
        SshAuthV.slot = j;
        SshAuth.reset(protocore_ssh_auth_span());
        uint8_t *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), j);
        mmgr_buf_zero(ssh_ptr, SSH_SLOT_BORROW);
        mmgr_buf_zero(&ssh_sess[j], sizeof(SshSession));
        SshNetworkV.ssh_slot = j;
        SshNetwork.release(protocore_ssh_network_span());
    }
    conn->proto_slot = PROTOCORE_PROTO_SLOT_NONE;
}

static void net_poll(uint8_t conn_slot)
{
    const TcpConn *conn = &conn_pool[conn_slot];
    ConnPoolV.slot = conn_slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }
    uint8_t j = conn->proto_slot;
    SshNetworkV.ssh_slot = j;
    SshNetworkV.conn_slot = conn_slot;
    SshNetwork.owns(protocore_ssh_network_span());
    if (!SshNetworkV.ok)
    {
        return;
    }

    // RFC 4252 sec 4: the server disconnects a connection that does not authenticate inside the timeout.
    SshAuthV.slot = j;
    SshAuth.timed_out(protocore_ssh_auth_span());
    if (SshAuthV.ok)
    {
        static const char desc[] = "authentication timeout";
        uint8_t out[13 + sizeof(desc) - 1];
        size_t n = 0;
        if (ssh_pkt_build_disconnect(SSH_DISCONNECT_BY_APPLICATION, desc, sizeof(desc) - 1, out, &n, sizeof(out)) == 0)
        {
            SshNetworkV.ssh_slot = j;
            SshNetworkV.msg.payload = out;
            SshNetworkV.msg.len = n;
            SshNetwork.emit(protocore_ssh_network_span());
            SshNetworkV.conn_slot = conn_slot;
            SshNetworkV.ssh_slot = j;
            SshNetwork.tx_drain(protocore_ssh_network_span()); // the codec flagged it; put it out before the close
        }
        close_conn(conn_slot);
        return;
    }

    ssh_transport_key_re_exchange(j);
    SshAuthV.slot = j;
    SshAuth.passwd_change_reply(protocore_ssh_auth_span());

    SshConnectionV.chan.slot = j;
    SshConnection.resume(protocore_ssh_connection_span());
    if (SshConnectionV.i32 != 0)
    {
        close_conn(conn_slot);
        return;
    }

#if PROTOCORE_SSH_PORT_FORWARD
    SshConnectionV.fwd.slot = j;
    SshConnection.forward_pump(protocore_ssh_connection_span());
#endif
#if PROTOCORE_ENABLE_SSH_SCP
    // An SCP download sends the part of its file that the window of the peer takes.
    const SshScpPollCb scp_poll = protocore_ssh_channel_scp_poll_cb();
    if (scp_poll != NULL)
    {
        scp_poll(j);
    }
#endif

    // The packets that waited for the wire come last. This call also sends each packet framed on this pass, and it can
    // close the connection.
    net_rx(conn_slot);
}

// ---------------------------------------------------------------------------
// Forwarded-port connections (RFC 4254 sec 7.2, ProtoConn::PROTO_SSH_RFWD)
// ---------------------------------------------------------------------------

#if PROTOCORE_SSH_PORT_FORWARD

// The bridge of the accepted socket and its forwarded-tcpip channel is the connection protocol's (rfwd_bridge_*).
static void rfwd_on_accept(uint8_t conn_slot)
{
    SshConnectionV.fwd.conn_slot = conn_slot;
    SshConnection.rfwd_bridge_open(protocore_ssh_connection_span());
}

static void rfwd_on_data(uint8_t conn_slot)
{
    SshConnectionV.fwd.conn_slot = conn_slot;
    SshConnection.rfwd_bridge_data(protocore_ssh_connection_span());
}

static void rfwd_on_close(uint8_t conn_slot)
{
    SshConnectionV.fwd.conn_slot = conn_slot;
    SshConnection.rfwd_bridge_close(protocore_ssh_connection_span());
}

static void rfwd_on_poll(uint8_t conn_slot)
{
    // The dispatch loop polls every connection. A forward connection that is not ACTIVE has nothing
    // to pump. Thus this gate returns for it.
    ConnPoolV.slot = conn_slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }
    SshConnectionV.fwd.conn_slot = conn_slot;
    SshConnection.rfwd_bridge_poll(protocore_ssh_connection_span());
}

static const ProtoHandler s_rfwd_handler = {
    .on_accept = rfwd_on_accept, .on_data = rfwd_on_data, .on_close = rfwd_on_close, .on_poll = rfwd_on_poll};

// RFC 4254 sec 7.1: the socket where a binding accepts. The pool and its dynamic create/stop belong
// to the listen role. Thus the connection protocol names a port and gets a handle back.
void protocore_ssh_server_rfwd_listener_open(const uint8_t *work)
{
    (void)work;
    const uint16_t bind_port = SshServerV.bind_port;
    int li = -1;
    for (int k = 0; k < MAX_LISTENERS; k++)
    {
        if (!listener_pool[k].active) // the application's own listeners are already active
        {
            li = k;
            break;
        }
    }
    if (li < 0)
    {
        SshServerV.i32 = -1;
        return; // no listener capacity
    }
    // Dynamic (stack-task-marshaled) create: this runs in the SSH worker task.
    TcpListenerV.idx = (uint8_t)li;
    TcpListenerV.bind.port = bind_port;
    TcpListenerV.bind.addr = SshServerV.bind_ip;
    TcpListenerV.bind.proto = PROTO_SSH_RFWD;
    // A forwarded connection carries the traffic of a session, and is quiet when that traffic is.
    TcpListenerV.bind.idle_ms = PROTOCORE_SSH_IDLE_MS;
    TcpListener.add_dynamic(protocore_tcp_listener_span());
    TcpListenerV.bind.addr = NULL;
    if (TcpListenerV.i32 != 1)
    {
        SshServerV.i32 = -1;
        return; // bind failed (port already in use, etc.)
    }
    SshServerV.i32 = li;
    return;
}

void protocore_ssh_server_rfwd_listener_close(const uint8_t *work)
{
    (void)work;
    const int handle = SshServerV.handle;
    // After a restart of the server, the entry can belong to a listener of the application. That one stays open.
    if (handle >= 0 && handle < MAX_LISTENERS && listener_pool[handle].proto == PROTO_SSH_RFWD)
    {
        TcpListenerV.idx = (uint8_t)handle;
        TcpListener.stop_dynamic(protocore_tcp_listener_span());
    }
}

void protocore_ssh_server_rfwd_proto_handler(const uint8_t *work)
{
    (void)work;
    SshServerV.handler = &s_rfwd_handler;
}

#else

// PROTOCORE_SSH_PORT_FORWARD is 0: the handle still carries the remote-forward calls. Thus they exist
// and report nothing bound.
void protocore_ssh_server_rfwd_listener_open(const uint8_t *work)
{
    (void)work;
    SshServerV.i32 = -1;
}
void protocore_ssh_server_rfwd_listener_close(const uint8_t *work)
{
    (void)work;
}
void protocore_ssh_server_rfwd_proto_handler(const uint8_t *work)
{
    (void)work;
    SshServerV.handler = NULL;
}

#endif // PROTOCORE_SSH_PORT_FORWARD

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SshServerVars SshServerV;

#endif // PROTOCORE_ENABLE_SSH
