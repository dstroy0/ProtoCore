// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file network.c
 * @brief Ring buffer in, framed bytes out; the socket and the SSH connection bound together.
 */

#include "protocore_config.h"

#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT

#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/ssh.h" // ssh_conn_slot() + the memory map
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#if PROTOCORE_ENABLE_SSH_ZLIB
#include "network_drivers/presentation/ssh/transport/comp/comp.h"
#endif
#include "network_drivers/transport/tcp/client/client.h"     // TcpClient: a dialed stream.
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: an accepted stream.
#include "server/clock/clock.h"                              // The call protocore_millis() for the re-key timer.
#include "server/core/proto_handler/proto_handler.h"
#include "server/core/worker/worker.h" // Workers.wake(): the owner drains the flagged packet

// The state of the network layer, owned by one instance (internal linkage): the SSH connection -> socket map (0xFF =
// free) and the one-time init flag. The bytes of a connection belong to ssh.c. The role that drives the connection
// decides if it must close, and not the stream.
struct SshNetworkStorage
{
    embed_u8 conn_for_ssh[MAX_SSH_CONNS];
    // The pool that conn_for_ssh[] indexes for this connection. An accepted socket and a dialed one have numbers in
    // separate arrays. Thus the handle alone does not identify the stream.
    SshStreamKind kind[MAX_SSH_CONNS];
    // The socket that each channel bridges. Every layer above uses connection indexes and channel ids. The handle and
    // its accessor belong only to this layer.
    int chan_cid[MAX_SSH_CONNS][PROTOCORE_SSH_MAX_CHANNELS];
    // True when the one-time fill of the two maps above ran.
    embed_bool init_done;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_NETWORK_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    SSH_NETWORK_OFF_CTX + EMBED_SIZEOF(struct SshNetworkStorage) <= PROTOCORE_SSH_NETWORK_BORROW,
    "PROTOCORE_SSH_NETWORK_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SSH_NETWORK_CTX(w)                                                                                             \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SshNetworkStorage *)(const void *)((w) + SSH_NETWORK_OFF_CTX),                 \
        default: (struct SshNetworkStorage *)(void *)((w) + SSH_NETWORK_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SSH_NETWORK_BORROW persistent bytes
} SshNetworkOwnCtx;
static SshNetworkOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_network_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_NETWORK_BORROW));
LocusCarcerum(ssh_network_span_site, MMGR_MINIMUM_SECURITY(ssh_network_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ssh_network_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&ssh_network_span_site.ssh_network_span_cells,
                                                                PROTOCORE_SSH_NETWORK_BORROW);
    }
    return s_own.borrow;
}

// ---------------------------------------------------------------------------
// The stream of a connection
// ---------------------------------------------------------------------------

// All outbound data goes through these two. Thus one location decides the pool of a handle, and
// each write site does not.

/** @brief True while the stream of connection @p i can still carry bytes. */
static embed_bool stream_live(embed_u8 i)
{
    if (i >= MAX_SSH_CONNS || SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[i] == 0xFF)
    {
        return EMBED_FALSE;
    }
    const embed_u8 h = SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[i];
#if PROTOCORE_ENABLE_TCP_CLIENT
    if (SSH_NETWORK_CTX(protocore_ssh_network_span())->kind[i] == SSH_STREAM_DIALED)
    {
        TcpClientV.cid = (int)h;
        TcpClient.connected(protocore_tcp_client_span());
        const embed_bool up = TcpClientV.ok;
        TcpClient.is_closed(protocore_tcp_client_span());
        return up && !TcpClientV.ok;
    }
#endif
    ConnPoolV.slot = h;
    ConnPool.active(protocore_conn_pool_span());
    return ConnPoolV.ok;
}

// ssh_pkt_emit frames a packet into the wire of the connection, and the drain sends it on a later pass. A direct write
// frames into the same wire. Thus the packet that waits there goes out first. It took the lower sequence number, and
// the peer reads the packets in the order of their numbers (RFC 4253 sec 6.4). False where the packet cannot go out
// whole now: the wire then keeps it, and the direct write must not take the wire.
static embed_bool wire_clear(embed_u8 i)
{
    SshPacketState *const pkt = &ssh_pkt[i];
    if (!pkt->tx_ready)
    {
        return EMBED_TRUE;
    }
    const embed_word n = pkt->tx_len - pkt->tx_off;
    if (n != 0u)
    {
        const embed_u8 h = SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[i];
#if PROTOCORE_ENABLE_TCP_CLIENT
        if (SSH_NETWORK_CTX(protocore_ssh_network_span())->kind[i] == SSH_STREAM_DIALED)
        {
            TcpClientV.cid = (int)h;
            TcpClientV.io.data = pkt->tx_wire + pkt->tx_off;
            TcpClientV.io.len = n;
            TcpClient.send(protocore_tcp_client_span());
            if (!TcpClientV.ok)
            {
                return EMBED_FALSE;
            }
        }
        else
#endif
        {
            ConnPoolV.slot = h;
            ConnPool.sndbuf(protocore_conn_pool_span());
            if ((embed_word)ConnPoolV.u16 < n)
            {
                return EMBED_FALSE;
            }
            ConnPoolV.io.data = pkt->tx_wire + pkt->tx_off;
            ConnPoolV.io.len = (embed_u16)n;
            ConnPool.send(protocore_conn_pool_span());
            if (!ConnPoolV.ok)
            {
                return EMBED_FALSE;
            }
            ConnPool.flush(protocore_conn_pool_span());
        }
    }
    pkt->tx_off = pkt->tx_len;
    pkt->tx_ready = EMBED_FALSE;
    return EMBED_TRUE;
}

// A direct write frames its packet into the wire, and the send sequence counts the packet. Thus the whole packet must
// get to the peer. If not, the peer checks each later packet with the wrong number (RFC 4253 sec 6.4). The wire keeps
// the packet as it keeps one of the emit path. The packet goes out now when the send window takes all of it. Else the
// drain of a later pass sends it, and wire_clear holds each new packet back until then.
static void wire_queue(embed_u8 i, embed_u8 *wire, embed_word wlen)
{
    SshPacketState *const pkt = &ssh_pkt[i];
    pkt->tx_wire = wire;
    pkt->tx_len = wlen;
    pkt->tx_off = 0u;
    pkt->tx_ready = EMBED_TRUE;
    (void)wire_clear(i);
}

static void ensure_init(void)
{
    if (SSH_NETWORK_CTX(protocore_ssh_network_span())->init_done)
    {
        return;
    }
    for (embed_u8 j = 0; j < MAX_SSH_CONNS; j++)
    {
        SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[j] = 0xFF;
        for (int k = 0; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
        {
            SSH_NETWORK_CTX(protocore_ssh_network_span())->chan_cid[j][k] = -1;
        }
    }
    SSH_NETWORK_CTX(protocore_ssh_network_span())->init_done = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Outbound: frame + (encrypt/MAC) one SSH message and write it to the socket.
// ---------------------------------------------------------------------------

void protocore_ssh_network_emit(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshNetworkV.ssh_slot;
    const embed_u8 *payload = SshNetworkV.msg.payload;
    const embed_word len = SshNetworkV.msg.len;
    // The receive path checks the connection map, and never checks if the stream is live. Thus a stream that died
    // between the inbound read and this reply comes here with a map but no life. Drop the reply, and do not frame it.
    // ssh_pkt_emit advances the send sequence. A counted packet that never gets to the peer puts its MAC input out of
    // step for the rest of the connection (RFC 4253 sec 6.4).
    if (!stream_live(i))
    {
        return;
    }

    // Frame it into the secure pool and raise the flag, then wake the worker that owns this connection. It owns the
    // connection, the session and the pool of the packet. Thus it drains the packet itself. It wakes when there is a
    // packet, and does not walk connections that have none. A dialed stream has no worker on the accepted side; its
    // owner drains it from its own poll.
    if (ssh_pkt_emit(i, payload, len, &ssh_sess[i].out) == 0)
    {
#if PROTOCORE_ENABLE_TCP_CLIENT
        if (SSH_NETWORK_CTX(protocore_ssh_network_span())->kind[i] == SSH_STREAM_DIALED)
        {
            return;
        }
#endif
        ConnPoolV.slot = SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[i];
        ConnPool.owner(protocore_conn_pool_span());
        WorkersV.worker_id = ConnPoolV.u8;
        Workers.wake(protocore_worker_span());
    }
}

// Put the packet that the codec flagged on the wire. Send the bytes that the send window takes now, and the rest on a
// later pass. When the last byte is out, do the release, which wipes the packet.
void protocore_ssh_network_tx_drain(const embed_u8 *work)
{
    (void)work;
    const embed_u8 conn_slot = SshNetworkV.conn_slot;
    const embed_u8 j = SshNetworkV.ssh_slot;
#if PROTOCORE_ENABLE_TCP_CLIENT
    // A dialed stream has no entry in the connection pool, and its owner drains it from its own poll. The call
    // wire_clear sends the packets that wait in its wire, all of them or none.
    if (stream_live(j) && SSH_NETWORK_CTX(protocore_ssh_network_span())->kind[j] == SSH_STREAM_DIALED)
    {
        (void)wire_clear(j);
        return;
    }
#endif
    SshPacketState *pkt = &ssh_pkt[j];
    ConnPoolV.slot = conn_slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!pkt->tx_ready || !ConnPoolV.ok)
    {
        return;
    }
    ConnPool.sndbuf(protocore_conn_pool_span());
    embed_word room = (embed_word)ConnPoolV.u16;
    embed_word n = pkt->tx_len - pkt->tx_off;
    if (n > room)
    {
        n = room;
    }
    if (n > 0)
    {
        ConnPoolV.io.data = pkt->tx_wire + pkt->tx_off;
        ConnPoolV.io.len = (embed_u16)n;
        ConnPool.send(protocore_conn_pool_span());
        if (ConnPoolV.ok)
        {
            ConnPool.flush(protocore_conn_pool_span());
            pkt->tx_off += n;
        }
    }
    if (pkt->tx_off >= pkt->tx_len)
    {
        pkt->tx_ready = EMBED_FALSE; // the buffer stays borrowed for the next packet
    }
}

// Frame one built SSH message into its own binary packet (RFC 4253 sec 6: one SSH message per packet). Put it on the
// socket of the connection. The wire is the own span of the connection at SSH_OFF_WIRE.
void protocore_ssh_network_write_msg(const embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_u8 *msg = SshNetworkV.msg.payload;
    const embed_word len = SshNetworkV.msg.len;
    if (!stream_live(ssh_slot))
    {
        SshNetworkV.i32 = -1;
        return;
    }
    embed_u8 *const slot = Ssh.conn_slot(protocore_ssh_span(), ssh_slot); // the claim proved that it has storage

    // The packet that waits in the wire goes out before this one overwrites it.
    if (!wire_clear(ssh_slot))
    {
        SshNetworkV.i32 = -1;
        return;
    }
    embed_u8 *wire = slot + SSH_OFF_WIRE;
    embed_word wlen = 0;
    if (ssh_pkt_send(ssh_slot, msg, len, wire, &wlen, SSH_WIRE_CAP, &ssh_sess[ssh_slot].out) != 0)
    {
        SshNetworkV.i32 = -1;
        return;
    }
    wire_queue(ssh_slot, wire, wlen);
    SshNetworkV.i32 = 0;
}

// True from the KEXINIT of this end to its NEWKEYS, when no answer of a channel can go out (RFC 4253 sec 7.1).
static embed_bool kex_window_open(embed_u8 i)
{
    PhaseMachineV.window_open_args.i = i;
    PhaseMachine.window_open(protocore_ssh_network_span());
    return PhaseMachineV.ok;
}

// The span where the caller can build a message, so that the framer wraps it and does not move it. Null when the
// connection has no stream. The capacity is the rest of the wire after the framing header.
void protocore_ssh_network_payload_region(const embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    embed_word *cap = &SshNetworkV.read_args.cap;
    if (!stream_live(ssh_slot))
    {
        SshNetworkV.region = EMBED_NULL;
        return;
    }
    embed_u8 *const slot = Ssh.conn_slot(protocore_ssh_span(), ssh_slot); // the claim proved that it has storage
    // The callers build messages of the connection protocol. RFC 4253 sec 7.1 permits none of them between the KEXINIT
    // of this end and its NEWKEYS. The packet that waits in the wire goes out before the build. In each of the two
    // cases, the caller gets no region, and tries on a later pass.
    if (kex_window_open(ssh_slot) || !wire_clear(ssh_slot))
    {
        SshNetworkV.region = EMBED_NULL;
        return;
    }
    *cap = SSH_WIRE_CAP - SSH_WIRE_PAYLOAD_OFF;
    SshNetworkV.region = slot + SSH_OFF_WIRE + SSH_WIRE_PAYLOAD_OFF;
    return;
}

// The room for the short messages at the end of a channel. These are an exit status, an EOF and a CLOSE. Each one is in
// its own packet with the largest padding and tag.
#define SSH_SHORT_ANSWERS 256u

// True while a live stream cannot take an answer. A packet waits in the wire, or the send window is short. A key
// exchange of this end also stops the answers (RFC 4253 sec 7.1). A stream that is not live is not busy, and a send on
// it fails.
void protocore_ssh_network_wire_busy(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshNetworkV.ssh_slot;
    if (!stream_live(i))
    {
        SshNetworkV.ok = EMBED_FALSE;
        return;
    }
    embed_bool busy = (embed_bool)(kex_window_open(i) || !wire_clear(i));
    if (!busy && SSH_NETWORK_CTX(protocore_ssh_network_span())->kind[i] == SSH_STREAM_ACCEPTED)
    {
        ConnPoolV.slot = SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[i];
        ConnPool.sndbuf(protocore_conn_pool_span());
        busy = (embed_bool)(ConnPoolV.u16 < SSH_SHORT_ANSWERS);
    }
    SshNetworkV.ok = busy;
}

// Frame the @p plen bytes that are already in the region above, and write them with no copy.
void protocore_ssh_network_write_msg_at(const embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_word plen = SshNetworkV.msg.plen;
    if (!stream_live(ssh_slot))
    {
        SshNetworkV.i32 = -1;
        return;
    }
    embed_u8 *const slot = Ssh.conn_slot(protocore_ssh_span(), ssh_slot); // the claim proved that it has storage
    embed_u8 *wire = slot + SSH_OFF_WIRE;
    embed_word wlen = 0;
    if (ssh_pkt_send_at(ssh_slot, wire, plen, &wlen, SSH_WIRE_CAP, &ssh_sess[ssh_slot].out) != 0)
    {
        SshNetworkV.i32 = -1;
        return;
    }
    // ssh_pkt_send_at has already advanced the sequence number and the cipher for this packet.
    wire_queue(ssh_slot, wire, wlen);
    SshNetworkV.i32 = 0;
}

void protocore_ssh_network_claim(const embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const int handle = SshNetworkV.handle;
    const SshStreamKind kind = SshNetworkV.stream.kind;
    ensure_init();
    // An index past the pool has no storage. Each later step of the connection uses the storage with no check.
    // 0xFF is the free marker. Thus no claim takes a handle that would collide with it.
    if (Ssh.conn_slot(protocore_ssh_span(), ssh_slot) == EMBED_NULL || handle < 0 || handle >= 0xFF ||
        SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[ssh_slot] != 0xFF)
    {
        SshNetworkV.i32 = -1;
        return;
    }
    SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[ssh_slot] = (embed_u8)handle;
    SSH_NETWORK_CTX(protocore_ssh_network_span())->kind[ssh_slot] = kind;
    SshNetworkV.i32 = 0;
    return;
}

void protocore_ssh_network_release(const embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    ensure_init();
    if (ssh_slot >= MAX_SSH_CONNS)
    {
        return;
    }
    SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[ssh_slot] = 0xFF;
    SSH_NETWORK_CTX(protocore_ssh_network_span())->kind[ssh_slot] = SSH_STREAM_ACCEPTED;
}

// The lowest SSH connection index that no socket owns, or 0xFF when no index is free.
void protocore_ssh_network_slot_free(const embed_u8 *work)
{
    (void)work;
    ensure_init();
    for (embed_u8 j = 0; j < MAX_SSH_CONNS; j++)
    {
        if (SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[j] == 0xFF)
        {
            SshNetworkV.u8 = j;
            return;
        }
    }
    SshNetworkV.u8 = 0xFF;
    return;
}

// True when the pair is still the pair that claim() recorded. If the socket of a connection index went to a new use,
// the index is not this connection. The caller must then not touch it.
void protocore_ssh_network_owns(const embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_u8 conn_slot = SshNetworkV.conn_slot;
    ensure_init();
    SshNetworkV.ok =
        ssh_slot < MAX_SSH_CONNS && SSH_NETWORK_CTX(protocore_ssh_network_span())->conn_for_ssh[ssh_slot] == conn_slot;
}

// ---------------------------------------------------------------------------
// Protocol version exchange (RFC 4253 sec 4.2)
// ---------------------------------------------------------------------------

// Put the server identification string on the wire, raw, before each binary packet. RFC 4253 sec 4.2 runs this exchange
// before the binary packet protocol. Thus the wire span of the connection is idle, and holds it. The caller claimed
// the entry @p i first.
void ssh_net_version_exchange_send(embed_u8 i, embed_u8 conn_slot)
{
    embed_u8 *ident = Ssh.conn_slot(protocore_ssh_span(), i) + SSH_OFF_WIRE;
    embed_word ilen = 0;
    ConnPoolV.slot = conn_slot;
    ConnPool.active(protocore_conn_pool_span());
    SshTransportV.slot = i;
    SshTransportV.out_args.out = ident;
    SshTransportV.out_args.cap = SSH_WIRE_CAP;
    SshTransport.send_ident(protocore_ssh_transport_span());
    ilen = SshTransportV.out_args.out_len;
    if (SshTransportV.i32 == 0 && ConnPoolV.ok)
    {
        ConnPoolV.io.data = ident;
        ConnPoolV.io.len = (embed_u16)ilen;
        ConnPool.send(protocore_conn_pool_span());
        ConnPool.flush(protocore_conn_pool_span());
    }
}

// ---------------------------------------------------------------------------
// Per-channel sockets
// ---------------------------------------------------------------------------

// The entry of the handle for @p channel, or null when the pair is out of range. A channel bridged to a socket of this
// end is an outbound connection. Thus this whole family needs the client half of the transport. TcpNs carries
// Tcp.client under the same condition.
#if PROTOCORE_ENABLE_TCP_CLIENT

static int *chan_cid_of(embed_u8 ssh_slot, embed_u32 channel)
{
    ensure_init(); // the handle 0 is valid. Thus a table that no call filled names no socket
    if (ssh_slot >= MAX_SSH_CONNS || channel >= PROTOCORE_SSH_MAX_CHANNELS)
    {
        return EMBED_NULL;
    }
    return &SSH_NETWORK_CTX(protocore_ssh_network_span())->chan_cid[ssh_slot][channel];
}

// Record a client connection for a channel. The direct-tcpip open of network_drivers/application/ssh_forward dials it,
// and a forwarded port accepts it.
void protocore_ssh_network_chan_adopt(embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_u32 channel = SshNetworkV.stream.channel;
    const int cid = SshNetworkV.dial.cid;
    ensure_init();
    int *slot = chan_cid_of(ssh_slot, channel);
    if (slot == EMBED_NULL || cid < 0)
    {
        SshNetworkV.i32 = -1;
        return;
    }
    *slot = cid;
    SshNetworkV.i32 = 0;
    return;
}

// The channel of a socket. The callbacks of the transport arrive with the socket as key. This is the only location of
// that map.
void protocore_ssh_network_chan_by_cid(embed_u8 *work)
{
    (void)work;
    const int cid = SshNetworkV.dial.cid;
    embed_u8 *ssh_slot = &SshNetworkV.ssh_slot;
    embed_u32 *channel = &SshNetworkV.stream.channel;
    ensure_init();
    if (cid < 0)
    {
        SshNetworkV.ok = EMBED_FALSE;
        return;
    }
    for (embed_u8 j = 0; j < MAX_SSH_CONNS; j++)
    {
        for (embed_u32 k = 0; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
        {
            if (SSH_NETWORK_CTX(protocore_ssh_network_span())->chan_cid[j][k] == cid)
            {
                *ssh_slot = j;
                *channel = k;
                SshNetworkV.ok = EMBED_TRUE;
                return;
            }
        }
    }
    SshNetworkV.ok = EMBED_FALSE;
    return;
}

// Reports the connect of the socket of the channel in i32. PROTOCORE_SSH_FORWARD_OPENING: it runs. 0: the handshake is
// complete. The negative of SSH_OPEN_CONNECT_FAILED: it failed (RFC 4254 sec 5.1). The outcome ok is false for a
// channel with no socket.
void protocore_ssh_network_chan_connect(embed_u8 *work)
{
    (void)work;
    const int *const slot = chan_cid_of(SshNetworkV.ssh_slot, SshNetworkV.stream.channel);
    SshNetworkV.ok = (embed_bool)(slot != EMBED_NULL && *slot >= 0);
    if (!SshNetworkV.ok)
    {
        return;
    }
    SshNetworkV.i32 = 0;
    TcpClientV.cid = *slot;
    TcpClient.opened(protocore_tcp_client_span());
    if (!TcpClientV.ok)
    {
        TcpClient.is_closed(protocore_tcp_client_span());
        SshNetworkV.i32 = TcpClientV.ok ? -SSH_OPEN_CONNECT_FAILED : PROTOCORE_SSH_FORWARD_OPENING;
    }
}

// The write takes all of the bytes, or it takes none and gives -1.
void protocore_ssh_network_chan_write(embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_u32 channel = SshNetworkV.stream.channel;
    const embed_u8 *data = SshNetworkV.msg.payload;
    const embed_word len = SshNetworkV.msg.len;
    int *slot = chan_cid_of(ssh_slot, channel);
    if (slot == EMBED_NULL || *slot < 0)
    {
        SshNetworkV.i32 = -1;
        return;
    }
    TcpClientV.cid = *slot;
    TcpClientV.io.data = data;
    TcpClientV.io.len = len;
    TcpClient.send(protocore_tcp_client_span());
    SshNetworkV.i32 = TcpClientV.ok ? (int)len : -1; // Explicit cast: a channel message bounds len below 2^31
}

// The bytes that the socket of the channel takes now, in n. The outcome ok is false when it takes no more bytes.
void protocore_ssh_network_chan_room(embed_u8 *work)
{
    (void)work;
    const int *const slot = chan_cid_of(SshNetworkV.ssh_slot, SshNetworkV.stream.channel);
    SshNetworkV.n = 0u;
    SshNetworkV.ok = EMBED_FALSE;
    if (slot == EMBED_NULL || *slot < 0)
    {
        return;
    }
    TcpClientV.cid = *slot;
    TcpClient.sndbuf(protocore_tcp_client_span());
    SshNetworkV.n = TcpClientV.n;
    SshNetworkV.ok = TcpClientV.ok;
}

void protocore_ssh_network_chan_read(embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_u32 channel = SshNetworkV.stream.channel;
    embed_u8 *out = SshNetworkV.read_args.out;
    const embed_word cap = SshNetworkV.read_args.cap;
    int *slot = chan_cid_of(ssh_slot, channel);
    if (slot == EMBED_NULL || *slot < 0)
    {
        SshNetworkV.n = 0;
        return;
    }
    TcpClientV.cid = *slot;
    TcpClientV.io.buf = out;
    TcpClientV.io.cap = cap;
    TcpClient.read(protocore_tcp_client_span());
    SshNetworkV.n = TcpClientV.n;
    return;
}

// True when the bridged socket closed, and the reader has all its bytes.
void protocore_ssh_network_chan_drained(embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_u32 channel = SshNetworkV.stream.channel;
    int *slot = chan_cid_of(ssh_slot, channel);
    if (slot == EMBED_NULL || *slot < 0)
    {
        SshNetworkV.ok = EMBED_TRUE;
        return;
    }
    TcpClientV.cid = *slot;
    TcpClient.is_closed(protocore_tcp_client_span());
    const embed_bool gone = TcpClientV.ok;
    TcpClient.available(protocore_tcp_client_span());
    SshNetworkV.ok = gone && TcpClientV.n == 0;
}

void protocore_ssh_network_chan_avail(embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_u32 channel = SshNetworkV.stream.channel;
    int *slot = chan_cid_of(ssh_slot, channel);
    if (slot == EMBED_NULL || *slot < 0)
    {
        SshNetworkV.n = 0;
        return;
    }
    TcpClientV.cid = *slot;
    TcpClient.available(protocore_tcp_client_span());
    SshNetworkV.n = TcpClientV.n;
    return;
}

void protocore_ssh_network_chan_close(embed_u8 *work)
{
    (void)work;
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    const embed_u32 channel = SshNetworkV.stream.channel;
    int *slot = chan_cid_of(ssh_slot, channel);
    if (slot == EMBED_NULL || *slot < 0)
    {
        return;
    }
    TcpClientV.cid = *slot;
    TcpClient.close(protocore_tcp_client_span());
    *slot = -1;
}

void protocore_ssh_network_chan_close_all(embed_u8 *work)
{
    const embed_u8 ssh_slot = SshNetworkV.ssh_slot;
    if (ssh_slot >= MAX_SSH_CONNS)
    {
        return;
    }
    for (embed_u32 k = 0; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        SshNetworkV.stream.channel = k;
        protocore_ssh_network_chan_close(work);
    }
}

#endif // PROTOCORE_ENABLE_TCP_CLIENT

/** @brief The operands and the outcome. */
SshNetworkVars SshNetworkV;

#endif // PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
