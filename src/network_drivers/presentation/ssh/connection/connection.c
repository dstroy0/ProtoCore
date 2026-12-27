// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file connection.c
 * @brief RFC 4254: the channel multiplexer, its window arithmetic, and the forwarding owners.
 */

#include "protocore_config.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len - the bounded string length
#include "endian/endian.h"                       // endian.wr32be - the one wire-integer writer
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h" // SshNetwork: the socket seam
#include "network_drivers/presentation/ssh/ssh.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h" // ssh_sess, ssh_pkt: session and packet state.
#include "numeros_scribo/numeros_scribo.h"                                  // mmgr_fval: the log field value.
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // byteio.rd_u32 / byteio.rd_str: the length-prefixed reader.
#include "server/clock/clock.h"                                // Clock.ms: the time of the last inbound data
#include "server/core/worker/worker.h" // temporary_buf_alloc / buf_release: the dispatch reply buffer.
#include "shared/log/log.h"            // PROTOCORE_LOGD

#if PROTOCORE_ENABLE_SSH_SFTP || PROTOCORE_ENABLE_SSH_SCP
#include "network_drivers/presentation/ssh/app/server/server.h" // SshAppServer: the service a channel request binds
#endif
#if PROTOCORE_SSH_PORT_FORWARD
#include "network_drivers/presentation/ssh/server/server.h"  // SshServer: the listener of a binding.
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the accepted socket of a remote forward.
#include "network_drivers/transport/tcp/tcp.h"               // Tcp: the socket of a forwarded channel.
#include "shared/ip/ip.h"                                    // the address a binding accepts on
#endif

// ---------------------------------------------------------------------------
// RFC 4254 sec 5 - channel multiplex
// ---------------------------------------------------------------------------

SshChannel ssh_chan[MAX_SSH_CONNS][PROTOCORE_SSH_MAX_CHANNELS];

// Defined below; the sec 5 and sec 6.2 handlers above them reach the table through these.
void protocore_ssh_connection_chan_by_id(const embed_u8 *work);
void protocore_ssh_connection_pty_req_parse(const embed_u8 *work);

// All SSH channel-layer callbacks, owned by one instance (internal linkage): the channel-data
// sink and the local/remote port-forward hooks. Grouped so it is one named owner, unreachable
// from any other translation unit. (The ssh_chan[][] table is the shared cross-TU substrate.)
typedef struct
{
    SshChannelDataCb data_cb;
    SshForwardOpenCb forward_open_cb;
    SshForwardPollCb forward_poll_cb;
    SshForwardOpenCb forwarded_open_cb;
    SshForwardDataCb forward_data_cb;
    SshRemoteForwardOpenCb rfwd_open_cb;
    SshRemoteForwardCancelCb rfwd_cancel_cb;
    SshForwardConfirmCb forward_confirm_cb;
    SshPtyReqCb pty_req_cb;
    SshWindowChangeCb window_change_cb;
    // Unconditional, as every other hook here is. PROTOCORE_SSH_CONNECTION_BORROW has no SFTP or SCP term. Thus a gate
    // on these saves no bytes, and needs two forms of each setter: one that records, and one that does nothing.
    SshSftpOpenCb protocore_sftp_open_cb;
    SshSftpDataCb protocore_sftp_data_cb;
    SshSftpCloseCb protocore_sftp_close_cb;
    SshScpOpenCb protocore_scp_open_cb;
    SshScpDataCb protocore_scp_data_cb;
    SshScpCloseCb protocore_scp_close_cb;
    SshScpPollCb protocore_scp_poll_cb;
} SshConnHandlers;

// A remote-forward binding: a listener this SSH connection asked us to open (RFC 4254 sec 7.1).
typedef struct
{
    embed_bool active;
    embed_u8 ssh_slot;
    embed_u8 listener_idx[2];                   // handles from rfwd_listener_open(): localhost takes two
    embed_u8 listener_count;                    // how many of them are open
    embed_u16 bind_port;                        // port bound on the device
    char bind_addr[PROTOCORE_SSH_FWD_HOST_MAX]; // address the client requested (echoed in CHANNEL_OPEN)
} SshRFwdBind;

// One bridged connection: an accepted TCP socket glued to a forwarded-tcpip channel (RFC 4254 sec 7.2).
typedef struct
{
    embed_bool active;
    embed_bool confirmed; // The client confirmed the channel. Thus octets can flow.
    embed_bool ended;     // The socket closed. The EOF and the CLOSE of the channel wait.
    embed_u8 ssh_slot;    // the SSH connection of the bridge
    embed_u8 conn_slot;   // the accepted socket in conn_pool[]
    embed_u32 channel;    // our local forwarded-tcpip channel id
} SshRFwdBridge;

/**
 * @brief The layer's compile-time storage: the remote-forward bindings an accepted request created.
 *
 * The ssh_chan[][] table above is the shared cross-TU substrate; a channel is its row. All BSS.
 */
struct SshConnectionStorage
{
    SshRFwdBind rbind[PROTOCORE_SSH_RFWD_MAX];
    SshRFwdBridge rbridge[PROTOCORE_SSH_RFWD_BRIDGE_MAX]; ///< the accepted sockets of the bindings, one channel each
    SshConnHandlers handlers;                             ///< the application hooks this layer calls back into
    SshForwardPolicyCb policy;                            ///< the admission rule of a local forward (ssh -L)
    SshPrivilegedPortCb privileged;                       ///< the rule for a port below 1024 (ssh -R)
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_CONNECTION_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    SSH_CONNECTION_OFF_CTX + EMBED_SIZEOF(struct SshConnectionStorage) <= PROTOCORE_SSH_CONNECTION_BORROW,
    "PROTOCORE_SSH_CONNECTION_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SSH_CONNECTION_CTX(w)                                                                                          \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SshConnectionStorage *)(const void *)((w) + SSH_CONNECTION_OFF_CTX),           \
        default: (struct SshConnectionStorage *)(void *)((w) + SSH_CONNECTION_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_SSH_CONNECTION_BORROW persistent bytes
} SshConnectionOwnCtx;
static SshConnectionOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_connection_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_CONNECTION_BORROW));
LocusCarcerum(ssh_connection_span_site, MMGR_MAXIMUM_SECURITY(ssh_connection_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ssh_connection_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_secure_persist_from(&ssh_connection_span_site.ssh_connection_span_cells,
                                                               PROTOCORE_SSH_CONNECTION_BORROW);
    }
    return s_own.span;
}

// ---------------------------------------------------------------------------
// RFC 4254 sec 5.2 - window arithmetic and channel signals
// ---------------------------------------------------------------------------

void protocore_ssh_connection_flow_init(const embed_u8 *work)
{
    (void)work;
    SshFlow *f = SshConnectionV.flow.f;
    embed_u32 local_window = SshConnectionV.flow.local_window;
    embed_u32 peer_window = SshConnectionV.flow.peer_window;
    embed_u32 peer_max_pkt = SshConnectionV.flow.peer_max_pkt;

    f->local_window = local_window;
    f->local_max = local_window;
    f->peer_window = peer_window;
    f->peer_max_pkt = peer_max_pkt;
}

void protocore_ssh_connection_flow_recv_take(const embed_u8 *work)
{
    (void)work;
    SshFlow *f = SshConnectionV.flow.f;
    embed_u32 n = SshConnectionV.flow.n;

    if (n > f->local_window)
    {
        SshConnectionV.ok = EMBED_FALSE;
        return; // peer overran the advertised window (RFC 4254 sec 5.2)
    }
    f->local_window -= n;
    SshConnectionV.ok = EMBED_TRUE;
    return;
}

void protocore_ssh_connection_flow_replenish_due(const embed_u8 *work)
{
    (void)work;
    const SshFlow *f = SshConnectionV.flow.f;
    embed_u32 *add = &SshConnectionV.flow.add;

    if (f->local_window >= f->local_max / 2)
    {
        SshConnectionV.ok = EMBED_FALSE;
        return;
    }
    *add = f->local_max - f->local_window;
    SshConnectionV.ok = EMBED_TRUE;
    return;
}

void protocore_ssh_connection_flow_local_credit(const embed_u8 *work)
{
    (void)work;
    SshFlow *f = SshConnectionV.flow.f;
    embed_u32 add = SshConnectionV.flow.add;

    f->local_window += add;
}

void protocore_ssh_connection_flow_send_allows(const embed_u8 *work)
{
    (void)work;
    const SshFlow *f = SshConnectionV.flow.f;
    embed_word len = SshConnectionV.flow.len;

    SshConnectionV.ok = len <= f->peer_window && len <= f->peer_max_pkt;

    return;
}

void protocore_ssh_connection_flow_send_cap(const embed_u8 *work)
{
    (void)work;
    const SshFlow *f = SshConnectionV.flow.f;
    embed_u32 want = SshConnectionV.flow.want;

    embed_u32 cap = want;
    if (cap > f->peer_window)
    {
        cap = f->peer_window;
    }
    if (cap > f->peer_max_pkt)
    {
        cap = f->peer_max_pkt;
    }
    // The bound this end advertises is also the bound it sends: a larger payload does not fit the wire.
    if (cap > SSH_CHAN_MAX_PACKET)
    {
        cap = SSH_CHAN_MAX_PACKET;
    }
    SshConnectionV.u32 = cap;
    return;
}

void protocore_ssh_connection_flow_send_take(const embed_u8 *work)
{
    (void)work;
    SshFlow *f = SshConnectionV.flow.f;
    embed_u32 n = SshConnectionV.flow.n;

    f->peer_window -= n;
}

void protocore_ssh_connection_flow_peer_add(const embed_u8 *work)
{
    (void)work;
    SshFlow *f = SshConnectionV.flow.f;
    embed_u32 add = SshConnectionV.flow.add;

    embed_u32 w = f->peer_window;
    f->peer_window = (w + add < w) ? 0xFFFFFFFFu : (w + add);
}

#if PROTOCORE_SSH_PORT_FORWARD
static SshRFwdBridge *rbridge_by_channel(embed_u8 ssh_slot, embed_u32 channel);

// The bytes that the socket of the tunnel channel @p c takes now. Only the channel writes to that socket. Thus a window
// that stays within this room never overflows the socket. For a socket that takes no more bytes, the room is a whole
// window. The bytes then go nowhere, and the client reads on to the end of the channel.
static embed_u32 tunnel_room(embed_u8 i, const SshChannel *c)
{
    const SshRFwdBridge *const br = rbridge_by_channel(i, c->local_id);
    if (br != EMBED_NULL && !br->ended)
    {
        ConnPoolV.slot = br->conn_slot;
        ConnPool.sndbuf(protocore_conn_pool_span());
        return ConnPoolV.u16;
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.stream.channel = c->local_id;
    SshNetwork.chan_room(protocore_ssh_network_span());
    return (br == EMBED_NULL && SshNetworkV.ok) ? (embed_u32)SshNetworkV.n
                                                : SSH_CHAN_WINDOW; // Explicit cast: 16-bit room
}
#endif

// True from the KEXINIT of this end to its NEWKEYS, when no answer of a channel can go out (RFC 4253 sec 7.1).
static embed_bool kex_window_open(embed_u8 i)
{
    PhaseMachineV.window_open_args.i = i;
    PhaseMachine.window_open(protocore_ssh_connection_span());
    return PhaseMachineV.ok;
}

// True while no channel gets new window. That is in a key exchange, and while a due re-key waits for a pause in the
// inbound data (RFC 4253 sec 9).
static embed_bool windows_wait(embed_u8 i)
{
    PhaseMachineV.rekey_waits_args.i = i;
    PhaseMachine.rekey_waits(protocore_ssh_connection_span());
    return (embed_bool)(PhaseMachineV.ok || kex_window_open(i));
}

// The bytes to add to the receive window of the channel @p c now, or 0. The refill of a tunnel waits until its target
// read enough for half a window.
static embed_u32 window_refill(const embed_u8 *work, embed_u8 i, SshChannel *c)
{
    SshConnectionV.flow.f = &c->flow;
    protocore_ssh_connection_flow_replenish_due(work);
    if (!SshConnectionV.ok)
    {
        return 0u;
    }
    const embed_u32 add = SshConnectionV.flow.add;
#if PROTOCORE_SSH_PORT_FORWARD
    if (c->type != SSH_CHAN_SESSION)
    {
        const embed_u32 room = tunnel_room(i, c);
        const embed_u32 more = room > c->flow.local_window ? room - c->flow.local_window : 0u;
        const embed_u32 bounded = add < more ? add : more;
        return bounded >= c->flow.local_max / 2u ? bounded : 0u;
    }
#else
    (void)i;
#endif
    return add;
}

// ---------------------------------------------------------------------------
// Channel signals (RFC 4254 sec 5)
// ---------------------------------------------------------------------------

embed_i32 protocore_ssh_sig_build_open_failure(embed_u8 *out, embed_word cap, embed_u32 peer_id, embed_u32 reason,
                                               embed_word *out_len)
{
    if (cap < 17)
    {
        return -1;
    }
    out[0] = SSH_MSG_CHANNEL_OPEN_FAILURE;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = peer_id, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 5, .val = reason, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 9, .val = 0, .width = MMGR_ENDIAN_32);  // empty description
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 13, .val = 0, .width = MMGR_ENDIAN_32); // empty language
    *out_len = 17;
    return 0;
}

embed_i32 protocore_ssh_sig_build_open_confirm(const SshFlow *f, embed_u32 peer_id, embed_u32 local_id, embed_u8 *out,
                                               embed_word cap, embed_word *out_len)
{
    if (cap < 17)
    {
        return -1;
    }
    out[0] = SSH_MSG_CHANNEL_OPEN_CONFIRMATION;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = peer_id, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 5, .val = local_id, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 9, .val = f->local_window, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 13, .val = SSH_CHAN_MAX_PACKET, .width = MMGR_ENDIAN_32);
    *out_len = 17;
    return 0;
}

embed_i32 protocore_ssh_sig_build_data(SshFlow *f, embed_u32 peer_id, const embed_u8 *data, embed_word len,
                                       embed_u8 *out, embed_word cap, embed_word *out_len)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.len = len;
    protocore_ssh_connection_flow_send_allows(protocore_ssh_connection_span());
    if (!SshConnectionV.ok)
    {
        return -1; // would exceed the peer's window or its maximum packet size
    }
    if (cap < 9 + len)
    {
        return -1;
    }
    out[0] = SSH_MSG_CHANNEL_DATA;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = peer_id, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 5, .val = (embed_u32)len, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 9, .src = data, .bytes = len);
    *out_len = 9 + len;
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.n = (embed_u32)len;
    protocore_ssh_connection_flow_send_take(protocore_ssh_connection_span());
    return 0;
}

embed_i32 protocore_ssh_sig_build_window_adjust(embed_u32 peer_id, embed_u32 add, embed_u8 *out, embed_word cap,
                                                embed_word *out_len)
{
    if (cap < 9)
    {
        return -1;
    }
    out[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = peer_id, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 5, .val = add, .width = MMGR_ENDIAN_32);
    *out_len = 9;
    return 0;
}

embed_i32 protocore_ssh_sig_build_eof(embed_u32 peer_id, embed_u8 *out, embed_word cap, embed_word *out_len)
{
    if (cap < 5)
    {
        return -1;
    }
    out[0] = SSH_MSG_CHANNEL_EOF;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = peer_id, .width = MMGR_ENDIAN_32);
    *out_len = 5;
    return 0;
}

embed_i32 protocore_ssh_sig_build_close(embed_u32 peer_id, embed_u8 *out, embed_word cap, embed_word *out_len)
{
    if (cap < 5)
    {
        return -1;
    }
    out[0] = SSH_MSG_CHANNEL_CLOSE;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = peer_id, .width = MMGR_ENDIAN_32);
    *out_len = 5;
    return 0;
}

void protocore_ssh_connection_set_data_cb(const embed_u8 *work)
{
    (void)work;
    SshChannelDataCb cb = SshConnectionV.data_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.data_cb = cb;
}

void protocore_ssh_connection_set_pty_req_cb(const embed_u8 *work)
{
    (void)work;
    SshPtyReqCb cb = SshConnectionV.pty_req_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.pty_req_cb = cb;
}

void protocore_ssh_connection_set_window_change_cb(const embed_u8 *work)
{
    (void)work;
    SshWindowChangeCb cb = SshConnectionV.window_change_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.window_change_cb = cb;
}

void protocore_ssh_connection_channel_pty(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;

    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = channel;
    protocore_ssh_connection_chan_by_id(work);
    const SshChannel *c = SshConnectionV.found;
    if (c == EMBED_NULL || !c->pty)
    {
        SshConnectionV.ok = EMBED_FALSE;
        return;
    }
    SshConnectionV.pty.width_chars = c->width_chars;
    SshConnectionV.pty.height_rows = c->height_rows;
    SshConnectionV.pty.width_px = c->width_px;
    SshConnectionV.pty.height_px = c->height_px;
    SshConnectionV.ok = EMBED_TRUE;
    return;
}

void protocore_ssh_connection_set_sftp_open_cb(const embed_u8 *work)
{
    (void)work;
    SshSftpOpenCb cb = SshConnectionV.sftp_open_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_sftp_open_cb = cb;
}
void protocore_ssh_connection_set_sftp_data_cb(const embed_u8 *work)
{
    (void)work;
    SshSftpDataCb cb = SshConnectionV.sftp_data_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_sftp_data_cb = cb;
}
void protocore_ssh_connection_set_sftp_close_cb(const embed_u8 *work)
{
    (void)work;
    SshSftpCloseCb cb = SshConnectionV.sftp_close_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_sftp_close_cb = cb;
}

// The reader is the half that really is conditional - gated in the header too, and nothing calls it
// when the subsystem is off.
#if PROTOCORE_ENABLE_SSH_SFTP
SshSftpOpenCb protocore_ssh_channel_sftp_open_cb(void)
{
    return SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_sftp_open_cb;
}
SshSftpCloseCb protocore_ssh_channel_sftp_close_cb(void)
{
    return SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_sftp_close_cb;
}
#endif

void protocore_ssh_connection_set_scp_open_cb(const embed_u8 *work)
{
    (void)work;
    SshScpOpenCb cb = SshConnectionV.scp_open_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_scp_open_cb = cb;
}
void protocore_ssh_connection_set_scp_data_cb(const embed_u8 *work)
{
    (void)work;
    SshScpDataCb cb = SshConnectionV.scp_data_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_scp_data_cb = cb;
}
void protocore_ssh_connection_set_scp_close_cb(const embed_u8 *work)
{
    (void)work;
    SshScpCloseCb cb = SshConnectionV.scp_close_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_scp_close_cb = cb;
}
void protocore_ssh_connection_set_scp_poll_cb(const embed_u8 *work)
{
    (void)work;
    SshScpPollCb cb = SshConnectionV.scp_poll_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_scp_poll_cb = cb;
}

// As above: only the reader is conditional.
#if PROTOCORE_ENABLE_SSH_SCP
SshScpOpenCb protocore_ssh_channel_scp_open_cb(void)
{
    return SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_scp_open_cb;
}
SshScpCloseCb protocore_ssh_channel_scp_close_cb(void)
{
    return SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_scp_close_cb;
}
SshScpPollCb protocore_ssh_channel_scp_poll_cb(void)
{
    return SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_scp_poll_cb;
}
#endif

void protocore_ssh_connection_set_forward_open_cb(const embed_u8 *work)
{
    (void)work;
    SshForwardOpenCb cb = SshConnectionV.forward_open_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_open_cb = cb;
}

void protocore_ssh_connection_set_forward_poll_cb(const embed_u8 *work)
{
    (void)work;
    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_poll_cb = SshConnectionV.forward_poll_cb;
}

void protocore_ssh_connection_set_forward_data_cb(const embed_u8 *work)
{
    (void)work;
    SshForwardDataCb cb = SshConnectionV.forward_data_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_data_cb = cb;
}

void protocore_ssh_connection_set_rforward_open_cb(const embed_u8 *work)
{
    (void)work;
    SshRemoteForwardOpenCb cb = SshConnectionV.rforward_open_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.rfwd_open_cb = cb;
}

void protocore_ssh_connection_set_rforward_cancel_cb(const embed_u8 *work)
{
    (void)work;
    SshRemoteForwardCancelCb cb = SshConnectionV.rforward_cancel_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.rfwd_cancel_cb = cb;
}

void protocore_ssh_connection_set_forward_confirm_cb(const embed_u8 *work)
{
    (void)work;
    SshForwardConfirmCb cb = SshConnectionV.forward_confirm_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_confirm_cb = cb;
}

void protocore_ssh_connection_channel_init(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = SshConnectionV.chan.slot;

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ssh_chan[i], .val = 0,
               .bytes = EMBED_SIZEOF(ssh_chan[i])); // reset every channel for this connection
}

// ---------------------------------------------------------------------------
// Channel table (owned here)
// ---------------------------------------------------------------------------

void protocore_ssh_connection_channel_bind_service(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;
    SshChanService service = SshConnectionV.chan.service;

    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = channel;
    protocore_ssh_connection_chan_by_id(work);
    SshChannel *c = SshConnectionV.found;
    if (c == EMBED_NULL)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    c->service = service;
    SshConnectionV.i32 = 0;
    return;
}

void protocore_ssh_connection_chan_by_id(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 id = SshConnectionV.chan.id;

    if (i >= MAX_SSH_CONNS || id >= PROTOCORE_SSH_MAX_CHANNELS || !ssh_chan[i][id].open)
    {
        SshConnectionV.found = EMBED_NULL;
        return;
    }
    SshConnectionV.found = &ssh_chan[i][id];
    return;
}

// A pending server-initiated channel @p id on connection @p i, until the CONFIRMATION / FAILURE of the client, or
// nullptr.
static SshChannel *chan_pending_by_id(embed_u8 i, embed_u32 id)
{
    // Each caller refuses a connection past the pool before the call.
    if (id >= PROTOCORE_SSH_MAX_CHANNELS || !ssh_chan[i][id].pending)
    {
        return EMBED_NULL;
    }
    return &ssh_chan[i][id];
}

#if PROTOCORE_SSH_PORT_FORWARD
// Close the socket that an earlier tunnel left on the channel number @p slot. The poll closes it too. But an open can
// take the number before that poll, and no byte of the new channel goes to the old socket.
static void tunnel_drop(embed_u8 i, embed_u32 slot)
{
    SshRFwdBridge *const br = rbridge_by_channel(i, slot);
    if (br != EMBED_NULL)
    {
        br->active = EMBED_FALSE;
        if (!br->ended)
        {
            ConnPoolV.slot = br->conn_slot;
            ConnPool.close(protocore_conn_pool_span());
        }
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.stream.channel = slot;
    SshNetwork.chan_close(protocore_ssh_network_span());
}
#endif

// Take the entry `slot` for a new channel, and clear what the earlier channel left behind.
//
// RFC 4254 sec 5.3: after a party sent and received SSH_MSG_CHANNEL_CLOSE, its channel is not open. It can then use the
// channel number again. chan_alloc tests only open/pending/opening. Thus a used entry still carries the EOF latches of
// the earlier channel, the same pair that the close path set. Every open goes through here. Thus a new channel starts
// with none of it.
static SshChannel *chan_take(embed_u8 i, int slot)
{
#if PROTOCORE_SSH_PORT_FORWARD
    tunnel_drop(i, (embed_u32)slot); // Explicit cast widens a channel index, which is at or above 0
#endif
    SshChannel *c = &ssh_chan[i][slot];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = c, .val = 0, .bytes = EMBED_SIZEOF(*c));
    c->local_id = (embed_u32)slot;
    return c;
}

void protocore_ssh_connection_chan_alloc(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = SshConnectionV.chan.slot;

    if (i >= MAX_SSH_CONNS)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    for (int c = 0; c < PROTOCORE_SSH_MAX_CHANNELS; c++)
    {
        if (!ssh_chan[i][c].open && !ssh_chan[i][c].pending && !ssh_chan[i][c].opening)
        {
            SshConnectionV.i32 = c;
            return;
        }
    }
    SshConnectionV.i32 = -1;
    return;
}

// ---------------------------------------------------------------------------
// CHANNEL_OPEN → CONFIRMATION / FAILURE
// ---------------------------------------------------------------------------

// The signal owner (ssh_flow_control) builds both message bodies. The mux supplies only the channel that it found, and
// the ids of the wire.
static int build_open_failure(embed_u8 *out, embed_word cap, embed_u32 sender, embed_u32 reason, embed_word *out_len)
{
    return protocore_ssh_sig_build_open_failure(out, cap, sender, reason, out_len);
}

static int build_open_confirm(const SshChannel *c, embed_u8 *out, embed_word cap, embed_word *out_len)
{
    return protocore_ssh_sig_build_open_confirm(&c->flow, c->peer_id, c->local_id, out, cap, out_len);
}

// ---------------------------------------------------------------------------
// GLOBAL_REQUEST (RFC 4254 §4; §7.1 tcpip-forward / cancel-tcpip-forward)
// ---------------------------------------------------------------------------

// Writes the reply to a global request (RFC 4254 sec 4): REQUEST_SUCCESS or REQUEST_FAILURE. A tcpip-forward that
// asked for port 0 gets the allocated port after the type (RFC 4254 sec 7.1). Gives 0, or -1 when out has no room.
static embed_i32 global_reply(embed_u8 *out, embed_word cap, embed_word *out_len, embed_u8 msg_type,
                              embed_bool with_port, embed_u16 port)
{
    const embed_word need = with_port ? 5u : 1u;
    if (cap < need)
    {
        return -1;
    }
    out[0] = msg_type;
    if (with_port)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = (embed_u32)port, .width = MMGR_ENDIAN_32);
    }
    *out_len = need;
    return 0;
}

void protocore_ssh_connection_global_request_handle(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    *out_len = 0;
    if (i >= MAX_SSH_CONNS || len < 1 || payload[0] != SSH_MSG_GLOBAL_REQUEST)
    {
        SshConnectionV.i32 = -1;
        return;
    }

    embed_word off = 1;
    const embed_u8 *name;
    embed_u32 name_len;
    if (!protocore_ssh_read_string_at(payload, len, &off, &name, &name_len))
    {
        SshConnectionV.i32 = -1;
        return;
    }
    if (off >= len)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_bool want_reply = payload[off++] != 0;

    embed_bool is_fwd =
        (name_len == 13 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = name, .other = "tcpip-forward", .bytes = 13) == 0);
    embed_bool is_cancel = (name_len == 20 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = name,
                                                         .other = "cancel-tcpip-forward", .bytes = 20) == 0);

    // RFC 4254 sec 7.1: only a client asks for a remote forward, and a client rejects the request from a server. It
    // then gets the answer of a request with an unknown name.
    if ((is_fwd || is_cancel) && !ssh_pkt[i].is_client)
    {
        // Request-specific data: bind address (string) followed by bind port (uint32).
        const embed_u8 *addr;
        embed_u32 addr_len;
        if (!protocore_ssh_read_string_at(payload, len, &off, &addr, &addr_len) || off + 4 > len)
        {
            SshConnectionV.i32 = -1;
            return;
        }
        const embed_u32 named =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + off, .width = MMGR_ENDIAN_32);
        // Explicit cast narrows the port, which the test of each owner call below holds in 16 bits
        const embed_u16 bind_port = (embed_u16)named;

        // The owner allocates (or cancels) the real listener; -1 means "refused". A number past 65535 is no port. The
        // server allocates a port for the number 0 only where the client wants a reply, which carries that port.
        int bound = -1;
        if (named > 0xFFFFu || (named == 0u && !want_reply))
        {
            bound = -1;
        }
        else if (is_fwd && SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.rfwd_open_cb)
        {
            bound = SSH_CONNECTION_CTX(protocore_ssh_connection_span())
                        ->handlers.rfwd_open_cb(i, (const char *)addr, addr_len, bind_port);
        }
        else if (is_cancel && SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.rfwd_cancel_cb)
        {
            bound = SSH_CONNECTION_CTX(protocore_ssh_connection_span())
                        ->handlers.rfwd_cancel_cb(i, (const char *)addr, addr_len, bind_port);
        }

        if (bound < 0) // refused: no owner, policy denied, or the table is full
        {
            SshConnectionV.i32 =
                want_reply ? global_reply(out, cap, out_len, SSH_MSG_REQUEST_FAILURE, EMBED_FALSE, 0) : 0;
            return;
        }
        // A tcpip-forward that requested port 0 echoes the allocated port. A specific port and a cancel reply bare
        // success.
        SshConnectionV.i32 = want_reply ? global_reply(out, cap, out_len, SSH_MSG_REQUEST_SUCCESS,
                                                       is_fwd && bind_port == 0, (embed_u16)bound)
                                        : 0;
        return;
    }

    // The codec does not know each other global request. RFC 4254 §4 -> REQUEST_FAILURE when the client wants a reply,
    // and ignore it with no message if not. Never UNIMPLEMENTED, because the codec knows the GLOBAL_REQUEST message
    // type, and only this request name is new to it.
    SshConnectionV.i32 = want_reply ? global_reply(out, cap, out_len, SSH_MSG_REQUEST_FAILURE, EMBED_FALSE, 0) : 0;
}

// ---------------------------------------------------------------------------
// Server-initiated CHANNEL_OPEN (forwarded-tcpip, ssh -R) + its CONFIRM / FAILURE
// ---------------------------------------------------------------------------

void protocore_ssh_connection_channel_open_forwarded(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const char *conn_addr = SshConnectionV.fwd.conn_addr;
    embed_u16 conn_port = SshConnectionV.fwd.conn_port;
    const char *orig_addr = SshConnectionV.fwd.orig_addr;
    embed_u16 orig_port = SshConnectionV.fwd.orig_port;
    const embed_u32 offered = SshConnectionV.fwd.window;
    const embed_u32 window = (offered != 0u && offered < SSH_CHAN_WINDOW) ? offered : SSH_CHAN_WINDOW;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    *out_len = 0;
    if (i >= MAX_SSH_CONNS || !conn_addr || !orig_addr)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshConnectionV.chan.slot = i;
    protocore_ssh_connection_chan_alloc(work);
    const int slot = SshConnectionV.i32;
    if (slot < 0)
    {
        SshConnectionV.i32 = -1;
        return; // channel pool full
    }

    const char *type = "forwarded-tcpip";
    embed_word tl = 15;
    embed_word ca = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = conn_addr, .cap = cap);
    embed_word oa = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = orig_addr, .cap = cap);
    // byte || string(type) || u32 sender || u32 window || u32 maxpkt || string(conn_addr)
    //   || u32 conn_port || string(orig_addr) || u32 orig_port  (RFC 4254 §7.2)
    embed_word need = 1 + (4 + tl) + 12 + (4 + ca) + 4 + (4 + oa) + 4;
    if (cap < need)
    {
        SshConnectionV.i32 = -1;
        return;
    }

    embed_word off = 0;
    out[off++] = SSH_MSG_CHANNEL_OPEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + off, .val = (embed_u32)tl, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + off + 4, .src = type, .bytes = tl);
    off += 4 + tl;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + off, .val = (embed_u32)slot,
               .width = MMGR_ENDIAN_32); // our sender channel id
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + off + 4, .val = window, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + off + 8, .val = SSH_CHAN_MAX_PACKET,
               .width = MMGR_ENDIAN_32);
    off += 12;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + off, .val = (embed_u32)ca, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + off + 4, .src = conn_addr, .bytes = ca);
    off += 4 + ca;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + off, .val = conn_port, .width = MMGR_ENDIAN_32);
    off += 4;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + off, .val = (embed_u32)oa, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + off + 4, .src = orig_addr, .bytes = oa);
    off += 4 + oa;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + off, .val = orig_port, .width = MMGR_ENDIAN_32);
    off += 4;

    SshChannel *c = chan_take(i, slot);
    c->pending = EMBED_TRUE; // until the CHANNEL_OPEN_CONFIRMATION of the client
    c->type = SSH_CHAN_FORWARDED_TCPIP;
    SshConnectionV.flow.f = &c->flow;
    SshConnectionV.flow.local_window = window;
    SshConnectionV.flow.peer_window = 0;
    SshConnectionV.flow.peer_max_pkt = 0;
    protocore_ssh_connection_flow_init(work);

    *out_len = off;
    SshConnectionV.i32 = slot;
    return;
}

void protocore_ssh_connection_channel_handle_open_confirm(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;

    // byte || recipient(our local id) || sender(peer id) || window || max packet.
    if (i >= MAX_SSH_CONNS || len < 17 || payload[0] != SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshChannel *c = chan_pending_by_id(
        i, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 1, .width = MMGR_ENDIAN_32));
    if (!c)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    c->peer_id = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 5, .width = MMGR_ENDIAN_32);
    SshConnectionV.flow.f = &c->flow;
    SshConnectionV.flow.add =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 9, .width = MMGR_ENDIAN_32);
    protocore_ssh_connection_flow_peer_add(work);
    c->flow.peer_max_pkt =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 13, .width = MMGR_ENDIAN_32);
    c->pending = EMBED_FALSE;
    c->open = EMBED_TRUE;
    if (SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_confirm_cb)
    {
        SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_confirm_cb(i, c->local_id, EMBED_TRUE);
    }
    SshConnectionV.i32 = 0;
    return;
}

void protocore_ssh_connection_channel_handle_open_failure(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;

    // byte || recipient(our local id) || reason || desc || lang.
    if (i >= MAX_SSH_CONNS || len < 5 || payload[0] != SSH_MSG_CHANNEL_OPEN_FAILURE)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshChannel *c = chan_pending_by_id(
        i, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 1, .width = MMGR_ENDIAN_32));
    if (!c)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_u32 ch = c->local_id;
    c->pending = EMBED_FALSE;
    c->open = EMBED_FALSE; // free the entry; the client refused the forward
    if (SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_confirm_cb)
    {
        SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_confirm_cb(i, ch, EMBED_FALSE);
    }
    SshConnectionV.i32 = 0;
    return;
}

// The answer to the open of the tunnel @p c (RFC 4254 sec 5.1). @p opened is 0 for a confirmation. For a failure it is
// the negative of the reason code. A value that is not a reason code is a connect failure. The return is 0, or -1 where
// @p cap has no room for the answer.
static int tunnel_open_answer(embed_u8 i, SshChannel *c, int opened, embed_u8 *out, embed_word cap, embed_word *out_len)
{
    c->opening = EMBED_FALSE;
    c->open = (embed_bool)(opened == 0);
    if (!c->open)
    {
        embed_u32 reason = SSH_OPEN_CONNECT_FAILED;
        if (opened < 0 && opened >= -SSH_OPEN_RESOURCE_SHORTAGE)
        {
            // Explicit cast takes the magnitude of a value in -4..-1, which is a reason code of sec 5.1
            reason = (embed_u32)(-opened);
        }
        return build_open_failure(out, cap, c->peer_id, reason, out_len);
    }
#if PROTOCORE_SSH_PORT_FORWARD
    const embed_u32 room = tunnel_room(i, c);
    c->flow.local_max = room < SSH_CHAN_WINDOW ? room : SSH_CHAN_WINDOW;
    c->flow.local_window = c->flow.local_max;
#else
    (void)i;
#endif
    return build_open_confirm(c, out, cap, out_len);
}

// The session channels of connection @p i.
static embed_u32 session_count(embed_u8 i)
{
    embed_u32 count = 0u;
    for (embed_u32 ch = 0u; ch < PROTOCORE_SSH_MAX_CHANNELS; ch++)
    {
        count += (embed_u32)(ssh_chan[i][ch].open && ssh_chan[i][ch].type == SSH_CHAN_SESSION);
    }
    return count;
}

void protocore_ssh_connection_channel_handle_open(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    if (i >= MAX_SSH_CONNS || len < 1 || payload[0] != SSH_MSG_CHANNEL_OPEN)
    {
        SshConnectionV.i32 = -1;
        return;
    }

    embed_word off = 1;
    const embed_u8 *type;
    embed_u32 type_len;
    if (!protocore_ssh_read_string_at(payload, len, &off, &type, &type_len))
    {
        SshConnectionV.i32 = -1;
        return;
    }
    if (off + 12 > len)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_u32 sender =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + off, .width = MMGR_ENDIAN_32);
    embed_u32 init_window =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + off + 4, .width = MMGR_ENDIAN_32);
    embed_u32 max_pkt =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + off + 8, .width = MMGR_ENDIAN_32);
    off += 12;

    // RFC 4254 sec 6.1 and sec 7.2: a client rejects a session and a direct-tcpip channel that the server opens. If
    // not, a corrupt server gets a shell, a file transfer or a connection to another host from the client, with no
    // login.
    const embed_bool as_client = ssh_pkt[i].is_client;
    embed_bool is_session = !as_client && type_len == 7 &&
                            EMBED_CALL(memor.cmp, MemoriaCfg, .src = type, .other = "session", .bytes = 7) == 0;
    embed_bool is_dtcpip = !as_client && type_len == 12 &&
                           EMBED_CALL(memor.cmp, MemoriaCfg, .src = type, .other = "direct-tcpip", .bytes = 12) == 0;
    // RFC 4254 sec 7.2: for a connection to a port with a remote forward, the listen end opens a channel to the other
    // side. That channel travels toward the end that asked for the forward. Thus only that end accepts it. The listen
    // end sends them, and treats an inbound one as a type that it does not serve.
    embed_bool is_fwd_tcpip = (type_len == 15 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = type,
                                                            .other = "forwarded-tcpip", .bytes = 15) == 0) &&
                              as_client;
    if (!is_session && !is_dtcpip && !is_fwd_tcpip)
    {
        SshConnectionV.i32 = build_open_failure(out, cap, sender, 3u, out_len);
        return; // unknown channel type
    }

    // direct-tcpip data: host(string) port(u32) orig_host(string) orig_port(u32). The data of forwarded-tcpip has the
    // same layout: the address and the port that the peer connected to, then the originator (RFC 4254 sec 7.2). Each
    // goes to its own hook.
    SshForwardOpenCb open_cb = SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_open_cb;
    if (is_fwd_tcpip)
    {
        open_cb = SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forwarded_open_cb;
    }
    const embed_bool is_bridge = (embed_bool)(is_dtcpip || is_fwd_tcpip);
    const embed_u8 *fhost = EMBED_NULL;
    embed_u32 fhost_len = 0;
    embed_u16 fport = 0;
    if (is_bridge)
    {
        if (!open_cb)
        {
            SshConnectionV.i32 = build_open_failure(out, cap, sender, 1u, out_len);
            return; // forwarding off: prohibited
        }
        if (!protocore_ssh_read_string_at(payload, len, &off, &fhost, &fhost_len) || off + 4 > len)
        {
            SshConnectionV.i32 = -1;
            return;
        }
        const embed_u32 named = // orig host/port follow but are advisory
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + off, .width = MMGR_ENDIAN_32);
        if (named == 0u || named > 0xFFFFu)
        {
            SshConnectionV.i32 = build_open_failure(out, cap, sender, SSH_OPEN_CONNECT_FAILED, out_len);
            return; // no host has that port
        }
        fport = (embed_u16)named; // Explicit cast narrows the port, which the test above holds in 16 bits
    }

    SshConnectionV.chan.slot = i;
    protocore_ssh_connection_chan_alloc(work);
    const int slot = SshConnectionV.i32;
    if (slot < 0)
    {
        SshConnectionV.i32 = build_open_failure(out, cap, sender, 4u, out_len);
        return; // pool full
    }

    if (is_session && session_count(i) >= PROTOCORE_SSH_MAX_SESSIONS)
    {
        SshConnectionV.i32 = build_open_failure(out, cap, sender, SSH_OPEN_RESOURCE_SHORTAGE, out_len);
        return; // the room of a key exchange has the windows of that many
    }

    SshChannel *c = chan_take(i, slot);
    c->open = EMBED_TRUE;
    c->type = is_dtcpip ? SSH_CHAN_DIRECT_TCPIP : (is_fwd_tcpip ? SSH_CHAN_FORWARDED_TCPIP : SSH_CHAN_SESSION);
    c->peer_id = sender;
    SshConnectionV.flow.f = &c->flow;
    SshConnectionV.flow.local_window = is_session ? PROTOCORE_SSH_SESSION_WINDOW : SSH_CHAN_WINDOW;
    SshConnectionV.flow.peer_window = init_window;
    SshConnectionV.flow.peer_max_pkt = max_pkt;
    protocore_ssh_connection_flow_init(work);

    if (!is_bridge)
    {
        SshConnectionV.i32 = build_open_confirm(c, out, cap, out_len);
        return;
    }
    // The owner does the actual TCP connect, and this codec does no I/O.
    const int opened = open_cb(i, c->local_id, (const char *)fhost, fhost_len, fport);
#if PROTOCORE_SSH_PORT_FORWARD
    if (opened == PROTOCORE_SSH_FORWARD_OPENING)
    {
        // The connect runs. The pump sends the answer after it, and this message has none.
        c->open = EMBED_FALSE;
        c->opening = EMBED_TRUE;
        *out_len = 0u;
        SshConnectionV.i32 = 0;
        return;
    }
#endif
    SshConnectionV.i32 = tunnel_open_answer(i, c, opened, out, cap, out_len);
    return;
}

// ---------------------------------------------------------------------------
// CHANNEL_REQUEST → SUCCESS / FAILURE
// ---------------------------------------------------------------------------

// Read @p n consecutive strings from @p off: true when every one of them is present and whole.
void protocore_ssh_connection_req_strings_present(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *p = SshConnectionV.pty.p;
    embed_word len = SshConnectionV.chan.len;
    embed_word off = SshConnectionV.pty.off;
    embed_u8 n = SshConnectionV.pty.n;

    const embed_u8 *s = EMBED_NULL;
    embed_u32 slen = 0;
    for (embed_u8 k = 0; k < n; k++)
    {
        if (!protocore_ssh_read_string_at(p, len, &off, &s, &slen))
        {
            SshConnectionV.ok = EMBED_FALSE;
            return;
        }
    }
    SshConnectionV.ok = EMBED_TRUE;
    return;
}

// RFC 4254 sec 6.2: string TERM, four uint32 dimensions, string encoded terminal modes.
void protocore_ssh_connection_pty_req_fields_present(const embed_u8 *work)
{
    const embed_u8 *p = SshConnectionV.pty.p;
    embed_word len = SshConnectionV.chan.len;
    embed_word off = SshConnectionV.pty.off;

    SshPtyRequest pty;
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = len;
    SshConnectionV.pty.off = off;
    SshConnectionV.pty.req = &pty;
    protocore_ssh_connection_pty_req_parse(work);
    return;
}

// ---------------------------------------------------------------------------
// RFC 4254 sec 8 - encoding of terminal modes
// ---------------------------------------------------------------------------

// RFC 4254 sec 8: opcodes 1 to 159 have a single uint32 argument. Opcodes 160 to 255 have no definition yet, and they
// stop the parse. They must come only after all other data. Opcode TTY_OP_END (0x00) ends the stream.
#define SSH_TTY_OP_END 0u
#define SSH_TTY_OP_ARG_LAST 159u

void protocore_ssh_connection_pty_modes_valid(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *modes = SshConnectionV.pty.modes;
    const embed_u32 len = SshConnectionV.pty.modes_len;

    embed_u32 k = 0;
    while (k < len)
    {
        const embed_u8 op = modes[k];
        if (op == SSH_TTY_OP_END || op > SSH_TTY_OP_ARG_LAST)
        {
            k++; // the terminator, or the first undefined opcode: the parse reads nothing past it
            break;
        }
        if (k + 5u > len)
        {
            SshConnectionV.ok = EMBED_FALSE;
            return; // an opcode whose uint32 argument is not there
        }
        k += 5u;
    }
    SshConnectionV.pty.consumed = k;
    SshConnectionV.ok = EMBED_TRUE;
    return;
}

// ---------------------------------------------------------------------------
// RFC 4254 sec 6.2 / sec 6.7 - the pty request and its dimension updates
// ---------------------------------------------------------------------------

// The four dimensions both requests carry, in the order sec 6.2 and sec 6.7 give them.
static embed_bool read_dimensions(const embed_u8 *p, embed_word len, embed_word *off, SshPtyRequest *out)
{
    if (*off + 16u > len)
    {
        return EMBED_FALSE;
    }
    out->width_chars = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p + *off, .width = MMGR_ENDIAN_32);
    out->height_rows =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p + *off + 4, .width = MMGR_ENDIAN_32);
    out->width_px = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p + *off + 8, .width = MMGR_ENDIAN_32);
    out->height_px =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p + *off + 12, .width = MMGR_ENDIAN_32);
    *off += 16u;
    return EMBED_TRUE;
}

void protocore_ssh_connection_pty_req_parse(const embed_u8 *work)
{
    const embed_u8 *p = SshConnectionV.pty.p;
    embed_word len = SshConnectionV.chan.len;
    embed_word off = SshConnectionV.pty.off;
    SshPtyRequest *out = SshConnectionV.pty.req;

    if (out == EMBED_NULL)
    {
        SshConnectionV.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));

    const embed_u8 *term = EMBED_NULL;
    embed_u32 term_len = 0;
    if (!protocore_ssh_read_string_at(p, len, &off, &term, &term_len))
    {
        SshConnectionV.ok = EMBED_FALSE;
        return;
    }
    // TERM is an environment variable value. The codec drops the part past what this build carries, and does not refuse
    // it, because the value is only for information.
    embed_u32 n = term_len;
    if (n > EMBED_SIZEOF(out->term) - 1u)
    {
        n = (embed_u32)(EMBED_SIZEOF(out->term) - 1u);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->term, .src = term, .bytes = n);
    out->term[n] = '\0';

    if (!read_dimensions(p, len, &off, out))
    {
        SshConnectionV.ok = EMBED_FALSE;
        return;
    }
    if (!protocore_ssh_read_string_at(p, len, &off, &out->modes, &out->modes_len))
    {
        SshConnectionV.ok = EMBED_FALSE;
        return;
    }
    SshConnectionV.pty.modes = out->modes;
    SshConnectionV.pty.modes_len = out->modes_len;
    protocore_ssh_connection_pty_modes_valid(work);
    return;
}

void protocore_ssh_connection_window_change_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *p = SshConnectionV.pty.p;
    embed_word len = SshConnectionV.chan.len;
    embed_word off = SshConnectionV.pty.off;
    SshPtyRequest *out = SshConnectionV.pty.req;

    if (out == EMBED_NULL)
    {
        SshConnectionV.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    SshConnectionV.ok = read_dimensions(p, len, &off, out);
    return;
}

// Answers a CHANNEL_REQUEST of channel @p c into @p out: SUCCESS when @p accept is true, and FAILURE if not (RFC 4254
// sec 5.4). Returns 0, or -1 when the answer does not fit.
static int request_reply(const SshChannel *c, embed_bool accept, embed_u8 *out, embed_word *out_len, embed_word cap)
{
    if (cap < 5)
    {
        return -1;
    }
    out[0] = accept ? SSH_MSG_CHANNEL_SUCCESS : SSH_MSG_CHANNEL_FAILURE;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = c->peer_id, .width = MMGR_ENDIAN_32);
    *out_len = 5;
    return 0;
}

void protocore_ssh_connection_channel_handle_request(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    *out_len = 0;
    if (i >= MAX_SSH_CONNS || len < 1 || payload[0] != SSH_MSG_CHANNEL_REQUEST)
    {
        SshConnectionV.i32 = -1;
        return;
    }

    embed_word off = 1;
    if (off + 4 > len)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_u32 recipient = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + off,
                                                .width = MMGR_ENDIAN_32); // our channel id
    off += 4;
    const embed_u8 *rtype;
    embed_u32 rtype_len;
    if (!protocore_ssh_read_string_at(payload, len, &off, &rtype, &rtype_len))
    {
        SshConnectionV.i32 = -1;
        return;
    }
    if (off >= len)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_bool want_reply = payload[off++] != 0;

    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = recipient;
    protocore_ssh_connection_chan_by_id(work);
    SshChannel *c = SshConnectionV.found;
    if (!c)
    {
        SshConnectionV.i32 = -1;
        return;
    }

    // Each request below is for a session (RFC 4254 sec 6). A channel that carries a TCP connection takes none of them.
    // If not, a server gets a file transfer from a client on a channel of the remote forward.
    if (c->type != SSH_CHAN_SESSION)
    {
        SshConnectionV.i32 = want_reply ? request_reply(c, EMBED_FALSE, out, out_len, cap) : 0;
        return;
    }

    // RFC 4254: each request type carries its own mandatory fields after want_reply. A request that stops before them
    // is not the request that it names. The step reads the offset from a copy. Thus the file-transfer classifier below
    // still sees the request-specific argument at its expected place.
    embed_word fields = off;
    embed_bool accept = EMBED_FALSE;
    if (rtype_len == 5 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = rtype, .other = "shell", .bytes = 5) == 0)
    {
        accept = EMBED_TRUE; // sec 6.5: no request-specific data follows
    }
    else if (rtype_len == 4 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = rtype, .other = "exec", .bytes = 4) == 0)
    {
        SshConnectionV.pty.p = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.pty.off = fields;
        SshConnectionV.pty.n = 1; // sec 6.5: string command
        protocore_ssh_connection_req_strings_present(work);
        accept = SshConnectionV.ok;
    }
    else if (rtype_len == 3 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = rtype, .other = "env", .bytes = 3) == 0)
    {
        SshConnectionV.pty.p = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.pty.off = fields;
        SshConnectionV.pty.n = 2; // sec 6.4: string name, string value
        protocore_ssh_connection_req_strings_present(work);
        accept = SshConnectionV.ok;
    }
    else if (rtype_len == 7 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = rtype, .other = "pty-req", .bytes = 7) == 0)
    {
        // sec 6.2: allocate a terminal for this session. The dimensions are "only informational". Thus this layer
        // records them, and the owner of the session decides if it has a terminal to give. No handler means no
        // terminal, and that gives CHANNEL_FAILURE, and not a false yes.
        SshPtyRequest pty;
        SshConnectionV.pty.p = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.pty.off = fields;
        SshConnectionV.pty.req = &pty;
        protocore_ssh_connection_pty_req_parse(work);
        if (SshConnectionV.ok &&
            SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.pty_req_cb != EMBED_NULL &&
            SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.pty_req_cb(i, c->local_id, &pty))
        {
            c->pty = EMBED_TRUE;
            c->width_chars = pty.width_chars;
            c->height_rows = pty.height_rows;
            c->width_px = pty.width_px;
            c->height_px = pty.height_px;
            accept = EMBED_TRUE;
        }
    }
    else if (rtype_len == 13 &&
             EMBED_CALL(memor.cmp, MemoriaCfg, .src = rtype, .other = "window-change", .bytes = 13) == 0)
    {
        // sec 6.7: a receiver should not answer this message. The reply below has a gate on want_reply, which sec 6.7
        // fixes FALSE. Thus a correct peer gets no answer.
        SshPtyRequest dim;
        SshConnectionV.pty.p = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.pty.off = fields;
        SshConnectionV.pty.req = &dim;
        protocore_ssh_connection_window_change_parse(work);
        if (c->pty && SshConnectionV.ok)
        {
            c->width_chars = dim.width_chars;
            c->height_rows = dim.height_rows;
            c->width_px = dim.width_px;
            c->height_px = dim.height_px;
            if (SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.window_change_cb != EMBED_NULL)
            {
                SSH_CONNECTION_CTX(protocore_ssh_connection_span())
                    ->handlers.window_change_cb(i, c->local_id, dim.width_chars, dim.height_rows, dim.width_px,
                                                dim.height_px);
            }
            accept = EMBED_TRUE;
        }
    }

#if PROTOCORE_ENABLE_SSH_SFTP || PROTOCORE_ENABLE_SSH_SCP
    SshAppServerV.slot = i;
    SshAppServerV.channel = c->local_id;
    SshAppServerV.accept = accept;
    SshAppServerV.req.rtype = rtype;
    SshAppServerV.req.rtype_len = rtype_len;
    SshAppServerV.req.payload = payload;
    SshAppServerV.req.len = len;
    SshAppServerV.req.off = off;
    SshAppServer.classify(work);
    off = SshAppServerV.req.off;
    accept = SshAppServerV.accept;
#endif

    // A callback above can call this module again and write the reply length. The reply starts empty again. Thus a
    // request with want_reply FALSE draws no octets.
    *out_len = 0;
    SshConnectionV.i32 = want_reply ? request_reply(c, accept, out, out_len, cap) : 0;
}

// ---------------------------------------------------------------------------
// CHANNEL_DATA (inbound) + flow control
// ---------------------------------------------------------------------------

void protocore_ssh_connection_channel_handle_data(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    *out_len = 0;
    if (i >= MAX_SSH_CONNS || len < 1 || payload[0] != SSH_MSG_CHANNEL_DATA)
    {
        SshConnectionV.i32 = -1;
        return;
    }

    embed_word off = 1;
    if (off + 4 > len)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_u32 recipient =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + off, .width = MMGR_ENDIAN_32);
    off += 4;
    const embed_u8 *data;
    embed_u32 dlen;
    if (!protocore_ssh_read_string_at(payload, len, &off, &data, &dlen))
    {
        SshConnectionV.i32 = -1;
        return;
    }

    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = recipient;
    protocore_ssh_connection_chan_by_id(work);
    SshChannel *c = SshConnectionV.found;
    if (!c)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshConnectionV.flow.f = &c->flow;
    SshConnectionV.flow.n = dlen;
    protocore_ssh_connection_flow_recv_take(work);
    if (!SshConnectionV.ok)
    {
        SshConnectionV.i32 = -1;
        return; // peer overran the advertised window (RFC 4254 §5.2)
    }

    ssh_sess[i].last_data_ms = Clock.ms;
    embed_u32 left = 0u;

    if (dlen > 0)
    {
        // The bytes of a forward channel go to the forward, for each other binding. The bytes of a session channel go
        // to the sec 6.5 service that claimed it, or to the application when none did.
        switch (c->type)
        {
        case SSH_CHAN_DIRECT_TCPIP:
        case SSH_CHAN_FORWARDED_TCPIP: // forwarded TCP bytes (ssh -L / -R) -> the forward owner
            if (SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_data_cb)
            {
                SshConnectionV.chan.taken = dlen;
                SSH_CONNECTION_CTX(protocore_ssh_connection_span())
                    ->handlers.forward_data_cb(i, c->local_id, data, dlen);
                // Bytes that the socket refused come here again, as a message of their own.
                left = dlen - SshConnectionV.chan.taken;
                c->flow.local_window += left;
            }
            break;
        default: {
            // A service that claims the channel gets its bytes. The application gets the bytes of every
            // other channel.
            embed_bool claimed = EMBED_FALSE;
#if PROTOCORE_ENABLE_SSH_SFTP
            const embed_bool to_sftp = c->service == SSH_CHAN_SERVICE_SFTP; // SSH_FXP_* bytes -> the SFTP binding
            claimed = to_sftp;
            if (to_sftp && SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_sftp_data_cb)
            {
                SshConnectionV.chan.taken = dlen;
                SSH_CONNECTION_CTX(protocore_ssh_connection_span())
                    ->handlers.protocore_sftp_data_cb(i, c->local_id, data, dlen);
                // The rest comes here again as a message of its own, and that message takes its window then.
                left = dlen - SshConnectionV.chan.taken;
                c->flow.local_window += left;
            }
#endif
#if PROTOCORE_ENABLE_SSH_SCP
            const embed_bool to_scp = c->service == SSH_CHAN_SERVICE_SCP; // RCP protocol bytes -> the SCP binding
            claimed = claimed || to_scp;
            if (to_scp && SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.protocore_scp_data_cb)
            {
                SSH_CONNECTION_CTX(protocore_ssh_connection_span())
                    ->handlers.protocore_scp_data_cb(i, c->local_id, data, dlen);
            }
#endif
            if (!claimed && SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.data_cb)
            {
                // shell/exec bytes -> the application
                SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.data_cb(i, c->local_id, data, dlen);
            }
            break;
        }
        }
    }

    SshConnectionV.chan.left = left;
    // A callback above can call this module again, as an echo does with channel_send_data, and that call writes the
    // reply length. The reply of this message starts empty again. Thus the caller sends no octets that it did not
    // write.
    *out_len = 0;
    // Replenish the window once it drops below half. While a re-key waits, the channel gets its window after it.
    const embed_u32 add = window_refill(work, i, c);
    if (add != 0u && !windows_wait(i) && protocore_ssh_sig_build_window_adjust(c->peer_id, add, out, cap, out_len) == 0)
    {
        SshConnectionV.flow.f = &c->flow;
        SshConnectionV.flow.add = add;
        protocore_ssh_connection_flow_local_credit(work); // the caller emits *out_len unconditionally
    }
    SshConnectionV.i32 = 0;
    return;
}

void protocore_ssh_connection_channel_handle_extended_data(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    *out_len = 0;
    if (i >= MAX_SSH_CONNS || len < 1 || payload[0] != SSH_MSG_CHANNEL_EXTENDED_DATA)
    {
        SshConnectionV.i32 = -1;
        return;
    }

    embed_word off = 1;
    if (off + 8 > len)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_u32 recipient =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + off, .width = MMGR_ENDIAN_32);
    off += 8; // recipient channel, then the data_type_code this end does not separate
    const embed_u8 *data;
    embed_u32 dlen;
    if (!protocore_ssh_read_string_at(payload, len, &off, &data, &dlen))
    {
        SshConnectionV.i32 = -1;
        return;
    }

    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = recipient;
    protocore_ssh_connection_chan_by_id(work);
    SshChannel *c = SshConnectionV.found;
    if (!c)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshConnectionV.flow.f = &c->flow;
    SshConnectionV.flow.n = dlen;
    protocore_ssh_connection_flow_recv_take(work);
    if (!SshConnectionV.ok)
    {
        SshConnectionV.i32 = -1;
        return; // peer overran the advertised window (RFC 4254 §5.2)
    }
    ssh_sess[i].last_data_ms = Clock.ms;

    // Replenish the window once it drops below half. While a re-key waits, the channel gets its window after it.
    const embed_u32 add = window_refill(work, i, c);
    if (add != 0u && !windows_wait(i) && protocore_ssh_sig_build_window_adjust(c->peer_id, add, out, cap, out_len) == 0)
    {
        SshConnectionV.flow.f = &c->flow;
        SshConnectionV.flow.add = add;
        protocore_ssh_connection_flow_local_credit(work); // the caller emits *out_len unconditionally
    }
    SshConnectionV.i32 = 0;
    return;
}

// ---------------------------------------------------------------------------
// CHANNEL_DATA (outbound)
// ---------------------------------------------------------------------------

void protocore_ssh_connection_channel_build_data(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;
    const embed_u8 *data = SshConnectionV.chan.data;
    embed_word len = SshConnectionV.chan.len;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = channel;
    protocore_ssh_connection_chan_by_id(work);
    SshChannel *c = SshConnectionV.found;
    if (!c)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshConnectionV.i32 = protocore_ssh_sig_build_data(&c->flow, c->peer_id, data, len, out, cap, out_len);
    return;
}

// ---------------------------------------------------------------------------
// WINDOW_ADJUST (inbound)
// ---------------------------------------------------------------------------

void protocore_ssh_connection_channel_handle_window_adjust(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;

    if (i >= MAX_SSH_CONNS || len < 9 || payload[0] != SSH_MSG_CHANNEL_WINDOW_ADJUST)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 1, .width = MMGR_ENDIAN_32);
    protocore_ssh_connection_chan_by_id(work);
    SshChannel *c = SshConnectionV.found;
    if (!c)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshConnectionV.flow.f = &c->flow;
    SshConnectionV.flow.add =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 5, .width = MMGR_ENDIAN_32);
    protocore_ssh_connection_flow_peer_add(work);
    SshConnectionV.i32 = 0;
    return;
}

// ---------------------------------------------------------------------------
// EOF + CLOSE
// ---------------------------------------------------------------------------

// Frame EOF for an open channel, and latch that this end sent it. The channel stays open. Thus the direction of the
// peer continues to carry data (RFC 4254 sec 5.3).
static int build_eof_chan(SshChannel *c, embed_u8 *out, embed_word *out_len, embed_word cap)
{
    if (!c || protocore_ssh_sig_build_eof(c->peer_id, out, cap, out_len) < 0)
    {
        return -1;
    }
    c->eof_sent = EMBED_TRUE;
    return 0;
}

void protocore_ssh_connection_channel_build_eof(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    // A connection past the pool has no channel. Thus the lookup refuses it.
    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = channel;
    protocore_ssh_connection_chan_by_id(work);
    SshConnectionV.i32 = build_eof_chan(SshConnectionV.found, out, out_len, cap);
    return;
}

// Frame CLOSE for an open channel, and mark it closed. The inbound handler and the app/teardown path share this. Send
// CHANNEL_CLOSE one time, and free the channel number only when both directions closed. The mux frees the entry, and
// the signal owner builds the message body.
static int build_close_chan(SshChannel *c, embed_u8 *out, embed_word *out_len, embed_word cap)
{
    if (!c)
    {
        return -1;
    }
    // sec 5.3: "a party MUST send back an SSH_MSG_CHANNEL_CLOSE unless it has already sent this
    // message for the channel."
    if (!c->close_sent)
    {
        if (protocore_ssh_sig_build_close(c->peer_id, out, cap, out_len) < 0)
        {
            return -1;
        }
        c->close_sent = EMBED_TRUE;
    }
    else
    {
        *out_len = 0;
    }
    // Both arms above leave close_sent set. Thus close_received alone decides.
    if (c->close_received)
    {
        c->open = EMBED_FALSE; // both halves are in: the channel number is free for a new channel
    }
    return 0;
}

void protocore_ssh_connection_channel_build_close(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    // A connection past the pool has no channel. Thus the lookup refuses it.
    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = channel;
    protocore_ssh_connection_chan_by_id(work);
    SshConnectionV.i32 = build_close_chan(SshConnectionV.found, out, out_len, cap);
    return;
}

// ---------------------------------------------------------------------------
// RFC 4254 sec 5.2 / sec 5.3 / sec 7.2 - put a channel message on the stream
// ---------------------------------------------------------------------------

// The codec builds CHANNEL_DATA and forwarded-tcpip CHANNEL_OPEN directly into the span of the framer. Thus the frame
// of a full-size payload is at the place of its write. EOF and CLOSE are five bytes, and go by value.

// True when the wire of connection @p i takes a channel message now. A key exchange or a packet that waits shuts the
// wire. A caller asks before it reads octets or marks a message as sent. Thus a later pass can send the same message.
static embed_bool wire_takes(embed_u8 i)
{
    SshNetworkV.ssh_slot = i;
    SshNetwork.payload_region(protocore_ssh_network_span());
    return (embed_bool)(SshNetworkV.region != EMBED_NULL);
}

void protocore_ssh_connection_channel_send_data(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;
    const embed_u8 *data = SshConnectionV.chan.data;
    embed_word len = SshConnectionV.chan.len;

    embed_word cap = 0;
    SshNetworkV.ssh_slot = i;
    SshNetwork.payload_region(protocore_ssh_network_span());
    embed_u8 *region = SshNetworkV.region;
    cap = SshNetworkV.read_args.cap;
    if (region == EMBED_NULL)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_word plen = 0;
    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.data = data;
    SshConnectionV.chan.len = len;
    SshConnectionV.chan.out = region;
    SshConnectionV.chan.cap = cap;
    protocore_ssh_connection_channel_build_data(work);
    plen = SshConnectionV.chan.out_len;
    if (SshConnectionV.i32 != 0)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.plen = plen;
    SshNetwork.write_msg_at(protocore_ssh_network_span());
    SshConnectionV.i32 = SshNetworkV.i32 == 0 ? (int)len : -1;
    return;
}

void protocore_ssh_connection_channel_send_eof(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;

    if (!wire_takes(i))
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_u8 msg[SSH_CHANNEL_EOF_LEN];
    embed_word n = 0;
    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.out = msg;
    SshConnectionV.chan.cap = EMBED_SIZEOF(msg);
    protocore_ssh_connection_channel_build_eof(work);
    SshConnectionV.chan.out = EMBED_NULL;
    n = SshConnectionV.chan.out_len;
    if (SshConnectionV.i32 != 0)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.payload = msg;
    SshNetworkV.msg.len = n;
    SshNetwork.write_msg(protocore_ssh_network_span());
    SshConnectionV.i32 = SshNetworkV.i32;
    return;
}

void protocore_ssh_connection_channel_send_close(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;

    if (!wire_takes(i))
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_u8 msg[SSH_CHANNEL_CLOSE_LEN];
    embed_word n = 0;
    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.out = msg;
    SshConnectionV.chan.cap = EMBED_SIZEOF(msg);
    protocore_ssh_connection_channel_build_close(work);
    SshConnectionV.chan.out = EMBED_NULL;
    n = SshConnectionV.chan.out_len;
    if (SshConnectionV.i32 != 0)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.payload = msg;
    SshNetworkV.msg.len = n;
    SshNetwork.write_msg(protocore_ssh_network_span());
    SshConnectionV.i32 = SshNetworkV.i32;
    return;
}

// ---------------------------------------------------------------------------
// RFC 4254 sec 6.10 - return the exit status
// ---------------------------------------------------------------------------
// Both are CHANNEL_REQUEST with want_reply FALSE. Thus no answer comes back, and the channel closes
// after them. The code builds them in the span of the framer, as each other message of this layer.

// byte SSH_MSG_CHANNEL_REQUEST, uint32 recipient, string "exit-status", boolean FALSE, uint32 exit_status.
#define EXIT_STATUS_LEN 25u
EMBED_STATIC_ASSERT(SSH_WIRE_CAP - SSH_WIRE_PAYLOAD_OFF >= EXIT_STATUS_LEN,
                    "the wire span holds an exit-status request");

void protocore_ssh_connection_channel_send_exit_status(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;
    embed_u32 exit_status = SshConnectionV.chan.exit_status;

    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = channel;
    protocore_ssh_connection_chan_by_id(work);
    const SshChannel *c = SshConnectionV.found;
    embed_word cap = 0;
    SshNetworkV.ssh_slot = i;
    SshNetwork.payload_region(protocore_ssh_network_span());
    embed_u8 *region = SshNetworkV.region;
    cap = SshNetworkV.read_args.cap;
    if (c == EMBED_NULL || region == EMBED_NULL)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = region, .cap = cap);
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_CHANNEL_REQUEST);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = c->peer_id, .bytes = 4);
    protocore_ssh_wr_cstr(&w, "exit-status");
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = 0); // want_reply FALSE
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = exit_status, .bytes = 4);
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.plen = w.pos;
    SshNetwork.write_msg_at(protocore_ssh_network_span());
    SshConnectionV.i32 = SshNetworkV.i32;
    return;
}

void protocore_ssh_connection_channel_send_exit_signal(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u32 channel = SshConnectionV.chan.channel;
    const char *signal_name = SshConnectionV.chan.signal_name;
    embed_bool core_dumped = SshConnectionV.chan.core_dumped;
    const char *err_msg = SshConnectionV.chan.err_msg;

    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id = channel;
    protocore_ssh_connection_chan_by_id(work);
    const SshChannel *c = SshConnectionV.found;
    embed_word cap = 0;
    SshNetworkV.ssh_slot = i;
    SshNetwork.payload_region(protocore_ssh_network_span());
    embed_u8 *region = SshNetworkV.region;
    cap = SshNetworkV.read_args.cap;
    if (c == EMBED_NULL || region == EMBED_NULL || signal_name == EMBED_NULL)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = region, .cap = cap);
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_CHANNEL_REQUEST);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = c->peer_id, .bytes = 4);
    protocore_ssh_wr_cstr(&w, "exit-signal");
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = 0); // want_reply FALSE
    protocore_ssh_wr_cstr(&w, signal_name);
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = core_dumped ? 1 : 0);
    protocore_ssh_wr_cstr(&w, err_msg != EMBED_NULL ? err_msg : "");
    protocore_ssh_wr_cstr(&w, ""); // language tag
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.plen = w.pos;
    SshNetwork.write_msg_at(protocore_ssh_network_span());
    SshConnectionV.i32 = SshNetworkV.i32;
    return;
}

void protocore_ssh_connection_channel_send_open_forwarded(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const char *conn_addr = SshConnectionV.fwd.conn_addr;
    embed_u16 conn_port = SshConnectionV.fwd.conn_port;
    const char *orig_addr = SshConnectionV.fwd.orig_addr;
    embed_u16 orig_port = SshConnectionV.fwd.orig_port;

    embed_word cap = 0;
    SshNetworkV.ssh_slot = i;
    SshNetwork.payload_region(protocore_ssh_network_span());
    embed_u8 *region = SshNetworkV.region;
    cap = SshNetworkV.read_args.cap;
    if (region == EMBED_NULL)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    embed_word plen = 0;
    SshConnectionV.chan.slot = i;
    SshConnectionV.fwd.conn_addr = conn_addr;
    SshConnectionV.fwd.conn_port = conn_port;
    SshConnectionV.fwd.orig_addr = orig_addr;
    SshConnectionV.fwd.orig_port = orig_port;
    SshConnectionV.chan.out = region;
    SshConnectionV.chan.cap = cap;
    protocore_ssh_connection_channel_open_forwarded(work);
    plen = SshConnectionV.chan.out_len;
    const int ch = SshConnectionV.i32;
    if (ch < 0)
    {
        SshConnectionV.i32 = -1;
        return; // channel pool full / build failed
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.plen = plen;
    SshNetwork.write_msg_at(protocore_ssh_network_span());
    SshConnectionV.i32 = SshNetworkV.i32 == 0 ? ch : -1;
    return;
}

void protocore_ssh_connection_channel_handle_eof(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;

    if (i >= MAX_SSH_CONNS || len < 5 || payload[0] != SSH_MSG_CHANNEL_EOF)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 1, .width = MMGR_ENDIAN_32);
    protocore_ssh_connection_chan_by_id(work);
    SshChannel *c = SshConnectionV.found;
    if (c == EMBED_NULL)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    c->relay_eof = EMBED_TRUE; // the peer sends no more; this direction still carries
    // RFC 4254 sec 6.5: the SFTP subsystem is the program of the channel. The server of this library answers each
    // request in the pass that received it. Thus the EOF of the peer ends the input of the program, and the program
    // has no more to send. It ends: the exit status (sec 6.10), then EOF and CLOSE (sec 5.3). A shell or an exec
    // channel ends when its application ends it.
    if (c->service == SSH_CHAN_SERVICE_SFTP && !c->close_sent)
    {
        const embed_u32 channel = c->local_id;
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.channel = channel;
        SshConnectionV.chan.exit_status = 0u;
        protocore_ssh_connection_channel_send_exit_status(work);
        if (!c->eof_sent)
        {
            SshConnectionV.chan.slot = i;
            SshConnectionV.chan.channel = channel;
            protocore_ssh_connection_channel_send_eof(work);
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.channel = channel;
        protocore_ssh_connection_channel_send_close(work);
    }
    SshConnectionV.i32 = 0;
    return;
}

void protocore_ssh_connection_channel_handle_close(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;
    embed_u8 *out = SshConnectionV.chan.out;
    embed_word *out_len = &SshConnectionV.chan.out_len;
    embed_word cap = SshConnectionV.chan.cap;

    *out_len = 0;
    if (i >= MAX_SSH_CONNS || len < 5 || payload[0] != SSH_MSG_CHANNEL_CLOSE)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    SshConnectionV.chan.slot = i;
    SshConnectionV.chan.id =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload + 1, .width = MMGR_ENDIAN_32);
    protocore_ssh_connection_chan_by_id(work);
    SshChannel *c = SshConnectionV.found;
    if (c == EMBED_NULL)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    c->close_received = EMBED_TRUE;
    SshConnectionV.i32 = build_close_chan(c, out, out_len, cap);
    return;
}

// ---------------------------------------------------------------------------
// RFC 4254 sec 7 - TCP/IP port forwarding
// ---------------------------------------------------------------------------

#if PROTOCORE_SSH_PORT_FORWARD

// The remote forward (ssh -R) allocates a real listener, and bridges each accepted socket to a server-initiated
// forwarded-tcpip channel. sec 7.1 decides which bindings exist. The listen role owns the socket of those bindings, and
// its handler binds into the registry in another file.

// All SSH local-forward (ssh -L) state, owned by one instance (internal linkage): the policy
// callback. The channel is its ssh_chan row; the socket it bridges is the network layer's.

// Target -> client iterations per channel per poll: bounds the work each loop so
// one busy forward cannot starve the others (PROTOCORE_SSH_FWD_CHUNK bytes each).
static const int kFwdBurst = 4;

// ===========================================================================
// Remote forward (ssh -R): the client asks the server to LISTEN on a port. The server carries each accepted connection
// back over a server-initiated forwarded-tcpip channel. One bind == one listener that the sec 4.1 role opened. One
// bridge == one accepted conn_pool connection, bound to one SSH channel. All storage is static (no heap).
// ===========================================================================

// The direct-tcpip open (ssh -L) dials the destination that the peer names. A name resolves above this layer. Thus
// network_drivers/application/ssh_forward installs that open through forward_open_cb.

static int rbridge_find_free(void)
{
    for (int i = 0; i < PROTOCORE_SSH_RFWD_BRIDGE_MAX; i++)
    {
        if (!SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbridge[i].active)
        {
            return i;
        }
    }
    return -1;
}
static SshRFwdBridge *rbridge_by_conn(embed_u8 conn_slot)
{
    for (int i = 0; i < PROTOCORE_SSH_RFWD_BRIDGE_MAX; i++)
    {
        SshRFwdBridge *const br = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbridge[i];
        // An ended bridge has no socket. Its connection entry can belong to a new socket.
        if (br->active && !br->ended && br->conn_slot == conn_slot)
        {
            return br;
        }
    }
    return EMBED_NULL;
}
static SshRFwdBridge *rbridge_by_channel(embed_u8 ssh_slot, embed_u32 channel)
{
    for (int i = 0; i < PROTOCORE_SSH_RFWD_BRIDGE_MAX; i++)
    {
        SshRFwdBridge *const br = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbridge[i];
        if (br->active && br->ssh_slot == ssh_slot && br->channel == channel)
        {
            return br;
        }
    }
    return EMBED_NULL;
}

// Send the EOF and the CLOSE of a bridge whose socket closed (RFC 4254 sec 5.3), then free the bridge. The CLOSE needs
// the channel number of the client. Thus a bridge with no confirmation waits. A shut wire also leaves the bridge for
// the next poll.
static void rbridge_finish(SshRFwdBridge *br)
{
    if (!br->confirmed)
    {
        return;
    }
    SshConnectionV.chan.slot = br->ssh_slot;
    SshConnectionV.chan.id = br->channel;
    SshConnection.chan_by_id(protocore_ssh_connection_span());
    const SshChannel *const c = SshConnectionV.found;
    if (c != EMBED_NULL && !c->eof_sent)
    {
        SshConnectionV.chan.slot = br->ssh_slot;
        SshConnectionV.chan.channel = br->channel;
        SshConnection.channel_send_eof(protocore_ssh_connection_span());
    }
    if (c != EMBED_NULL && c->eof_sent && !c->close_sent)
    {
        SshConnectionV.chan.slot = br->ssh_slot;
        SshConnectionV.chan.channel = br->channel;
        SshConnection.channel_send_close(protocore_ssh_connection_span());
    }
    br->active = (embed_bool)(c != EMBED_NULL && !c->close_sent);
}

// Move the bytes of the accepted socket to the client over the SSH channel. Read only what the peer window and the max
// packet of the channel allow. Thus the send never rejects bytes that the read took from the ring. Each poll moves a
// bounded count. Thus one bridge cannot starve the others. Bytes that stay in the rx ring (backpressure) go on the next
// poll.
static void rbridge_pump_to_client(const SshRFwdBridge *br)
{
    SshConnectionV.chan.slot = br->ssh_slot;
    SshConnectionV.chan.id = br->channel;
    SshConnection.chan_by_id(protocore_ssh_connection_span());
    SshChannel *const c = SshConnectionV.found;
    if (c == EMBED_NULL)
    {
        return;
    }
    embed_u8 buf[PROTOCORE_SSH_FWD_CHUNK];
    for (int burst = 0; burst < kFwdBurst && wire_takes(br->ssh_slot); burst++)
    {
        ConnPoolV.slot = br->conn_slot;
        ConnPool.available(protocore_conn_pool_span());
        embed_word avail = ConnPoolV.n;
        if (avail > EMBED_SIZEOF(buf))
        {
            avail = EMBED_SIZEOF(buf);
        }
        SshConnectionV.flow.f = &c->flow;
        // Explicit cast narrows the count, which the bound of buf holds within 32 bits
        SshConnectionV.flow.want = (embed_u32)avail;
        SshConnection.flow_send_cap(protocore_ssh_connection_span());
        const embed_u32 budget = SshConnectionV.u32;
        if (budget == 0u)
        {
            break;
        }
        ConnPoolV.slot = br->conn_slot;
        ConnPoolV.io.buf = buf;
        ConnPoolV.io.cap = budget;
        ConnPool.read(protocore_conn_pool_span());
        // The budget is within the bytes that wait, and only this read takes them. Thus the read gives some. The wire
        // and the window have room for them. Thus the send fails only on a closed stream, and the wire then takes no
        // other message.
        SshConnectionV.chan.slot = br->ssh_slot;
        SshConnectionV.chan.channel = br->channel;
        SshConnectionV.chan.data = buf;
        SshConnectionV.chan.len = ConnPoolV.n;
        SshConnection.channel_send_data(protocore_ssh_connection_span());
    }
}

// Inbound channel bytes. direct-tcpip (ssh -L): client -> outbound target socket.
// forwarded-tcpip (ssh -R): client -> the accepted socket we bridged back to it.
//
// The window of the channel keeps the bytes within the room of the socket. Thus a write fails only where the socket has
// no connection, and the bytes go nowhere.
static void on_forward_data(embed_u8 ssh_slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    const SshRFwdBridge *const br = rbridge_by_channel(ssh_slot, channel);
    if (br != EMBED_NULL)
    {
        if (br->confirmed && !br->ended)
        {
            ConnPoolV.slot = br->conn_slot;
            ConnPoolV.io.data = data;
            // Explicit cast narrows the length, which SSH_CHAN_MAX_PACKET holds below 65536
            ConnPoolV.io.len = (embed_u16)len;
            ConnPool.send(protocore_conn_pool_span());
            if (ConnPoolV.ok)
            {
                ConnPool.flush(protocore_conn_pool_span());
            }
        }
        return;
    }
    // The data handler calls this hook only for a channel that it found open.
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.stream.channel = channel;
    SshNetworkV.msg.payload = data;
    SshNetworkV.msg.len = len;
    SshNetwork.chan_write(protocore_ssh_network_span());
}

// ---------------------------------------------------------------------------
// Remote-forward seam (GLOBAL_REQUEST tcpip-forward / cancel-tcpip-forward, ssh -R)
// ---------------------------------------------------------------------------

// All SSH remote-forward (ssh -R) state, owned by one instance (internal linkage): the listener
// bindings the accepted GLOBAL_REQUESTs created. One named owner, unreachable cross-TU.

static int rbind_find_free()
{
    for (int i = 0; i < PROTOCORE_SSH_RFWD_MAX; i++)
    {
        if (!SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i].active)
        {
            return i;
        }
    }
    return -1;
}

static SshRFwdBind *rbind_find(embed_u8 ssh_slot, embed_u16 port)
{
    for (int i = 0; i < PROTOCORE_SSH_RFWD_MAX; i++)
    {
        if (SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i].active &&
            SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i].ssh_slot == ssh_slot &&
            SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i].bind_port == port)
        {
            return &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i];
        }
    }
    return EMBED_NULL;
}

// Stop each listener of a binding.
static void rbind_close(SshRFwdBind *bind)
{
    for (embed_u8 k = 0; k < bind->listener_count; k++)
    {
        SshServerV.handle = bind->listener_idx[k];
        SshServer.rfwd_listener_close(protocore_ssh_server_span());
    }
    bind->listener_count = 0u;
}

// Listen on @p port of each address that the text bind_addr names (RFC 4254 sec 7.1):
//
//   ""            each address of the device
//   "localhost"   the loopback address of IPv4 and of IPv6
//   "0.0.0.0"     each IPv4 address, and "::" each IPv6 address
//   other text    that one address. Text that is not an address binds nothing.
//
// False where a listener does not open. The binding then has none.
static embed_bool rbind_listen(SshRFwdBind *bind, embed_u16 port)
{
    static const protocore_ip loopback[2] = {
        {PROTOCORE_IP_V4, {127u, 0u, 0u, 1u}},
        {PROTOCORE_IP_V6, {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u}}};
    protocore_ip literal;
    const protocore_ip *addr = EMBED_NULL;
    embed_u8 count = 1u;
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = bind->bind_addr, .other = "localhost",
                   .cap = EMBED_SIZEOF(bind->bind_addr), .ci = EMBED_FALSE))
    {
        addr = loopback;
        count = 2u;
    }
    else if (bind->bind_addr[0] != '\0')
    {
        IpV.args.text = bind->bind_addr;
        IpV.args.out = &literal;
        Ip.parse(protocore_ssh_connection_span());
        if (!IpV.ok)
        {
            return EMBED_FALSE;
        }
        addr = &literal;
    }
    bind->listener_count = 0u;
    for (embed_u8 k = 0; k < count; k++)
    {
        SshServerV.bind_port = port;
        SshServerV.bind_ip = addr != EMBED_NULL ? &addr[k] : EMBED_NULL;
        SshServer.rfwd_listener_open(protocore_ssh_server_span());
        SshServerV.bind_ip = EMBED_NULL;
        if (SshServerV.i32 < 0)
        {
            rbind_close(bind); // no listener capacity, or another socket has the port
            return EMBED_FALSE;
        }
        // Explicit cast narrows the handle, an index of the listener pool, whose size is below 256
        bind->listener_idx[k] = (embed_u8)SshServerV.i32;
        bind->listener_count++;
    }
    return EMBED_TRUE;
}

// RFC 6335 sec 6 has the ranges: 0 to 1023 are the System Ports, which need a privileged user, and 49152 to 65535 the
// Dynamic Ports, which no service has.
#define SSH_RFWD_SYSTEM_PORTS 1024u
#define SSH_RFWD_DYNAMIC_PORT 49152u
// The ports that an allocation tries. Each port in use belongs to a listener or a connection of the device.
#define SSH_RFWD_PORT_TRIES (MAX_LISTENERS + MAX_CONNS + 1u)

// Open the listeners of a remote forward and remember them for this SSH connection. For the port 0, the server
// allocates the next free Dynamic Port. A System Port needs the rule of the application. Returns the bound port, or -1
// to refuse.
static int on_rforward_open(embed_u8 ssh_slot, const char *addr, embed_word addr_len, embed_u16 bind_port)
{
    if (addr_len >= PROTOCORE_SSH_FWD_HOST_MAX)
    {
        return -1; // no address of sec 7.1 is that long
    }
    if (bind_port != 0u && bind_port < SSH_RFWD_SYSTEM_PORTS)
    {
        const SshPrivilegedPortCb privileged = SSH_CONNECTION_CTX(protocore_ssh_connection_span())->privileged;
        if (privileged == EMBED_NULL || !privileged(ssh_slot, bind_port))
        {
            return -1;
        }
    }
    if (bind_port != 0u && rbind_find(ssh_slot, bind_port))
    {
        return -1; // already forwarding this port on this connection
    }
    int bi = rbind_find_free();
    if (bi < 0)
    {
        return -1; // remote-forward table full
    }
    // sec 7.1 decides that this binding exists, and the listen role owns the sockets that it accepts on.
    SshRFwdBind *const bind = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[bi];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bind->bind_addr, .src = addr, .bytes = addr_len);
    bind->bind_addr[addr_len] = '\0';
    embed_u32 port = bind_port != 0u ? bind_port : SSH_RFWD_DYNAMIC_PORT;
    const embed_u32 last = bind_port != 0u ? port : port + SSH_RFWD_PORT_TRIES - 1u;
    // Explicit cast narrows the port, which stays below 65536: the tries are some more than the sockets of the device
    while (!rbind_listen(bind, (embed_u16)port))
    {
        if (port == last)
        {
            return -1;
        }
        port++;
    }
    bind->active = EMBED_TRUE;
    bind->ssh_slot = ssh_slot;
    bind->bind_port = (embed_u16)port; // Explicit cast, as above
    return (int)port;                  // Explicit cast widens a port
}

// Cancel a remote forward: accept no new connections, and let the current bridges finish. The request names the address
// and the port of the forward (RFC 4254 sec 7.1).
static int on_rforward_cancel(embed_u8 ssh_slot, const char *addr, embed_word addr_len, embed_u16 bind_port)
{
    SshRFwdBind *const bind = rbind_find(ssh_slot, bind_port);
    if (bind == EMBED_NULL || addr_len >= EMBED_SIZEOF(bind->bind_addr) || bind->bind_addr[addr_len] != '\0' ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = addr, .other = bind->bind_addr, .bytes = addr_len) != 0)
    {
        return -1;
    }
    rbind_close(bind);
    bind->active = EMBED_FALSE;
    return 0;
}

// The client's reply to a server-initiated forwarded-tcpip open.
static void on_forward_confirm(embed_u8 ssh_slot, embed_u32 channel, embed_bool ok)
{
    SshRFwdBridge *const br = rbridge_by_channel(ssh_slot, channel);
    if (br == EMBED_NULL)
    {
        return;
    }
    if (ok)
    {
        br->confirmed = EMBED_TRUE; // bytes may now flow (pumped on the next poll)
    }
    else
    {
        if (!br->ended)
        {
            ConnPoolV.slot = br->conn_slot;
            ConnPool.close(protocore_conn_pool_span()); // client refused the channel: drop the accepted socket
        }
        br->active = EMBED_FALSE;
    }
}

// ---------------------------------------------------------------------------
// ProtoConn::PROTO_SSH_RFWD handler: an inbound connection on a forwarded port.
// ---------------------------------------------------------------------------

#endif // PROTOCORE_SSH_PORT_FORWARD

// RFC 4254 sec 7.2: a connection that arrives on a forwarded listener names the binding that asked for it. The
// forwarded-tcpip CHANNEL_OPEN echoes the address and port of that binding.
void protocore_ssh_connection_forward_binding(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    (void)work;
    const embed_u8 listener_idx = SshConnectionV.fwd.listener_idx;
    embed_u8 *ssh_slot = &SshConnectionV.fwd.out_slot;
    embed_u16 *bind_port = &SshConnectionV.fwd.bind_port;
    const char **bind_addr = &SshConnectionV.fwd.bind_addr;
    for (int i = 0; i < PROTOCORE_SSH_RFWD_MAX; i++)
    {
        const SshRFwdBind *const bind = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i];
        // The compare of a binding with one listener reads its handle two times.
        const embed_u8 second = bind->listener_idx[bind->listener_count > 1u ? 1u : 0u];
        if (bind->active && (bind->listener_idx[0] == listener_idx || second == listener_idx))
        {
            *ssh_slot = bind->ssh_slot;
            *bind_port = bind->bind_port;
            *bind_addr = bind->bind_addr;
            SshConnectionV.ok = EMBED_TRUE;
            return;
        }
    }
    SshConnectionV.ok = EMBED_FALSE;
    return;
#else
    (void)work;
    SshConnectionV.i32 = -1;
#endif
}

void protocore_ssh_connection_set_forward_policy_cb(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    (void)work;
    SshForwardPolicyCb cb = SshConnectionV.forward_policy_cb;

    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->policy = cb;
#else
    (void)work;
#endif
}

void protocore_ssh_connection_set_privileged_port_cb(const embed_u8 *work)
{
    (void)work;
#if PROTOCORE_SSH_PORT_FORWARD
    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->privileged = SshConnectionV.privileged_port_cb;
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
SshForwardPolicyCb protocore_ssh_channel_forward_policy_cb(void)
{
    return SSH_CONNECTION_CTX(protocore_ssh_connection_span())->policy;
}
#endif

// RFC 4254 sec 7.2: the end that asked for a remote forward gets a forwarded-tcpip open for each connection on the
// bound port. The hook binds a dialed connection to the channel. Thus the bytes of the channel take the direct-tcpip
// path, and this setter also installs that path.
void protocore_ssh_connection_set_forwarded_open_cb(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forwarded_open_cb = SshConnectionV.forwarded_open_cb;
    SshConnectionV.forward_data_cb = on_forward_data;
    protocore_ssh_connection_set_forward_data_cb(work);
#else
    (void)work;
#endif
}

void protocore_ssh_connection_forward_begin(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD

    // Each open forward ends here. A listener or a socket with no owner would hold its entry of the pool for good.
    for (int i = 0; i < PROTOCORE_SSH_RFWD_MAX; i++)
    {
        SshRFwdBind *const bind = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i];
        if (bind->active)
        {
            rbind_close(bind);
        }
        bind->active = EMBED_FALSE;
    }
    for (int i = 0; i < PROTOCORE_SSH_RFWD_BRIDGE_MAX; i++)
    {
        SshRFwdBridge *const br = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbridge[i];
        // After a restart of the server, the entry can belong to another connection. That one stays open.
        if (br->active && !br->ended)
        {
            ConnPoolV.slot = br->conn_slot;
            ConnPool.proto_of(protocore_conn_pool_span());
            if (ConnPoolV.proto == PROTO_SSH_RFWD)
            {
                ConnPool.close(protocore_conn_pool_span());
            }
        }
        br->active = EMBED_FALSE;
    }
    SshConnectionV.forward_data_cb = on_forward_data;
    protocore_ssh_connection_set_forward_data_cb(work);
    // Remote forwarding (ssh -R): the request/cancel seam, the open-confirmation
    // callback, and the accept handler for connections on a forwarded port.
    SshConnectionV.rforward_open_cb = on_rforward_open;
    protocore_ssh_connection_set_rforward_open_cb(work);
    SshConnectionV.rforward_cancel_cb = on_rforward_cancel;
    protocore_ssh_connection_set_rforward_cancel_cb(work);
    SshConnectionV.forward_confirm_cb = on_forward_confirm;
    protocore_ssh_connection_set_forward_confirm_cb(work);
#else
    (void)work;
    SshConnectionV.ok = EMBED_FALSE;
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
EMBED_STATIC_ASSERT(PROTOCORE_SSH_FWD_CHUNK >= 17u,
                    "PROTOCORE_SSH_FWD_CHUNK is short of an open answer - raise it in protocore_config.h");

// One step of the tunnel @p ch, whose connect runs. The answer goes out as soon as the socket has its handshake, or
// after the connect failed. @p msg holds PROTOCORE_SSH_FWD_CHUNK octets for it. A shut wire (RFC 4253 sec 7.1) leaves
// the step for the next pass.
static void tunnel_open_step(embed_u8 ssh_slot, embed_u32 ch, embed_u8 *msg)
{
    if (!wire_takes(ssh_slot))
    {
        return;
    }
    SshNetworkV.stream.channel = ch;
    SshNetwork.chan_connect(protocore_ssh_network_span());
    int opened = SshNetworkV.i32;
    if (!SshNetworkV.ok)
    {
        const SshForwardPollCb poll = SSH_CONNECTION_CTX(protocore_ssh_connection_span())->handlers.forward_poll_cb;
        opened = poll != EMBED_NULL ? poll(ssh_slot, ch) : -SSH_OPEN_CONNECT_FAILED;
    }
    if (opened == PROTOCORE_SSH_FORWARD_OPENING)
    {
        return;
    }
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.stream.channel = ch;
    if (opened != 0)
    {
        SshNetwork.chan_close(protocore_ssh_network_span());
    }
    embed_word len = 0u;
    // The chunk has room for each answer. Thus the build cannot fail.
    (void)tunnel_open_answer(ssh_slot, &ssh_chan[ssh_slot][ch], opened, msg, PROTOCORE_SSH_FWD_CHUNK, &len);
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.msg.payload = msg;
    SshNetworkV.msg.len = len;
    SshNetwork.write_msg(protocore_ssh_network_span());
}
#endif

void protocore_ssh_connection_forward_pump(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    embed_u8 ssh_slot = SshConnectionV.fwd.slot;

    // The chunk of one read from a target. A refused borrow leaves each channel for the next poll.
    embed_u8 *const buf =
        (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_SSH_FWD_CHUNK, protocore_plain_owner());
    if (buf == EMBED_NULL)
    {
        return;
    }
    for (embed_u32 ch = 0; ch < PROTOCORE_SSH_MAX_CHANNELS; ch++)
    {
        SshChannel *c = &ssh_chan[ssh_slot][ch];
        // A dialed connection bridges a direct-tcpip channel, and a forwarded-tcpip channel at the end that asked for
        // the forward. At the listen end, a forwarded-tcpip channel bridges an accepted socket, and its bridge pumps it
        // (rfwd_bridge_*).
        const embed_bool dialed = (embed_bool)(c->type == SSH_CHAN_DIRECT_TCPIP ||
                                               (c->type == SSH_CHAN_FORWARDED_TCPIP && ssh_pkt[ssh_slot].is_client));
        if (!dialed)
        {
            continue;
        }

        if (c->opening)
        {
            tunnel_open_step(ssh_slot, ch, buf);
            continue;
        }

        // Client closed its side of the channel: drop the target socket.
        if (!c->open)
        {
            SshNetworkV.ssh_slot = ssh_slot;
            SshNetworkV.stream.channel = ch;
            SshNetwork.chan_close(protocore_ssh_network_span());
            continue;
        }

        // Target -> client: forward what the peer window allows, bounded per poll. The octets stay in the socket until
        // the wire takes them.
        for (int burst = 0; burst < kFwdBurst && wire_takes(ssh_slot); burst++)
        {
            SshNetworkV.ssh_slot = ssh_slot;
            SshNetworkV.stream.channel = ch;
            SshNetwork.chan_avail(protocore_ssh_network_span());
            embed_word avail = SshNetworkV.n;
            if (avail > PROTOCORE_SSH_FWD_CHUNK)
            {
                avail = PROTOCORE_SSH_FWD_CHUNK;
            }
            SshConnectionV.flow.f = &c->flow;
            SshConnectionV.flow.want = (embed_u32)avail;
            protocore_ssh_connection_flow_send_cap(work);
            embed_u32 budget = SshConnectionV.u32;
            if (budget == 0)
            {
                break;
            }
            SshNetworkV.ssh_slot = ssh_slot;
            SshNetworkV.stream.channel = ch;
            SshNetworkV.read_args.out = buf;
            SshNetworkV.read_args.cap = budget;
            SshNetwork.chan_read(protocore_ssh_network_span());
            // The read and the send cannot fail here, for the reasons that rbridge_pump_to_client gives.
            SshConnectionV.chan.slot = ssh_slot;
            SshConnectionV.chan.channel = ch;
            SshConnectionV.chan.data = buf;
            SshConnectionV.chan.len = SshNetworkV.n;
            protocore_ssh_connection_channel_send_data(work);
        }

        // The target is not open, and is fully drained. Thus this direction sends no more. Thus half-close it with
        // CHANNEL_EOF, one time. The channel stays open, and the peer continues to send (RFC 4254 sec 5.3).
        SshNetworkV.ssh_slot = ssh_slot;
        SshNetworkV.stream.channel = ch;
        SshNetwork.chan_drained(protocore_ssh_network_span());
        if (SshNetworkV.ok && !c->eof_sent)
        {
            SshConnectionV.chan.slot = ssh_slot;
            SshConnectionV.chan.channel = ch;
            protocore_ssh_connection_channel_send_eof(work);
        }

        // Both directions sent EOF. End the channel, and drop the socket, one time.
        if (c->eof_sent && c->relay_eof && !c->close_sent)
        {
            // The socket goes now; the channel number stays taken until the peer's CLOSE answers
            // ours (sec 5.3), which build_close_chan settles.
            SshConnectionV.chan.slot = ssh_slot;
            SshConnectionV.chan.channel = ch;
            protocore_ssh_connection_channel_send_close(work);
            if (SshConnectionV.i32 == 0)
            {
                SshNetworkV.ssh_slot = ssh_slot;
                SshNetworkV.stream.channel = ch;
                SshNetwork.chan_close(protocore_ssh_network_span());
            }
        }
    }
    protocore_plain_guard()->buf_release(buf, protocore_plain_owner());
    for (int i = 0; i < PROTOCORE_SSH_RFWD_BRIDGE_MAX; i++)
    {
        SshRFwdBridge *const br = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbridge[i];
        if (br->active && br->ended && br->ssh_slot == ssh_slot)
        {
            rbridge_finish(br);
        }
    }
#else
    (void)work;
#endif
}

void protocore_ssh_connection_forward_reset(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    (void)work;
    embed_u8 ssh_slot = SshConnectionV.fwd.slot;

    // every socket this connection's channels bridged, forwarded or direct.
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetwork.chan_close_all(protocore_ssh_network_span());
    // remote (ssh -R): stop this connection's forwarded listeners and drop every
    // accepted socket it bridged (the SSH channels go away with the connection).
    for (int i = 0; i < PROTOCORE_SSH_RFWD_MAX; i++)
    {
        if (SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i].active &&
            SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i].ssh_slot == ssh_slot)
        {
            rbind_close(&SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i]);
            SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbind[i].active = EMBED_FALSE;
        }
    }
    for (int i = 0; i < PROTOCORE_SSH_RFWD_BRIDGE_MAX; i++)
    {
        SshRFwdBridge *const br = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbridge[i];
        if (br->active && br->ssh_slot == ssh_slot)
        {
            if (!br->ended)
            {
                ConnPoolV.slot = br->conn_slot;
                ConnPool.close(protocore_conn_pool_span());
            }
            br->active = EMBED_FALSE;
        }
    }
#else
    (void)work;
#endif
}

// ---------------------------------------------------------------------------
// ProtoConn::PROTO_SSH_RFWD: an inbound connection on a forwarded port (RFC 4254 sec 7.2)
// ---------------------------------------------------------------------------

void protocore_ssh_connection_rfwd_bridge_open(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    (void)work;
    const embed_u8 conn_slot = SshConnectionV.fwd.conn_slot;
    SshConnectionV.ok = EMBED_FALSE;
    ConnPoolV.slot = conn_slot;
    ConnPool.listener_id(protocore_conn_pool_span());
    SshConnectionV.fwd.listener_idx = ConnPoolV.u8;
    protocore_ssh_connection_forward_binding(work);
    if (!SshConnectionV.ok)
    {
        ConnPoolV.slot = conn_slot;
        ConnPool.close(protocore_conn_pool_span()); // no binding owns this listener (stale): drop
        return;
    }
    SshConnectionV.ok = EMBED_FALSE;
    const embed_u8 ssh_slot = SshConnectionV.fwd.out_slot;
    const embed_u16 bind_port = SshConnectionV.fwd.bind_port;
    const char *const bind_addr = SshConnectionV.fwd.bind_addr;
    // A shut wire takes no CHANNEL_OPEN. The socket stays without a bridge, and its next poll opens the channel.
    if (!wire_takes(ssh_slot))
    {
        return;
    }
    const int idx = rbridge_find_free();
    if (idx < 0)
    {
        ConnPoolV.slot = conn_slot;
        ConnPool.close(protocore_conn_pool_span()); // bridge table full
        return;
    }
    // The address and the port of the originator (RFC 4254 sec 7.2). A refused borrow drops the connection, as a full
    // bridge table does.
    char *const orig =
        (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_IP_STR_MAX, protocore_plain_owner());
    if (orig == EMBED_NULL)
    {
        ConnPoolV.slot = conn_slot;
        ConnPool.close(protocore_conn_pool_span());
        return;
    }
    orig[0] = 0;
    protocore_ip rip;
    ConnPoolV.slot = conn_slot;
    ConnPoolV.u16 = 0u;
    ConnPoolV.out = &rip;
    ConnPool.remote_addr(protocore_conn_pool_span());
    const embed_u16 orig_port = ConnPoolV.u16;
    if (ConnPoolV.ok)
    {
        IpV.args.ip = &rip;
        IpV.args.buf = orig;
        IpV.args.cap = PROTOCORE_IP_STR_MAX;
        Ip.format(protocore_ssh_connection_span());
    }
    // Open the forwarded-tcpip channel back to the client. The open gives the bind address of the request, letter for
    // letter, as the "address that was connected" (RFC 4254 sec 7.2). The client finds its forward by that text and the
    // port, and OpenSSH refuses a channel with another text.
    SshConnectionV.chan.slot = ssh_slot;
    SshConnectionV.fwd.conn_addr = bind_addr;
    SshConnectionV.fwd.conn_port = bind_port;
    SshConnectionV.fwd.orig_addr = orig;
    SshConnectionV.fwd.orig_port = orig_port;
    ConnPoolV.slot = conn_slot;
    ConnPool.sndbuf(protocore_conn_pool_span());
    SshConnectionV.fwd.window = ConnPoolV.u16; // the window of a tunnel stays within the room of its socket
    SshConnection.channel_send_open_forwarded(protocore_ssh_connection_span());
    SshConnectionV.fwd.window = 0u;
    protocore_plain_guard()->buf_release(orig, protocore_plain_owner());
    const int ch = SshConnectionV.i32;
    if (ch < 0)
    {
        ConnPoolV.slot = conn_slot;
        ConnPool.close(protocore_conn_pool_span()); // SSH connection gone or channel pool full
        return;
    }
    SshRFwdBridge *const br = &SSH_CONNECTION_CTX(protocore_ssh_connection_span())->rbridge[idx];
    br->active = EMBED_TRUE;
    br->confirmed = EMBED_FALSE;
    br->ended = EMBED_FALSE;
    br->ssh_slot = ssh_slot;
    br->conn_slot = conn_slot;
    // Explicit cast widens the channel id, which the test above holds at 0 or above
    br->channel = (embed_u32)ch;
    SshConnectionV.ok = EMBED_TRUE;
#else
    (void)work;
    SshConnectionV.ok = EMBED_FALSE;
#endif
}

void protocore_ssh_connection_rfwd_bridge_data(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    (void)work;
    const SshRFwdBridge *const br = rbridge_by_conn(SshConnectionV.fwd.conn_slot);
    if (br != EMBED_NULL && br->confirmed)
    {
        rbridge_pump_to_client(br); // otherwise the bytes wait in the ring until confirmed
    }
#else
    (void)work;
#endif
}

void protocore_ssh_connection_rfwd_bridge_close(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    (void)work;
    SshRFwdBridge *const br = rbridge_by_conn(SshConnectionV.fwd.conn_slot);
    if (br == EMBED_NULL)
    {
        return;
    }
    // The socket closed. The client gets EOF and CLOSE now, or on a later poll of its connection.
    br->ended = EMBED_TRUE;
    rbridge_finish(br);
#else
    (void)work;
#endif
}

void protocore_ssh_connection_rfwd_bridge_poll(const embed_u8 *work)
{
#if PROTOCORE_SSH_PORT_FORWARD
    (void)work;
    SshRFwdBridge *const br = rbridge_by_conn(SshConnectionV.fwd.conn_slot);
    if (br == EMBED_NULL)
    {
        // The wire did not take the CHANNEL_OPEN when this socket arrived. Try again now.
        protocore_ssh_connection_rfwd_bridge_open(work);
        return;
    }
    if (!br->confirmed)
    {
        return;
    }
    // The client closed its side of the channel -> close the accepted socket.
    SshConnectionV.chan.slot = br->ssh_slot;
    SshConnectionV.chan.id = br->channel;
    SshConnection.chan_by_id(protocore_ssh_connection_span());
    if (SshConnectionV.found == EMBED_NULL)
    {
        ConnPoolV.slot = br->conn_slot;
        ConnPool.close(protocore_conn_pool_span());
        br->active = EMBED_FALSE;
        return;
    }
    rbridge_pump_to_client(br); // drain anything the window blocked earlier
#else
    (void)work;
#endif
}

// ---------------------------------------------------------------------------
// RFC 4254 - message numbers 80 to 127, reached once authentication passed
// ---------------------------------------------------------------------------

// The head of a message that waits: its length, in two bytes.
#define SSH_HELD_HEAD 2u
// The fields of a CHANNEL_DATA before its data: the message number, the recipient channel and the length.
#define SSH_DATA_HEAD 9u
// The place of a message that is not there.
#define SSH_HELD_NONE PROTOCORE_WORD_MAX
// The short form of a channel open: the number, an empty type, the channel, the window and the packet size.
#define SSH_SHORT_OPEN 17u

static embed_u32 rd32(const embed_u8 *at)
{
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
}

static void wr32(embed_u8 *at, embed_u32 value)
{
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at, .val = value, .width = MMGR_ENDIAN_32);
}

// The messages of connection @p i that wait, each one behind its head.
static embed_u8 *held_base(embed_u8 i)
{
    return Ssh.conn_slot(protocore_ssh_span(), i) + PROTOCORE_SSH_OFF_HELD;
}

// The length of the message whose head is at @p at.
static embed_word held_size(const embed_u8 *at)
{
    return EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_16);
}

static void held_size_set(embed_u8 *at, embed_word len)
{
    // Explicit cast narrows the length of one message, which SSH_PKT_BUF_SIZE bounds
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at, .val = (embed_u32)len, .width = MMGR_ENDIAN_16);
}

// Write the heads of a CHANNEL_DATA of @p len bytes for @p channel at @p at. The bytes go behind them.
static void data_head(embed_u8 *at, embed_u32 channel, embed_u32 len)
{
    held_size_set(at, SSH_DATA_HEAD + (embed_word)len);
    at[SSH_HELD_HEAD] = SSH_MSG_CHANNEL_DATA;
    wr32(at + SSH_HELD_HEAD + 1u, channel);
    wr32(at + SSH_HELD_HEAD + 5u, len);
}

// The place of the last message of channel @p channel that waits, or SSH_HELD_NONE.
static embed_word held_last(embed_u8 i, embed_u32 channel)
{
    const embed_u8 *const held = held_base(i);
    embed_word last = SSH_HELD_NONE;
    for (embed_word at = 0u; at < ssh_sess[i].held_len; at += SSH_HELD_HEAD + held_size(held + at))
    {
        const embed_u8 *const message = held + at + SSH_HELD_HEAD;
        if (message[0] >= SSH_MSG_CHANNEL_DATA && rd32(message + 1) == channel)
        {
            last = at;
        }
    }
    return last;
}

// The room that the requests and the opens take now. Each one also counts the head of a data message, because the data
// on its two sides is in two messages.
static embed_word held_requests(embed_u8 i)
{
    const embed_u8 *const held = held_base(i);
    embed_word taken = 0u;
    for (embed_word at = 0u; at < ssh_sess[i].held_len; at += SSH_HELD_HEAD + held_size(held + at))
    {
        const embed_u8 type = held[at + SSH_HELD_HEAD];
        if (type != SSH_MSG_CHANNEL_DATA && type != SSH_MSG_CHANNEL_EOF && type != SSH_MSG_CHANNEL_CLOSE)
        {
            taken += (2u * SSH_HELD_HEAD) + SSH_DATA_HEAD + held_size(held + at);
        }
    }
    return taken;
}

// Put the message @p payload behind the others that wait. False when the room is full.
static embed_bool hold_message(embed_u8 i, const embed_u8 *payload, embed_word len)
{
    SshSession *const s = &ssh_sess[i];
    if (SSH_HELD_HEAD + len > PROTOCORE_SSH_HELD_CAP - s->held_len)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const at = held_base(i) + s->held_len;
    held_size_set(at, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at + SSH_HELD_HEAD, .src = payload, .bytes = len);
    s->held_len += (embed_u32)(SSH_HELD_HEAD + len); // Explicit cast narrows a sum that the room bounds
    return EMBED_TRUE;
}

// Put @p len bytes of data for @p channel behind the messages of that channel. The bytes fill the last data message of
// the channel first. Thus a peer that sends its window in small messages takes the room of few heads. False when the
// room is full.
static embed_bool hold_data(embed_u8 i, embed_u32 channel, const embed_u8 *data, embed_u32 len)
{
    SshSession *const s = &ssh_sess[i];
    embed_u8 *const held = held_base(i);
    const embed_word last = held_last(i, channel);
    embed_u32 fill = 0u;
    if (last != SSH_HELD_NONE && held[last + SSH_HELD_HEAD] == SSH_MSG_CHANNEL_DATA)
    {
        const embed_u32 there = rd32(held + last + SSH_HELD_HEAD + 5u);
        const embed_u32 space = there < SSH_CHAN_MAX_PACKET ? SSH_CHAN_MAX_PACKET - there : 0u;
        fill = len < space ? len : space;
        if (fill > PROTOCORE_SSH_HELD_CAP - s->held_len)
        {
            return EMBED_FALSE;
        }
        const embed_word end = last + SSH_HELD_HEAD + SSH_DATA_HEAD + there;
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = held + end + fill, .src = held + end, .bytes = s->held_len - end);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = held + end, .src = data, .bytes = fill);
        wr32(held + last + SSH_HELD_HEAD + 5u, there + fill);
        held_size_set(held + last, SSH_DATA_HEAD + there + fill);
        s->held_len += fill;
    }
    const embed_u32 rest = len - fill;
    if (rest == 0u)
    {
        return EMBED_TRUE;
    }
    if (SSH_HELD_HEAD + SSH_DATA_HEAD + (embed_word)rest > PROTOCORE_SSH_HELD_CAP - s->held_len)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const at = held + s->held_len;
    data_head(at, channel, rest);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at + SSH_HELD_HEAD + SSH_DATA_HEAD, .src = data + fill, .bytes = rest);
    s->held_len += SSH_HELD_HEAD + SSH_DATA_HEAD + rest;
    return EMBED_TRUE;
}

// Keep the request @p payload, whose name starts at @p name_at. A request that finds no room gets a failure after the
// exchange, where it asks for an answer, and @p due counts it. Each request after that one also counts, and the answers
// keep their order. False for a request with no name or no flag.
static embed_bool hold_request(embed_u8 i, const embed_u8 *payload, embed_word len, embed_word name_at, embed_u32 *due)
{
    embed_word off = name_at;
    const embed_u8 *name;
    embed_u32 name_len;
    if (!protocore_ssh_read_string_at(payload, len, &off, &name, &name_len) || off >= len)
    {
        return EMBED_FALSE;
    }
    const embed_word takes = (2u * SSH_HELD_HEAD) + SSH_DATA_HEAD + len;
    if (*due == 0u && held_requests(i) + takes <= PROTOCORE_SSH_HELD_REQUESTS)
    {
        return hold_message(i, payload, len);
    }
    *due += (embed_u32)(payload[off] != 0u);
    return EMBED_TRUE;
}

// Keep a channel open. One that finds no room waits in its short form, which gets a failure. False when that finds no
// room.
static embed_bool hold_open(embed_u8 i, const embed_u8 *payload, embed_word len)
{
    const embed_word taken = held_requests(i) + (2u * SSH_HELD_HEAD) + SSH_DATA_HEAD;
    if (taken + len <= PROTOCORE_SSH_HELD_REQUESTS)
    {
        return hold_message(i, payload, len);
    }
    // The short form of an open has SSH_SHORT_OPEN bytes. The requests have their room apart from the data.
    embed_u8 *const at = held_base(i) + ssh_sess[i].held_len;
    embed_word small = 0u;
    if (taken + SSH_SHORT_OPEN > PROTOCORE_SSH_HELD_REQUESTS ||
        SSH_HELD_HEAD + SSH_SHORT_OPEN > PROTOCORE_SSH_HELD_CAP - ssh_sess[i].held_len ||
        !protocore_ssh_short_form(at + SSH_HELD_HEAD, payload, len, &small))
    {
        return EMBED_FALSE;
    }
    held_size_set(at, small);
    ssh_sess[i].held_len += (embed_u32)(SSH_HELD_HEAD + small); // Explicit cast narrows a sum that the room bounds
    return EMBED_TRUE;
}

// The open channel that the message @p payload names, or EMBED_NULL.
static SshChannel *channel_of(embed_u8 i, const embed_u8 *payload, embed_word len)
{
    const embed_u32 id = len >= 5u ? rd32(payload + 1) : 0xFFFFFFFFu;
    return (id < PROTOCORE_SSH_MAX_CHANNELS && ssh_chan[i][id].open) ? &ssh_chan[i][id] : EMBED_NULL;
}

// True when a request of connection @p i waits for its failure.
static embed_bool failures_wait(embed_u8 i)
{
    embed_u32 due = ssh_sess[i].failures_due;
    for (embed_u32 ch = 0u; ch < PROTOCORE_SSH_MAX_CHANNELS; ch++)
    {
        due |= ssh_chan[i][ch].failures_due;
    }
    return (embed_bool)(due != 0u);
}

// True when the message @p payload of connection @p i must wait. This end cannot answer between its KEXINIT and its
// NEWKEYS (RFC 4253 sec 7.1). A message that needs an answer, and the data of a session, wait. They also wait behind a
// message that waits. The data of a tunnel goes to its socket at once, behind the data of the same tunnel. Each other
// message draws no answer, or an UNIMPLEMENTED, which can go out in an exchange.
static embed_bool must_hold(embed_u8 i, embed_u8 msg_type, const embed_u8 *payload, embed_word len)
{
    if (!ssh_sess[i].authed || (ssh_sess[i].held_len == 0u && !failures_wait(i) && !kex_window_open(i)))
    {
        return EMBED_FALSE;
    }
    switch (msg_type)
    {
    case SSH_MSG_GLOBAL_REQUEST:
    case SSH_MSG_CHANNEL_OPEN:
    case SSH_MSG_CHANNEL_REQUEST:
    case SSH_MSG_CHANNEL_EOF:
    case SSH_MSG_CHANNEL_CLOSE:
        return EMBED_TRUE;
    case SSH_MSG_CHANNEL_DATA: {
        const SshChannel *const c = channel_of(i, payload, len);
        return (embed_bool)(c != EMBED_NULL &&
                            (c->type == SSH_CHAN_SESSION || held_last(i, c->local_id) != SSH_HELD_NONE));
    }
    default:
        return EMBED_FALSE;
    }
}

// Keep a message of connection @p i for the end of the exchange. False for one that is malformed, and for one that a
// peer inside its windows does not send.
static embed_bool hold(embed_u8 i, embed_u8 msg_type, const embed_u8 *payload, embed_word len)
{
    SshChannel *const c = channel_of(i, payload, len);
    switch (msg_type)
    {
    case SSH_MSG_GLOBAL_REQUEST:
        return hold_request(i, payload, len, 1u, &ssh_sess[i].failures_due);
    case SSH_MSG_CHANNEL_OPEN:
        return hold_open(i, payload, len);
    case SSH_MSG_CHANNEL_REQUEST:
        return (embed_bool)(c != EMBED_NULL && hold_request(i, payload, len, 5u, &c->failures_due));
    case SSH_MSG_CHANNEL_DATA: {
        embed_word off = 5u;
        const embed_u8 *data;
        embed_u32 dlen;
        return (embed_bool)(protocore_ssh_read_string_at(payload, len, &off, &data, &dlen) &&
                            hold_data(i, c->local_id, data, dlen));
    }
    default: // EOF and CLOSE: the number and the channel. One for a channel that is not open has no effect.
        return (embed_bool)(c == EMBED_NULL || hold_message(i, payload, 5u));
    }
}

static void route(const embed_u8 *work);

// Give each open channel of connection @p i the window that its data took, where the wire takes the message.
static void windows_refill(const embed_u8 *work, embed_u8 i)
{
    for (embed_u32 ch = 0; ch < PROTOCORE_SSH_MAX_CHANNELS; ch++)
    {
        SshChannel *const c = &ssh_chan[i][ch];
        const embed_u32 add = c->open ? window_refill(work, i, c) : 0u;
        if (add == 0u || !wire_takes(i))
        {
            continue;
        }
        embed_word n = 0;
        (void)protocore_ssh_sig_build_window_adjust(c->peer_id, add, SshNetworkV.region, SshNetworkV.read_args.cap, &n);
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.plen = n;
        SshNetwork.write_msg_at(protocore_ssh_network_span());
        if (SshNetworkV.i32 == 0)
        {
            SshConnectionV.flow.f = &c->flow;
            SshConnectionV.flow.add = add;
            protocore_ssh_connection_flow_local_credit(work);
        }
    }
}

// Send the @p len bytes that wire_takes gave room for on connection @p i.
static void wire_send(embed_u8 i, embed_word len)
{
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.plen = len;
    SshNetwork.write_msg_at(protocore_ssh_network_span());
}

// Send the failures of connection @p i that are due, while the wire takes them.
static void failures_send(embed_u8 i)
{
    while (ssh_sess[i].failures_due != 0u && wire_takes(i))
    {
        SshNetworkV.region[0] = SSH_MSG_REQUEST_FAILURE;
        wire_send(i, 1u);
        ssh_sess[i].failures_due--;
    }
    for (embed_u32 ch = 0u; ch < PROTOCORE_SSH_MAX_CHANNELS; ch++)
    {
        SshChannel *const c = &ssh_chan[i][ch];
        if (!c->open || c->close_sent)
        {
            c->failures_due = 0u; // no message goes out on a channel after its CLOSE (RFC 4254 sec 5.3)
        }
        while (c->failures_due != 0u && wire_takes(i))
        {
            SshNetworkV.region[0] = SSH_MSG_CHANNEL_FAILURE;
            wr32(SshNetworkV.region + 1, c->peer_id);
            wire_send(i, 5u);
            c->failures_due--;
        }
    }
}

void protocore_ssh_connection_resume(const embed_u8 *work)
{
    const embed_u8 i = SshConnectionV.chan.slot;
    SshConnectionV.i32 = 0;
    if (i >= MAX_SSH_CONNS || !ssh_sess[i].authed)
    {
        return;
    }
    SshSession *const s = &ssh_sess[i];
    embed_u8 *const held = held_base(i);
    embed_word at = 0u;
    while (at < s->held_len && wire_takes(i))
    {
        const embed_word len = held_size(held + at);
        at += SSH_HELD_HEAD;
        SshConnectionV.chan.slot = i;
        SshConnectionV.msg_type = held[at];
        SshConnectionV.chan.payload = held + at;
        SshConnectionV.chan.len = len;
        SshConnectionV.chan.left = 0u;
        route(work);
        if (SshConnectionV.i32 != 0)
        {
            return;
        }
        at += len;
        const embed_u32 left = SshConnectionV.chan.left;
        if (left != 0u)
        {
            // The service waits for the wire. The bytes that it did not take stay at their place, behind a new head.
            const embed_u32 channel = rd32(held + at - len + 1u);
            at -= left + SSH_DATA_HEAD + SSH_HELD_HEAD;
            data_head(held + at, channel, left);
            break;
        }
    }
    if (at != 0u)
    {
        // The messages that stay move to the start. The bytes behind them are plaintext of the connection, and go.
        const embed_word left = s->held_len - at;
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = held, .src = held + at, .bytes = left);
        mmgr_buf_zero(held + left, at);
        s->held_len = (embed_u32)left; // Explicit cast narrows the rest, which is below held_len
    }
    if (s->held_len == 0u)
    {
        failures_send(i);
    }
    if (!windows_wait(i))
    {
        windows_refill(work, i);
    }
    SshConnectionV.i32 = 0;
}

void protocore_ssh_connection_dispatch(const embed_u8 *work)
{
    const embed_u8 i = SshConnectionV.chan.slot;
    const embed_u8 *const payload = SshConnectionV.chan.payload;
    const embed_word len = SshConnectionV.chan.len;
    if (i < MAX_SSH_CONNS && must_hold(i, SshConnectionV.msg_type, payload, len))
    {
        SshConnectionV.i32 = hold(i, SshConnectionV.msg_type, payload, len) ? 0 : -1;
        return;
    }
    SshConnectionV.chan.left = 0u;
    route(work);
    const embed_u32 left = SshConnectionV.chan.left;
    if (SshConnectionV.i32 != 0 || left == 0u)
    {
        return;
    }
    // The service waits for the wire, or the socket is full. Keep the bytes that it did not take.
    const embed_u32 dlen = rd32(payload + 5);
    if (!hold_data(i, rd32(payload + 1), payload + SSH_DATA_HEAD + (dlen - left), left))
    {
        SshConnectionV.i32 = -1;
    }
}

// Give one message of the connection protocol to its handler, and send the answer.
static void route(const embed_u8 *work)
{
    embed_u8 i = SshConnectionV.chan.slot;
    embed_u8 msg_type = SshConnectionV.msg_type;
    const embed_u8 *payload = SshConnectionV.chan.payload;
    embed_word len = SshConnectionV.chan.len;

    if (i >= MAX_SSH_CONNS)
    {
        SshConnectionV.i32 = -1;
        return;
    }
    const SshSession *s = &ssh_sess[i];

    // The reply buffer is a borrow for this dispatch, and not on the worker stack. It is the single largest frame on
    // the SSH path. The handshake below it is the deepest call chain in the library. The call temporary_buf_alloc binds
    // the capacity to the allocation.
    mmgr_span reply = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_plain_owner()),
        .cap = SSH_PKT_BUF_SIZE);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = reply))
    {
        SshConnectionV.i32 = -1;
        return; // arena exhausted: fail closed, the caller drops the connection
    }
    embed_word n = 0;

    switch (msg_type)
    {
    case SSH_MSG_GLOBAL_REQUEST:
        // RFC 4254 §4: connection-wide request (e.g. tcpip-forward for ssh -R). It has an effect only after auth. Reply
        // REQUEST_SUCCESS/FAILURE when want_reply is 1.
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.chan.out = reply.buf;
        SshConnectionV.chan.cap = reply.cap;
        protocore_ssh_connection_global_request_handle(work);
        n = SshConnectionV.chan.out_len;
        if (SshConnectionV.i32 != 0)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        if (n > 0)
        {
            SshNetworkV.ssh_slot = i;
            SshNetworkV.msg.payload = reply.buf;
            SshNetworkV.msg.len = n;
            SshNetwork.emit(protocore_ssh_network_span());
        }
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_OPEN:
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.chan.out = reply.buf;
        SshConnectionV.chan.cap = reply.cap;
        protocore_ssh_connection_channel_handle_open(work);
        n = SshConnectionV.chan.out_len;
        if (SshConnectionV.i32 != 0)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        if (n > 0) // a tunnel whose connect runs gets its answer later
        {
            SshNetworkV.ssh_slot = i;
            SshNetworkV.msg.payload = reply.buf;
            SshNetworkV.msg.len = n;
            SshNetwork.emit(protocore_ssh_network_span());
        }
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_OPEN_CONFIRMATION:
        // The reply of the client to a server-initiated forwarded-tcpip open (ssh -R): record the peer window, and
        // start the bridge. The codec ignores a stray confirm, which is not fatal.
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        protocore_ssh_connection_channel_handle_open_confirm(work);
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_OPEN_FAILURE:
        // The client refused a server-initiated forwarded-tcpip open: tear the bridge down.
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        protocore_ssh_connection_channel_handle_open_failure(work);
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_REQUEST:
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.chan.out = reply.buf;
        SshConnectionV.chan.cap = reply.cap;
        protocore_ssh_connection_channel_handle_request(work);
        n = SshConnectionV.chan.out_len;
        if (SshConnectionV.i32 != 0)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span()); // SUCCESS/FAILURE only when want_reply is 1
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_DATA:
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.chan.out = reply.buf;
        SshConnectionV.chan.cap = reply.cap;
        protocore_ssh_connection_channel_handle_data(work);
        n = SshConnectionV.chan.out_len;
        if (SshConnectionV.i32 != 0)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span()); // WINDOW_ADJUST when the receive window gets a refill
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_EXTENDED_DATA:
        // RFC 4254 sec 5.2: each side can send it. Thus the codec counts it against the window, and does not answer it
        // with UNIMPLEMENTED.
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.chan.out = reply.buf;
        SshConnectionV.chan.cap = reply.cap;
        protocore_ssh_connection_channel_handle_extended_data(work);
        n = SshConnectionV.chan.out_len;
        if (SshConnectionV.i32 != 0)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span()); // WINDOW_ADJUST when the receive window gets a refill
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_WINDOW_ADJUST:
        // RFC 4254 sec 5: the connection protocol runs on top of userauth. Thus the codec refuses every channel message
        // before authentication, these two too.
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        protocore_ssh_connection_channel_handle_window_adjust(work);
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_EOF:
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        protocore_ssh_connection_channel_handle_eof(work);
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    case SSH_MSG_CHANNEL_CLOSE:
        // RFC 4254 sec 5.3: answer an inbound CLOSE with CHANNEL_CLOSE, in its own binary packet.
        if (!s->authed)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshConnectionV.i32 = -1;
            return;
        }
        SshConnectionV.chan.slot = i;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        SshConnectionV.chan.out = reply.buf;
        SshConnectionV.chan.cap = reply.cap;
        protocore_ssh_connection_channel_handle_close(work);
        n = SshConnectionV.chan.out_len;
        if (SshConnectionV.i32 == 0 && n == 5)
        {
            SshNetworkV.ssh_slot = i;
            SshNetworkV.msg.payload = reply.buf;
            SshNetworkV.msg.len = 5;
            SshNetwork.emit(protocore_ssh_network_span());
        }
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;

    default: {
        // RFC 4253 sec 11.4: a peer answers an unrecognized message with SSH_MSG_UNIMPLEMENTED. The transport builds
        // it, because it owns message 3 and the receive counter. The build cannot fail, because the reply has room for
        // a window adjust, which is longer.
        embed_word un = 0;
        (void)ssh_pkt_unimplemented(i, reply.buf, &un, reply.cap);
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = un;
        SshNetwork.emit(protocore_ssh_network_span());
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.i32 = 0;
        return;
    }
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SshConnectionVars SshConnectionV;

#endif // PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
