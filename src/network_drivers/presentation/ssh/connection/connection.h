// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file connection.h
 * @brief RFC 4254 connection protocol: the channel multiplex, windows, and the port forward.
 */

#ifndef PROTOCORE_CONNECTION_CONNECTION_H
#define PROTOCORE_CONNECTION_CONNECTION_H

#include "network_drivers/presentation/ssh/common/common.h"

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// RFC 4254 sec 5.2 - the window pair
// ---------------------------------------------------------------------------

/** @brief One channel's flow-control state (RFC 4254 sec 5.2). */
typedef struct
{
    embed_u32 local_window; ///< Bytes the peer may still send us before we WINDOW_ADJUST.
    embed_u32 local_max;    ///< The window we advertised, and replenish back up to.
    embed_u32 peer_window;  ///< Bytes we may still send the peer.
    embed_u32 peer_max_pkt; ///< Peer's maximum packet size; caps a single send independently of the window.
} SshFlow;

// ---------------------------------------------------------------------------
// Channel signals (RFC 4254 sec 5)
//
// Every channel message is a transition on the window state above. OPEN / OPEN_CONFIRMATION make it, and carry the
// initial window and maximum packet size. WINDOW_ADJUST increases it, DATA uses it, and EOF / CLOSE end it. The
// transitions and the state are the same concern, and thus they are together. The RFC forbids data before the window
// allows it, and only the place of the window can enforce that rule.
//
// These take the flow and the ids of the wire, and never a channel struct. The step from a recipient channel number to
// a channel is the multiplex, and that stays in ssh_channel.
// ---------------------------------------------------------------------------

// The connection protocol's message numbers (RFC 4250 §4.1.1: 80 to 89 generic, 90 to 127 channel
// related). They sit with the builders below, which are what write them onto the wire.

/** @brief CHANNEL_OPEN_FAILURE. @p reason: 1 admin-prohibited, 2 connect-failed, 3 unknown-type, 4 resource. */
embed_i32 protocore_ssh_sig_build_open_failure(embed_u8 *out, embed_word cap, embed_u32 peer_id, embed_u32 reason,
                                               embed_word *out_len);

/** @brief CHANNEL_OPEN_CONFIRMATION, with the current window and maximum packet size of this end. */
embed_i32 protocore_ssh_sig_build_open_confirm(const SshFlow *f, embed_u32 peer_id, embed_u32 local_id, embed_u8 *out,
                                               embed_word cap, embed_word *out_len);

/**
 * @brief CHANNEL_DATA with @p len bytes, and count them against the window of the peer.
 *
 * Refuses when the send goes past the window or the maximum packet size of the peer. Thus no caller can break the RFC
 * 4254 sec 5.2 limit, because the check and the debit are one step here.
 */
embed_i32 protocore_ssh_sig_build_data(SshFlow *f, embed_u32 peer_id, const embed_u8 *data, embed_word len,
                                       embed_u8 *out, embed_word cap, embed_word *out_len);

/** @brief CHANNEL_WINDOW_ADJUST that gives @p add more bytes. Credit the window only after the send. */
embed_i32 protocore_ssh_sig_build_window_adjust(embed_u32 peer_id, embed_u32 add, embed_u8 *out, embed_word cap,
                                                embed_word *out_len);

/** @brief CHANNEL_EOF, as one 5-byte message. */
embed_i32 protocore_ssh_sig_build_eof(embed_u32 peer_id, embed_u8 *out, embed_word cap, embed_word *out_len);

/** @brief CHANNEL_CLOSE, as one 5-byte message. */
embed_i32 protocore_ssh_sig_build_close(embed_u32 peer_id, embed_u8 *out, embed_word cap, embed_word *out_len);

// ---------------------------------------------------------------------------
// RFC 4254 sec 5 - channel multiplex
// ---------------------------------------------------------------------------

/** @brief Channel type (RFC 4254). */
EMBED_ENUM_BYTE(SshChanType,
                SSH_CHAN_SESSION = 0,        ///< "session" - shell / exec / data
                SSH_CHAN_DIRECT_TCPIP = 1,   ///< "direct-tcpip" - client-initiated TCP forward (ssh -L)
                SSH_CHAN_FORWARDED_TCPIP = 2 ///< "forwarded-tcpip" - server-initiated TCP forward (ssh -R)
);

/**
 * @brief What a session channel's sec 6 request bound to it, if anything.
 *
 * These are not channel types. sec 5.1 names the type on the wire. A file-transfer service is a sec 6.5 "subsystem" or
 * `exec` request that arrives later, on a channel that is already open as "session". The type tells how the channel
 * opened, and this tells what its data means.
 */
EMBED_ENUM_BYTE(SshChanService,
                SSH_CHAN_SERVICE_NONE = 0, ///< shell / exec output, handed to the channel-data callback
                SSH_CHAN_SERVICE_SFTP = 1, ///< subsystem "sftp" (PROTOCORE_ENABLE_SSH_SFTP)
                SSH_CHAN_SERVICE_SCP = 2   ///< exec "scp ..." (PROTOCORE_ENABLE_SSH_SCP)
);

/** @brief Per-connection channel state. */
typedef struct
{
    embed_bool open;    ///< True after both ways confirm that the channel is open.
    embed_bool pending; ///< True for a server-initiated channel of this end, until the client confirms it.
    embed_bool opening; ///< True for a tunnel that the peer opens, until its socket connects and the answer goes out.
    SshChanType type;   ///< session, direct-tcpip, or forwarded-tcpip.
    SshChanService service; ///< What a sec 6 request bound over a session channel, if anything.
    embed_u32 local_id;     ///< The channel id of this end (== entry index).
    embed_u32 peer_id;      ///< Client's channel id.
    SshFlow flow;           ///< RFC 4254 sec 5.2 window pair (owner: ssh_flow_control.*).
    embed_bool eof_sent;    ///< We sent CHANNEL_EOF (RFC 4254 sec 5.3).
    embed_bool relay_eof;   ///< The peer sent CHANNEL_EOF.
    // sec 5.3: after a party sent and received SSH_MSG_CHANNEL_CLOSE, its channel is not open, and it can
    // use the channel number again. One latch for each. Thus the codec does not give the number out
    // again while the CLOSE of the peer is still in flight.
    embed_bool close_sent;     ///< We sent CHANNEL_CLOSE.
    embed_bool close_received; ///< The peer sent CHANNEL_CLOSE.
    embed_u32 failures_due;    ///< Requests that found no room in an exchange. Each one gets a CHANNEL_FAILURE.
    // sec 6.2: a terminal allocated for this session, and the dimensions sec 6.7 updates. The
    // dimensions are "only informational". Thus this layer carries them, and does not act on them.
    embed_bool pty;        ///< The codec accepted a "pty-req" on this channel.
    embed_u32 width_chars; ///< terminal width, characters
    embed_u32 height_rows; ///< terminal height, rows
    embed_u32 width_px;    ///< terminal width, pixels
    embed_u32 height_px;   ///< terminal height, pixels
} SshChannel;

/** @brief Channel pool: PROTOCORE_SSH_MAX_CHANNELS channels per SSH connection (BSS).
 *  This layer owns it. Code in src/ goes through the functions below, and never through
 *  the array. Tests inspect it white-box. Index: [connection index][channel index]. */
extern SshChannel ssh_chan[MAX_SSH_CONNS][PROTOCORE_SSH_MAX_CHANNELS];

/** @brief Application callback for inbound channel data (raw bytes), tagged with
 *  the channel id it arrived on. */
typedef void (*SshChannelDataCb)(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len);

/**
 * @brief "direct-tcpip" forward request: a client asks the server to open a TCP connection to @p host : @p port (ssh
 *        -L). The forward owner decides if it allows it. That owner does the real TCP I/O, and this codec does not. @p
 *        host has no NUL at its end (@p host_len bytes).
 * @return 0 to accept, and the channel opens with a confirmation. PROTOCORE_SSH_FORWARD_OPENING while the connect runs:
 * the answer goes out from a later forward_pump. To refuse, the negative of the reason code of RFC 4254 sec 5.1
 * (SshOpenFailureReason), which the CHANNEL_OPEN_FAILURE carries. The codec sends SSH_OPEN_CONNECT_FAILED for a value
 * that is none of these.
 *
 * With no installed callback, the codec refuses all forward requests. Thus the forward is opt-in, and by default the
 * device is not an open forward.
 */
typedef int (*SshForwardOpenCb)(embed_u8 slot, embed_u32 channel, const char *host, embed_word host_len,
                                embed_u16 port);
/**
 * @brief One step of an open that answered PROTOCORE_SSH_FORWARD_OPENING and has no socket yet. The name of its host
 * resolves.
 * @return PROTOCORE_SSH_FORWARD_OPENING while the name resolves, and after chan_adopt gave the channel its socket. To
 * refuse, the negative of a reason code, as SshForwardOpenCb does it.
 */
typedef int (*SshForwardPollCb)(embed_u8 slot, embed_u32 channel);
/** @brief Inbound data on a direct-tcpip channel (the owner writes it to the
 *  forwarded TCP socket). Kept separate from the session data callback. */
typedef void (*SshForwardDataCb)(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len);

/**
 * @brief "tcpip-forward" remote-forward request (ssh -R). The client asks the server to listen on @p bind_addr : @p
 *        bind_port (RFC 4254 §7.1). The server then opens a channel back for each accepted connection. @p bind_addr is
 *        @p addr_len bytes, with no NUL at its end. The forward owner decides, and it allocates the real listener,
 *        because this codec does no I/O.
 * @return the bound port on success: an echo of @p bind_port, or the port that the owner picked when @p bind_port == 0.
 *         Or < 0 to refuse. With no installed callback, the codec refuses every request. Thus the remote forward is
 *         opt-in, and no listener opens.
 */
typedef int (*SshRemoteForwardOpenCb)(embed_u8 slot, const char *bind_addr, embed_word addr_len, embed_u16 bind_port);
/** @brief "cancel-tcpip-forward" request (RFC 4254 §7.1): drop a remote forward.
 * @return 0 if a matching forward stopped, < 0 if none / unsupported. */
typedef int (*SshRemoteForwardCancelCb)(embed_u8 slot, const char *bind_addr, embed_word addr_len, embed_u16 bind_port);

/**
 * @brief Result of the reply of the client to a server-initiated forwarded-tcpip channel.
 *
 *        @p ok = true on CHANNEL_OPEN_CONFIRMATION, and the bridge can start. It is false on CHANNEL_OPEN_FAILURE, and
 * the owner then removes the bridge. @p channel is the local id from protocore_ssh_channel_open_forwarded().
 */
typedef void (*SshForwardConfirmCb)(embed_u8 slot, embed_u32 channel, embed_bool ok);

/** @brief The codec accepted a `subsystem "sftp"` request on @p channel, and the binding starts an SFTP session. */
typedef void (*SshSftpOpenCb)(embed_u8 slot, embed_u32 channel);
/** @brief Inbound bytes on an SFTP channel (the raw SSH_FXP_* stream) - kept out of the session data cb. */
typedef void (*SshSftpDataCb)(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len);
/** @brief The SSH connection at @p slot closes. The SFTP session closes each file that it holds open. */
typedef void (*SshSftpCloseCb)(embed_u8 slot);

#if PROTOCORE_ENABLE_SSH_SFTP
/** @brief The registered sftp-open callback, or null; fired when sec 6.5 names the subsystem. */
SshSftpOpenCb protocore_ssh_channel_sftp_open_cb(void);
/** @brief The registered sftp-close callback, or null. The close of an SSH connection calls it. */
SshSftpCloseCb protocore_ssh_channel_sftp_close_cb(void);
#endif

/** @brief The codec accepted an `exec "scp …"` request on @p channel. @p cmd is @p cmd_len bytes, with no NUL at its
 *        end. */
typedef void (*SshScpOpenCb)(embed_u8 slot, embed_u32 channel, const char *cmd, embed_word cmd_len);
/** @brief Inbound bytes on an SCP channel (the RCP protocol stream). */
typedef void (*SshScpDataCb)(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len);
/** @brief The SSH connection at @p slot closes. The SCP transfer closes the file that it writes. */
typedef void (*SshScpCloseCb)(embed_u8 slot);
/** @brief Each poll of the SSH connection at @p slot. A download sends the part of its file that the window takes. */
typedef void (*SshScpPollCb)(embed_u8 slot);

#if PROTOCORE_ENABLE_SSH_SCP
/** @brief The registered scp-open callback, or null; fired when sec 6.5 names an scp command. */
SshScpOpenCb protocore_ssh_channel_scp_open_cb(void);
/** @brief The registered scp-close callback, or null. The close of an SSH connection calls it. */
SshScpCloseCb protocore_ssh_channel_scp_close_cb(void);
/** @brief The registered scp-poll callback, or null. Each poll of an SSH connection calls it. */
SshScpPollCb protocore_ssh_channel_scp_poll_cb(void);
#endif

// RFC 4250 sec 4.9.3 lists pty-req, env, shell, exec and subsystem under "Connection Protocol
// Channel Request Names". Thus what each carries after want_reply is this layer's to check. Both
// answer one question: are the fields the section names present and whole.

// ---------------------------------------------------------------------------
// RFC 4254 sec 6.2 / sec 6.7 / sec 8 - the pseudo-terminal a session channel carries
// ---------------------------------------------------------------------------

/**
 * @brief The terminal a "pty-req" asked for, as sec 6.2 orders its fields.
 *
 * RFC 4254 sec 6.2: a receiver must ignore zero dimensions, and nonzero character/row dimensions override the pixel
 * dimensions. This keeps both pairs as they arrived, and a consumer applies that rule.
 */
typedef struct
{
    char term[PROTOCORE_SSH_PTY_TERM_MAX]; ///< TERM value, null-terminated, truncated to fit.
    embed_u32 width_chars;                 ///< terminal width, characters
    embed_u32 height_rows;                 ///< terminal height, rows
    embed_u32 width_px;                    ///< terminal width, pixels
    embed_u32 height_px;                   ///< terminal height, pixels
    const embed_u8 *modes;                 ///< encoded terminal modes, which point into the request
    embed_u32 modes_len;                   ///< length of modes
} SshPtyRequest;

/** @brief An accepted "pty-req" on channel @p channel. Return false to refuse the terminal. */
typedef embed_bool (*SshPtyReqCb)(embed_u8 i, embed_u32 channel, const SshPtyRequest *pty);

/** @brief A "window-change" (sec 6.7) on a channel that already has a terminal. */
typedef void (*SshWindowChangeCb)(embed_u8 i, embed_u32 channel, embed_u32 width_chars, embed_u32 height_rows,
                                  embed_u32 width_px, embed_u32 height_px);

// ---------------------------------------------------------------------------
// RFC 4254 sec 6.10 - return the exit status
// ---------------------------------------------------------------------------

/**
 * @brief Send "exit-status" for a command that terminated (RFC 4254 sec 6.10).
 *
 * RFC 4254 sec 6.10: when the command at the other end ends, this message returns its exit status. The RFC recommends
 * it. No acknowledgement comes back for it. A SSH_MSG_CHANNEL_CLOSE must close the channel after it. want_reply is
 * FALSE, as the section fixes it.
 *
 * @return 0 on success, -1 when the channel is not open, or the stream is not there.
 */

#if PROTOCORE_ENABLE_SSH_SFTP || PROTOCORE_ENABLE_SSH_SCP
/**
 * @brief Tag @p c and fire the open callback when a sec 6.5 request names a file-transfer service.
 *
 * The declaration is here, and the implementation is above, in the layer that owns those services. RFC 4251 sec 1 puts
 * the connection protocol under them. Thus this layer reaches up through a hook that it declares. It does not include a
 * header from the layer above. @p off points at the request-specific argument, and the hook can move it forward. The
 * hook raises *@p accept for a subsystem that the base set does not already admit.
 */
#endif

/** @brief Bytes in SSH_MSG_CHANNEL_EOF: the message number and the recipient channel. */
#define SSH_CHANNEL_EOF_LEN 5u

/** @brief Bytes in SSH_MSG_CHANNEL_CLOSE: the message number and the recipient channel. */
#define SSH_CHANNEL_CLOSE_LEN 5u

// ---------------------------------------------------------------------------
// RFC 4254 sec 7 - TCP/IP port forwarding
// ---------------------------------------------------------------------------

/**
 * @brief Allow/deny policy for a forward target. Return true to permit the connect.
 *
 * @p host has a NUL at its end. With no installed policy, the codec permits every post-authentication forward, and the
 * device is then an open proxy for authenticated users. Install one to limit the reachable host:port set.
 */
typedef embed_bool (*SshForwardPolicyCb)(const char *host, embed_u16 port);

/**
 * @brief RFC 4254 sec 7.1: decide if the user of connection @p slot can forward the privileged port @p port (ssh -R).
 *
 * The port is below 1024. SshAuth.user_of gives the user of the connection. Return true only for a privileged user.
 * With no callback, the server refuses each privileged port.
 */
typedef embed_bool (*SshPrivilegedPortCb)(embed_u8 slot, embed_u16 port);

#if PROTOCORE_SSH_PORT_FORWARD
/** @brief The installed forward-target policy, or null; the direct-tcpip open asks it before it dials. */
SshForwardPolicyCb protocore_ssh_channel_forward_policy_cb(void);

/** @brief Install the forward-target policy (optional; default permits all). */

#endif // PROTOCORE_SSH_PORT_FORWARD

/** @brief RFC 4254 sec 5.2 window: what a flow-control call reads and writes. */
typedef struct
{
    SshFlow *f;             ///< the window a call acts on
    embed_u32 local_window; ///< our initial window
    embed_u32 peer_window;  ///< the peer's
    embed_u32 peer_max_pkt; ///< the largest packet it will take
    embed_u32 n;            ///< bytes a take accounts for
    embed_u32 add;          ///< in: credit to add; out: what a replenish owes
    embed_u32 want;         ///< bytes a send would like to put out
    embed_word len;         ///< the length a send test measures
} SshFlowArgs;

/** @brief RFC 4254 sec 5 channels: what a channel call acts on. */
typedef struct
{
    embed_u8 slot;           ///< the SSH connection
    embed_u32 channel;       ///< the channel number on it
    embed_u32 id;            ///< the channel a lookup names
    SshChanService service;  ///< the service a bind attaches
    const embed_u8 *payload; ///< the message body
    embed_word len;          ///< how many bytes it has
    const embed_u8 *data;    ///< payload bytes a send carries
    embed_u32 taken;         ///< bytes of the data that a service took; the rest waits for the wire
    embed_u32 left;          ///< bytes at the end of a CHANNEL_DATA that a service did not take
    embed_u8 *out;           ///< where the codec writes a reply
    embed_word out_len;      ///< what the codec wrote
    embed_word cap;          ///< how much room it has
    embed_u32 exit_status;   ///< sec 6.10 exit-status
    const char *signal_name; ///< sec 6.10 exit-signal
    embed_bool core_dumped;  ///< whether it dumped core
    const char *err_msg;     ///< the message that accompanies it
    const embed_u8 *rtype;   ///< sec 5.4 request type
    embed_u32 rtype_len;     ///< its length
} SshChanArgs;

/** @brief RFC 4254 sec 6.2 pty-req and sec 6.7 window-change: what a terminal call parses. */
typedef struct
{
    const embed_u8 *p;     ///< the request bytes
    embed_word len;        ///< how many
    embed_word off;        ///< where the fields start
    embed_u8 n;            ///< strings a presence check counts
    const embed_u8 *modes; ///< the encoded terminal modes
    embed_u32 modes_len;   ///< their length
    embed_u32 consumed;    ///< what a mode walk consumed
    SshPtyRequest *req;    ///< where a parse lands
    embed_u32 width_chars; ///< the reported terminal width
    embed_u32 height_rows; ///< its height
    embed_u32 width_px;    ///< the same in pixels
    embed_u32 height_px;   ///<
} SshPtyArgs;

/** @brief RFC 4254 sec 7 TCP/IP forwarding: what a forwarding call names. */
typedef struct
{
    embed_u8 slot;         ///< the SSH connection a forward belongs to
    const char *conn_addr; ///< the address connected to
    embed_u16 conn_port;   ///< its port
    const char *orig_addr; ///< where the connection came from
    embed_u16 orig_port;   ///< its port
    embed_u8 listener_idx; ///< the listener row a binding lookup names
    embed_u8 out_slot;     ///< the connection of that binding
    embed_u16 bind_port;   ///< the port it bound
    const char *bind_addr; ///< the address it bound
    embed_u8 conn_slot;    ///< the accepted socket of a remote-forward bridge
    embed_u32 channel;     ///< the forwarded-tcpip channel of that bridge
    embed_u32 window;      ///< the window that a forwarded-tcpip open offers, or 0 for SSH_CHAN_WINDOW
} SshFwdArgs;

/**
 * @brief The SSH connection protocol (RFC 4254): channels, their windows, and what runs on them.
 *
 * A caller fills the group its call belongs to, invokes the call through ::SshConnection, and reads
 * the outcome off the same handle. The groups are separate because a window has nothing to do with
 * a forwarding binding, and neither has anything to do with a pty request.
 *
 * @var SshConnectionVars::flow
 *                                   sec 5.2 window arguments
 * @var SshConnectionVars::chan
 *                                   sec 5 channel arguments
 * @var SshConnectionVars::pty
 *                                   sec 6.2 / 6.7 terminal arguments
 * @var SshConnectionVars::fwd
 *                                   sec 7 forwarding arguments
 * @var SshConnectionVars::msg_type
 *                                   the message a dispatch routes
 * @var SshConnectionVars::ok
 *                                   a call's true/false outcome
 * @var SshConnectionVars::i32
 *                                   a call's signed outcome
 * @var SshConnectionVars::u32
 *                                   a call's 32-bit outcome
 * @var SshConnectionVars::found
 *                                   the channel a lookup reports, or EMBED_NULL
 */
typedef struct
{
    SshFlowArgs flow;
    SshChanArgs chan;
    SshPtyArgs pty;
    SshFwdArgs fwd;
    embed_u8 msg_type;
    embed_bool ok;
    int i32;
    embed_u32 u32;
    SshChannel *found;
    // The application handlers that this layer calls back into, by RFC 4254 section. These are sec 5.2 window,
    // sec 5 channels, sec 6.2 / 6.7 terminal, and sec 7 forward. Each setter installs its handler, and reads it back.
    SshChannelDataCb data_cb;
    SshPtyReqCb pty_req_cb;
    SshWindowChangeCb window_change_cb;
    SshForwardOpenCb forward_open_cb;
    SshForwardPollCb forward_poll_cb;
    SshForwardOpenCb forwarded_open_cb; // sec 7.2: the open of a forwarded-tcpip channel, at the end that asked
    SshForwardDataCb forward_data_cb;
    SshForwardConfirmCb forward_confirm_cb;
    SshForwardPolicyCb forward_policy_cb;
    SshPrivilegedPortCb privileged_port_cb;
    SshRemoteForwardOpenCb rforward_open_cb;
    SshRemoteForwardCancelCb rforward_cancel_cb;
    SshSftpOpenCb sftp_open_cb;
    SshSftpDataCb sftp_data_cb;
    SshSftpCloseCb sftp_close_cb;
    SshScpOpenCb scp_open_cb;
    SshScpDataCb scp_data_cb;
    SshScpCloseCb scp_close_cb;
    SshScpPollCb scp_poll_cb;
} SshConnectionVars;

/** @brief The operands and the outcome. */
extern SshConnectionVars SshConnectionV;

/** @brief The entries. */
typedef struct
{
    void (*const flow_init)(const embed_u8 *work);
    void (*const flow_recv_take)(const embed_u8 *work);
    void (*const flow_replenish_due)(const embed_u8 *work);
    void (*const flow_local_credit)(const embed_u8 *work);
    void (*const flow_send_allows)(const embed_u8 *work);
    void (*const flow_send_cap)(const embed_u8 *work);
    void (*const flow_send_take)(const embed_u8 *work);
    void (*const flow_peer_add)(const embed_u8 *work);
    void (*const channel_init)(const embed_u8 *work);
    void (*const chan_alloc)(const embed_u8 *work);
    void (*const chan_by_id)(const embed_u8 *work);
    void (*const channel_bind_service)(const embed_u8 *work);
    void (*const channel_handle_open)(const embed_u8 *work);
    void (*const channel_handle_open_confirm)(const embed_u8 *work);
    void (*const channel_handle_open_failure)(const embed_u8 *work);
    void (*const channel_handle_request)(const embed_u8 *work);
    void (*const channel_handle_data)(const embed_u8 *work);
    void (*const channel_handle_extended_data)(const embed_u8 *work);
    void (*const channel_handle_window_adjust)(const embed_u8 *work);
    void (*const channel_handle_eof)(const embed_u8 *work);
    void (*const channel_handle_close)(const embed_u8 *work);
    void (*const channel_build_data)(const embed_u8 *work);
    void (*const channel_build_eof)(const embed_u8 *work);
    void (*const channel_build_close)(const embed_u8 *work);
    void (*const channel_send_data)(const embed_u8 *work);
    void (*const channel_send_eof)(const embed_u8 *work);
    void (*const channel_send_close)(const embed_u8 *work);
    void (*const channel_send_exit_status)(const embed_u8 *work);
    void (*const channel_send_exit_signal)(const embed_u8 *work);
    void (*const channel_open_forwarded)(const embed_u8 *work);
    void (*const channel_send_open_forwarded)(const embed_u8 *work);
    void (*const channel_pty)(const embed_u8 *work);
    void (*const req_strings_present)(const embed_u8 *work);
    void (*const pty_req_fields_present)(const embed_u8 *work);
    void (*const pty_modes_valid)(const embed_u8 *work);
    void (*const pty_req_parse)(const embed_u8 *work);
    void (*const window_change_parse)(const embed_u8 *work);
    void (*const forward_begin)(const embed_u8 *work);
    void (*const forward_pump)(const embed_u8 *work);
    void (*const resume)(const embed_u8 *work);
    void (*const forward_binding)(const embed_u8 *work);
    void (*const forward_reset)(const embed_u8 *work);
    void (*const rfwd_bridge_open)(const embed_u8 *work);
    void (*const rfwd_bridge_data)(const embed_u8 *work);
    void (*const rfwd_bridge_close)(const embed_u8 *work);
    void (*const rfwd_bridge_poll)(const embed_u8 *work);
    void (*const global_request_handle)(const embed_u8 *work);
    void (*const dispatch)(const embed_u8 *work);
    void (*const set_data_cb)(const embed_u8 *work);
    void (*const set_pty_req_cb)(const embed_u8 *work);
    void (*const set_window_change_cb)(const embed_u8 *work);
    void (*const set_forward_open_cb)(const embed_u8 *work);
    void (*const set_forwarded_open_cb)(const embed_u8 *work);
    void (*const set_forward_poll_cb)(const embed_u8 *work);
    void (*const set_forward_data_cb)(const embed_u8 *work);
    void (*const set_forward_confirm_cb)(const embed_u8 *work);
    void (*const set_forward_policy_cb)(const embed_u8 *work);
    void (*const set_privileged_port_cb)(const embed_u8 *work);
    void (*const set_rforward_open_cb)(const embed_u8 *work);
    void (*const set_rforward_cancel_cb)(const embed_u8 *work);
    void (*const set_sftp_open_cb)(const embed_u8 *work);
    void (*const set_sftp_data_cb)(const embed_u8 *work);
    void (*const set_sftp_close_cb)(const embed_u8 *work);
    void (*const set_scp_open_cb)(const embed_u8 *work);
    void (*const set_scp_data_cb)(const embed_u8 *work);
    void (*const set_scp_close_cb)(const embed_u8 *work);
    void (*const set_scp_poll_cb)(const embed_u8 *work);
} SshConnectionNs;

// What the table binds. The .c defines each one time, and each takes one parameter. All else that an entry needs is an
// operand in SshConnectionV, or a region of the borrow at a fixed offset.
/**
 * @brief Start a channel's windows: ours at @p local_window, the peer's at what it advertised.
 *
 * The local window is a parameter, and not a fixed constant, because the server and the client advertise different
 * sizes. The value of the refill must be the value that this end told the peer. A pass of it here keeps the two the
 * same.
 */
void protocore_ssh_connection_flow_init(const embed_u8 *work);
/**
 * @brief Account @p n inbound bytes against our window.
 *
 * @post SshConnectionV.ok: false if @p n is more than this end advertised. The peer then overran the window
 *       (RFC 4254 sec 5.2), and the caller must fail the channel. On failure, the window does not change.
 */
void protocore_ssh_connection_flow_recv_take(const embed_u8 *work);
/**
 * @brief Decide whether a WINDOW_ADJUST is due, and for how much. Does not mutate.
 *
 * Refills when the window drains past half. Thus a bulk transfer does not stall, and the codec does not send an adjust
 * for each packet.
 *
 * Pair it with protocore_ssh_flow_local_credit() only after the adjust goes out. The decision and the credit are
 * separate, because on some paths the send can fail. A credit first then counts bytes that the peer never got. The peer
 * then stops at its smaller window while this end waits for data, and the transfer deadlocks.
 *
 * @post SshConnectionV.ok: true if a WINDOW_ADJUST is due; @p *add receives the delta to advertise.
 */
void protocore_ssh_connection_flow_replenish_due(const embed_u8 *work);
/** @brief Credit the window of this end by @p add, after the send of that WINDOW_ADJUST. */
void protocore_ssh_connection_flow_local_credit(const embed_u8 *work);
/** @brief True if @p len bytes fit both the rest of the window of the peer, and its maximum packet size. */
void protocore_ssh_connection_flow_send_allows(const embed_u8 *work);
/**
 * @brief Clamp a would-be send to what the peer currently permits.
 *
 * A producer that pulls from a local source sizes its read to this. Thus it never reads bytes that it cannot legally
 * forward. Returns 0 when the window has no space. The caller treats that as "stop the pump until a WINDOW_ADJUST
 * arrives".
 *
 * @post SshConnectionV.u32: min(@p want, peer window, peer maximum packet size).
 */
void protocore_ssh_connection_flow_send_cap(const embed_u8 *work);
/** @brief Account @p n outbound bytes against the peer's window (call only after send_allows()). */
void protocore_ssh_connection_flow_send_take(const embed_u8 *work);
/**
 * @brief Credit the peer's window from an inbound WINDOW_ADJUST.
 *
 * Saturates at 0xFFFFFFFFu, and does not wrap. A peer that advertises a total past 2^32 is out of spec. A wrap gives a
 * tiny window, and stalls the transfer.
 */
void protocore_ssh_connection_flow_peer_add(const embed_u8 *work);
/** @brief Reset the channel state of connection @p i. */
void protocore_ssh_connection_channel_init(const embed_u8 *work);
/**
 * @brief First free channel entry on connection @p i, or -1 if the pool is full. A pending channel, open but with no
 *        confirmation, is in use, as an open one is.
 */
void protocore_ssh_connection_chan_alloc(const embed_u8 *work);
/** @brief The open channel @p id on connection @p i, or null. Local id == entry index. */
void protocore_ssh_connection_chan_by_id(const embed_u8 *work);
/**
 * @brief Bind a sec 6.5 file-transfer service to an open channel.
 *
 * The channel opened as "session" (sec 5.1), and the request that names the service arrives later. This records that
 * service. Thus inbound CHANNEL_DATA goes to its binding, and not to the channel-data callback. This layer owns the
 * channel record. Thus the request handler above it asks, and does not write.
 *
 * @post SshConnectionV.i32: 0 on success, -1 when the channel is not open, or the codec does not know it.
 */
void protocore_ssh_connection_channel_bind_service(const embed_u8 *work);
/**
 * @brief Handle SSH_MSG_CHANNEL_OPEN and emit CHANNEL_OPEN_CONFIRMATION.
 *
 * Accepts a "session" channel; any other type yields CHANNEL_OPEN_FAILURE.
 * @post SshConnectionV.i32: 0 if there is a response, -1 if malformed.
 */
void protocore_ssh_connection_channel_handle_open(const embed_u8 *work);
/**
 * @brief Handle SSH_MSG_CHANNEL_OPEN_CONFIRMATION for a channel we opened (ssh -R).
 *
 * Matches the pending channel by our recipient id, records the peer's channel id /
 * window / max-packet, and marks it open. Fires the confirm callback (@p ok = true).
 * @post SshConnectionV.i32: 0 on success, -1 if malformed or no matching pending channel.
 */
void protocore_ssh_connection_channel_handle_open_confirm(const embed_u8 *work);
/**
 * @brief Handle SSH_MSG_CHANNEL_OPEN_FAILURE for a channel we opened (ssh -R).
 *
 * Frees the pending channel and fires the confirm callback (@p ok = false).
 * @post SshConnectionV.i32: 0 on success, -1 if malformed or no matching pending channel.
 */
void protocore_ssh_connection_channel_handle_open_failure(const embed_u8 *work);
/**
 * @brief Handle SSH_MSG_CHANNEL_REQUEST.
 *
 * The codec accepts "shell", "exec", "pty-req", and "env", and refuses all else. With PROTOCORE_ENABLE_SSH_SFTP on, it
 * also accepts a `subsystem "sftp"`. The channel then binds SSH_CHAN_SERVICE_SFTP, and the sftp-open callback fires.
 * With PROTOCORE_ENABLE_SSH_SCP on, it also tags an `exec "scp …"` as SSH_CHAN_SERVICE_SCP, and the scp-open callback
 * fires with the command.
 *
 * When want_reply is true, the codec writes CHANNEL_SUCCESS / CHANNEL_FAILURE to @p out, and *@p out_len > 0. If not,
 * *@p out_len is 0.
 * @post SshConnectionV.i32: 0 on success, -1 if malformed.
 */
void protocore_ssh_connection_channel_handle_request(const embed_u8 *work);
/**
 * @brief Handle SSH_MSG_CHANNEL_DATA: bounds-check, update the window, and call the data callback. If the local window
 *        has no space left, the codec writes a CHANNEL_WINDOW_ADJUST to @p out (*@p out_len > 0).
 * @post SshConnectionV.i32: 0 on success, -1 if malformed or channel not open.
 */
void protocore_ssh_connection_channel_handle_data(const embed_u8 *work);
/**
 * @brief Handle SSH_MSG_CHANNEL_EXTENDED_DATA (RFC 4254 §5.2): bounds-check, update the window, and discard the
 *        payload. The data_type_code selects a stream that this end does not show. Thus the codec counts the bytes, and
 *        drops them. If the local window has no space left, the codec writes a CHANNEL_WINDOW_ADJUST to @p out (*@p
 *        out_len > 0).
 * @post SshConnectionV.i32: 0 on success, -1 if malformed or channel not open.
 */
void protocore_ssh_connection_channel_handle_extended_data(const embed_u8 *work);
/**
 * @brief Handle SSH_MSG_CHANNEL_WINDOW_ADJUST (grows the peer window).
 * @post SshConnectionV.i32: 0 on success, -1 if malformed.
 */
void protocore_ssh_connection_channel_handle_window_adjust(const embed_u8 *work);
/**
 * @brief Handle an inbound SSH_MSG_CHANNEL_EOF: mark that the peer sends no more on the recipient channel. Sends
 *        nothing, and leaves the channel open. Thus the other direction continues to carry data (RFC 4254 sec 5.3).
 * @post SshConnectionV.i32: 0 on success, -1 if malformed or the channel is unknown.
 */
void protocore_ssh_connection_channel_handle_eof(const embed_u8 *work);
/**
 * @brief Handle an inbound SSH_MSG_CHANNEL_CLOSE: route to the recipient channel,
 *        reply with EOF + CLOSE, and mark it closed.
 * @post SshConnectionV.i32: 0 if there is a response, -1 if malformed, or the codec does not know the channel.
 */
void protocore_ssh_connection_channel_handle_close(const embed_u8 *work);
/**
 * @brief Build an SSH_MSG_CHANNEL_DATA message with @p data, to the client on channel @p channel (a local channel id
 *        from an earlier open).
 * @post SshConnectionV.i32: 0 on success. -1 if the channel is not open or not known, or if the peer
 *         window or @p out is too small.
 */
void protocore_ssh_connection_channel_build_data(const embed_u8 *work);
/**
 * @brief Build SSH_MSG_CHANNEL_EOF for channel @p channel and latch that we sent it.
 *        The channel stays open (RFC 4254 sec 5.3).
 * @post SshConnectionV.i32: 0 on success, -1 if the channel is not open or not known to the codec, or @p out is too
 *       small.
 */
void protocore_ssh_connection_channel_build_eof(const embed_u8 *work);
/**
 * @brief Build SSH_MSG_CHANNEL_CLOSE for channel @p channel and mark it closed.
 * @post SshConnectionV.i32: 0 on success, -1 if the channel is not open or not known to the codec, or @p out is too
 *       small.
 */
void protocore_ssh_connection_channel_build_close(const embed_u8 *work);
/**
 * @brief Build SSH_MSG_CHANNEL_DATA for @p channel, and put it on the stream of the connection (sec 5.2).
 * @post SshConnectionV.i32: the bytes accepted from @p data, -1 when the stream is not there or the build failed.
 */
void protocore_ssh_connection_channel_send_data(const embed_u8 *work);
/**
 * @brief Build SSH_MSG_CHANNEL_EOF for @p channel, and put it on the stream of the connection (sec 5.3).
 * @post SshConnectionV.i32: 0 on success, -1 otherwise.
 */
void protocore_ssh_connection_channel_send_eof(const embed_u8 *work);
/**
 * @brief Build SSH_MSG_CHANNEL_CLOSE for @p channel, and put it on the stream of the connection (sec 5.3).
 * @post SshConnectionV.i32: 0 on success, -1 otherwise.
 */
void protocore_ssh_connection_channel_send_close(const embed_u8 *work);
void protocore_ssh_connection_channel_send_exit_status(const embed_u8 *work);
/**
 * @brief Send "exit-signal" for a command killed by a signal (RFC 4254 sec 6.10).
 *
 * @post SshConnectionV.i32: 0 on success, -1 when the channel is not open, the stream is not there, or the names do not
 *       fit.
 */
void protocore_ssh_connection_channel_send_exit_signal(const embed_u8 *work);
/**
 * @brief Open a server-initiated "forwarded-tcpip" channel (RFC 4254 §7.2, ssh -R).
 *
 * Allocates a local channel on connection @p i, with state = pending, until the confirmation of the client. It builds
 * the SSH_MSG_CHANNEL_OPEN in @p out. The pair @p conn_addr / @p conn_port is the bound address/port of the forward. @p
 * orig_addr / @p orig_port are the peer that connected.
 *
 * @post SshConnectionV.i32: the local channel id (>= 0) on success, or -1 (pool full, or @p out too
 *         small). On success the caller emits @p out and, on the eventual confirm,
 *         bridges bytes on the returned channel.
 */
void protocore_ssh_connection_channel_open_forwarded(const embed_u8 *work);
/**
 * @brief Open a "forwarded-tcpip" channel to the peer, and put it on the stream of the connection (sec 7.2).
 * @post SshConnectionV.i32: the local channel number on success, -1 when the pool is full, or the stream is not there.
 */
void protocore_ssh_connection_channel_send_open_forwarded(const embed_u8 *work);
/** @brief The terminal dimensions channel @p channel carries, or false when it has no pty. */
void protocore_ssh_connection_channel_pty(const embed_u8 *work);
/** @brief Read @p n consecutive strings from @p off: true when every one is present and whole. */
void protocore_ssh_connection_req_strings_present(const embed_u8 *work);
/** @brief RFC 4254 sec 6.2: string TERM, four uint32 dimensions, string encoded terminal modes. */
void protocore_ssh_connection_pty_req_fields_present(const embed_u8 *work);
/**
 * @brief Walk an encoded terminal-mode stream (RFC 4254 sec 8) and report whether it is well formed.
 *
 * RFC 4254 sec 8: opcodes 1 to 159 have a single uint32 argument. Opcodes 160 to 255 have no definition yet, and they
 * stop the parse. Opcode TTY_OP_END (0x00) ends the stream. Only a truncated argument makes a stream malformed. The
 * codec accepts a stream that stops before its terminator, for the modes that it did carry. An empty stream is well
 * formed, and sets no modes.
 */
void protocore_ssh_connection_pty_modes_valid(const embed_u8 *work);
/**
 * @brief Parse a "pty-req" body (sec 6.2), from @p off.
 * @post SshConnectionV.ok: true when every field is present and whole and the mode stream parses.
 */
void protocore_ssh_connection_pty_req_parse(const embed_u8 *work);
/**
 * @brief Parse a "window-change" body (sec 6.7): four uint32 dimensions, no reply.
 * @post SshConnectionV.ok: true when all four are present.
 */
void protocore_ssh_connection_window_change_parse(const embed_u8 *work);
/**
 * @brief Enable direct-tcpip forwarding: install the channel forward callbacks.
 *
 * Call one time after protocore_ssh_conn_setup(). Until then, or if PROTOCORE_SSH_PORT_FORWARD is 0, the channel codec
 * refuses every direct-tcpip open. Thus the device is not an open forward.
 */
void protocore_ssh_connection_forward_begin(const embed_u8 *work);
/**
 * @brief Pump every forward on SSH connection @p ssh_slot. Move buffered target bytes to the client, within the peer
 *        window of the channel. Propagate a close from each side. The SSH connection poll calls it on each loop.
 */
void protocore_ssh_connection_forward_pump(const embed_u8 *work);
/**
 * @brief Do the work of one SSH connection that waited for the end of a key exchange (RFC 4253 sec 7.1).
 *
 * Dispatch the messages that waited in their order, while the wire takes their answers. Then give each channel the
 * window that a due re-key kept back. The SSH connection poll calls it on each loop.
 *
 * @post SshConnectionV.i32: 0, or -1 when one of these messages ends the connection.
 */
void protocore_ssh_connection_resume(const embed_u8 *work);
/**
 * @brief RFC 4254 sec 7.2: the sec 7.1 binding that owns @p listener_idx.
 *
 * For a connection on a forwarded listener, the codec sends a "forwarded-tcpip" CHANNEL_OPEN. It carries the connected
 * address and port, which are the ones that the binding requested. False when no active binding owns the listener.
 */
void protocore_ssh_connection_forward_binding(const embed_u8 *work);
/** @brief Tear down all forwards on @p ssh_slot (its SSH connection is closing). */
void protocore_ssh_connection_forward_reset(const embed_u8 *work);
/**
 * @brief RFC 4254 sec 7.2: bridge the accepted socket `fwd.conn_slot` to the forwarded-tcpip channel `fwd.channel` of
 *        the SSH connection `fwd.slot`. No octet moves until the client confirms the channel.
 * @post ok: false where the bridge table is full.
 */
void protocore_ssh_connection_rfwd_bridge_open(const embed_u8 *work);
/** @brief Octets arrived on the accepted socket fwd.conn_slot. A confirmed bridge moves them to the client. */
void protocore_ssh_connection_rfwd_bridge_data(const embed_u8 *work);
/** @brief The accepted socket fwd.conn_slot closed. Its channel gets EOF and CLOSE (RFC 4254 sec 5.3). */
void protocore_ssh_connection_rfwd_bridge_close(const embed_u8 *work);
/**
 * @brief Each poll of the accepted socket fwd.conn_slot. A confirmed bridge whose channel the client closed closes the
 *        socket. Otherwise it moves the octets that the peer window kept back.
 */
void protocore_ssh_connection_rfwd_bridge_poll(const embed_u8 *work);
/**
 * @brief Handle SSH_MSG_GLOBAL_REQUEST (RFC 4254 §4).
 *
 * Parses the request name and the want_reply flag. "tcpip-forward" / "cancel-tcpip-forward" go to the remote-forward
 * seam above, which accepts them only with an installed callback. For a "tcpip-forward" that bound port 0, the reply
 * echoes its allocated port (RFC 4254 §7.1).
 *
 * The codec does not know each other request name. Per §4, it answers it with SSH_MSG_REQUEST_FAILURE when want_reply
 * is true, and ignores it with no message if not. It never sends SSH_MSG_UNIMPLEMENTED, because the codec knows the
 * GLOBAL_REQUEST message type, and only the request name is new to it.
 *
 * @post SshConnectionV.i32: 0 on success, -1 if the message is malformed. On success, a reply is in @p out
 *         with *@p out_len bytes, or *@p out_len is 0 when no reply is due.
 */
void protocore_ssh_connection_global_request_handle(const embed_u8 *work);
/** @brief Dispatch messages 80 to 127 (RFC 4254). */
void protocore_ssh_connection_dispatch(const embed_u8 *work);
/** @brief Install the inbound-data callback (session channels). */
void protocore_ssh_connection_set_data_cb(const embed_u8 *work);
/** @brief Install the sec 6.2 handler. Without one, the codec refuses a "pty-req", because no terminal exists. */
void protocore_ssh_connection_set_pty_req_cb(const embed_u8 *work);
/** @brief Install the sec 6.7 handler. */
void protocore_ssh_connection_set_window_change_cb(const embed_u8 *work);
/** @brief Install the direct-tcpip forward open-policy callback (opt-in). */
void protocore_ssh_connection_set_forward_open_cb(const embed_u8 *work);
/**
 * @brief Install the forwarded-tcpip open of the end that asked for a remote forward (RFC 4254 sec 7.2).
 *
 * The hook gets the address and the port that the peer connected to. It refuses a port that this end did not ask for.
 * Else it binds a connection to the channel, and the bytes of the channel then take the direct-tcpip bridge. Without a
 * hook, or without PROTOCORE_SSH_PORT_FORWARD, the codec refuses each forwarded-tcpip open.
 */
void protocore_ssh_connection_set_forwarded_open_cb(const embed_u8 *work);

/** @brief Install the step of an open that waits for its host: SshConnectionV.forward_poll_cb, or EMBED_NULL. */
void protocore_ssh_connection_set_forward_poll_cb(const embed_u8 *work);
/** @brief Install the direct-tcpip forward inbound-data callback. */
void protocore_ssh_connection_set_forward_data_cb(const embed_u8 *work);
/** @brief Install the forwarded-tcpip open-confirmation callback (opt-in, ssh -R). */
void protocore_ssh_connection_set_forward_confirm_cb(const embed_u8 *work);
void protocore_ssh_connection_set_forward_policy_cb(const embed_u8 *work);
/** @brief Install the rule for privileged ports: SshConnectionV.privileged_port_cb, or EMBED_NULL to refuse each one.
 */
void protocore_ssh_connection_set_privileged_port_cb(const embed_u8 *work);
/** @brief Install the remote-forward (ssh -R) open-policy callback (opt-in). */
void protocore_ssh_connection_set_rforward_open_cb(const embed_u8 *work);
/** @brief Install the remote-forward (ssh -R) cancel callback (opt-in). */
void protocore_ssh_connection_set_rforward_cancel_cb(const embed_u8 *work);
void protocore_ssh_connection_set_sftp_open_cb(const embed_u8 *work);
void protocore_ssh_connection_set_sftp_data_cb(const embed_u8 *work);
void protocore_ssh_connection_set_sftp_close_cb(const embed_u8 *work);
void protocore_ssh_connection_set_scp_open_cb(const embed_u8 *work);
void protocore_ssh_connection_set_scp_data_cb(const embed_u8 *work);
void protocore_ssh_connection_set_scp_close_cb(const embed_u8 *work);
void protocore_ssh_connection_set_scp_poll_cb(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshConnection.flow_init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshConnectionNs SshConnection __attribute__((unused)) = {
    .flow_init = protocore_ssh_connection_flow_init,
    .flow_recv_take = protocore_ssh_connection_flow_recv_take,
    .flow_replenish_due = protocore_ssh_connection_flow_replenish_due,
    .flow_local_credit = protocore_ssh_connection_flow_local_credit,
    .flow_send_allows = protocore_ssh_connection_flow_send_allows,
    .flow_send_cap = protocore_ssh_connection_flow_send_cap,
    .flow_send_take = protocore_ssh_connection_flow_send_take,
    .flow_peer_add = protocore_ssh_connection_flow_peer_add,
    .channel_init = protocore_ssh_connection_channel_init,
    .chan_alloc = protocore_ssh_connection_chan_alloc,
    .chan_by_id = protocore_ssh_connection_chan_by_id,
    .channel_bind_service = protocore_ssh_connection_channel_bind_service,
    .channel_handle_open = protocore_ssh_connection_channel_handle_open,
    .channel_handle_open_confirm = protocore_ssh_connection_channel_handle_open_confirm,
    .channel_handle_open_failure = protocore_ssh_connection_channel_handle_open_failure,
    .channel_handle_request = protocore_ssh_connection_channel_handle_request,
    .channel_handle_data = protocore_ssh_connection_channel_handle_data,
    .channel_handle_extended_data = protocore_ssh_connection_channel_handle_extended_data,
    .channel_handle_window_adjust = protocore_ssh_connection_channel_handle_window_adjust,
    .channel_handle_eof = protocore_ssh_connection_channel_handle_eof,
    .channel_handle_close = protocore_ssh_connection_channel_handle_close,
    .channel_build_data = protocore_ssh_connection_channel_build_data,
    .channel_build_eof = protocore_ssh_connection_channel_build_eof,
    .channel_build_close = protocore_ssh_connection_channel_build_close,
    .channel_send_data = protocore_ssh_connection_channel_send_data,
    .channel_send_eof = protocore_ssh_connection_channel_send_eof,
    .channel_send_close = protocore_ssh_connection_channel_send_close,
    .channel_send_exit_status = protocore_ssh_connection_channel_send_exit_status,
    .channel_send_exit_signal = protocore_ssh_connection_channel_send_exit_signal,
    .channel_open_forwarded = protocore_ssh_connection_channel_open_forwarded,
    .channel_send_open_forwarded = protocore_ssh_connection_channel_send_open_forwarded,
    .channel_pty = protocore_ssh_connection_channel_pty,
    .req_strings_present = protocore_ssh_connection_req_strings_present,
    .pty_req_fields_present = protocore_ssh_connection_pty_req_fields_present,
    .pty_modes_valid = protocore_ssh_connection_pty_modes_valid,
    .pty_req_parse = protocore_ssh_connection_pty_req_parse,
    .window_change_parse = protocore_ssh_connection_window_change_parse,
    .forward_begin = protocore_ssh_connection_forward_begin,
    .forward_pump = protocore_ssh_connection_forward_pump,
    .resume = protocore_ssh_connection_resume,
    .forward_binding = protocore_ssh_connection_forward_binding,
    .forward_reset = protocore_ssh_connection_forward_reset,
    .rfwd_bridge_open = protocore_ssh_connection_rfwd_bridge_open,
    .rfwd_bridge_data = protocore_ssh_connection_rfwd_bridge_data,
    .rfwd_bridge_close = protocore_ssh_connection_rfwd_bridge_close,
    .rfwd_bridge_poll = protocore_ssh_connection_rfwd_bridge_poll,
    .global_request_handle = protocore_ssh_connection_global_request_handle,
    .dispatch = protocore_ssh_connection_dispatch,
    .set_data_cb = protocore_ssh_connection_set_data_cb,
    .set_pty_req_cb = protocore_ssh_connection_set_pty_req_cb,
    .set_window_change_cb = protocore_ssh_connection_set_window_change_cb,
    .set_forward_open_cb = protocore_ssh_connection_set_forward_open_cb,
    .set_forwarded_open_cb = protocore_ssh_connection_set_forwarded_open_cb,
    .set_forward_poll_cb = protocore_ssh_connection_set_forward_poll_cb,
    .set_forward_data_cb = protocore_ssh_connection_set_forward_data_cb,
    .set_forward_confirm_cb = protocore_ssh_connection_set_forward_confirm_cb,
    .set_forward_policy_cb = protocore_ssh_connection_set_forward_policy_cb,
    .set_privileged_port_cb = protocore_ssh_connection_set_privileged_port_cb,
    .set_rforward_open_cb = protocore_ssh_connection_set_rforward_open_cb,
    .set_rforward_cancel_cb = protocore_ssh_connection_set_rforward_cancel_cb,
    .set_sftp_open_cb = protocore_ssh_connection_set_sftp_open_cb,
    .set_sftp_data_cb = protocore_ssh_connection_set_sftp_data_cb,
    .set_sftp_close_cb = protocore_ssh_connection_set_sftp_close_cb,
    .set_scp_open_cb = protocore_ssh_connection_set_scp_open_cb,
    .set_scp_data_cb = protocore_ssh_connection_set_scp_data_cb,
    .set_scp_close_cb = protocore_ssh_connection_set_scp_close_cb,
    .set_scp_poll_cb = protocore_ssh_connection_set_scp_poll_cb,
};

/**
 * @brief The PROTOCORE_SSH_CONNECTION_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ssh_connection_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_CONNECTION_CONNECTION_H
