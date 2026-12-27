// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file client.h
 * @brief The client engine: drive the handshake, authenticate, and request the port forward.
 */

#ifndef PROTOCORE_CLIENT_CLIENT_H
#define PROTOCORE_CLIENT_CLIENT_H

#include "network_drivers/presentation/ssh/common/common.h"

EMBED_BEGIN_DECLS

/** @brief Lifecycle phase of the forward, for observability. */
EMBED_ENUM_BYTE(protocore_ssh_client_state,
                PROTOCORE_SSH_CLIENT_IDLE = 0,   ///< not started.
                PROTOCORE_SSH_CLIENT_CONNECTING, ///< TCP + SSH handshake + auth in progress.
                PROTOCORE_SSH_CLIENT_UP,         ///< authenticated, and the remote forward is open.
                PROTOCORE_SSH_CLIENT_FAILED      ///< the last attempt failed (host-key mismatch, auth, or transport).
);

#if PROTOCORE_ENABLE_SSH_CLIENT

/** @brief How to reach the SSH server, who to log in as, and what to forward back. */
typedef struct
{
    embed_u32 ipv4;            ///< the IPv4 address of the SSH server, in host order. The caller resolves a name first.
    embed_u16 port;            ///< the SSH port of the server (0 => 22).
    const char *user;          ///< SSH username on the server.
    const embed_u8 *auth_seed; ///< 32-byte ssh-ed25519 private seed that the device authenticates with.
    const embed_u8 *host_pin;  ///< 32-byte SHA-256 of the host-key blob (K_S). The handshake stops on a mismatch.
    const char *bind_addr; ///< address where the server binds the forward ("" / null => "" = all, "localhost", ...).
    embed_u16 bind_port;  ///< remote port of the server listener (tcpip-forward). Its connections come back through the
                          ///< forward.
    embed_u16 local_port; ///< local TCP port of the bridge of a forwarded connection (e.g. 80).
} protocore_ssh_client_cfg;

/**
 * @brief The client engine's operations, for the layers that frame messages on its connection.
 *
 * @var SshClientNs::send
 *                               frame one payload as a binary packet and write it to the SSH server
 * @var SshClientNs::crypto_work
 *                               the handshake scratch of the client connection, or null when the pool is short
 * @var SshClientNs::state
 *                               the lifecycle phase of the forward
 * @var SshClientNs::begin
 *                               start (or start again) the forward. It connects to the SSH server, does the
 *                               handshake, authenticates, and requests the remote forward. After the first
 *                               connect it does not block, and poll() drives it. @c ok is true when the
 *                               connection and the handshake started. It is false on bad arguments or on an
 *                               immediate failure.
 * @var SshClientNs::poll
 *                               pump the forward. It moves the handshake on, and answers the keepalives of the
 *                               SSH server. It accepts forwarded-tcpip channels, and bridges their bytes to and
 *                               from the local service. Call it on every loop, from the task that called begin().
 * @var SshClientNs::end
 *                               stop the forward and close the connection to the SSH server
 *
 * @warning Call begin() and poll() from the SAME task, and give that task enough stack for the KEX that the
 * two ends selected. The field arithmetic of the handshake runs in the task of the caller. Curve25519/ed25519
 * peak at ~10.5 KB. The mlkem768x25519 hybrid (PROTOCORE_ENABLE_PQC_KEX) adds ML-KEM-768, for ~16 KB in total.
 *
 * The default 8 KB of the Arduino loop() task is NOT enough. Run the forward from a dedicated task. Give that
 * task a stack of 20480 bytes or more (see the example). begin() claims a private scratch arena for its task.
 * Thus poll() must run in that same task, or the packet-decrypt tripwire fires.
 */
/** @brief The message bytes one send frames as a binary packet. */
typedef struct
{
    const embed_u8 *payload; ///< the message bytes a send carries
    embed_word len;          ///< how many
} SshClientMsgArgs;

typedef struct
{
    const protocore_ssh_client_cfg *cfg; ///< what a begin dials with

    SshClientMsgArgs msg; ///< the message bytes a send carries

    embed_bool ok;                       ///< a call's true/false outcome
    embed_u8 *work;                      ///< the crypto scratch a lookup reports
    protocore_ssh_client_state state_of; ///< the phase a lookup reports

    void (*const send)(const embed_u8 *work);
    void (*const crypto_work)(const embed_u8 *work);
    void (*const state)(const embed_u8 *work);
    void (*const begin)(const embed_u8 *work);
    void (*const poll)(const embed_u8 *work);
    void (*const end)(const embed_u8 *work);
} SshClientNs;

/** @brief The one instance, defined in client.c. */
extern SshClientNs SshClient;

/**
 * @brief The PROTOCORE_SSH_CLIENT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ssh_client_span(void);

#endif // PROTOCORE_ENABLE_SSH_CLIENT

EMBED_END_DECLS

#endif // PROTOCORE_CLIENT_CLIENT_H
