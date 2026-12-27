// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file server.h
 * @brief The server engine: the handler the session loop installs.
 */

#ifndef PROTOCORE_SERVER_SERVER_H
#define PROTOCORE_SERVER_SERVER_H

#include "network_drivers/presentation/ssh/common/common.h"
#include "shared/ip/ip.h" // protocore_ip: the address that a remote forward binds

EMBED_BEGIN_DECLS

struct ProtoHandler;

/** @brief The SSH ProtoHandler the builtins list installs. */

#if PROTOCORE_SSH_PORT_FORWARD
/**
 * @brief The ProtoHandler for sockets accepted on a forwarded listener (RFC 4254 sec 7.2).
 *
 * The listen belongs to this role (sec 4.1). The sec 7.1 bindings that decide which listeners
 * exist belong to the connection protocol. The builtins list installs this handler.
 */

#endif

/**
 * @brief The SSH server role (RFC 4253 sec 4.1): the side that accepts a connection.
 *
 * A caller sets the members a call takes, invokes it through ::SshServer, and reads the outcome off
 * the same handle.
 *
 * @var SshServerVars::bind_port
 *                                the port a remote forward (RFC 4254 sec 7.1) binds
 * @var SshServerVars::bind_ip
 *                                the one address of that port, or EMBED_NULL for each address
 * @var SshServerVars::handle
 *                                the listener a close releases
 * @var SshServerVars::i32
 *                                the listener an open reports, or < 0
 * @var SshServerVars::handler
 *                                the ProtoHandler a lookup reports
 * @var SshServerNs::rfwd_listener_open
 *                                        bind a port for an accepted remote forward
 * @var SshServerNs::rfwd_listener_close
 *                                        release one
 * @var SshServerNs::proto_handler
 *                                        the dispatch seam that drives an SSH connection
 * @var SshServerNs::rfwd_proto_handler
 *                                        the same for a forwarded connection
 */
typedef struct
{
    embed_u16 bind_port;
    const protocore_ip *bind_ip;
    int handle;
    int i32;
    const struct ProtoHandler *handler;
} SshServerVars;

/** @brief The operands and the outcome. */
extern SshServerVars SshServerV;

/** @brief The entries. */
typedef struct
{
    void (*const rfwd_listener_open)(const embed_u8 *work);
    void (*const rfwd_listener_close)(const embed_u8 *work);
    void (*const proto_handler)(const embed_u8 *work);
    void (*const rfwd_proto_handler)(const embed_u8 *work);
} SshServerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SshServerV, or a region of the borrow at a fixed offset.
/**
 * @brief Open a listener on @p bind_port of the address @p bind_ip for a sec 7.1 remote forward.
 *
 * "The 'address to bind' and 'port number to bind' specify the IP address... and port on which
 * connections for forwarding are to be accepted." The connection protocol decides which bindings
 * exist. The socket that accepts on a binding belongs to this role. Thus its pool is here.
 *
 * @post SshServerV.i32: An opaque handle for ssh_rfwd_listener_close() and protocore_ssh_forward_binding(),
 *         or -1 when there is no listener capacity or the port could not be bound.
 */
void protocore_ssh_server_rfwd_listener_open(const embed_u8 *work);
/** @brief Stop the accept on a handle from ssh_rfwd_listener_open(). Open bridges stay open. */
void protocore_ssh_server_rfwd_listener_close(const embed_u8 *work);
void protocore_ssh_server_proto_handler(const embed_u8 *work);
void protocore_ssh_server_rfwd_proto_handler(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshServer.rfwd_listener_open(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const SshServerNs SshServer __attribute__((unused)) = {
    .rfwd_listener_open = protocore_ssh_server_rfwd_listener_open,
    .rfwd_listener_close = protocore_ssh_server_rfwd_listener_close,
    .proto_handler = protocore_ssh_server_proto_handler,
    .rfwd_proto_handler = protocore_ssh_server_rfwd_proto_handler,
};

/**
 * @brief The PROTOCORE_SSH_SERVER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ssh_server_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_SERVER_SERVER_H
