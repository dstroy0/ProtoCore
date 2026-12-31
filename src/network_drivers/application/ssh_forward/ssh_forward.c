// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh_forward.c
 * @brief Layer 7 (Application) - the SSH port forward. See ssh_forward.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SSH

#include "network_drivers/application/ssh_forward/ssh_forward.h"

#if PROTOCORE_SSH_PORT_FORWARD
#include "memoria_operor/memoria_operor.h"                          // The copy of the host, with a NUL at its end.
#include "network_drivers/application/dns/dial/dial.h"              // The dial from the host to its address.
#include "network_drivers/presentation/ssh/connection/connection.h" // The hooks of the open, and the policy.
#include "network_drivers/presentation/ssh/network/network.h"       // The bridge of the channel.
#include "network_drivers/transport/tcp/client/client.h"            // The storage of the connection that a dial takes.
#include "server/clock/clock.h"                                     // The time that a name has to resolve.
#include "server/core/worker/worker.h" // protocore_plain_persist_from: the names that resolve
#endif

EMBED_BEGIN_DECLS

#if PROTOCORE_SSH_PORT_FORWARD

// A tunnel that waits for the name of its host.
typedef struct
{
    embed_u32 start_ms;                    ///< the time of the open
    embed_u16 port;                        ///< the port of the target
    char host[PROTOCORE_SSH_FWD_HOST_MAX]; ///< the host of the target, with a NUL at its end
} SshForwardName;

// The names outlast the call of the open, and each channel has room for one. Thus the storage is persistent. The
// channel layer reads a row only while the channel opens.
struct SshForwardStorage
{
    SshForwardName name[MAX_SSH_CONNS][PROTOCORE_SSH_MAX_CHANNELS];
};
EMBED_STATIC_ASSERT(EMBED_SIZEOF(struct SshForwardStorage) <= PROTOCORE_SSH_FORWARD_BORROW,
                    "PROTOCORE_SSH_FORWARD_BORROW is short of the module context - raise it in protocore_config.h");

// The one owned instance, private to this TU.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SSH_FORWARD_BORROW persistent bytes
} SshForwardOwnCtx;
static SshForwardOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_forward_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_FORWARD_BORROW));
LocusCarcerum(ssh_forward_span_site, MMGR_MINIMUM_SECURITY(ssh_forward_span_cells));

// The row of @p channel on SSH connection @p ssh_slot. The channel layer gives only indexes of its table.
static SshForwardName *forward_name_of(embed_u8 ssh_slot, embed_u32 channel)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&ssh_forward_span_site.ssh_forward_span_cells,
                                                                PROTOCORE_SSH_FORWARD_BORROW);
    }
    return &((struct SshForwardStorage *)(void *)s_own.borrow)->name[ssh_slot][channel];
}

// Ask for the host of the tunnel one time. After its address comes, the connect goes out, and the channel gets the
// socket. It returns PROTOCORE_SSH_FORWARD_OPENING then, and while the name resolves.
//
// A host with no address in PROTOCORE_SSH_FWD_CONNECT_MS refuses the tunnel. The return is then the negative of the
// reason SSH_OPEN_CONNECT_FAILED (RFC 4254 sec 5.1).
static int on_forward_poll(embed_u8 ssh_slot, embed_u32 channel)
{
    const SshForwardName *const name = forward_name_of(ssh_slot, channel);
    DialV.dial.host = name->host;
    DialV.dial.port = name->port;
    DialV.dial.timeout_ms = PROTOCORE_SSH_FWD_CONNECT_MS;
    Dial.open(protocore_tcp_client_span());
    if (DialV.state == PROTOCORE_DNS_BUSY)
    {
        Clock.millis(Clock.internal);
        return Clock.ms - name->start_ms < PROTOCORE_SSH_FWD_CONNECT_MS ? PROTOCORE_SSH_FORWARD_OPENING
                                                                        : -SSH_OPEN_CONNECT_FAILED;
    }
    const int cid = DialV.i32;
    if (cid < 0)
    {
        return -SSH_OPEN_CONNECT_FAILED; // no name, or no free client entry
    }
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.stream.channel = channel;
    SshNetworkV.dial.cid = cid;
    SshNetwork.chan_adopt(protocore_ssh_network_span()); // the channel is in the table, and thus this cannot fail
    return PROTOCORE_SSH_FORWARD_OPENING;
}

// The direct-tcpip open. It checks the policy, keeps the host for the steps, and does the first step. A target that the
// policy denies gets SSH_OPEN_ADMINISTRATIVELY_PROHIBITED (RFC 4254 sec 5.1).
static int on_forward_open(embed_u8 ssh_slot, embed_u32 channel, const char *host, embed_word host_len, embed_u16 port)
{
    if (host_len == 0u || host_len >= PROTOCORE_SSH_FWD_HOST_MAX)
    {
        return -SSH_OPEN_CONNECT_FAILED;
    }
    SshForwardName *const name = forward_name_of(ssh_slot, channel);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name->host, .src = host, .bytes = host_len);
    name->host[host_len] = '\0';
    name->port = port;
    const SshForwardPolicyCb policy = protocore_ssh_channel_forward_policy_cb();
    if (policy != EMBED_NULL && !policy(name->host, port))
    {
        return -SSH_OPEN_ADMINISTRATIVELY_PROHIBITED;
    }
    Clock.millis(Clock.internal);
    name->start_ms = Clock.ms;
    return on_forward_poll(ssh_slot, channel);
}

void protocore_ssh_forward_begin(const embed_u8 *work)
{
    (void)work;
    SshConnection.forward_begin(protocore_ssh_connection_span());
    SshConnectionV.forward_open_cb = on_forward_open;
    SshConnection.set_forward_open_cb(protocore_ssh_connection_span());
    SshConnectionV.forward_poll_cb = on_forward_poll;
    SshConnection.set_forward_poll_cb(protocore_ssh_connection_span());
    SshForwardV.ok = EMBED_TRUE;
}

#else

void protocore_ssh_forward_begin(const embed_u8 *work)
{
    (void)work;
    SshForwardV.ok = EMBED_FALSE; // the build has no port forward
}

#endif // PROTOCORE_SSH_PORT_FORWARD

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SshForwardVars SshForwardV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH
