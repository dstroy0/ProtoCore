// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "network_drivers/presentation/ssh/connection/connection.h" // The hook of the open, and the policy.
#include "network_drivers/presentation/ssh/network/network.h"       // The bridge of the channel.
#include "network_drivers/transport/tcp/client/client.h"            // The close of a connection that no channel takes.
#include "server/clock/clock.h"                                     // The clock and the delay between the steps.
#include "server/core/worker/worker.h" // temporary_buf_alloc, buf_release: the text of the host
#endif

EMBED_BEGIN_DECLS

#if PROTOCORE_SSH_PORT_FORWARD

// The direct-tcpip open over the borrowed text hbuf of PROTOCORE_SSH_FWD_HOST_MAX bytes. It checks the policy, resolves
// the host, sends the connect, and binds the connection to the channel. The return is 0 to confirm the channel.
//
// To refuse it, the return is the negative of the RFC 4254 sec 5.1 reason code. A target that the policy denies gets
// SSH_OPEN_ADMINISTRATIVELY_PROHIBITED. A host that does not dial gets SSH_OPEN_CONNECT_FAILED. A connection with no
// channel gets SSH_OPEN_RESOURCE_SHORTAGE.
static int forward_open_with_host(char *hbuf, uint8_t ssh_slot, uint32_t channel, const char *host, size_t host_len,
                                  uint16_t port)
{
    if (host_len == 0 || host_len >= PROTOCORE_SSH_FWD_HOST_MAX)
    {
        return -SSH_OPEN_CONNECT_FAILED;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hbuf, .src = host, .bytes = host_len);
    hbuf[host_len] = 0;
    const SshForwardPolicyCb policy = protocore_ssh_channel_forward_policy_cb();
    if (policy != NULL && !policy(hbuf, port))
    {
        return -SSH_OPEN_ADMINISTRATIVELY_PROHIBITED;
    }

    // The host resolves a step at a time, inside the connect budget. hbuf lives through the steps.
    Clock.millis(Clock.internal);
    const uint32_t start = Clock.ms;
    for (;;)
    {
        DialV.dial.host = hbuf;
        DialV.dial.port = port;
        DialV.dial.timeout_ms = PROTOCORE_SSH_FWD_CONNECT_MS;
        Dial.open(protocore_tcp_client_span());
        if (DialV.state != PROTOCORE_DNS_BUSY)
        {
            break;
        }
        Clock.millis(Clock.internal);
        if (Clock.ms - start >= PROTOCORE_SSH_FWD_CONNECT_MS)
        {
            return -SSH_OPEN_CONNECT_FAILED; // the name did not resolve in time
        }
        pcdelay(5);
    }
    const int cid = DialV.i32;
    if (cid < 0)
    {
        return -SSH_OPEN_CONNECT_FAILED; // no name, or no free client entry
    }
    SshNetworkV.ssh_slot = ssh_slot;
    SshNetworkV.stream.channel = channel;
    SshNetworkV.dial.cid = cid;
    SshNetwork.chan_adopt(protocore_ssh_network_span());
    if (SshNetworkV.i32 < 0)
    {
        TcpClientV.cid = cid;
        TcpClient.close(protocore_tcp_client_span()); // no channel entry takes the connection
        return -SSH_OPEN_RESOURCE_SHORTAGE;
    }
    return 0;
}

// The direct-tcpip open. It borrows the text of the host for the steps of the open, and gives it back after them. A
// refused borrow refuses the channel as a resource shortage.
static int on_forward_open(uint8_t ssh_slot, uint32_t channel, const char *host, size_t host_len, uint16_t port)
{
    char *const hbuf =
        (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_SSH_FWD_HOST_MAX, protocore_plain_owner());
    if (hbuf == NULL)
    {
        return -SSH_OPEN_RESOURCE_SHORTAGE;
    }
    const int result = forward_open_with_host(hbuf, ssh_slot, channel, host, host_len, port);
    protocore_plain_guard()->buf_release(hbuf, protocore_plain_owner());
    return result;
}

void protocore_ssh_forward_begin(const uint8_t *work)
{
    (void)work;
    SshConnection.forward_begin(protocore_ssh_connection_span());
    SshConnectionV.forward_open_cb = on_forward_open;
    SshConnection.set_forward_open_cb(protocore_ssh_connection_span());
    SshForwardV.ok = EMBED_TRUE;
}

#else

void protocore_ssh_forward_begin(const uint8_t *work)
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
