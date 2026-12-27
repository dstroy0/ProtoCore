// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file client.c
 * @brief What an application calls to drive and provision the outbound role.
 */

#include "protocore_config.h" // the entry point: the gate below

#if PROTOCORE_ENABLE_SSH

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/app/client/client.h"

#if PROTOCORE_ENABLE_SSH_CLIENT

// The live arm's stack. The stubs below need none of it, and the SSH headers are not safe to parse
// with the SSH stack configured out.
#include "locus_carcerum/locus_carcerum.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "server/clock/clock.h"
#include "server/core/worker/worker.h"
#include "shared/log/log.h"
#include "src/crypto/asymmetric/ed25519.h" // ed25519: the provisioning key derivation

// Public API
// ---------------------------------------------------------------------------

void protocore_ssh_app_client_state_get(const embed_u8 *work)
{
    (void)work;
    SshClient.state(protocore_ssh_client_span());
    SshAppClientV.state = SshClient.state_of;
}

void protocore_ssh_app_client_up(const embed_u8 *work)
{
    (void)work;
    SshClient.state(protocore_ssh_client_span());
    SshAppClientV.ok = SshClient.state_of == PROTOCORE_SSH_CLIENT_UP;
}

// Key derivation for provisioning: the seed's public half, without a connection.
void protocore_ssh_app_client_pubkey(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *seed = SshAppClientV.seed;
    embed_u8 *pub = SshAppClientV.pub;
    embed_u8 *const crypto_work = protocore_ssh_work_take(IDEMIP_ED25519_WORK_BYTES);
    if (crypto_work == EMBED_NULL)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = pub, .bytes = 32, .val = 0);
        return;
    }
    ed25519.public_key(crypto_work, seed, pub);
    protocore_ssh_work_end(crypto_work);
}

#else

void protocore_ssh_app_client_state_get(const embed_u8 *work)
{
    (void)work;
    SshAppClientV.state = PROTOCORE_SSH_CLIENT_IDLE;
}

void protocore_ssh_app_client_up(const embed_u8 *work)
{
    (void)work;
    SshAppClientV.ok = EMBED_FALSE;
}

void protocore_ssh_app_client_pubkey(const embed_u8 *work)
{
    (void)work;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = SshAppClientV.pub, .bytes = 32, .val = 0);
}

#endif // PROTOCORE_ENABLE_SSH_CLIENT

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SshAppClientVars SshAppClientV;

#endif // PROTOCORE_ENABLE_SSH
