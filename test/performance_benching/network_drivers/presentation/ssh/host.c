// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host microbenchmark of the crypto of the SSH server. The first part is the X25519 exchange: the ephemeral key and the
// shared secret. The second is the ssh-ed25519 signature of the host key over the exchange hash. A connection pays both
// one time. The third is the chacha20-poly1305@openssh.com packet, which each packet pays. It opens no socket.
//
// ```
//   python test/performance_benching/bench.py run network_drivers_presentation_ssh
// ```

#include "protocore_config.h"
#include "src/crypto/aead/chacha20_poly1305_ssh.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"

#include "host_bench.h"

EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 g_work[2048]; // the working set of each call, one at a time
EMBED_STATIC_ASSERT(IDEMIP_ED25519_WORK_BYTES <= EMBED_SIZEOF(g_work),
                    "the working set must hold an Ed25519 signature");
EMBED_STATIC_ASSERT(IDEMIP_X25519_WORK_BYTES <= EMBED_SIZEOF(g_work), "the working set must hold an X25519 ladder");
EMBED_STATIC_ASSERT(IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES <= EMBED_SIZEOF(g_work),
                    "the working set must hold a packet");

int main(void)
{
    static const embed_u8 SCALAR[IDEMIP_X25519_LEN] = {0x11, 0x22, 0x33};
    static const embed_u8 PEER_SCALAR[IDEMIP_X25519_LEN] = {0x44, 0x55, 0x66};
    static const embed_u8 SEED[IDEMIP_ED25519_KEY_LEN] = {0x33, 0x44, 0x55};
    static const embed_u8 HASH[32] = {0x44, 0x55, 0x66};
    static const embed_u8 KEY[IDEMIP_CHACHA20_POLY1305_SSH_KEY_LEN] = {0x55, 0x66, 0x77};
    static embed_u8 packet[4u + 1024u + 16u]; // the length, the payload and the tag
    embed_u8 share[IDEMIP_X25519_LEN];
    embed_u8 peer[IDEMIP_X25519_LEN];
    embed_u8 secret[IDEMIP_X25519_LEN];
    embed_u8 sig[IDEMIP_ED25519_SIG_LEN];
    double nanos = 0.0;

    hbench_header();
    HBENCH_NS(2000, x25519.public_key(g_work, SCALAR, share), nanos);
    hbench_row("ssh", "x25519 public (KEX ephemeral)", nanos, 0);
    x25519.public_key(g_work, PEER_SCALAR, peer);
    HBENCH_NS(2000, (void)x25519.shared(g_work, SCALAR, peer, secret), nanos);
    hbench_row("ssh", "x25519 shared (KEX secret)", nanos, 0);
    HBENCH_NS(2000, ed25519.sign(g_work, SEED, HASH, EMBED_SIZEOF(HASH), sig), nanos);
    hbench_row("ssh", "ed25519 sign (host key)", nanos, 0);
    HBENCH_NS(20000, chacha20_poly1305_ssh.seal(g_work, KEY, 7u, packet, packet, 1024u), nanos);
    hbench_row("ssh", "chacha20-poly1305 seal (1 KB)", nanos, 1024.0);
    return 0;
}
