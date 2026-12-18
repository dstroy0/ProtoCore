// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the SSH server's hot cryptographic ops. The first is the curve25519 KEX (x25519
// ephemeral gen + shared secret). The second is the ssh-ed25519 host-key signature over the exchange hash: the
// one-time-per-connection handshake cost. The third is the chacha20-poly1305@openssh.com record layer: the per-packet,
// steady-state throughput op. Pure (no socket), but it pulls in the field arithmetic + SHA-512 + ChaCha20 +
// Poly1305. Thus link those.
//
// NOTE: on host, curve25519/ed25519 field inversion runs in software (Fermat a^(p-2)). On the ESP32, the MPI/RSA
// accelerator does it. Thus the DEVICE figures come from the rig /bench ssh ops, and this host ns/op is a relative
// baseline. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_SSH=1 test/performance_benching/network_drivers/presentation/ssh/host.c
//   src/crypto/asymmetric/curve25519.c src/crypto/asymmetric/ed25519.c src/crypto/hash/sha512.c
//   src/crypto/cipher/chacha20.c src/crypto/mac/poly1305.c src/crypto/aead/chachapoly.c
//   src/mmgr/secure.c src/mmgr/arena.c src/memoria_operor/memoria_operor.h.c
//   src/cellularum_laboro/cellularum_laboro.h.c -o /tmp/bssh && /tmp/bssh
// ```

#define PROTOCORE_ENABLE_SSH 1
#include "crypto/aead/chachapoly/chachapoly.h"
#include "crypto/asymmetric/curve25519/curve25519.h"
#include "crypto/asymmetric/ed25519/ed25519.h"

#include "host_bench.h"
#include <stdint.h>

static uint8_t tw[4096]; // test-side working bytes for the crypto entry points

int main(void)
{
    volatile uint32_t sink = 0;

    hbench_header();

    // KEX: X25519 ephemeral public key = scalarmult(sk, base). One per connection.
    uint8_t sk[32], pk[32], peer_pk[32], shared[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (sk), .val = (uint8_t)(0x11), .bytes = (sizeof(sk)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (peer_pk), .val = (uint8_t)(0x22), .bytes = (sizeof(peer_pk)));
    {
        double ns = 0.0;
        HBENCH_NS(
            4000,
            {
                Curve25519V.x25519_base_args.out = pk;
                Curve25519V.x25519_base_args.scalar = sk;
                Curve25519.x25519_base(tw);
                sink += pk[0];
            },
            ns);
        hbench_row("ssh", "x25519_base (KEX ephemeral)", ns, 0);
    }

    // KEX: X25519 shared secret = scalarmult(sk, Q_C). One per connection.
    {
        double ns = 0.0;
        HBENCH_NS(
            4000,
            {
                Curve25519V.x25519_args.out = shared;
                Curve25519V.x25519_args.scalar = sk;
                Curve25519V.x25519_args.point = peer_pk;
                Curve25519.x25519(tw);
                sink += shared[0];
            },
            ns);
        hbench_row("ssh", "x25519 (KEX shared secret)", ns, 0);
    }

    // Field arithmetic: the radix-2^16 schoolbook multiply / square (protocore_gf = int64[16]). This is the innermost
    // hot op of the Montgomery ladder (~9 field mul/sq per ladder step x 255 steps). Thus it is the dominant cost of
    // every X25519 / ed25519 scalar multiplication, and the target for S3 vector (QACC) SIMD.
    protocore_gf ga, gb, go;
    for (int k = 0; k < 16; k++)
    {
        ga[k] = 0x5a5a + k;
        gb[k] = 0x1234 - k;
    }
    {
        double ns = 0.0;
        HBENCH_NS(
            200000,
            {
                protocore_gf_mul(go, ga, gb);
                sink += (uint32_t)go[0];
            },
            ns);
        hbench_row("ssh", "gf_mul (field 16x16 mul)", ns, 0);
    }
    {
        double ns = 0.0;
        HBENCH_NS(
            200000,
            {
                protocore_gf_sq(go, ga);
                sink += (uint32_t)go[0];
            },
            ns);
        hbench_row("ssh", "gf_sq (field square)", ns, 0);
    }

    // Host key: ssh-ed25519 signature over the 32-byte exchange hash H. One per connection.
    uint8_t seed[32], sig[64], hash[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (seed), .val = (uint8_t)(0x33), .bytes = (sizeof(seed)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (hash), .val = (uint8_t)(0x44), .bytes = (sizeof(hash)));
    {
        double ns = 0.0;
        HBENCH_NS(
            2000,
            {
                Ed25519.sign(tw, seed, hash, sizeof(hash), sig);
                sink += sig[0];
            },
            ns);
        hbench_row("ssh", "ed25519_sign (host key)", ns, 0);
    }

    // Record layer: chacha20-poly1305@openssh.com encrypt of a full 1 KB data packet. The per-packet steady-state op.
    // Thus its throughput (MB/s over the payload) is the figure that matters.
    const uint32_t plen = 1024;
    uint8_t key[PROTOCORE_CHACHAPOLY_KEY_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .val = (uint8_t)(0x55), .bytes = (sizeof(key)));
    static uint8_t src[4 + 1024];
    static uint8_t dst[4 + 1024 + PROTOCORE_CHACHAPOLY_TAG_LEN];
    src[0] = 0;
    src[1] = 0;
    src[2] = (uint8_t)(plen >> 8);
    src[3] = (uint8_t)plen;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (src + 4), .val = (uint8_t)(0x66), .bytes = (plen));
    {
        uint32_t seq = 0;
        double ns = 0.0;
        HBENCH_NS(
            40000,
            {
                ChachaPolyV.encrypt_args.key = key;
                ChachaPolyV.encrypt_args.src = src;
                ChachaPolyV.encrypt_args.dest = dst;
                ChachaPolyV.encrypt_args.seqnr = seq++;
                ChachaPolyV.encrypt_args.payload_len = plen;
                ChachaPoly.encrypt(tw);
                sink += dst[0];
            },
            ns);
        hbench_row("ssh", "chacha20-poly1305 enc (1 KB)", ns, (double)plen);
    }

    (void)sink;
    return 0;
}
