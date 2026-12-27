// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The SSH transport with a random source that fails. This suite does not compile crypto/rng/rng.c. It defines the
// random source itself, and a case can make the source give only one bits. FIPS 186-5 sec A.2.2 tests such a number and
// refuses it, because it is not below n - 1. An exchange with ecdh-sha2-nistp256 must then fail closed. A source that
// reports a failure must end each exchange that needs its octets.

#include "crypto/rng/rng.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "server/core/worker/worker.h" // protocore_secure_guard

#include <unity.h>

#define SLOT 0u

// The random source of this suite. It gives one value, or only one bits while s_fault is true. While s_broken is true
// it reports a failure.
RngVars RngV;
static embed_u8 s_rng_work[PROTOCORE_RNG_BORROW];
static embed_bool s_fault;
static embed_bool s_broken;
static embed_u32 s_draws;

embed_u8 *protocore_rng_span(void)
{
    return s_rng_work;
}

void protocore_rng_fill(embed_u8 *work)
{
    (void)work;
    s_draws++;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = RngV.fill_args.out, .val = s_fault ? 0xFF : 0x42,
               .bytes = RngV.fill_args.len);
    RngV.ok = (embed_bool)!s_broken;
}

embed_bool protocore_rng_octets(embed_u8 *out, embed_size len)
{
    RngV.fill_args.out = out;
    RngV.fill_args.len = len;
    protocore_rng_fill(s_rng_work);
    return RngV.ok;
}

void protocore_rng_reseed(embed_u8 *work)
{
    (void)work;
}

static embed_u8 s_message[2048];
static embed_u8 s_reply[2048];

void setUp(void)
{
    static const embed_u8 seed[32] = {0x9Du, 0x61u};
    s_fault = EMBED_FALSE;
    s_broken = EMBED_FALSE;
    ssh_transport_init(SLOT);
    ssh_pkt_init(SLOT);
    ssh_pkt_slot_storage(&ssh_pkt[SLOT]);
    protocore_ssh_hostkey_ed25519_set(seed);
    ssh_sess[SLOT].phase = SSH_PHASE_KEXINIT;
}

void tearDown(void)
{
    ssh_pkt_init(SLOT);
}

// Writes the KEXINIT of a client that offers only ecdh-sha2-nistp256, and returns its length (RFC 4253 sec 7.1).
static embed_word client_kexinit(void)
{
    static const struct
    {
        const char *names;
        embed_u8 len;
    } LISTS[] = {{"ecdh-sha2-nistp256", 18u},
                 {"ssh-ed25519", 11u},
                 {"aes256-ctr", 10u},
                 {"aes256-ctr", 10u},
                 {"hmac-sha2-256", 13u},
                 {"hmac-sha2-256", 13u},
                 {"none", 4u},
                 {"none", 4u},
                 {"", 0u},
                 {"", 0u}};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_message, .val = 0, .bytes = EMBED_SIZEOF(s_message));
    s_message[0] = SSH_MSG_KEXINIT;
    embed_word at = 17u; // the message number and the cookie
    for (embed_word k = 0u; k < EMBED_SIZEOF(LISTS) / EMBED_SIZEOF(LISTS[0]); k++)
    {
        s_message[at + 3u] = LISTS[k].len;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_message + at + 4u, .src = LISTS[k].names, .bytes = LISTS[k].len);
        at += 4u + LISTS[k].len;
    }
    return at + 5u; // the guess flag and the reserved uint32
}

// The server makes a P-256 key with a good source. With only zeros it draws again a bounded count of times, and then
// it fails.
void test_a_source_of_zeros_gives_no_p256_key(void)
{
    ssh_sess[SLOT].kex_alg = SSH_KEX_ECDH_NISTP256;
    SshTransportV.slot = SLOT;
    SshTransport.kex_generate(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
    s_fault = EMBED_TRUE;
    s_draws = 0u;
    SshTransportV.slot = SLOT;
    SshTransport.kex_generate(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(-1, SshTransportV.i32);
    TEST_ASSERT_EQUAL_UINT32(1u, s_draws);
}

// A source that reports a failure gives no key to any of the classical methods (RFC 4253 sec 8, RFC 5656 sec 4, RFC
// 8731).
void test_a_broken_source_gives_no_key(void)
{
    static const SshKexAlg METHODS[] = {SSH_KEX_CURVE25519, SSH_KEX_ECDH_NISTP256, SSH_KEX_DH_GROUP14};
    for (embed_word at = 0u; at < EMBED_SIZEOF(METHODS) / EMBED_SIZEOF(METHODS[0]); at++)
    {
        ssh_sess[SLOT].kex_alg = METHODS[at];
        s_broken = EMBED_FALSE;
        SshTransportV.slot = SLOT;
        SshTransport.kex_generate(protocore_ssh_transport_span());
        TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
        s_broken = EMBED_TRUE;
        SshTransportV.slot = SLOT;
        SshTransport.kex_generate(protocore_ssh_transport_span());
        TEST_ASSERT_EQUAL_INT(-1, SshTransportV.i32);
    }
}

// A KEXINIT of the client can start an exchange, or it can reply to the KEXINIT of the server. Each one ends the
// connection when the server gets no key.
void test_a_kexinit_with_no_key_ends_the_connection(void)
{
    const embed_word len = client_kexinit();
    for (unsigned is_reply = 0u; is_reply < 2u; is_reply++)
    {
        for (unsigned fault = 0u; fault < 2u; fault++)
        {
            setUp();
            ssh_sess[SLOT].kexinit_sent = is_reply != 0u ? EMBED_TRUE : EMBED_FALSE;
            s_fault = fault != 0u ? EMBED_TRUE : EMBED_FALSE;
            TEST_ASSERT_EQUAL_INT(fault != 0u ? -1 : 0, ssh_transport_dispatch(SLOT, s_message[0], s_message, len));
            TEST_ASSERT_EQUAL_INT(SSH_KEX_ECDH_NISTP256, ssh_sess[SLOT].kex_alg);
        }
    }
}

// RFC 4253 sec 9: the server starts a new exchange. With no key, it starts none, and the connection keeps its keys.
void test_a_re_exchange_with_no_key_does_not_start(void)
{
    ssh_sess[SLOT].phase = SSH_PHASE_OPEN;
    ssh_sess[SLOT].kex_active = EMBED_FALSE; // the first exchange is complete
    ssh_sess[SLOT].kex_alg = SSH_KEX_ECDH_NISTP256;
    s_fault = EMBED_TRUE;
    SshTransportV.slot = SLOT;
    SshTransportV.out_args.out = s_reply;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_reply);
    SshTransport.begin_rekey(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(-1, SshTransportV.i32);
    ssh_pkt[SLOT].seq_no_send = SSH_REKEY_PACKET_THRESHOLD;
    ssh_transport_key_re_exchange(SLOT);
    TEST_ASSERT_EQUAL_INT(SSH_PHASE_OPEN, ssh_sess[SLOT].phase);
    TEST_ASSERT_FALSE(ssh_sess[SLOT].kex_active);
    s_fault = EMBED_FALSE;
    ssh_transport_key_re_exchange(SLOT);
    TEST_ASSERT_TRUE(ssh_sess[SLOT].kex_active);
}

// A secure cellblock with no room for the KEXINIT starts no exchange. The next call with room starts it.
void test_a_full_pool_starts_no_re_exchange(void)
{
    static void *s_hog[1024];
    embed_word held = 0u;
    ssh_sess[SLOT].phase = SSH_PHASE_OPEN;
    ssh_sess[SLOT].kex_active = EMBED_FALSE; // the first exchange is complete
    ssh_pkt[SLOT].seq_no_send = SSH_REKEY_PACKET_THRESHOLD;
    while (held < EMBED_SIZEOF(s_hog) / EMBED_SIZEOF(s_hog[0]))
    {
        void *const cell = protocore_secure_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_secure_owner());
        if (cell == EMBED_NULL)
        {
            break;
        }
        s_hog[held] = cell;
        held++;
    }
    ssh_transport_key_re_exchange(SLOT);
    const embed_bool started = ssh_sess[SLOT].kex_active;
    while (held > 0u)
    {
        held--;
        protocore_secure_guard()->buf_release(s_hog[held], protocore_secure_owner());
    }
    TEST_ASSERT_FALSE(started);
    ssh_transport_key_re_exchange(SLOT);
    TEST_ASSERT_TRUE(ssh_sess[SLOT].kex_active);
}
