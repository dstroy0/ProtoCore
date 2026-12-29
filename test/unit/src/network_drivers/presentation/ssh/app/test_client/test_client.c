// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// app/client.c (RFC 4252 sec 7): what an application asks about the client role. That is the state of the connection,
// and the public half of a seed for authorized_keys, which needs no connection.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/app/client/client.h"
#include "network_drivers/presentation/ssh/client/client.h"
#include "server/core/worker/worker.h" // the secure pool that a case fills

#include <unity.h>

static embed_u8 g_work[16]; // the borrow of an entry; SshAppClient reads none of it

static void client_end(void)
{
    SshClient.end(protocore_ssh_client_span());
}

void setUp(void)
{
    client_end();
}

void tearDown(void)
{
    client_end();
}

// An application gets the state of the role itself. A role with no connection is idle, and it is not up.
void test_the_state_of_a_role_with_no_connection(void)
{
    SshAppClientV.state = PROTOCORE_SSH_CLIENT_UP;
    SshAppClient.state_get(g_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_CLIENT_IDLE, SshAppClientV.state);
    SshAppClientV.ok = EMBED_TRUE;
    SshAppClient.up(g_work);
    TEST_ASSERT_FALSE(SshAppClientV.ok);
}

// RFC 8032 sec 7.1, TEST 1 and TEST 2: the secret key and its public key.
void test_the_public_key_of_a_seed(void)
{
    static const embed_u8 SEEDS[2][32] = {
        {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
         0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60},
        {0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
         0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb},
    };
    static const embed_u8 KEYS[2][32] = {
        {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
         0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a},
        {0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
         0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c},
    };
    embed_u8 key[32];
    for (unsigned at = 0u; at < 2u; at++)
    {
        SshAppClientV.seed = SEEDS[at];
        SshAppClientV.pub = key;
        SshAppClient.pubkey(g_work);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(KEYS[at], key, EMBED_SIZEOF(key));
    }
}

// With no room for the work of the derivation there is no key. The output is all zero, and never a part of a key.
void test_a_full_pool_gives_no_key(void)
{
    static const embed_u8 SEED[32] = {1};
    static const embed_u8 NONE[32] = {0};
    embed_u8 key[32];
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 64u, protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(taken);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = key, .val = 0xA5u, .bytes = EMBED_SIZEOF(key));
    SshAppClientV.seed = SEED;
    SshAppClientV.pub = key;
    SshAppClient.pubkey(g_work);
    guard->buf_release(taken, protocore_secure_owner());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NONE, key, EMBED_SIZEOF(key));
}
