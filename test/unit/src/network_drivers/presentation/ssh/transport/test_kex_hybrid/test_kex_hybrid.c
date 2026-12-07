// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Host tests for the PQ/T hybrid key exchanges of the SSH transport in its KEXINIT. The kex_algorithms list of RFC 4253
// sec 7.1 names mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex) and sntrup761x25519-sha512@openssh.com first.
// The negotiation takes each hybrid from the list of a client.
//
// With PROTOCORE_SSH_KEX_HYBRID_ONLY=1, the list holds only the two hybrids and the indicator of RFC 8308 sec 2.2. The
// negotiation then refuses each classical method. With 0, the classical methods follow the hybrids.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/transport/extension/extension.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"

#include <unity.h>

// The two hybrids, in the order of the list, each with its comma.
static const char HYBRIDS[] = "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,";

// The classical methods after the hybrids, each with its comma. The server prefers the RSA suite at its start.
#if PROTOCORE_SSH_KEX_HYBRID_ONLY
#define CLASSICAL ""
#else
#define CLASSICAL "diffie-hellman-group14-sha256,ecdh-sha2-nistp256,curve25519-sha256,curve25519-sha256@libssh.org,"
#endif

// The KEXINIT of this end, and the expected kex_algorithms list.
static uint8_t s_out[SSH_KEXINIT_MAX];
static char s_want[256];

// The ten name-lists of an SSH_MSG_KEXINIT of a client, in the order of RFC 4253 sec 7.1. The first list changes in
// each case. The others name ssh-ed25519, aes256-ctr, hmac-sha2-256 and no compression.
#define KEXINIT_LISTS 10u
static const char *s_lists[KEXINIT_LISTS] = {
    "", "ssh-ed25519", "aes256-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""};
static uint8_t s_kexinit[SSH_KEXINIT_MAX];

void setUp(void)
{
    ssh_transport_init(0);
    ssh_pkt_init(0);
    TEST_ASSERT_TRUE(ssh_pkt_slot_storage(&ssh_pkt[0]));
}
void tearDown(void)
{
}

// Write a 32-bit length in network order (RFC 4251 sec 5).
static void put_u32(uint8_t *at, uint32_t value)
{
    at[0] = (uint8_t)(value >> 24);
    at[1] = (uint8_t)(value >> 16);
    at[2] = (uint8_t)(value >> 8);
    at[3] = (uint8_t)value;
}

// Read a 32-bit length in network order (RFC 4251 sec 5).
static uint32_t get_u32(const uint8_t *at)
{
    return ((uint32_t)at[0] << 24) | ((uint32_t)at[1] << 16) | ((uint32_t)at[2] << 8) | (uint32_t)at[3];
}

// Build the KEXINIT of this end, as a client when @p as_client is true. Then compare its kex_algorithms list, after
// the byte of the message and the 16 octets of the cookie, with s_want.
static void assert_kex_list_is_want(embed_bool as_client)
{
    ssh_pkt[0].is_client = as_client;
    SshTransportV.slot = 0;
    SshTransportV.out_args.out = s_out;
    SshTransportV.out_args.cap = sizeof(s_out);
    SshTransport.kexinit_build(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_KEXINIT, s_out[0]);
    const uint32_t len = get_u32(s_out + 17u);
    const size_t want_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_want, .cap = sizeof(s_want));
    TEST_ASSERT_EQUAL_UINT32(want_len, len);
    TEST_ASSERT_EQUAL_CHAR_ARRAY(s_want, (const char *)(s_out + 21u), want_len);
}

// Write into s_want the hybrids, then @p classical, then the indicator of the role.
static void want_of(const char *classical, embed_bool as_client)
{
    const char *const indicator = Extension.info_indicator(protocore_ssh_transport_span(), as_client);
    size_t at = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_want, .src = HYBRIDS, .cap = sizeof(s_want));
    at += EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_want + at, .src = classical, .cap = sizeof(s_want) - at);
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_want + at, .src = indicator, .cap = sizeof(s_want) - at);
}

// Build a KEXINIT of a client in s_kexinit, with @p kex as its kex_algorithms list. Then the server parses it. The
// result is the result of the parse.
static int server_parses(const char *kex)
{
    static const uint8_t SEED[32] = {0x11};
    s_lists[0] = kex;
    size_t n = 0u;
    s_kexinit[n] = SSH_MSG_KEXINIT;
    n++;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_kexinit + n, .val = 0x33, .bytes = 16u);
    n += 16u;
    for (size_t k = 0u; k < KEXINIT_LISTS; k++)
    {
        const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_lists[k], .cap = 256u);
        put_u32(s_kexinit + n, (uint32_t)len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_kexinit + n + 4u, .src = s_lists[k], .bytes = len);
        n += 4u + len;
    }
    s_kexinit[n] = 0u;
    n++;
    put_u32(s_kexinit + n, 0u);
    n += 4u;

    protocore_ssh_hostkey_ed25519_set(SEED);
    PhaseMachineV.reset_args.i = 0;
    PhaseMachine.reset(protocore_ssh_transport_span());
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(protocore_ssh_transport_span());
    ssh_sess[0].kex_active = EMBED_FALSE;
    SshTransportV.slot = 0;
    SshTransportV.pkt.payload = s_kexinit;
    SshTransportV.pkt.len = n;
    SshTransport.kexinit_parse(protocore_ssh_transport_span());
    return SshTransportV.i32;
}

// The list of the server holds the two hybrids first, then CLASSICAL, then the indicator of the server.
void test_the_server_offers_the_hybrids_first(void)
{
    want_of(CLASSICAL, EMBED_FALSE);
    assert_kex_list_is_want(EMBED_FALSE);
}

// The list of the client holds the two hybrids first, then CLASSICAL, then the indicator of the client.
void test_the_client_offers_the_hybrids_first(void)
{
    want_of(CLASSICAL, EMBED_TRUE);
    assert_kex_list_is_want(EMBED_TRUE);
}

// Sec 7.1: a client that names no hybrid gets curve25519-sha256. In a build of hybrids only, it has no method in common
// with the server, and the connection ends.
void test_a_client_with_only_classical_methods(void)
{
    const int parsed = server_parses("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
                                     "diffie-hellman-group14-sha256");
#if PROTOCORE_SSH_KEX_HYBRID_ONLY
    TEST_ASSERT_EQUAL_INT(-1, parsed);
#else
    TEST_ASSERT_EQUAL_INT(0, parsed);
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_CURVE25519, ssh_sess[0].kex_alg);
#endif
}

// Sec 7.1: the first name of the client that the server holds decides. A classical name first gives curve25519-sha256.
// In a build of hybrids only, the server does not hold it, and the hybrid after it decides.
void test_a_classical_name_first(void)
{
    TEST_ASSERT_EQUAL_INT(0, server_parses("curve25519-sha256,sntrup761x25519-sha512@openssh.com"));
#if PROTOCORE_SSH_KEX_HYBRID_ONLY
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_SNTRUP761_X25519, ssh_sess[0].kex_alg);
#else
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_CURVE25519, ssh_sess[0].kex_alg);
#endif
}

// Sec 7.1: a client that names mlkem768x25519-sha256 first gets it.
void test_a_client_gets_mlkem768x25519(void)
{
    TEST_ASSERT_EQUAL_INT(0, server_parses("mlkem768x25519-sha256,curve25519-sha256"));
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_MLKEM768_X25519, ssh_sess[0].kex_alg);
    TEST_ASSERT_TRUE(ssh_sess[0].kex_active);
}

// Sec 7.1: a client that names sntrup761x25519-sha512@openssh.com first gets it.
void test_a_client_gets_sntrup761x25519(void)
{
    TEST_ASSERT_EQUAL_INT(0, server_parses("sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256"));
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_SNTRUP761_X25519, ssh_sess[0].kex_alg);
    TEST_ASSERT_TRUE(ssh_sess[0].kex_active);
}
