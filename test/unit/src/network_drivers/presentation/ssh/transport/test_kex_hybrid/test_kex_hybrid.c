// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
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
#include "src/crypto/asymmetric/ecdsa_p256.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/crypto/pqc/ml_kem.h"
#include "src/crypto/pqc/sntrup761.h"

#include <unity.h>

// The two hybrids, in the order of the list, each with its comma.
static const char HYBRIDS[] = "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,";

// The classical methods after the hybrids, each with its comma. The server prefers the RSA suite at its start.
#if PROTOCORE_SSH_KEX_HYBRID_ONLY
#define CLASSICAL ""
#else
#define CLASSICAL "diffie-hellman-group14-sha256,ecdh-sha2-nistp256,curve25519-sha256,curve25519-sha256@libssh.org,"
#endif

// The classical methods when the server does not prefer the RSA suite. Curve25519 is then at the start.
#if PROTOCORE_SSH_KEX_HYBRID_ONLY
#define CLASSICAL_CURVE_FIRST ""
#else
#define CLASSICAL_CURVE_FIRST                                                                                          \
    "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256,"
#endif

// The KEXINIT of this end, and the expected kex_algorithms list.
static embed_u8 s_out[2048];
static char s_want[256];

// The ten name-lists of an SSH_MSG_KEXINIT of a client, in the order of RFC 4253 sec 7.1. The first list changes in
// each case. The others name ssh-ed25519, aes256-ctr, hmac-sha2-256 and no compression.
#define KEXINIT_LISTS 10u
static const char *s_lists[KEXINIT_LISTS] = {
    "", "ssh-ed25519", "aes256-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""};
static embed_u8 s_kexinit[2048];

// The first_kex_packet_follows byte of the next KEXINIT of the client, and the number of bytes that the parse gets.
// A cut of 0 gives the parse the whole message.
static embed_u8 s_guess;
static embed_word s_cut;

void setUp(void)
{
    ssh_transport_init(0);
    ssh_pkt_init(0);
    ssh_pkt_slot_storage(&ssh_pkt[0]);
    ssh_kex_set_prefer_rsa(EMBED_TRUE);
    s_guess = 0u;
    s_cut = 0u;
}
void tearDown(void)
{
}

// Write a 32-bit length in network order (RFC 4251 sec 5).
static void put_u32(embed_u8 *at, embed_u32 value)
{
    at[0] = (embed_u8)(value >> 24);
    at[1] = (embed_u8)(value >> 16);
    at[2] = (embed_u8)(value >> 8);
    at[3] = (embed_u8)value;
}

// Read a 32-bit length in network order (RFC 4251 sec 5).
static embed_u32 get_u32(const embed_u8 *at)
{
    return ((embed_u32)at[0] << 24) | ((embed_u32)at[1] << 16) | ((embed_u32)at[2] << 8) | (embed_u32)at[3];
}

// Build the KEXINIT of this end, as a client when @p as_client is true. Then compare its kex_algorithms list, after
// the byte of the message and the 16 octets of the cookie, with s_want.
static void assert_kex_list_is_want(embed_bool as_client)
{
    ssh_pkt[0].is_client = as_client;
    SshTransportV.slot = 0;
    SshTransportV.out_args.out = s_out;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_out);
    SshTransport.kexinit_build(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_KEXINIT, s_out[0]);
    const embed_u32 len = get_u32(s_out + 17u);
    const embed_word want_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_want, .cap = EMBED_SIZEOF(s_want));
    TEST_ASSERT_EQUAL_UINT32(want_len, len);
    TEST_ASSERT_EQUAL_CHAR_ARRAY(s_want, (const char *)(s_out + 21u), want_len);
}

// Write into s_want the hybrids, then @p classical, then the two indicators of the role. The first is that of RFC
// 8308 sec 2.2, and the second offers the strict key exchange.
static void want_of(const char *classical, embed_bool as_client)
{
    const char *const indicator =
        as_client ? "ext-info-c,kex-strict-c-v00@openssh.com" : "ext-info-s,kex-strict-s-v00@openssh.com";
    embed_word at =
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_want, .src = HYBRIDS, .cap = EMBED_SIZEOF(s_want));
    at += EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_want + at, .src = classical,
                     .cap = EMBED_SIZEOF(s_want) - at);
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_want + at, .src = indicator,
                     .cap = EMBED_SIZEOF(s_want) - at);
}

// Build a KEXINIT of a client in s_kexinit, with @p kex as its kex_algorithms list. Then the server parses it. The
// result is the result of the parse.
static int server_parses(const char *kex)
{
    static const embed_u8 SEED[32] = {0x11};
    s_lists[0] = kex;
    embed_word n = 0u;
    s_kexinit[n] = SSH_MSG_KEXINIT;
    n++;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_kexinit + n, .val = 0x33, .bytes = 16u);
    n += 16u;
    for (embed_word k = 0u; k < KEXINIT_LISTS; k++)
    {
        const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_lists[k], .cap = 256u);
        put_u32(s_kexinit + n, (embed_u32)len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_kexinit + n + 4u, .src = s_lists[k], .bytes = len);
        n += 4u + len;
    }
    s_kexinit[n] = s_guess;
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
    SshTransportV.pkt.len = (s_cut != 0u) ? s_cut : n;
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

// Without the RSA preference, the server lists Curve25519 first after the hybrids. The client list does the same.
void test_without_the_rsa_preference_curve25519_comes_first(void)
{
    ssh_kex_set_prefer_rsa(EMBED_FALSE);
    TEST_ASSERT_FALSE(ssh_kex_prefer_rsa());
    want_of(CLASSICAL_CURVE_FIRST, EMBED_FALSE);
    assert_kex_list_is_want(EMBED_FALSE);
    want_of(CLASSICAL_CURVE_FIRST, EMBED_TRUE);
    assert_kex_list_is_want(EMBED_TRUE);
}

// Sec 7.1: without the RSA preference, the server takes the first name of the client that it holds. Ed25519 is the
// host key.
void test_without_the_rsa_preference_the_client_still_decides(void)
{
    ssh_kex_set_prefer_rsa(EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(0, server_parses("mlkem768x25519-sha256"));
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_MLKEM768_X25519, ssh_sess[0].kex_alg);
    TEST_ASSERT_EQUAL_UINT8(SSH_HOSTKEY_ED25519, ssh_sess[0].hostkey_alg);
}

// Sec 7.1: a guess that names the first method and the first host key of the server is right. The packet after the
// KEXINIT is then the first packet of the exchange.
void test_a_right_guess_keeps_the_next_packet(void)
{
    s_guess = 1u;
    TEST_ASSERT_EQUAL_INT(0, server_parses("mlkem768x25519-sha256"));
    TEST_ASSERT_FALSE(ssh_sess[0].drop_guessed_kex_pkt);
}

// Sec 7.1: a guess with another first method is wrong, and the server ignores the next packet. A name of the same
// length with other text is also another name.
void test_a_wrong_kex_guess_drops_the_next_packet(void)
{
    s_guess = 1u;
    TEST_ASSERT_EQUAL_INT(0, server_parses("sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256"));
    TEST_ASSERT_TRUE(ssh_sess[0].drop_guessed_kex_pkt);
    TEST_ASSERT_EQUAL_INT(0, server_parses("mlkem768x25519-sha257,mlkem768x25519-sha256"));
    TEST_ASSERT_TRUE(ssh_sess[0].drop_guessed_kex_pkt);
}

// Sec 7.1: a guess with the first method of the server and another first host key is wrong.
void test_a_wrong_host_key_guess_drops_the_next_packet(void)
{
    s_guess = 1u;
    s_lists[1] = "ecdsa-sha2-nistp256,ssh-ed25519";
    const int parsed = server_parses("mlkem768x25519-sha256");
    s_lists[1] = "ssh-ed25519";
    TEST_ASSERT_EQUAL_INT(0, parsed);
    TEST_ASSERT_TRUE(ssh_sess[0].drop_guessed_kex_pkt);
}

// The SSH_MSG_KEX_HYBRID_INIT of the client: byte 30, the length, then the KEM public key and Q_C. The KEM key fills
// at most the ML-KEM key. That key is the larger of the two. The reply of the server goes to s_reply.
#define INIT_MAX (5u + IDEMIP_ML_KEM_PUBLIC_LEN + 32u)
static embed_u8 s_init[INIT_MAX];
static embed_u8 s_reply[4096];
// The working set of one key operation of the client.
EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 g_key_work[PROTOCORE_SECURE_WORK_SSH_KEY];
static embed_u32 s_draw; ///< the state of the octets that a key takes
static embed_u8 s_mlkem_dk[IDEMIP_ML_KEM_SECRET_LEN];
static embed_u8 s_sntrup_sk[IDEMIP_SNTRUP761_SECRET_LEN];

// The octets that a key takes in this suite, from the generator of Marsaglia with 32 bits. They are the same in each
// run. sntrup761 has no key from one octet that repeats, because that polynomial has no inverse.
static embed_bool fixed_octets(embed_u8 *out, embed_size len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        s_draw ^= s_draw << 13;
        s_draw ^= s_draw >> 17;
        s_draw ^= s_draw << 5;
        out[at] = (embed_u8)s_draw; // the low octet of the state
    }
    return EMBED_TRUE;
}

// Write the init of a client with a KEM key of @p kem_len bytes. The key comes from ML-KEM when @p kem_len is the
// size of its key, and from sntrup761 otherwise. Q_C is the X25519 public of a fixed scalar. Returns the length.
static embed_word client_init(embed_word kem_len)
{
    static const embed_u8 SCALAR[32] = {0x65, 0x01};
    s_draw = 0x21212121u;
    s_init[0] = SSH_MSG_KEXDH_INIT;
    put_u32(s_init + 1u, (embed_u32)(kem_len + 32u));
    if (kem_len == IDEMIP_ML_KEM_PUBLIC_LEN)
    {
        TEST_ASSERT_TRUE(ml_kem.generate(g_key_work, fixed_octets, s_init + 5u, s_mlkem_dk));
    }
    else
    {
        TEST_ASSERT_TRUE(sntrup761.generate(g_key_work, fixed_octets, s_init + 5u, s_sntrup_sk));
    }
    x25519.public_key(g_key_work, SCALAR, s_init + 5u + kem_len);
    return 5u + kem_len + 32u;
}

// The server negotiates @p kex, makes its X25519 share, and then answers @p len bytes of s_init. The result is the
// result of the reply.
static int server_replies(const char *kex, embed_word len)
{
    TEST_ASSERT_EQUAL_INT(0, server_parses(kex));
    SshTransportV.slot = 0;
    SshTransport.kex_generate(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
    SshTransportV.slot = 0;
    SshTransportV.pkt.payload = s_init;
    SshTransportV.pkt.len = len;
    SshTransportV.out_args.out = s_reply;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_reply);
    SshTransportV.out_args.out_len = 0u;
    SshTransport.kexdh_reply(protocore_ssh_transport_span());
    return SshTransportV.i32;
}

// draft-ietf-sshm-mlkem-hybrid-kex: the server answers a well formed init with SSH_MSG_KEX_HYBRID_REPLY. Its S_REPLY
// holds the ML-KEM ciphertext and Q_S. The decapsulation of the client gives the same K_PQ as the server.
void test_the_server_answers_an_mlkem768x25519_init(void)
{
    const embed_word len = client_init(IDEMIP_ML_KEM_PUBLIC_LEN);
    TEST_ASSERT_EQUAL_INT(0, server_replies("mlkem768x25519-sha256", len));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_KEXDH_REPLY, s_reply[0]);
    TEST_ASSERT_TRUE(SshTransportV.out_args.out_len > IDEMIP_ML_KEM_CIPHER_LEN + 32u);
}

// The server refuses a hybrid init with the wrong message number, a short message, a wrong length or a length past the
// message. It also refuses a KEM key that fails the FIPS 203 modulus check, and a Q_C of low order.
void test_the_server_refuses_a_bad_mlkem768x25519_init(void)
{
    const embed_word len = client_init(IDEMIP_ML_KEM_PUBLIC_LEN);
    TEST_ASSERT_EQUAL_INT(-1, server_replies("mlkem768x25519-sha256", 4u));
    s_init[0] = SSH_MSG_KEXINIT;
    TEST_ASSERT_EQUAL_INT(-1, server_replies("mlkem768x25519-sha256", len));
    s_init[0] = SSH_MSG_KEXDH_INIT;
    TEST_ASSERT_EQUAL_INT(-1, server_replies("mlkem768x25519-sha256", len - 1u));
    put_u32(s_init + 1u, IDEMIP_ML_KEM_PUBLIC_LEN);
    TEST_ASSERT_EQUAL_INT(-1, server_replies("mlkem768x25519-sha256", len));
    put_u32(s_init + 1u, IDEMIP_ML_KEM_PUBLIC_LEN + 32u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_init + 5u + IDEMIP_ML_KEM_PUBLIC_LEN, .val = 0, .bytes = 32u);
    TEST_ASSERT_EQUAL_INT(-1, server_replies("mlkem768x25519-sha256", len));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_init + 5u, .val = 0xFF, .bytes = 3u);
    TEST_ASSERT_EQUAL_INT(-1, server_replies("mlkem768x25519-sha256", len));
}

// The server answers a well formed sntrup761x25519 init. Its S_REPLY holds the sntrup761 ciphertext and Q_S.
void test_the_server_answers_an_sntrup761x25519_init(void)
{
    const embed_word len = client_init(IDEMIP_SNTRUP761_PUBLIC_LEN);
    TEST_ASSERT_EQUAL_INT(0, server_replies("sntrup761x25519-sha512@openssh.com", len));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_KEXDH_REPLY, s_reply[0]);
    TEST_ASSERT_TRUE(SshTransportV.out_args.out_len > IDEMIP_SNTRUP761_CIPHER_LEN + 32u);
}

// The server refuses an sntrup761x25519 init with the wrong message number, a short message or a wrong length. It
// also refuses a length past the message, or a Q_C of low order.
void test_the_server_refuses_a_bad_sntrup761x25519_init(void)
{
    const embed_word len = client_init(IDEMIP_SNTRUP761_PUBLIC_LEN);
    TEST_ASSERT_EQUAL_INT(-1, server_replies("sntrup761x25519-sha512@openssh.com", 4u));
    s_init[0] = SSH_MSG_KEXINIT;
    TEST_ASSERT_EQUAL_INT(-1, server_replies("sntrup761x25519-sha512@openssh.com", len));
    s_init[0] = SSH_MSG_KEXDH_INIT;
    TEST_ASSERT_EQUAL_INT(-1, server_replies("sntrup761x25519-sha512@openssh.com", len - 1u));
    put_u32(s_init + 1u, IDEMIP_SNTRUP761_PUBLIC_LEN);
    TEST_ASSERT_EQUAL_INT(-1, server_replies("sntrup761x25519-sha512@openssh.com", len));
    put_u32(s_init + 1u, IDEMIP_SNTRUP761_PUBLIC_LEN + 32u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_init + 5u + IDEMIP_SNTRUP761_PUBLIC_LEN, .val = 0, .bytes = 32u);
    TEST_ASSERT_EQUAL_INT(-1, server_replies("sntrup761x25519-sha512@openssh.com", len));
}

// Sec 7.1: a KEXINIT that ends before its last field fails, at each length short of the whole.
void test_a_cut_kexinit_fails_at_each_length(void)
{
    TEST_ASSERT_EQUAL_INT(0, server_parses("mlkem768x25519-sha256"));
    const embed_word whole = SshTransportV.pkt.len;
    for (embed_word cut = 1u + 16u; cut < whole; cut++)
    {
        s_cut = cut;
        TEST_ASSERT_EQUAL_INT(-1, server_parses("mlkem768x25519-sha256"));
    }
}

// The client side of a hybrid takes S_REPLY: the ciphertext of @p ct_len octets, then Q_S. Each fault below gives no
// K: a wrong length, no work region, no KEM secret key, and a Q_S of low order (RFC 7748 sec 6.1).
static void client_refuses_each_bad_reply(SshKexAlg alg, embed_word ct_len, const embed_u8 *kem_secret)
{
    static const embed_u8 SCALAR[32] = {0x65, 0x01};
    static embed_u8 s_k[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_reply, .val = 0, .bytes = ct_len + 32u);
    s_reply[ct_len] = 9u; // the base point of X25519
    // Explicit cast narrows the length of S_REPLY, which s_reply bounds
    const embed_u32 len = (embed_u32)(ct_len + 32u);
    SshKexEphemeral end = {.alg = alg, .priv = SCALAR, .hybrid_sk = kem_secret};
    TEST_ASSERT_TRUE(ssh_kex_shared_secret(&end, s_reply, len, s_k));
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&end, s_reply, len - 1u, s_k));
    end.hybrid_sk = EMBED_NULL;
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&end, s_reply, len, s_k));
    end.hybrid_sk = kem_secret;
    s_reply[ct_len] = 0u;
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&end, s_reply, len, s_k));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, s_k, EMBED_SIZEOF(s_k));
}

void test_the_client_refuses_a_bad_mlkem768x25519_reply(void)
{
    (void)client_init(IDEMIP_ML_KEM_PUBLIC_LEN);
    client_refuses_each_bad_reply(SSH_KEX_MLKEM768_X25519, IDEMIP_ML_KEM_CIPHER_LEN, s_mlkem_dk);
}

void test_the_client_refuses_a_bad_sntrup761x25519_reply(void)
{
    (void)client_init(IDEMIP_SNTRUP761_PUBLIC_LEN);
    client_refuses_each_bad_reply(SSH_KEX_SNTRUP761_X25519, IDEMIP_SNTRUP761_CIPHER_LEN, s_sntrup_sk);
}

// RFC 5656 sec 4: a build with the hybrids still answers a client that has only ecdh-sha2-nistp256. Q_C is the public
// point of the scalar 1, and the client takes K from Q_S. A build of hybrids only refuses that client.
void test_the_server_answers_a_p256_init_in_a_hybrid_build(void)
{
#if PROTOCORE_SSH_KEX_HYBRID_ONLY
    TEST_ASSERT_EQUAL_INT(-1, server_parses("ecdh-sha2-nistp256"));
#else
    static const embed_u8 ONE[IDEMIP_ECDSA_P256_SECRET_LEN] = {[IDEMIP_ECDSA_P256_SECRET_LEN - 1u] = 1u};
    static embed_u8 s_k[256];
    s_init[0] = SSH_MSG_KEXDH_INIT;
    put_u32(s_init + 1u, IDEMIP_ECDSA_P256_PUBLIC_LEN);
    TEST_ASSERT_TRUE(ecdsa_p256.public_key(g_key_work, ONE, s_init + 5u));
    TEST_ASSERT_EQUAL_INT(0, server_replies("ecdh-sha2-nistp256", 5u + IDEMIP_ECDSA_P256_PUBLIC_LEN));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_KEXDH_REPLY, s_reply[0]);
    // byte(31) || string(K_S) || string(Q_S)
    const embed_u32 ks_len = get_u32(s_reply + 1u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ECDSA_P256_PUBLIC_LEN, get_u32(s_reply + 5u + ks_len));
    const SshKexEphemeral end = {.alg = SSH_KEX_ECDH_NISTP256, .priv = ONE};
    TEST_ASSERT_TRUE(ssh_kex_shared_secret(&end, s_reply + 9u + ks_len, IDEMIP_ECDSA_P256_PUBLIC_LEN, s_k));
    // With the scalar 1, K is the x coordinate of Q_S
    TEST_ASSERT_EQUAL_MEMORY(s_reply + 10u + ks_len, s_k + 224u, 32u);
#endif
}

// The classical methods stay in a build with the hybrids. The method curve25519-sha256 gets its key. A DH group14
// value in range gives a K (RFC 4253 sec 8). A value of 1 and a method that does not exist each give none.
void test_a_hybrid_build_keeps_the_classical_methods(void)
{
    static const embed_u8 TWO[32] = {[31] = 2u};
    static const embed_u8 LOW[1] = {1u};
    static const embed_u8 GOOD[1] = {4u};
    static embed_u8 s_k[256];
    ssh_sess[0].kex_alg = SSH_KEX_CURVE25519;
    SshTransportV.slot = 0;
    SshTransport.kex_generate(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
    SshKexEphemeral end = {.alg = SSH_KEX_DH_GROUP14, .priv = TWO};
    TEST_ASSERT_TRUE(ssh_kex_shared_secret(&end, GOOD, EMBED_SIZEOF(GOOD), s_k));
    TEST_ASSERT_EQUAL_UINT8(16u, s_k[255]); // 4 to the power 2
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&end, LOW, EMBED_SIZEOF(LOW), s_k));
    end.alg = (SshKexAlg)0x7F;
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&end, GOOD, EMBED_SIZEOF(GOOD), s_k));
}
