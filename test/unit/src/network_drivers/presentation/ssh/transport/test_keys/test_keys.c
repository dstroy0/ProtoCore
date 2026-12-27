// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the key checks of the SSH transport. The checks read the public key blobs of RFC 4253 sec 6.6, RFC
// 5656 sec 3.1 and RFC 8709 sec 4. They verify the signatures of RFC 4252 sec 7 and RFC 4253 sec 8, and give the shared
// secret of the key exchange. Each key, signature and shared secret is a vector of an RFC. Thus the suite checks the
// transport against numbers that this library did not make.
//
// The suite also builds the SSH_MSG_KEXINIT of a client from the fields of RFC 4253 sec 7.1. It checks the negotiation
// of each algorithm, and each malformed or out-of-place KEXINIT that the server must refuse.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "server/clock/clock.h" // Clock.ms: the time of the last key exchange
#include "server/core/worker/worker.h"

#include "ssh_key_vectors.h"
#include <unity.h>

// A blob, a signature or a message that a case changes. The vectors stay as the RFC gives them.
static embed_u8 s_copy[600];
// The signature of RFC 4253 sec 6.6: string(algorithm name) || string(raw signature).
static embed_u8 s_sig[600];
// The shared secret K, right-aligned in 256 octets.
static embed_u8 s_k[256];

void setUp(void)
{
    ssh_transport_init(0);
    ssh_pkt_init(0);
    ssh_pkt_slot_storage(&ssh_pkt[0]);
}
void tearDown(void)
{
}

// Copy the @p len octets at @p src into s_copy, and give s_copy.
static embed_u8 *copy_of(const embed_u8 *src, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_copy, .src = src, .bytes = len);
    return s_copy;
}

// Write a 32-bit length in network order (RFC 4251 sec 5).
static void put_u32(embed_u8 *at, embed_u32 v)
{
    at[0] = (embed_u8)(v >> 24);
    at[1] = (embed_u8)(v >> 16);
    at[2] = (embed_u8)(v >> 8);
    at[3] = (embed_u8)v;
}

// Build string(@p name) || string(@p raw) in s_sig (RFC 4253 sec 6.6), and give its length.
static embed_word signature_of(const char *name, const embed_u8 *raw, embed_word raw_len)
{
    const embed_word name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = 64u);
    put_u32(s_sig, (embed_u32)name_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_sig + 4, .src = name, .bytes = name_len);
    put_u32(s_sig + 4 + name_len, (embed_u32)raw_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_sig + 8 + name_len, .src = raw, .bytes = raw_len);
    return 8u + name_len + raw_len;
}

// The ephemeral of this end for the method @p alg, with the private value @p priv.
static SshKexEphemeral ephemeral(SshKexAlg alg, const embed_u8 *priv)
{
    const SshKexEphemeral e = {.alg = alg, .priv = priv, .hybrid_sk = EMBED_NULL};
    return e;
}

// RFC 7748 sec 6.1: X25519(a, K_B) is the shared secret K of Alice and Bob. K sits in the last 32 octets.
void test_x25519_shared_secret_is_the_rfc_7748_k(void)
{
    const SshKexEphemeral e = ephemeral(SSH_KEX_CURVE25519, X25519_A);
    TEST_ASSERT_TRUE(ssh_kex_shared_secret(&e, X25519_KB, EMBED_SIZEOF(X25519_KB), s_k));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(X25519_K, s_k + 224, 32);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, s_k, 224);
}

// RFC 7748 sec 6.1: a point of low order gives the all-zero K, and this end refuses it. The u-coordinate 0 is such a
// point. A peer value that is not 32 octets is a refusal.
void test_x25519_refuses_a_low_order_point_and_a_wrong_length(void)
{
    static const embed_u8 ZERO[32] = {0};
    const SshKexEphemeral e = ephemeral(SSH_KEX_CURVE25519, X25519_A);
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&e, ZERO, EMBED_SIZEOF(ZERO), s_k));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, s_k, 256);
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&e, X25519_KB, 31u, s_k));
}

// RFC 5903 sec 8.1: the shared secret of the 256-bit group is girx, the x coordinate of i * g^r (RFC 5656 sec 4).
void test_p256_shared_secret_is_the_rfc_5903_girx(void)
{
    const SshKexEphemeral e = ephemeral(SSH_KEX_ECDH_NISTP256, P256_I);
    TEST_ASSERT_TRUE(ssh_kex_shared_secret(&e, P256_GR, EMBED_SIZEOF(P256_GR), s_k));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(P256_GIRX, s_k + 224, 32);
}

// A point that is not on the curve is a refusal, and K stays all zero (RFC 5656 sec 4 and SEC 1 sec 3.2.2.1). A peer
// value that is not 65 octets is a refusal.
void test_p256_refuses_a_point_off_the_curve_and_a_wrong_length(void)
{
    const SshKexEphemeral e = ephemeral(SSH_KEX_ECDH_NISTP256, P256_I);
    embed_u8 *const off_curve = copy_of(P256_GR, EMBED_SIZEOF(P256_GR));
    off_curve[64] ^= 0x01u;
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&e, off_curve, EMBED_SIZEOF(P256_GR), s_k));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, s_k, 256);
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&e, P256_GR, 64u, s_k));
}

// RFC 4253 sec 8: K = f^x mod p. With x = 2 and f = 2, K is 4. RFC 4253 sec 8 also lets f range only over [1, p-1],
// and this end refuses f = 1, because 1 < f < p - 1 (RFC 8268 sec 4). A peer value longer than p is a refusal.
void test_group14_shared_secret_and_its_range(void)
{
    static const embed_u8 X_TWO[32] = {[31] = 2u};
    static const embed_u8 F_LONG[257] = {[256] = 2u};
    static const embed_u8 F_TWO[1] = {2u};
    static const embed_u8 F_ONE[1] = {1u};
    const SshKexEphemeral e = ephemeral(SSH_KEX_DH_GROUP14, X_TWO);
    TEST_ASSERT_TRUE(ssh_kex_shared_secret(&e, F_TWO, EMBED_SIZEOF(F_TWO), s_k));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, s_k, 255);
    TEST_ASSERT_EQUAL_HEX8(4u, s_k[255]);
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&e, F_ONE, EMBED_SIZEOF(F_ONE), s_k));
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&e, F_LONG, EMBED_SIZEOF(F_LONG), s_k));
}

// A EMBED_NULL ephemeral, a EMBED_NULL peer value and a method that this build leaves out each give no K.
void test_shared_secret_refuses_null_and_an_unknown_method(void)
{
    const SshKexEphemeral e = ephemeral(SSH_KEX_CURVE25519, X25519_A);
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(EMBED_NULL, X25519_KB, EMBED_SIZEOF(X25519_KB), s_k));
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&e, EMBED_NULL, EMBED_SIZEOF(X25519_KB), s_k));
    const SshKexEphemeral unknown = ephemeral((SshKexAlg)0x7F, X25519_A);
    TEST_ASSERT_FALSE(ssh_kex_shared_secret(&unknown, X25519_KB, EMBED_SIZEOF(X25519_KB), s_k));
}

// The three blobs of the RFCs are valid. Each change below breaks one field of one blob.
void test_each_rfc_blob_is_valid(void)
{
    TEST_ASSERT_TRUE(ssh_pubkey_blob_valid(ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB)));
    TEST_ASSERT_TRUE(ssh_pubkey_blob_valid(ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB)));
    TEST_ASSERT_TRUE(ssh_pubkey_blob_valid(RSA_BLOB, EMBED_SIZEOF(RSA_BLOB)));
}

// RFC 8709 sec 4: the key of an ssh-ed25519 blob is 32 octets. RFC 5656 sec 3.1: an ecdsa-sha2-nistp256 blob names the
// curve nistp256, and its point is the uncompressed form of 65 octets. RFC 4253 sec 6.6: an ssh-rsa blob is the name,
// e and n. Each blob that breaks one of these rules, or that ends early, is not valid.
void test_each_broken_blob_is_not_valid(void)
{
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB) - 1u));
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(ED25519_BLOB, 10u));

    embed_u8 *blob = copy_of(ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB));
    blob[4 + 19 + 4 + 7] = '4'; // nistp254
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(blob, EMBED_SIZEOF(ECDSA_BLOB)));
    blob = copy_of(ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB));
    blob[4 + 19 + 4 + 8 + 4] = 0x02u; // a compressed point
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(blob, EMBED_SIZEOF(ECDSA_BLOB)));
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB) - 1u));
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(ECDSA_BLOB, 4u + 19u + 4u + 8u));
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(ECDSA_BLOB, 4u + 19u + 2u));
    blob = copy_of(ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB));
    blob[4 + 19 + 3] = 9u; // a curve name of 9 octets
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(blob, EMBED_SIZEOF(ECDSA_BLOB)));

    blob = copy_of(RSA_BLOB, EMBED_SIZEOF(RSA_BLOB));
    blob[4 + 4] = 'x'; // ssh-xsa
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(blob, EMBED_SIZEOF(RSA_BLOB)));
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(RSA_BLOB, EMBED_SIZEOF(RSA_BLOB) - 1u));
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(RSA_BLOB, 4u + 7u + 2u));
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(RSA_BLOB, 2u));
}

// RFC 4252 sec 7: the name of the algorithm and the type of the blob agree. Each RSA signature name takes an ssh-rsa
// blob (RFC 8332 sec 3).
void test_each_algorithm_name_takes_its_own_blob(void)
{
    TEST_ASSERT_TRUE(ssh_pubkey_algo_supported("ssh-ed25519", ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB)));
    TEST_ASSERT_TRUE(ssh_pubkey_algo_supported("ecdsa-sha2-nistp256", ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB)));
    TEST_ASSERT_TRUE(ssh_pubkey_algo_supported("rsa-sha2-256", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB)));
    TEST_ASSERT_TRUE(ssh_pubkey_algo_supported("rsa-sha2-512", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB)));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB)));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-dss", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB)));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported(EMBED_NULL, RSA_BLOB, EMBED_SIZEOF(RSA_BLOB)));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", ED25519_BLOB, 3u));
}

// RFC 4252 sec 7: each signature of an RFC verifies under its key. RFC 8332 sec 3: the name of the algorithm selects
// the hash of an RSA signature.
void test_each_rfc_signature_verifies(void)
{
    TEST_ASSERT_TRUE(ssh_pubkey_verify(0, "ssh-ed25519", ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), ED25519_SIG,
                                       EMBED_SIZEOF(ED25519_SIG), ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)));
    TEST_ASSERT_TRUE(ssh_pubkey_verify(0, "ecdsa-sha2-nistp256", ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), ECDSA_SIG,
                                       EMBED_SIZEOF(ECDSA_SIG), ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
    TEST_ASSERT_TRUE(ssh_pubkey_verify(0, "rsa-sha2-256", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), RSA_SIG_SHA256,
                                       EMBED_SIZEOF(RSA_SIG_SHA256), RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
    TEST_ASSERT_TRUE(ssh_pubkey_verify(0, "rsa-sha2-512", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), RSA_SIG_SHA512,
                                       EMBED_SIZEOF(RSA_SIG_SHA512), RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
}

// Each of these fails: a signature with one changed bit, a signature under the other hash, and a signature of the
// wrong length or form. A broken blob and a connection past the pool fail too.
void test_each_changed_signature_fails(void)
{
    embed_u8 *sig = copy_of(ED25519_SIG, EMBED_SIZEOF(ED25519_SIG));
    sig[0] ^= 0x01u;
    TEST_ASSERT_FALSE(ssh_pubkey_verify(0, "ssh-ed25519", ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), sig,
                                        EMBED_SIZEOF(ED25519_SIG), ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)));
    TEST_ASSERT_FALSE(ssh_pubkey_verify(0, "ssh-ed25519", ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), ED25519_SIG, 63u,
                                        ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)));

    sig = copy_of(ECDSA_SIG, EMBED_SIZEOF(ECDSA_SIG));
    sig[EMBED_SIZEOF(ECDSA_SIG) - 1u] ^= 0x01u;
    TEST_ASSERT_FALSE(ssh_pubkey_verify(0, "ecdsa-sha2-nistp256", ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), sig,
                                        EMBED_SIZEOF(ECDSA_SIG), ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
    TEST_ASSERT_FALSE(ssh_pubkey_verify(0, "ecdsa-sha2-nistp256", ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), ECDSA_SIG, 30u,
                                        ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));

    TEST_ASSERT_FALSE(ssh_pubkey_verify(0, "rsa-sha2-256", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), RSA_SIG_SHA512,
                                        EMBED_SIZEOF(RSA_SIG_SHA512), RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
    TEST_ASSERT_FALSE(ssh_pubkey_verify(0, "rsa-sha2-256", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB) - 1u, RSA_SIG_SHA256,
                                        EMBED_SIZEOF(RSA_SIG_SHA256), RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
    TEST_ASSERT_FALSE(ssh_pubkey_verify(MAX_SSH_CONNS, "rsa-sha2-256", RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), RSA_SIG_SHA256,
                                        EMBED_SIZEOF(RSA_SIG_SHA256), RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
}

// RFC 4253 sec 8: the client verifies the signature of the server over H with the host key K_S. The signature is
// string(name) || string(raw) (sec 6.6). The negotiated host key algorithm selects the check.
void test_each_host_key_signature_verifies(void)
{
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_ED25519;
    embed_word n = signature_of("ssh-ed25519", ED25519_SIG, EMBED_SIZEOF(ED25519_SIG));
    TEST_ASSERT_TRUE(ssh_hostkey_verify(0, ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), s_sig, n, ED25519_MSG,
                                        EMBED_SIZEOF(ED25519_MSG)));
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_ECDSA_NISTP256;
    n = signature_of("ecdsa-sha2-nistp256", ECDSA_SIG, EMBED_SIZEOF(ECDSA_SIG));
    TEST_ASSERT_TRUE(
        ssh_hostkey_verify(0, ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), s_sig, n, ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_RSA_SHA256;
    n = signature_of("rsa-sha2-256", RSA_SIG_SHA256, EMBED_SIZEOF(RSA_SIG_SHA256));
    TEST_ASSERT_TRUE(ssh_hostkey_verify(0, RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), s_sig, n, RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_RSA_SHA512;
    n = signature_of("rsa-sha2-512", RSA_SIG_SHA512, EMBED_SIZEOF(RSA_SIG_SHA512));
    TEST_ASSERT_TRUE(ssh_hostkey_verify(0, RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), s_sig, n, RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
}

// Each of these fails: a host key signature under the other hash, a key of the wrong type, and a signature with no raw
// string. A connection past the pool fails too.
void test_each_wrong_host_key_signature_fails(void)
{
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_RSA_SHA256;
    embed_word n = signature_of("rsa-sha2-256", RSA_SIG_SHA512, EMBED_SIZEOF(RSA_SIG_SHA512));
    TEST_ASSERT_FALSE(
        ssh_hostkey_verify(0, RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), s_sig, n, RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
    TEST_ASSERT_FALSE(
        ssh_hostkey_verify(0, ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), s_sig, n, RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
    TEST_ASSERT_FALSE(
        ssh_hostkey_verify(0, RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), s_sig, 4u + 12u, RSA_MSG, EMBED_SIZEOF(RSA_MSG)));
    TEST_ASSERT_FALSE(
        ssh_hostkey_verify(MAX_SSH_CONNS, RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), s_sig, n, RSA_MSG, EMBED_SIZEOF(RSA_MSG)));

    // A host key blob of the wrong type, or one too short for its name, fails under the Ed25519 and ECDSA checks.
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_ED25519;
    n = signature_of("ssh-ed25519", ED25519_SIG, EMBED_SIZEOF(ED25519_SIG));
    TEST_ASSERT_FALSE(
        ssh_hostkey_verify(0, RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), s_sig, n, ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)));
    TEST_ASSERT_FALSE(ssh_hostkey_verify(0, ED25519_BLOB, 2u, s_sig, n, ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)));
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_ECDSA_NISTP256;
    n = signature_of("ecdsa-sha2-nistp256", ECDSA_SIG, EMBED_SIZEOF(ECDSA_SIG));
    TEST_ASSERT_FALSE(
        ssh_hostkey_verify(0, RSA_BLOB, EMBED_SIZEOF(RSA_BLOB), s_sig, n, ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
    TEST_ASSERT_FALSE(ssh_hostkey_verify(0, ECDSA_BLOB, 2u, s_sig, n, ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));

    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_ED25519;
    n = signature_of("ssh-ed25519", ED25519_SIG, 63u);
    TEST_ASSERT_FALSE(ssh_hostkey_verify(0, ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), s_sig, n, ED25519_MSG,
                                         EMBED_SIZEOF(ED25519_MSG)));
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_ECDSA_NISTP256;
    n = signature_of("ecdsa-sha2-nistp256", ECDSA_SIG, 30u);
    TEST_ASSERT_FALSE(
        ssh_hostkey_verify(0, ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), s_sig, n, ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
}

// The largest single cell that the plaintext cellblock can still give, found by a bisection. Each cell of the
// bisection goes back at once.
static embed_word plain_room(void)
{
    embed_word lo = 0;
    embed_word hi = protocore_plain_guard()->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_plain_guard()->temporary_buf_alloc(mid, protocore_plain_owner());
        protocore_plain_guard()->buf_release(p, protocore_plain_owner());
        if (p != EMBED_NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// A plaintext cellblock with no room for the key cells fails each check closed.
void test_a_full_pool_fails_each_check_closed(void)
{
    void *const hog = protocore_plain_guard()->temporary_buf_alloc(plain_room(), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const embed_bool valid = ssh_pubkey_blob_valid(ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB));
    const embed_bool verified =
        ssh_pubkey_verify(0, "ssh-ed25519", ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), ED25519_SIG,
                          EMBED_SIZEOF(ED25519_SIG), ED25519_MSG, EMBED_SIZEOF(ED25519_MSG));
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_ED25519;
    const embed_word n = signature_of("ssh-ed25519", ED25519_SIG, EMBED_SIZEOF(ED25519_SIG));
    const embed_bool host = ssh_hostkey_verify(0, ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), s_sig, n, ED25519_MSG,
                                               EMBED_SIZEOF(ED25519_MSG));
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_FALSE(valid);
    TEST_ASSERT_FALSE(verified);
    TEST_ASSERT_FALSE(host);
}

// The offsets of the fields in the vectors. Each string has a length of four octets in front of it (RFC 4251 sec 5).
#define ED25519_KEY_LEN_AT (4u + 11u)
#define ECDSA_POINT_LEN_AT (4u + 19u + 4u + 8u)
#define RSA_E_LEN_AT (4u + 7u)
#define RSA_N_AT (RSA_E_LEN_AT + 4u + 3u + 4u)
#define ECDSA_S_AT (4u + 33u)

// The result of the host key check for algorithm @p alg, blob @p ks and raw signature @p raw over @p msg.
static embed_bool host_key_verifies(SshHostkeyAlg alg, const embed_u8 *ks, embed_word ks_len, const embed_u8 *raw,
                                    embed_word raw_len, const embed_u8 *msg, embed_word msg_len)
{
    ssh_sess[0].hostkey_alg = alg;
    const embed_word n = signature_of("name", raw, raw_len);
    return ssh_hostkey_verify(0, ks, ks_len, s_sig, n, msg, msg_len);
}

// The client takes K_S from the server. A blob with another name of the same length, or with a key of another length,
// is not the key of the negotiated algorithm.
void test_a_host_key_blob_with_one_wrong_field_fails(void)
{
    embed_u8 *blob = copy_of(ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB));
    blob[4 + 10] ^= 0x01u;
    TEST_ASSERT_FALSE(host_key_verifies(SSH_HOSTKEY_ED25519, blob, EMBED_SIZEOF(ED25519_BLOB), ED25519_SIG,
                                        EMBED_SIZEOF(ED25519_SIG), ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", blob, EMBED_SIZEOF(ED25519_BLOB)));
    blob = copy_of(ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB));
    blob[ED25519_KEY_LEN_AT + 3u] = 31u;
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(blob, EMBED_SIZEOF(ED25519_BLOB)));
    blob = copy_of(ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB));
    blob[3] = 10u;
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", blob, EMBED_SIZEOF(ED25519_BLOB)));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", ED25519_BLOB, 4u + 10u));

    blob = copy_of(ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB));
    blob[4 + 18] ^= 0x01u;
    TEST_ASSERT_FALSE(host_key_verifies(SSH_HOSTKEY_ECDSA_NISTP256, blob, EMBED_SIZEOF(ECDSA_BLOB), ECDSA_SIG,
                                        EMBED_SIZEOF(ECDSA_SIG), ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
    blob = copy_of(ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB));
    blob[ECDSA_POINT_LEN_AT + 3u] = 64u;
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(blob, EMBED_SIZEOF(ECDSA_BLOB)));

    blob = copy_of(RSA_BLOB, EMBED_SIZEOF(RSA_BLOB));
    blob[RSA_E_LEN_AT + 4u] = 1u;
    blob[RSA_E_LEN_AT + 3u] = 7u; // e runs into the length of n, and it is longer than four octets
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(blob, EMBED_SIZEOF(RSA_BLOB)));
    blob = copy_of(RSA_BLOB, EMBED_SIZEOF(RSA_BLOB));
    TEST_ASSERT_EQUAL_HEX8(0u, blob[RSA_N_AT]);
    blob[RSA_N_AT] = 1u; // n is longer than 2048 bits
    TEST_ASSERT_FALSE(ssh_pubkey_blob_valid(blob, EMBED_SIZEOF(RSA_BLOB)));
}

// RFC 5656 sec 3.1.2: the raw signature is mpint(r) || mpint(s). Each is at most 32 octets apart from its sign octet.
void test_an_ecdsa_signature_with_a_bad_mpint_fails(void)
{
    static const embed_word LONG_AT[2] = {4u, ECDSA_S_AT + 4u};
    for (embed_word k = 0u; k < 2u; k++)
    {
        embed_u8 *const sig = copy_of(ECDSA_SIG, EMBED_SIZEOF(ECDSA_SIG));
        TEST_ASSERT_EQUAL_HEX8(0u, sig[LONG_AT[k]]);
        sig[LONG_AT[k]] = 1u;
        TEST_ASSERT_FALSE(host_key_verifies(SSH_HOSTKEY_ECDSA_NISTP256, ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), sig,
                                            EMBED_SIZEOF(ECDSA_SIG), ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
        TEST_ASSERT_FALSE(ssh_pubkey_verify(0, "ecdsa-sha2-nistp256", ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), sig,
                                            EMBED_SIZEOF(ECDSA_SIG), ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
    }
    TEST_ASSERT_FALSE(host_key_verifies(SSH_HOSTKEY_ECDSA_NISTP256, ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), ECDSA_SIG,
                                        ECDSA_S_AT, ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
    embed_u8 *const changed = copy_of(ECDSA_SIG, EMBED_SIZEOF(ECDSA_SIG));
    changed[EMBED_SIZEOF(ECDSA_SIG) - 1u] ^= 0x01u;
    TEST_ASSERT_FALSE(host_key_verifies(SSH_HOSTKEY_ECDSA_NISTP256, ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), changed,
                                        EMBED_SIZEOF(ECDSA_SIG), ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)));
    TEST_ASSERT_FALSE(ssh_pubkey_verify(0, "ssh-ed25519", ED25519_BLOB, 10u, ED25519_SIG, EMBED_SIZEOF(ED25519_SIG),
                                        ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)));
}

// RFC 4253 sec 6.6: the signature starts with the name of its algorithm. One that ends in front of it fails, and so
// does a host key algorithm that this end does not have.
void test_a_host_key_signature_with_no_name_fails(void)
{
    ssh_sess[0].hostkey_alg = SSH_HOSTKEY_ED25519;
    (void)signature_of("ssh-ed25519", ED25519_SIG, EMBED_SIZEOF(ED25519_SIG));
    TEST_ASSERT_FALSE(ssh_hostkey_verify(0, ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), s_sig, 2u, ED25519_MSG,
                                         EMBED_SIZEOF(ED25519_MSG)));
    TEST_ASSERT_FALSE(host_key_verifies((SshHostkeyAlg)0x7F, ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), ED25519_SIG,
                                        EMBED_SIZEOF(ED25519_SIG), ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)));
}

// With room for some of its cells only, each check fails closed. With room for all of them, each one passes. Thus a
// check gives each cell back.
void test_a_pool_with_room_for_some_cells_fails_each_check_closed(void)
{
    const embed_word room = plain_room();
    embed_bool passed[4] = {EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE};
    for (embed_word free_octets = 0u; free_octets <= 1024u; free_octets += 16u)
    {
        void *const hog = protocore_plain_guard()->temporary_buf_alloc(room - free_octets, protocore_plain_owner());
        const embed_bool now[4] = {
            ssh_pubkey_blob_valid(ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB)),
            ssh_pubkey_verify(0, "ecdsa-sha2-nistp256", ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), ECDSA_SIG,
                              EMBED_SIZEOF(ECDSA_SIG), ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)),
            ssh_pubkey_verify(0, "ssh-ed25519", ED25519_BLOB, EMBED_SIZEOF(ED25519_BLOB), ED25519_SIG,
                              EMBED_SIZEOF(ED25519_SIG), ED25519_MSG, EMBED_SIZEOF(ED25519_MSG)),
            host_key_verifies(SSH_HOSTKEY_ECDSA_NISTP256, ECDSA_BLOB, EMBED_SIZEOF(ECDSA_BLOB), ECDSA_SIG,
                              EMBED_SIZEOF(ECDSA_SIG), ECDSA_MSG, EMBED_SIZEOF(ECDSA_MSG)),
        };
        protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
        TEST_ASSERT_NOT_NULL(hog);
        for (embed_word k = 0u; k < 4u; k++)
        {
            TEST_ASSERT_TRUE_MESSAGE(now[k] || !passed[k], "a check failed with more room than one that passed");
            TEST_ASSERT_FALSE_MESSAGE(now[k] && free_octets == 0u, "a check passed with no room");
            passed[k] = now[k];
        }
    }
    for (embed_word k = 0u; k < 4u; k++)
    {
        TEST_ASSERT_TRUE(passed[k]);
    }
    TEST_ASSERT_EQUAL_size_t(room, plain_room());
}

// Ask if a re-key is due with these counts and times (RFC 4253 sec 9).
static embed_bool rekey_due(embed_u32 seq_send, embed_u32 seq_recv, embed_u32 elapsed_ms, embed_u32 time_threshold_ms)
{
    SshTransportV.rekey.seq_send = seq_send;
    SshTransportV.rekey.seq_recv = seq_recv;
    SshTransportV.rekey.elapsed_ms = elapsed_ms;
    SshTransportV.rekey.pkt_threshold = 100u;
    SshTransportV.rekey.time_threshold_ms = time_threshold_ms;
    SshTransport.rekey_due(protocore_ssh_transport_span());
    return SshTransportV.ok;
}

// RFC 4253 sec 9: a re-key is due after a volume of data or a time. Either count of packets at the bound, or the time
// at its bound, makes it due. A time bound of zero turns the time budget off.
void test_s9_a_re_key_is_due_at_the_volume_or_the_time_bound(void)
{
    TEST_ASSERT_FALSE(rekey_due(99u, 99u, 999u, 1000u));
    TEST_ASSERT_TRUE(rekey_due(100u, 0u, 0u, 1000u));
    TEST_ASSERT_TRUE(rekey_due(0u, 100u, 0u, 1000u));
    TEST_ASSERT_TRUE(rekey_due(0u, 0u, 1000u, 1000u));
    TEST_ASSERT_FALSE(rekey_due(0u, 0u, 0xFFFFFFFFu, 0u));
}

// Move connection 0 to the open phase of a finished key exchange (RFC 4253 sec 7 and sec 10).
static void run_to_open(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(protocore_ssh_transport_span());
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(protocore_ssh_transport_span());
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(protocore_ssh_transport_span());
    ssh_sess[0].kex_active = EMBED_FALSE; // both NEWKEYS crossed (RFC 4253 sec 7.3)
    PhaseMachineV.newkeys_done_args.i = 0;
    PhaseMachine.newkeys_done(protocore_ssh_transport_span());
    PhaseMachineV.service_done_args.i = 0;
    PhaseMachine.service_done(protocore_ssh_transport_span());
    PhaseMachineV.auth_done_args.i = 0;
    PhaseMachine.auth_done(protocore_ssh_transport_span());
}

static embed_bool phase_is(SshPhase p)
{
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = p;
    PhaseMachine.is(protocore_ssh_transport_span());
    return PhaseMachineV.ok;
}

// RFC 4253 sec 9: an open connection starts a re-exchange when it sends a KEXINIT. The re-key makes a new X25519
// ephemeral (RFC 8731 sec 3), and an exchange runs from that KEXINIT to NEWKEYS.
void test_s9_a_re_key_sends_a_kexinit_and_a_new_ephemeral(void)
{
    static embed_u8 out[SSH_PKT_BUF_SIZE];
    static embed_u8 before[32];
    run_to_open();
    TEST_ASSERT_TRUE(phase_is(SSH_PHASE_OPEN));
    ssh_sess[0].kex_alg = SSH_KEX_CURVE25519;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = before, .src = ssh_sess[0].ecdh_pk, .bytes = 32u);
    SshTransportV.slot = 0;
    SshTransportV.out_args.out = out;
    SshTransportV.out_args.cap = EMBED_SIZEOF(out);
    SshTransport.begin_rekey(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
    TEST_ASSERT_TRUE(SshTransportV.out_args.out_len > 17u);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_KEXINIT, out[0]);
    TEST_ASSERT_TRUE(ssh_sess[0].kex_active);
    TEST_ASSERT_TRUE(phase_is(SSH_PHASE_KEXINIT));
    TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = before, .other = ssh_sess[0].ecdh_pk, .bytes = 32u) != 0);
}

// A re-key for a connection past the pool, or into a buffer too small for the KEXINIT, fails.
void test_s9_a_re_key_that_cannot_build_its_kexinit_fails(void)
{
    static embed_u8 out[16];
    run_to_open();
    SshTransportV.slot = MAX_SSH_CONNS;
    SshTransportV.out_args.out = out;
    SshTransportV.out_args.cap = EMBED_SIZEOF(out);
    SshTransport.begin_rekey(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(-1, SshTransportV.i32);
    SshTransportV.slot = 0;
    SshTransportV.out_args.out = out;
    SshTransportV.out_args.cap = EMBED_SIZEOF(out);
    SshTransport.begin_rekey(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(-1, SshTransportV.i32);
    TEST_ASSERT_FALSE(ssh_sess[0].kex_active);
}

// RFC 4253 sec 9: the poll starts a re-exchange on an open connection once its volume budget runs out. It does not
// start one before the budget runs out, nor on a connection that is not open. A connection with no live stream drops
// the KEXINIT, and the exchange still starts.
void test_s9_the_poll_starts_a_re_key_only_when_it_is_due(void)
{
    ssh_transport_key_re_exchange(0);
    TEST_ASSERT_FALSE(phase_is(SSH_PHASE_KEXINIT));
    run_to_open();
    ssh_sess[0].kex_alg = SSH_KEX_CURVE25519;
    ssh_sess[0].last_kex_ms = Clock.ms;
    ssh_transport_key_re_exchange(0);
    TEST_ASSERT_FALSE(ssh_sess[0].kex_active);
    ssh_pkt[0].seq_no_send = SSH_REKEY_PACKET_THRESHOLD;
    ssh_transport_key_re_exchange(0);
    TEST_ASSERT_TRUE(ssh_sess[0].kex_active);
    TEST_ASSERT_TRUE(phase_is(SSH_PHASE_KEXINIT));
    ssh_transport_key_re_exchange(MAX_SSH_CONNS);
}

// The ten name-lists of an SSH_MSG_KEXINIT of a client, in the order of RFC 4253 sec 7.1. Each list names one algorithm
// that the server holds: curve25519-sha256 (RFC 8731), ssh-ed25519 (RFC 8709), aes256-ctr and hmac-sha2-256 (RFC 4344,
// RFC 6668), and no compression. The two language lists are empty.
#define KEXINIT_LISTS 10u
static const char *const CLIENT_LISTS[KEXINIT_LISTS] = {
    "curve25519-sha256", "ssh-ed25519", "aes256-ctr", "aes256-ctr", "hmac-sha2-256",
    "hmac-sha2-256",     "none",        "none",       "",           ""};

// A KEXINIT, and the offset of the length of each of its name-lists.
static embed_u8 s_kexinit[512];
static embed_word s_list_at[KEXINIT_LISTS];

// Build a KEXINIT in s_kexinit from @p lists, and give its length. The fields are byte SSH_MSG_KEXINIT, byte[16]
// cookie, the ten name-lists, boolean first_kex_packet_follows and uint32 0 (sec 7.1).
static embed_word kexinit_of(const char *const lists[KEXINIT_LISTS])
{
    embed_word n = 0u;
    s_kexinit[n] = SSH_MSG_KEXINIT;
    n++;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_kexinit + n, .val = 0x33, .bytes = 16u);
    n += 16u;
    for (embed_word k = 0u; k < KEXINIT_LISTS; k++)
    {
        const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = lists[k], .cap = 64u);
        s_list_at[k] = n;
        put_u32(s_kexinit + n, (embed_u32)len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_kexinit + n + 4u, .src = lists[k], .bytes = len);
        n += 4u + len;
    }
    s_kexinit[n] = 0u;
    n++;
    put_u32(s_kexinit + n, 0u);
    return n + 4u;
}

// Connection 0 holds an ssh-ed25519 host key, and its identification is out (sec 4.2). Then it parses the first
// @p len octets of s_kexinit, and gives the result.
static int server_parses(embed_word len)
{
    static const embed_u8 SEED[32] = {0x11};
    protocore_ssh_hostkey_ed25519_set(SEED);
    PhaseMachineV.reset_args.i = 0;
    PhaseMachine.reset(protocore_ssh_transport_span());
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(protocore_ssh_transport_span());
    ssh_sess[0].kex_active = EMBED_FALSE;
    SshTransportV.slot = 0;
    SshTransportV.pkt.payload = s_kexinit;
    SshTransportV.pkt.len = len;
    SshTransport.kexinit_parse(protocore_ssh_transport_span());
    return SshTransportV.i32;
}

// Sec 7.1: the server takes, from each list of the client, the first name that it also holds.
void test_s7_1_a_kexinit_negotiates_each_algorithm(void)
{
    const embed_word len = kexinit_of(CLIENT_LISTS);
    TEST_ASSERT_EQUAL_INT(0, server_parses(len));
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_CURVE25519, ssh_sess[0].kex_alg);
    TEST_ASSERT_EQUAL_UINT8(SSH_HOSTKEY_ED25519, ssh_sess[0].hostkey_alg);
    TEST_ASSERT_EQUAL_UINT8(SSH_CIPHER_AES256CTR, ssh_sess[0].cipher_alg_c2s);
    TEST_ASSERT_EQUAL_UINT8(SSH_CIPHER_AES256CTR, ssh_sess[0].cipher_alg_s2c);
    TEST_ASSERT_EQUAL_UINT8(SSH_MAC_HMAC_SHA256, ssh_sess[0].mac_alg_c2s);
    TEST_ASSERT_EQUAL_UINT8(SSH_MAC_HMAC_SHA256, ssh_sess[0].mac_alg_s2c);
    TEST_ASSERT_TRUE(ssh_sess[0].kex_active);
}

// Sec 7.1: a KEXINIT that ends inside a field is malformed. A cut inside the length of each name-list fails, and so
// does a cut before the boolean and the reserved uint32 at the end.
void test_s7_1_a_kexinit_cut_inside_a_field_fails(void)
{
    const embed_word len = kexinit_of(CLIENT_LISTS);
    for (embed_word k = 0u; k < KEXINIT_LISTS; k++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, server_parses(s_list_at[k] + 2u), CLIENT_LISTS[k]);
    }
    TEST_ASSERT_EQUAL_INT(-1, server_parses(len - 1u));
    TEST_ASSERT_EQUAL_INT(-1, server_parses(16u));
}

// Sec 7.1: when no name of a list is one that the server holds, the negotiation fails, and the connection ends. A MAC
// list matters here, because aes256-ctr needs a MAC.
void test_s7_1_a_list_with_no_common_name_fails(void)
{
    static const char *const NOTHING_IN_COMMON[8] = {
        "diffie-hellman-group1-sha1", "ssh-dss", "3des-cbc", "3des-cbc", "hmac-md5", "hmac-md5", "zlib", "zlib"};
    for (embed_word k = 0u; k < 8u; k++)
    {
        const char *lists[KEXINIT_LISTS];
        for (embed_word m = 0u; m < KEXINIT_LISTS; m++)
        {
            lists[m] = CLIENT_LISTS[m];
        }
        lists[k] = NOTHING_IN_COMMON[k];
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, server_parses(kexinit_of(lists)), NOTHING_IN_COMMON[k]);
    }
}

// Sec 7.1: "the first algorithm on the client's name-list that is also on the server's name-list". A client thus takes
// the name that is first in its own list, in each order of the names of the server. A list of languages can have names,
// and octets behind the last field change nothing.
void test_s7_1_a_client_takes_the_first_name_of_its_own_list(void)
{
    static const char *const ORDERS[2][KEXINIT_LISTS] = {
        {"diffie-hellman-group14-sha256,curve25519-sha256", "ssh-ed25519", "aes256-ctr,chacha20-poly1305@openssh.com",
         "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "en,fr", "en"},
        {"curve25519-sha256,diffie-hellman-group14-sha256", "ssh-ed25519", "chacha20-poly1305@openssh.com,aes256-ctr",
         "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}};
    const embed_bool prefers_rsa = ssh_kex_prefer_rsa();
    ssh_kex_set_prefer_rsa(EMBED_FALSE); // the list of this end then starts with curve25519-sha256
    for (embed_word k = 0u; k < 2u; k++)
    {
        const embed_word len = kexinit_of(ORDERS[k]);
        ssh_pkt_set_client(0);
        const int taken = server_parses(len + (3u * k));
        const SshSession s = ssh_sess[0];
        ssh_pkt_init(0);
        TEST_ASSERT_EQUAL_INT(0, taken);
        TEST_ASSERT_EQUAL_UINT8(SSH_KEX_CURVE25519, s.kex_alg);
        TEST_ASSERT_EQUAL_UINT8(SSH_CIPHER_CHACHA20POLY1305, s.cipher_alg_c2s);
        TEST_ASSERT_EQUAL_UINT8(SSH_CIPHER_AES256CTR, s.cipher_alg_s2c);
    }
    ssh_kex_set_prefer_rsa(prefers_rsa);
}

// Sec 7.1 and sec 9: a KEXINIT that arrives while an exchange runs fails, and so does a message that is not a KEXINIT.
// A connection past the pool fails too.
void test_s7_1_a_kexinit_out_of_place_fails(void)
{
    const embed_word len = kexinit_of(CLIENT_LISTS);
    TEST_ASSERT_EQUAL_INT(0, server_parses(len));
    SshTransport.kexinit_parse(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(-1, SshTransportV.i32);

    s_kexinit[0] = SSH_MSG_NEWKEYS;
    TEST_ASSERT_EQUAL_INT(-1, server_parses(len));

    SshTransportV.slot = MAX_SSH_CONNS;
    SshTransport.kexinit_parse(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(-1, SshTransportV.i32);
}
