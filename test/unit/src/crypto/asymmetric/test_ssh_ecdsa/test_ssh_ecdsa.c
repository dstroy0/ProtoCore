// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NIST P-256 primitives (crypto/asymmetric/ecdsa.h) behind
// ecdsa-sha2-nistp256 and ecdh-sha2-nistp256 (RFC 5656).
//
// RFC 6979 Appendix A.2.5 gives the vectors of the signatures for P-256 with SHA-256. They are a private scalar, its
// public point, and the exact (r, s) of the messages "sample" and "test". The same bytes from this module test the
// reductions, the point math, the scalar ladder and the HMAC-SHA256 nonce together.
//
// RFC 5903 sec 8.1 (256-bit Random ECP Group) gives the vector of ECDH. It has two private keys, two public points,
// and the one X coordinate that the two sides share.

#include "crypto/asymmetric/ecdsa/ecdsa.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

static uint8_t g_work[PROTOCORE_ECDSA_BORROW] __attribute__((aligned(8)));

// The namespace, called the way the vectors below read: operands in, one call, answer out. The work
// pointer stays a parameter on sign and verify because the cases pass it explicitly.
static embed_bool ec_pubkey(uint8_t *pub, const uint8_t *priv)
{
    embed_bool ecdsa_ok = Ecdsa.pubkey(g_work, priv, pub);
    return ecdsa_ok;
}

static embed_bool ec_sign(uint8_t *sig, uint8_t *w, const uint8_t *msg, size_t mlen, const uint8_t *priv)
{
    embed_bool ecdsa_ok = Ecdsa.sign(w, msg, mlen, priv, sig);
    return ecdsa_ok;
}

static embed_bool ec_verify(const uint8_t *pub, uint8_t *w, const uint8_t *msg, size_t mlen, const uint8_t *sig)
{
    embed_bool ecdsa_ok = Ecdsa.verify(w, pub, msg, mlen, sig);
    return ecdsa_ok;
}

static embed_bool ec_ecdh(uint8_t *shared_x, const uint8_t *peer_pub, const uint8_t *priv)
{
    embed_bool ecdsa_ok = Ecdsa.ecdh(g_work, peer_pub, priv, shared_x);
    return ecdsa_ok;
}

void setUp(void)
{
}
void tearDown(void)
{
}

static uint8_t nib(char c)
{
    return (uint8_t)(c <= '9' ? c - '0' : ((c | 0x20) - 'a' + 10));
}

static void unhex(const char *h, uint8_t *out)
{
    for (size_t i = 0; h[2 * i] && h[2 * i + 1]; i++)
    {
        out[i] = (uint8_t)((nib(h[2 * i]) << 4) | nib(h[2 * i + 1]));
    }
}

// RFC 6979 A.2.5, curve NIST P-256.
static const char *const X = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
static const char *const UX = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
static const char *const UY = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
// With SHA-256, message = "sample"
static const char *const SAMPLE_R = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
static const char *const SAMPLE_S = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";
// With SHA-256, message = "test"
static const char *const TEST_R = "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367";
static const char *const TEST_S = "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083";
// The group order, printed as q in the same appendix.
static const char *const N = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";

// RFC 5903 sec 8.1: initiator and responder private keys, their public points, and the shared X.
static const char *const I_PRIV = "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433";
static const char *const GIX = "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180";
static const char *const GIY = "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3";
static const char *const R_PRIV = "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53";
static const char *const GRX = "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63";
static const char *const GRY = "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB";
static const char *const GIRX = "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE";

// Assemble the uncompressed point 0x04 || X || Y from two hex coordinates.
static void mkpub(uint8_t pub[65], const char *xh, const char *yh)
{
    pub[0] = 0x04;
    unhex(xh, pub + 1);
    unhex(yh, pub + 33);
}

// d*G must land on the point the appendix prints, in the uncompressed encoding RFC 5656 sec 3.1 uses.
void test_rfc6979_public_point(void)
{
    uint8_t priv[32], pub[65], want[32];
    unhex(X, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
    TEST_ASSERT_EQUAL_UINT8(0x04, pub[0]);
    unhex(UX, want);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, pub + 1, 32);
    unhex(UY, want);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, pub + 33, 32);
}

// RFC 6979 A.2.5, both SHA-256 rows: the signature is a function of (x, message) alone.
void test_rfc6979_deterministic_signatures(void)
{
    uint8_t priv[32], sig[64], want[64];
    unhex(X, priv);

    TEST_ASSERT_TRUE(ec_sign(sig, g_work, (const uint8_t *)"sample", 6, priv));
    unhex(SAMPLE_R, want);
    unhex(SAMPLE_S, want + 32);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, sig, 64);

    TEST_ASSERT_TRUE(ec_sign(sig, g_work, (const uint8_t *)"test", 4, priv));
    unhex(TEST_R, want);
    unhex(TEST_S, want + 32);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, sig, 64);
}

// The published (r, s) must verify under the published point.
void test_rfc6979_signatures_verify(void)
{
    uint8_t priv[32], pub[65], sig[64];
    unhex(X, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));

    unhex(SAMPLE_R, sig);
    unhex(SAMPLE_S, sig + 32);
    TEST_ASSERT_TRUE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, sig));

    unhex(TEST_R, sig);
    unhex(TEST_S, sig + 32);
    TEST_ASSERT_TRUE(ec_verify(pub, g_work, (const uint8_t *)"test", 4, sig));
}

// The two published signatures are bound to their own messages: neither verifies under the other's.
void test_verify_binds_signature_to_message(void)
{
    uint8_t priv[32], pub[65], sig[64];
    unhex(X, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));

    unhex(TEST_R, sig);
    unhex(TEST_S, sig + 32);
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, sig));

    unhex(SAMPLE_R, sig);
    unhex(SAMPLE_S, sig + 32);
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"test", 4, sig));
}

// A one-bit change in r, in s, or in the public point breaks the verification.
void test_verify_refuses_tampering(void)
{
    uint8_t priv[32], pub[65], sig[64], bad[64];
    unhex(X, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
    unhex(SAMPLE_R, sig);
    unhex(SAMPLE_S, sig + 32);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (sig), .bytes = (64));
    bad[0] ^= 0x01;
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, bad));

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (sig), .bytes = (64));
    bad[63] ^= 0x01;
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, bad));

    uint8_t badpub[65];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (badpub), .src = (pub), .bytes = (65));
    badpub[1] ^= 0x01;
    TEST_ASSERT_FALSE(ec_verify(badpub, g_work, (const uint8_t *)"sample", 6, sig));
}

// RFC 5656 sec 3.1 carries Q as 0x04 || X || Y. A compressed-point prefix is a form this module does
// not accept. Thus the verify refuses it, and does not read it as if the 0x04 were there.
void test_verify_refuses_a_non_uncompressed_point(void)
{
    uint8_t priv[32], pub[65], sig[64];
    unhex(X, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
    unhex(SAMPLE_R, sig);
    unhex(SAMPLE_S, sig + 32);

    pub[0] = 0x02;
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, sig));
    pub[0] = 0x00;
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, sig));
}

// A coordinate of 2^256-1 is above the field prime. Thus the point does not decode. That is another refusal than the
// one of a coordinate in range that is off the curve.
void test_verify_refuses_an_out_of_field_coordinate(void)
{
    uint8_t priv[32], pub[65], sig[64], bad[65];
    unhex(X, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
    unhex(SAMPLE_R, sig);
    unhex(SAMPLE_S, sig + 32);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (pub), .bytes = (65));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bad + 1), .val = (uint8_t)(0xFF), .bytes = (32));
    TEST_ASSERT_FALSE(ec_verify(bad, g_work, (const uint8_t *)"sample", 6, sig));

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (pub), .bytes = (65));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bad + 33), .val = (uint8_t)(0xFF), .bytes = (32));
    TEST_ASSERT_FALSE(ec_verify(bad, g_work, (const uint8_t *)"sample", 6, sig));
}

// ECDSA verification requires 1 <= r < n and 1 <= s < n. Zero and n are the values next to that range. Thus the verify
// refuses the two before the curve math.
void test_verify_refuses_r_or_s_outside_one_to_n_minus_one(void)
{
    uint8_t priv[32], pub[65], base[64], bad[64], n[32];
    unhex(X, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
    unhex(SAMPLE_R, base);
    unhex(SAMPLE_S, base + 32);
    unhex(N, n);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (base), .bytes = (64));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bad), .val = (uint8_t)(0), .bytes = (32)); // r = 0
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, bad));

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (base), .bytes = (64));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (n), .bytes = (32)); // r = n
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, bad));

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (base), .bytes = (64));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bad + 32), .val = (uint8_t)(0), .bytes = (32)); // s = 0
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, bad));

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (base), .bytes = (64));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad + 32), .src = (n), .bytes = (32)); // s = n
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, bad));
}

// A private scalar must satisfy 1 <= d < n. Every entry point validates it for itself.
void test_private_scalar_bounds_are_enforced(void)
{
    uint8_t priv[32], pub[65], sig[64], shared[32], peer[65];
    mkpub(peer, GRX, GRY);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (priv), .val = (uint8_t)(0), .bytes = (32)); // d = 0
    TEST_ASSERT_FALSE(ec_pubkey(pub, priv));
    TEST_ASSERT_FALSE(ec_sign(sig, g_work, (const uint8_t *)"x", 1, priv));
    TEST_ASSERT_FALSE(ec_ecdh(shared, peer, priv));

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (priv), .val = (uint8_t)(0xFF), .bytes = (32)); // d = 2^256-1, above n
    TEST_ASSERT_FALSE(ec_pubkey(pub, priv));
    TEST_ASSERT_FALSE(ec_sign(sig, g_work, (const uint8_t *)"x", 1, priv));
    TEST_ASSERT_FALSE(ec_ecdh(shared, peer, priv));

    unhex(N, priv); // d = n exactly, the first value outside the window
    TEST_ASSERT_FALSE(ec_pubkey(pub, priv));
    TEST_ASSERT_FALSE(ec_sign(sig, g_work, (const uint8_t *)"x", 1, priv));
    TEST_ASSERT_FALSE(ec_ecdh(shared, peer, priv));
}

// RFC 5903 sec 8.1: g^i and g^r derived from the printed private keys.
void test_rfc5903_public_points(void)
{
    uint8_t priv[32], pub[65], want[32];

    unhex(I_PRIV, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
    unhex(GIX, want);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, pub + 1, 32);
    unhex(GIY, want);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, pub + 33, 32);

    unhex(R_PRIV, priv);
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
    unhex(GRX, want);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, pub + 1, 32);
    unhex(GRY, want);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, pub + 33, 32);
}

// RFC 5903 sec 8.1: "The Diffie-Hellman shared secret value is girx" - and both sides reach it.
void test_rfc5903_shared_secret(void)
{
    uint8_t ipriv[32], rpriv[32], ipub[65], rpub[65], want[32], got[32];
    unhex(I_PRIV, ipriv);
    unhex(R_PRIV, rpriv);
    mkpub(ipub, GIX, GIY);
    mkpub(rpub, GRX, GRY);
    unhex(GIRX, want);

    TEST_ASSERT_TRUE(ec_ecdh(got, rpub, ipriv));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, got, 32);
    TEST_ASSERT_TRUE(ec_ecdh(got, ipub, rpriv));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, got, 32);
}

// A peer can find the private scalar with a point that is not on the curve. Thus the module refuses such a point, and
// one that is not in the uncompressed form, before the scalar multiplication.
void test_ecdh_refuses_an_invalid_peer_point(void)
{
    uint8_t priv[32], bad[65], out[32];
    unhex(R_PRIV, priv);

    mkpub(bad, GIX, GIY);
    bad[1] ^= 0x01; // X moved off the curve
    TEST_ASSERT_FALSE(ec_ecdh(out, bad, priv));

    mkpub(bad, GIX, GIY);
    bad[64] ^= 0x01; // Y moved off the curve
    TEST_ASSERT_FALSE(ec_ecdh(out, bad, priv));

    mkpub(bad, GIX, GIY);
    bad[0] = 0x02; // compressed-point prefix
    TEST_ASSERT_FALSE(ec_ecdh(out, bad, priv));
}

// Sign and verify with many scalars and message lengths. A ladder with a window has edges in its table index and at the
// identity, and two published vectors do not get to them. The verify must refuse each flipped bit.
void test_sign_verify_round_trip_over_many_keys(void)
{
    uint64_t st = 0x9e3779b97f4a7c15ULL;
    for (int iter = 0; iter < 24; iter++)
    {
        uint8_t priv[32], pub[65], msg[32], sig[64];
        for (int i = 0; i < 32; i++)
        {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            priv[i] = (uint8_t)(st >> 24);
        }
        priv[0] &= 0x7F; // n has 0xFF as its top octet. Thus a zero in the high bit gives d < n
        priv[31] |= 0x01;

        TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
        size_t mlen = (size_t)(iter + 1);
        for (size_t i = 0; i < mlen; i++)
        {
            msg[i] = (uint8_t)(i * 13 + iter);
        }
        TEST_ASSERT_TRUE(ec_sign(sig, g_work, msg, mlen, priv));
        TEST_ASSERT_TRUE(ec_verify(pub, g_work, msg, mlen, sig));
        sig[iter % 64] ^= (uint8_t)(1u << (iter % 8));
        TEST_ASSERT_FALSE(ec_verify(pub, g_work, msg, mlen, sig));
    }
}

// The two sides of an ECDH between two new keys get the same secret. The key exchange needs that property.
void test_ecdh_agrees_for_derived_keys(void)
{
    uint8_t a[32], b[32], apub[65], bpub[65], s1[32], s2[32];
    for (int i = 0; i < 32; i++)
    {
        a[i] = (uint8_t)(i * 5 + 3);
        b[i] = (uint8_t)(i * 11 + 7);
    }
    a[0] &= 0x7F;
    b[0] &= 0x7F;
    TEST_ASSERT_TRUE(ec_pubkey(apub, a));
    TEST_ASSERT_TRUE(ec_pubkey(bpub, b));
    TEST_ASSERT_TRUE(ec_ecdh(s1, bpub, a));
    TEST_ASSERT_TRUE(ec_ecdh(s2, apub, b));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s1, s2, 32);
}

// Each buffer that a call needs. A NULL in any place gives EMBED_FALSE.
void test_absent_buffers_are_refused(void)
{
    uint8_t priv[32], pub[65], sig[64], shared[32];
    static const uint8_t MESSAGE[1] = {'x'};
    unhex(X, priv);
    mkpub(pub, UX, UY);
    TEST_ASSERT_FALSE(ec_pubkey(NULL, priv));
    TEST_ASSERT_FALSE(ec_pubkey(pub, NULL));
    TEST_ASSERT_FALSE(ec_sign(NULL, g_work, MESSAGE, 1, priv));
    TEST_ASSERT_FALSE(ec_sign(sig, g_work, MESSAGE, 1, NULL));
    TEST_ASSERT_FALSE(ec_verify(NULL, g_work, MESSAGE, 1, sig));
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, MESSAGE, 1, NULL));
    TEST_ASSERT_FALSE(ec_ecdh(NULL, pub, priv));
    TEST_ASSERT_FALSE(ec_ecdh(shared, NULL, priv));
    TEST_ASSERT_FALSE(ec_ecdh(shared, pub, NULL));
}

// FIPS 186-5 sec 6.4.2 step 5: the point R = u1 * G + u2 * Q must not be the identity. With the private key 1, Q is G.
// With r = n - e and s = 1, u1 + u2 is n. Thus R is the identity, and the signature is false.
void test_verify_refuses_an_identity_point(void)
{
    static const char *const N_MINUS_E = "50D4241D5564913F1D521E296B0BE038A263DDAB3E2E156F91A88D3899B55392";
    uint8_t priv[32] = {0}, pub[65], sig[64] = {0};
    priv[31] = 1u;
    TEST_ASSERT_TRUE(ec_pubkey(pub, priv));
    unhex(N_MINUS_E, sig);
    sig[63] = 1u;
    TEST_ASSERT_FALSE(ec_verify(pub, g_work, (const uint8_t *)"sample", 6, sig));
}

// The square of this Y coordinate starts with the 256 bits of the field modulus. Thus the reduction meets the modulus
// itself, and one subtract gives 0 there. The shared secret of the scalar 7 comes from a second implementation.
void test_a_square_that_meets_the_modulus(void)
{
    static const char *const PX = "B504F3339F5BEAEAA07032A4E8304D10C770E59A9F09EEF22813723EC286AA29";
    static const char *const PY = "619D4D35416D0FEA91F52523ABB934EE1BC1FA5BCC9551484960B3CB7693CC35";
    static const char *const SHARED = "127AC04A302B6026D158D74D641C822252E224E07B7EA6A613E79D7C7341E9BF";
    uint8_t pub[65], priv[32] = {0}, want[32], got[32];
    mkpub(pub, PX, PY);
    unhex(SHARED, want);
    priv[31] = 7u;
    TEST_ASSERT_TRUE(ec_ecdh(got, pub, priv));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, got, 32);
}
