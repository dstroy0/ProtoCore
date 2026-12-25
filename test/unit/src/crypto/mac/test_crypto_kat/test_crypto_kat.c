// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Data-driven external known-answer tests for the library's shared crypto primitives: HMAC-SHA256,
// HMAC-SHA512, AEAD_AES_128_GCM (crypto/aead/aes128gcm.h), X25519, Ed25519, HKDF-SHA256, the
// ChaCha20 block and Poly1305.
//
// Each expected value comes from kat_data.inc. tools/gen_crypto_vectors.py writes it from the JSON
// under test/vectors, which a reader can audit. Those vectors are Project Wycheproof at a pinned
// commit, and the RFC appendix vectors. RFC 5869 Appendix A covers HKDF, and RFC 8439 sections 2.4.2
// and 2.5.2 cover ChaCha20 and Poly1305. Thus this tree made none of the expected values.
//
// The main part is the hostile half of Wycheproof. Each row marked invalid carries the ciphertext,
// tag, signature or IV that a hostile peer sends. Examples are a flipped tag bit, a short tag, a
// low-order X25519 point and a malleable Ed25519 S. A primitive that sees only correct input passes
// a round trip, and still accepts all of them.

#include "crypto/aead/aes128gcm/aes128gcm.h"
#include "crypto/asymmetric/curve25519/curve25519.h"
#include "crypto/asymmetric/ed25519/ed25519.h"
#include "crypto/cipher/chacha20/chacha20.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "crypto/mac/ghash/ghash.h"
#include "crypto/mac/hmac_sha256/hmac_sha256.h"
#include "crypto/mac/hmac_sha512/hmac_sha512.h"
#include "crypto/mac/poly1305/poly1305.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

// --- Vector table row layouts (kat_data.inc initializes these) --------------
typedef struct
{
    int tc;
    const char *key;
    const char *msg;
    const char *tag;
    int tag_bits;
    int valid;
} KatMac;
typedef struct
{
    int tc;
    const char *key;
    const char *iv;
    const char *aad;
    const char *msg;
    const char *ct;
    const char *tag;
    int valid;
} KatAead;
typedef struct
{
    int tc;
    const char *pub;
    const char *priv;
    const char *shared;
} KatX25519;
typedef struct
{
    int tc;
    const char *pub;
    const char *msg;
    const char *sig;
    int valid;
} KatEd25519;
typedef struct
{
    int tc;
    const char *seed;
    const char *pub;
    const char *msg;
    const char *sig;
} KatEd25519Sign;
typedef struct
{
    int tc;
    const char *salt;
    const char *ikm;
    const char *prk;
    const char *info;
    uint32_t l;
    const char *okm;
} KatHkdf;
typedef struct
{
    int tc;
    const char *key;
    uint32_t counter;
    const char *nonce;
    const char *keystream;
} KatChacha;
typedef struct
{
    int tc;
    const char *key;
    const char *msg;
    const char *tag;
} KatPoly;

#include "kat_data.inc"

#define ROWS(a) (sizeof(a) / sizeof((a)[0]))
#define MAXB 2048 // the widest field in the tables: an Ed25519 message runs to 1023 octets

static uint8_t g_work[4096] __attribute__((aligned(8)));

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

static size_t unhex(const char *h, uint8_t *out)
{
    size_t n = 0;
    for (; h[0] && h[1]; h += 2)
    {
        out[n++] = (uint8_t)((nib(h[0]) << 4) | nib(h[1]));
    }
    return n;
}

// A keyed AES-128-GCM context over one reusable work region. Some backends attach vendor resources
// to a context. Thus the helper releases the previous context before it builds the next.
static uint8_t g_gcm_ws[PROTOCORE_AES128GCM_BORROW] __attribute__((aligned(8)));
static embed_bool g_gcm_live = EMBED_FALSE;
static uint8_t *gcm(const uint8_t *key)
{
    if (g_gcm_live)
    {
        Aes128Gcm.key_wipe(g_gcm_ws);
    }
    g_gcm_live = EMBED_TRUE;
    Aes128GcmV.key_args.key = key;
    Aes128Gcm.key_init(g_gcm_ws);
    return g_gcm_ws;
}

// One sealed record through the namespace. Thus the vector rows below read as one call each.
static void gcm_seal(const uint8_t *key, const uint8_t *iv, const uint8_t *aad, size_t alen, const uint8_t *pt,
                     size_t plen, uint8_t *ct_out, uint8_t *tag_out)
{
    uint8_t *w = gcm(key);
    Aes128GcmV.seal_args.nonce = iv;
    Aes128GcmV.seal_args.aad = aad;
    Aes128GcmV.seal_args.aad_len = alen;
    Aes128GcmV.seal_args.pt = pt;
    Aes128GcmV.seal_args.pt_len = plen;
    Aes128GcmV.seal_args.ct_out = ct_out;
    Aes128GcmV.seal_args.tag_out = tag_out;
    Aes128Gcm.seal(w);
}

// One opened record; the outcome is the return, as the flat call's was.
static embed_bool gcm_open(const uint8_t *key, const uint8_t *iv, const uint8_t *aad, size_t alen, const uint8_t *ct,
                           size_t clen, const uint8_t *tag, uint8_t *out)
{
    uint8_t *w = gcm(key);
    Aes128GcmV.open_args.nonce = iv;
    Aes128GcmV.open_args.aad = aad;
    Aes128GcmV.open_args.aad_len = alen;
    Aes128GcmV.open_args.ct = ct;
    Aes128GcmV.open_args.ct_len = clen;
    Aes128GcmV.open_args.tag = tag;
    Aes128GcmV.open_args.out = out;
    Aes128Gcm.open(w);
    return Aes128GcmV.ok;
}

// ---- HMAC (RFC 4231 / Wycheproof) -----------------------------------------
// Compute the whole MAC and compare the leading tag_bits/8 octets to the vector. A valid row must
// match, and an invalid row must not. Thus the case catches an implementation that ignores a short
// or bit-flipped tag.
static void run_hmac(const KatMac *rows, size_t n, embed_bool is512)
{
    for (size_t i = 0; i < n; i++)
    {
        const KatMac *v = &rows[i];
        uint8_t key[MAXB], msg[MAXB], want[64], got[64];
        size_t klen = unhex(v->key, key);
        size_t mlen = unhex(v->msg, msg);
        size_t wlen = unhex(v->tag, want);
        if (is512)
        {
            HmacSha512.mac(g_work, key, klen, msg, mlen, got);
        }
        else
        {
            HmacSha256.mac(g_work, key, klen, msg, mlen, got);
        }
        size_t cmp = (size_t)v->tag_bits / 8;
        embed_bool match = (wlen == cmp) &&
                           ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (got), .other = (want), .bytes = (cmp))) == 0;
        if (v->valid)
        {
            TEST_ASSERT_TRUE_MESSAGE(match, v->tag);
        }
        else
        {
            TEST_ASSERT_FALSE_MESSAGE(match, v->tag);
        }
    }
}

void test_hmac_sha256(void)
{
    run_hmac(KAT_HMAC_SHA256, ROWS(KAT_HMAC_SHA256), EMBED_FALSE);
}

void test_hmac_sha512(void)
{
    run_hmac(KAT_HMAC_SHA512, ROWS(KAT_HMAC_SHA512), EMBED_TRUE);
}

// ---- AEAD_AES_128_GCM -----------------------------------------------------
// A valid row: seal must give the ciphertext and the tag again, and open must recover the plaintext.
// Open must then refuse a flipped tag octet. An invalid row carries the pair that a peer sends. Thus
// the case gives it to open as it came. A seal of its plaintext gives the correct tag, and the row
// does not test that.
void test_aes128gcm(void)
{
    for (size_t i = 0; i < ROWS(KAT_AES128GCM); i++)
    {
        const KatAead *v = &KAT_AES128GCM[i];
        uint8_t key[16], iv[12], aad[MAXB], pt[MAXB], ct[MAXB], tag[16];
        uint8_t sealed[MAXB + 16], opened[MAXB];
        unhex(v->key, key);
        unhex(v->iv, iv);
        size_t alen = unhex(v->aad, aad);
        size_t plen = unhex(v->msg, pt);
        size_t clen = unhex(v->ct, ct);
        unhex(v->tag, tag);

        if (!v->valid)
        {
            TEST_ASSERT_FALSE_MESSAGE(gcm_open(key, iv, alen ? aad : NULL, alen, clen ? ct : NULL, clen, tag, opened),
                                      v->tag);
            continue;
        }

        gcm_seal(key, iv, alen ? aad : NULL, alen, plen ? pt : NULL, plen, sealed, sealed + plen);
        if (clen)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(ct, sealed, clen, v->ct);
        }
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(tag, sealed + plen, 16, v->tag);

        TEST_ASSERT_TRUE_MESSAGE(gcm_open(key, iv, alen ? aad : NULL, alen, sealed, plen, sealed + plen, opened),
                                 v->tag);
        if (plen)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(pt, opened, plen, v->msg);
        }

        sealed[plen + 15] ^= 0x80;
        TEST_ASSERT_FALSE_MESSAGE(gcm_open(key, iv, alen ? aad : NULL, alen, sealed, plen, sealed + plen, opened),
                                  v->tag);
    }
}

// NIST SP 800-38D sec 6.5: GCTR steps the low 32 bits of the counter block once per 16-octet block.
// None of the table rows reach 256 blocks. Thus the low octet never rolls 0xff -> 0x00 into the one
// above it. 4200 octets is 263 blocks, which forces that carry inside a single seal.
void test_aes128gcm_counter_carry(void)
{
    static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t IV[12] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b};
    static uint8_t pt[4200];
    static uint8_t sealed[4200 + 16];
    static uint8_t opened[4200];
    for (size_t i = 0; i < sizeof(pt); i++)
    {
        pt[i] = (uint8_t)(i * 131u + 7u);
    }

    gcm_seal(KEY, IV, NULL, 0, pt, sizeof(pt), sealed, sealed + sizeof(pt));
    TEST_ASSERT_TRUE(gcm_open(KEY, IV, NULL, 0, sealed, sizeof(pt), sealed + sizeof(pt), opened));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(pt, opened, sizeof(pt));

    sealed[sizeof(pt) + 15] ^= 0x80;
    TEST_ASSERT_FALSE(gcm_open(KEY, IV, NULL, 0, sealed, sizeof(pt), sealed + sizeof(pt), opened));
}

// ---- X25519 ---------------------------------------------------------------
// Scalar multiplication is a total function. Thus each row has one right answer. That includes the
// low-order and non-canonical u-coordinates that Wycheproof marks.
void test_x25519(void)
{
    for (size_t i = 0; i < ROWS(KAT_X25519); i++)
    {
        const KatX25519 *v = &KAT_X25519[i];
        uint8_t pub[32], priv[32], want[32], got[32];
        unhex(v->pub, pub);
        unhex(v->priv, priv);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(32u, (unsigned)unhex(v->shared, want), v->shared);
        Curve25519V.x25519_args.scalar = priv;
        Curve25519V.x25519_args.point = pub;
        Curve25519V.x25519_args.out = got;
        Curve25519.x25519(g_work);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, 32, v->shared);
    }
}

// ---- Ed25519 --------------------------------------------------------------
// Each caller tests the length (len == 64) before the crypto, and this case tests it too. Thus a row
// with a signature of the wrong length reaches the same assertion as the rest.
void test_ed25519_verify(void)
{
    for (size_t i = 0; i < ROWS(KAT_ED25519); i++)
    {
        const KatEd25519 *v = &KAT_ED25519[i];
        uint8_t pub[32], msg[MAXB], sig[64];
        unhex(v->pub, pub);
        size_t mlen = unhex(v->msg, msg);
        size_t slen = unhex(v->sig, sig);
        embed_bool ed25519_ok = Ed25519.verify(g_work, pub, msg, mlen, sig);
        embed_bool ok = (slen == PROTOCORE_ED25519_SIG_LEN) && ed25519_ok;
        TEST_ASSERT_EQUAL_MESSAGE(v->valid ? EMBED_TRUE : EMBED_FALSE, ok, v->sig);
    }
}

// Signing is deterministic (RFC 8032 sec 5.1.6). Thus the derived public key and the signature are
// both fixed functions of the seed and the message - the SSH host-key signing path.
void test_ed25519_sign(void)
{
    for (size_t i = 0; i < ROWS(KAT_ED25519_SIGN); i++)
    {
        const KatEd25519Sign *v = &KAT_ED25519_SIGN[i];
        uint8_t seed[32], want_pub[32], msg[MAXB], want_sig[64], got_pub[32], got_sig[64];
        unhex(v->seed, seed);
        unhex(v->pub, want_pub);
        unhex(v->sig, want_sig);
        size_t mlen = unhex(v->msg, msg);
        Ed25519.pubkey(g_work, seed, got_pub);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want_pub, got_pub, 32, v->pub);
        Ed25519.sign(g_work, seed, msg, mlen, got_sig);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want_sig, got_sig, 64, v->sig);
    }
}

// ---- HKDF-SHA256 (RFC 5869 Appendix A) ------------------------------------
// Extract: PRK = HMAC-SHA256(salt, IKM).
void test_hkdf_extract(void)
{
    for (size_t i = 0; i < ROWS(KAT_HKDF); i++)
    {
        const KatHkdf *v = &KAT_HKDF[i];
        uint8_t salt[MAXB], ikm[MAXB], want[32], got[32];
        size_t slen = unhex(v->salt, salt);
        size_t ilen = unhex(v->ikm, ikm);
        unhex(v->prk, want);
        Hkdf.extract(g_work, slen ? salt : NULL, slen, ikm, ilen, got);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, 32, v->prk);
    }
}

// Expand: OKM = T(1) | T(2) | ..., T(i) = HMAC(PRK, T(i-1) | info | i). Appendix A.2 asks for 82
// octets, three SHA-256 blocks. Of the published vectors, only it runs the T(i) chain.
void test_hkdf_expand(void)
{
    for (size_t i = 0; i < ROWS(KAT_HKDF); i++)
    {
        const KatHkdf *v = &KAT_HKDF[i];
        uint8_t prk[32], info[MAXB], want[MAXB], got[MAXB];
        unhex(v->prk, prk);
        size_t ilen = unhex(v->info, info);
        size_t wlen = unhex(v->okm, want);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(v->l, (uint32_t)wlen, v->okm);
        Hkdf.expand(g_work, prk, ilen ? info : NULL, ilen, got, wlen);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, wlen, v->okm);
    }
}

// RFC 5869 sec 2.3 caps L at 255*HashLen: the block counter is one octet and has no encoding past
// that. Thus a larger request must produce no key material and not blocks that repeat.
void test_hkdf_expand_length_bound(void)
{
    static uint8_t out[256 * 32];
    uint8_t prk[32];
    unhex(KAT_HKDF[0].prk, prk);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (uint8_t)(0xAA), .bytes = (sizeof(out)));
    Hkdf.expand(g_work, prk, NULL, 0, out, (size_t)255 * 32);
    TEST_ASSERT_NOT_EQUAL(0xAA, out[0]);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (uint8_t)(0xAA), .bytes = (sizeof(out)));
    Hkdf.expand(g_work, prk, NULL, 0, out, (size_t)255 * 32 + 1);
    for (size_t i = 0; i < (size_t)255 * 32 + 1; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, out[i]);
    }
}

// ---- ChaCha20 (RFC 8439 sec 2.4.2) and Poly1305 (sec 2.5.2) ---------------
void test_chacha20_block(void)
{
    for (size_t i = 0; i < ROWS(KAT_CHACHA20); i++)
    {
        const KatChacha *v = &KAT_CHACHA20[i];
        uint8_t key[32], nonce[12], want[64], got[64];
        unhex(v->key, key);
        unhex(v->nonce, nonce);
        unhex(v->keystream, want);
        Chacha20.block_ietf(g_work, key, v->counter, nonce, got);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, 64, v->keystream);
    }
}

void test_poly1305(void)
{
    for (size_t i = 0; i < ROWS(KAT_POLY1305); i++)
    {
        const KatPoly *v = &KAT_POLY1305[i];
        uint8_t key[32], msg[MAXB], want[16], got[16];
        unhex(v->key, key);
        size_t mlen = unhex(v->msg, msg);
        unhex(v->tag, want);
        Poly1305.mac(g_work, key, msg, mlen, got);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, 16, v->tag);
    }
}

// RFC 8439 A.3 test vector #1: a zero key over 64 zero octets gives a zero tag. 64 octets are four whole blocks. Thus
// the message has no short final block.
void test_poly1305_whole_blocks(void)
{
    static const uint8_t key[32] = {0};
    static const uint8_t msg[64] = {0};
    static const uint8_t want[16] = {0};
    uint8_t got[16] = {0xFFu};
    embed_bool ok = Poly1305.mac(g_work, key, msg, sizeof(msg), got);
    TEST_ASSERT_TRUE(ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, got, sizeof(want));
}

// A null key or a null tag is a refusal, and no MAC.
void test_poly1305_in_parts_gives_the_tag_of_the_whole(void)
{
    static uint8_t s_msg[75];
    static uint8_t s_poly[PROTOCORE_POLY1305_BORROW] __attribute__((aligned(8)));
    uint8_t key[PROTOCORE_POLY1305_KEY_LEN];
    uint8_t whole[PROTOCORE_POLY1305_TAG_LEN];
    uint8_t parts[PROTOCORE_POLY1305_TAG_LEN];
    for (size_t n = 0u; n < sizeof(s_msg); n++)
    {
        s_msg[n] = (uint8_t)(n * 37u + 5u);
    }
    for (size_t n = 0u; n < sizeof(key); n++)
    {
        key[n] = (uint8_t)(n * 11u + 1u);
    }
    for (size_t len = 0u; len <= sizeof(s_msg); len++)
    {
        TEST_ASSERT_TRUE(Poly1305.mac(s_poly, key, s_msg, len, whole));
        for (size_t step = 1u; step <= 33u; step++)
        {
            Poly1305.begin(s_poly, key);
            for (size_t at = 0u; at < len; at += step)
            {
                Poly1305.take(s_poly, s_msg + at, len - at < step ? len - at : step);
            }
            Poly1305.finish(s_poly, key, parts);
            TEST_ASSERT_EQUAL_MEMORY(whole, parts, sizeof(whole));
        }
    }
}

void test_poly1305_refuses_a_null_key_or_tag(void)
{
    static const uint8_t key[32] = {0};
    static const uint8_t msg[16] = {0};
    uint8_t got[16];
    TEST_ASSERT_FALSE(Poly1305.mac(g_work, NULL, msg, sizeof(msg), got));
    TEST_ASSERT_FALSE(Poly1305.mac(g_work, key, msg, sizeof(msg), NULL));
}

// HMAC-SHA256 with a null output is a refusal, in the streaming form and in the one-shot form.
void test_hmac_sha256_refuses_a_null_output(void)
{
    static const uint8_t key[16] = {0};
    static const uint8_t msg[16] = {0};
    TEST_ASSERT_FALSE(HmacSha256.final(g_work, NULL));
    TEST_ASSERT_FALSE(HmacSha256.mac(g_work, key, sizeof(key), msg, sizeof(msg), NULL));
}

// Each GHASH entry with a null operand reports a failure, and does not run.
void test_ghash_refuses_a_null_operand(void)
{
    GhashV.key_args.h = NULL;
    Ghash.key_init(g_work);
    TEST_ASSERT_FALSE(GhashV.ok);
    GhashV.mul_args.acc = NULL;
    Ghash.mul(g_work);
    TEST_ASSERT_FALSE(GhashV.ok);
    GhashV.update_args.acc = NULL;
    Ghash.update(g_work);
    TEST_ASSERT_FALSE(GhashV.ok);
}

// A wiped AEAD context keeps no key material. Each arm of blk_free wipes the round-key schedule and the GHASH subkey.
// A TLS connection keeps its keys in persistent storage, and the next connection uses that storage again.
void test_a_wiped_gcm_context_keeps_no_key_material(void)
{
    static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t IV[12] = {0};
    static const uint8_t PT[16] = {0};
    uint8_t ct[16];
    uint8_t tag[16];

    // Key it and seal once. Thus the schedule and H are really built and not left zero.
    (void)gcm(KEY);
    Aes128GcmV.seal_args.nonce = IV;
    Aes128GcmV.seal_args.aad = NULL;
    Aes128GcmV.seal_args.aad_len = 0;
    Aes128GcmV.seal_args.pt = PT;
    Aes128GcmV.seal_args.pt_len = sizeof(PT);
    Aes128GcmV.seal_args.ct_out = ct;
    Aes128GcmV.seal_args.tag_out = tag;
    Aes128Gcm.seal(g_gcm_ws);
    TEST_ASSERT_TRUE(Aes128GcmV.ok);

    Aes128Gcm.key_wipe(g_gcm_ws);

    // The key the caller handed in appears nowhere in the context, in any 16-byte alignment.
    for (size_t i = 0; i + sizeof(KEY) <= PROTOCORE_AES128GCM_BORROW; i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (&g_gcm_ws[i]), .other = (KEY),
                                                   .bytes = (sizeof(KEY)))) == 0,
                                  "the raw key is still resident after a wipe");
    }

    // The wipe removes the schedule. Thus a seal on the wiped context does not give the record again.
    uint8_t ct2[16];
    uint8_t tag2[16];
    Aes128GcmV.seal_args.nonce = IV;
    Aes128GcmV.seal_args.aad = NULL;
    Aes128GcmV.seal_args.aad_len = 0;
    Aes128GcmV.seal_args.pt = PT;
    Aes128GcmV.seal_args.pt_len = sizeof(PT);
    Aes128GcmV.seal_args.ct_out = ct2;
    Aes128GcmV.seal_args.tag_out = tag2;
    Aes128Gcm.seal(g_gcm_ws);
    TEST_ASSERT_FALSE_MESSAGE(
        ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (tag), .other = (tag2), .bytes = (sizeof(tag)))) == 0,
        "the wiped context still authenticates under the old key");
}

// The tables are the point of this suite. With an empty table, each case above passes and asserts
// nothing. Thus this case tests the row counts.
void test_vector_tables_are_populated(void)
{
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_HMAC_SHA256));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_HMAC_SHA512));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_AES128GCM));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_X25519));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_ED25519));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_ED25519_SIGN));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_HKDF));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_CHACHA20));
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_POLY1305));
}
