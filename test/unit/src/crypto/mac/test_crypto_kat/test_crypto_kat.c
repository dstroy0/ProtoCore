// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Data-driven external known-answer tests for the cryptography that ProtoCore calls in idemIP: HMAC-SHA256,
// HMAC-SHA512, AEAD_AES_128_GCM, X25519, Ed25519, HKDF-SHA256, the ChaCha20 block and Poly1305. They run in the
// configuration that src/idemip_capabilities.h gives.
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

#include "memoria_operor/memoria_operor.h"
#include "src/crypto/aead/aes_gcm.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/crypto/cipher/chacha20.h"
#include "src/crypto/hash/sha512.h"
#include "src/crypto/kdf/hkdf.h"
#include "src/crypto/mac/poly1305.h"
#include "src/sha256.h"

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
    embed_u32 l;
    const char *okm;
} KatHkdf;
typedef struct
{
    int tc;
    const char *key;
    embed_u32 counter;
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

#define ROWS(a) (EMBED_SIZEOF(a) / EMBED_SIZEOF((a)[0]))
#define MAXB 2048 // the widest field in the tables: an Ed25519 message runs to 1023 octets

EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 g_work[4096];

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 nib(char c)
{
    return (embed_u8)(c <= '9' ? c - '0' : ((c | 0x20) - 'a' + 10));
}

static embed_word unhex(const char *h, embed_u8 *out)
{
    embed_word n = 0;
    for (; h[0] && h[1]; h += 2)
    {
        out[n++] = (embed_u8)((nib(h[0]) << 4) | nib(h[1]));
    }
    return n;
}

// The record of one row. The two directions have the same one.
static AeadRecord gcm_record(const embed_u8 *key, const embed_u8 *iv, const embed_u8 *aad, embed_word alen,
                             const embed_u8 *in, embed_word len, embed_u8 *out)
{
    const AeadRecord record = {
        .nonce = iv, .nonce_len = IDEMIP_AEAD_NONCE_LEN, .aad = aad, .aad_len = alen, .in = in, .len = len, .out = out};
    TEST_ASSERT_TRUE(aes_gcm.key(g_work, key, 16u));
    return record;
}

// One sealed record. Thus the vector rows below read as one call each.
static void gcm_seal(const embed_u8 *key, const embed_u8 *iv, const embed_u8 *aad, embed_word alen, const embed_u8 *pt,
                     embed_word plen, embed_u8 *ct_out, embed_u8 *tag_out)
{
    const AeadRecord record = gcm_record(key, iv, aad, alen, pt, plen, ct_out);
    TEST_ASSERT_TRUE(aes_gcm.seal(g_work, &record, tag_out));
}

// One opened record, with the verdict as the result.
static embed_bool gcm_open(const embed_u8 *key, const embed_u8 *iv, const embed_u8 *aad, embed_word alen,
                           const embed_u8 *ct, embed_word clen, const embed_u8 *tag, embed_u8 *out)
{
    const AeadRecord record = gcm_record(key, iv, aad, alen, ct, clen, out);
    return aes_gcm.open(g_work, &record, tag);
}

// ---- HMAC (RFC 4231 / Wycheproof) -----------------------------------------
// Compute the whole MAC and compare the leading tag_bits/8 octets to the vector. A valid row must
// match, and an invalid row must not. Thus the case catches an implementation that ignores a short
// or bit-flipped tag.
static void run_hmac(const KatMac *rows, embed_word n, embed_bool is512)
{
    for (embed_word i = 0; i < n; i++)
    {
        const KatMac *v = &rows[i];
        embed_u8 key[MAXB], msg[MAXB], want[64], got[64];
        embed_word klen = unhex(v->key, key);
        embed_word mlen = unhex(v->msg, msg);
        embed_word wlen = unhex(v->tag, want);
        if (is512)
        {
            sha512.hmac_begin(g_work, key, klen);
            sha512.take(g_work, msg, mlen);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = got, .src = sha512.hmac_finish(g_work),
                       .bytes = IDEMIP_SHA512_LEN);
        }
        else
        {
            sha256.hmac_begin(g_work, key, klen);
            sha256.take(g_work, msg, mlen);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = got, .src = sha256.hmac_finish(g_work),
                       .bytes = IDEMIP_SHA256_LEN);
        }
        embed_word cmp = (embed_word)v->tag_bits / 8;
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
    for (embed_word i = 0; i < ROWS(KAT_AES128GCM); i++)
    {
        const KatAead *v = &KAT_AES128GCM[i];
        embed_u8 key[16], iv[12], aad[MAXB], pt[MAXB], ct[MAXB], tag[16];
        embed_u8 sealed[MAXB + 16], opened[MAXB];
        unhex(v->key, key);
        unhex(v->iv, iv);
        embed_word alen = unhex(v->aad, aad);
        embed_word plen = unhex(v->msg, pt);
        embed_word clen = unhex(v->ct, ct);
        unhex(v->tag, tag);

        if (!v->valid)
        {
            TEST_ASSERT_FALSE_MESSAGE(
                gcm_open(key, iv, alen ? aad : EMBED_NULL, alen, clen ? ct : EMBED_NULL, clen, tag, opened), v->tag);
            continue;
        }

        gcm_seal(key, iv, alen ? aad : EMBED_NULL, alen, plen ? pt : EMBED_NULL, plen, sealed, sealed + plen);
        if (clen)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(ct, sealed, clen, v->ct);
        }
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(tag, sealed + plen, 16, v->tag);

        TEST_ASSERT_TRUE_MESSAGE(gcm_open(key, iv, alen ? aad : EMBED_NULL, alen, sealed, plen, sealed + plen, opened),
                                 v->tag);
        if (plen)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(pt, opened, plen, v->msg);
        }

        sealed[plen + 15] ^= 0x80;
        TEST_ASSERT_FALSE_MESSAGE(gcm_open(key, iv, alen ? aad : EMBED_NULL, alen, sealed, plen, sealed + plen, opened),
                                  v->tag);
    }
}

// NIST SP 800-38D sec 6.5: GCTR steps the low 32 bits of the counter block once per 16-octet block.
// None of the table rows reach 256 blocks. Thus the low octet never rolls 0xff -> 0x00 into the one
// above it. 4200 octets is 263 blocks, which forces that carry inside a single seal.
void test_aes128gcm_counter_carry(void)
{
    static const embed_u8 KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const embed_u8 IV[12] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b};
    static embed_u8 pt[4200];
    static embed_u8 sealed[4200 + 16];
    static embed_u8 opened[4200];
    for (embed_word i = 0; i < EMBED_SIZEOF(pt); i++)
    {
        pt[i] = (embed_u8)(i * 131u + 7u);
    }

    gcm_seal(KEY, IV, EMBED_NULL, 0, pt, EMBED_SIZEOF(pt), sealed, sealed + EMBED_SIZEOF(pt));
    TEST_ASSERT_TRUE(gcm_open(KEY, IV, EMBED_NULL, 0, sealed, EMBED_SIZEOF(pt), sealed + EMBED_SIZEOF(pt), opened));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(pt, opened, EMBED_SIZEOF(pt));

    sealed[EMBED_SIZEOF(pt) + 15] ^= 0x80;
    TEST_ASSERT_FALSE(gcm_open(KEY, IV, EMBED_NULL, 0, sealed, EMBED_SIZEOF(pt), sealed + EMBED_SIZEOF(pt), opened));
}

// ---- X25519 ---------------------------------------------------------------
// RFC 7748 sec 6.1: the all-zero value is the outcome of a point of small order, and the call refuses it. Each other
// row has its one right answer. That includes the non-canonical u-coordinates that Wycheproof marks.
void test_x25519(void)
{
    for (embed_word i = 0; i < ROWS(KAT_X25519); i++)
    {
        const KatX25519 *v = &KAT_X25519[i];
        embed_u8 pub[32], priv[32], want[32], got[32];
        unhex(v->pub, pub);
        unhex(v->priv, priv);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(32u, (unsigned)unhex(v->shared, want), v->shared);
        const embed_bool some =
            (embed_bool)(EMBED_CALL(memor.run, MemoriaCfg, .src = want, .bytes = 32u, .val = 0u) != 32u);
        TEST_ASSERT_EQUAL_MESSAGE(some, x25519.shared(g_work, priv, pub, got), v->shared);
        if (some)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, 32, v->shared);
        }
    }
}

// ---- Ed25519 --------------------------------------------------------------
// Each caller tests the length (len == 64) before the crypto, and this case tests it too. Thus a row
// with a signature of the wrong length reaches the same assertion as the rest.
void test_ed25519_verify(void)
{
    for (embed_word i = 0; i < ROWS(KAT_ED25519); i++)
    {
        const KatEd25519 *v = &KAT_ED25519[i];
        embed_u8 pub[32], msg[MAXB], sig[MAXB];
        unhex(v->pub, pub);
        embed_word mlen = unhex(v->msg, msg);
        embed_word slen = unhex(v->sig, sig);
        embed_bool ed25519_ok = ed25519.verify(g_work, pub, msg, mlen, sig);
        embed_bool ok = (slen == IDEMIP_ED25519_SIG_LEN) && ed25519_ok;
        TEST_ASSERT_EQUAL_MESSAGE(v->valid ? EMBED_TRUE : EMBED_FALSE, ok, v->sig);
    }
}

// Signing is deterministic (RFC 8032 sec 5.1.6). Thus the derived public key and the signature are
// both fixed functions of the seed and the message - the SSH host-key signing path.
void test_ed25519_sign(void)
{
    for (embed_word i = 0; i < ROWS(KAT_ED25519_SIGN); i++)
    {
        const KatEd25519Sign *v = &KAT_ED25519_SIGN[i];
        embed_u8 seed[32], want_pub[32], msg[MAXB], want_sig[64], got_pub[32], got_sig[64];
        unhex(v->seed, seed);
        unhex(v->pub, want_pub);
        unhex(v->sig, want_sig);
        embed_word mlen = unhex(v->msg, msg);
        ed25519.public_key(g_work, seed, got_pub);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want_pub, got_pub, 32, v->pub);
        ed25519.sign(g_work, seed, msg, mlen, got_sig);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want_sig, got_sig, 64, v->sig);
    }
}

// ---- HKDF-SHA256 (RFC 5869 Appendix A) ------------------------------------
// Extract: PRK = HMAC-SHA256(salt, IKM).
void test_hkdf_extract(void)
{
    for (embed_word i = 0; i < ROWS(KAT_HKDF); i++)
    {
        const KatHkdf *v = &KAT_HKDF[i];
        embed_u8 salt[MAXB], ikm[MAXB], want[32], got[32];
        embed_word slen = unhex(v->salt, salt);
        embed_word ilen = unhex(v->ikm, ikm);
        unhex(v->prk, want);
        TEST_ASSERT_TRUE(hkdf.extract(g_work, IDEMIP_SHA256_LEN, slen ? salt : EMBED_NULL, slen, ikm, ilen, got));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, 32, v->prk);
    }
}

// Expand: OKM = T(1) | T(2) | ..., T(i) = HMAC(PRK, T(i-1) | info | i). Appendix A.2 asks for 82
// octets, three SHA-256 blocks. Of the published vectors, only it runs the T(i) chain.
void test_hkdf_expand(void)
{
    for (embed_word i = 0; i < ROWS(KAT_HKDF); i++)
    {
        const KatHkdf *v = &KAT_HKDF[i];
        embed_u8 prk[32], info[MAXB], want[MAXB], got[MAXB];
        unhex(v->prk, prk);
        embed_word ilen = unhex(v->info, info);
        embed_word wlen = unhex(v->okm, want);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(v->l, (embed_u32)wlen, v->okm);
        TEST_ASSERT_TRUE(hkdf.expand(g_work, IDEMIP_SHA256_LEN, prk, ilen ? info : EMBED_NULL, ilen, got, wlen));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, wlen, v->okm);
    }
}

// RFC 5869 sec 2.3 caps L at 255*HashLen: the block counter is one octet and has no encoding past
// that. Thus a larger request must produce no key material and not blocks that repeat.
void test_hkdf_expand_length_bound(void)
{
    static embed_u8 out[256 * 32];
    embed_u8 prk[32];
    unhex(KAT_HKDF[0].prk, prk);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(out)));
    TEST_ASSERT_TRUE(hkdf.expand(g_work, IDEMIP_SHA256_LEN, prk, EMBED_NULL, 0, out, (embed_word)255 * 32));
    TEST_ASSERT_NOT_EQUAL(0xAA, out[0]);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(hkdf.expand(g_work, IDEMIP_SHA256_LEN, prk, EMBED_NULL, 0, out, (embed_word)255 * 32 + 1));
    TEST_ASSERT_EACH_EQUAL_HEX8(0xAA, out, EMBED_SIZEOF(out));
}

// ---- ChaCha20 (RFC 8439 sec 2.4.2) and Poly1305 (sec 2.5.2) ---------------
void test_chacha20_block(void)
{
    for (embed_word i = 0; i < ROWS(KAT_CHACHA20); i++)
    {
        const KatChacha *v = &KAT_CHACHA20[i];
        embed_u8 key[32], nonce[12], want[64], got[64];
        unhex(v->key, key);
        unhex(v->nonce, nonce);
        unhex(v->keystream, want);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = got, .val = 0, .bytes = EMBED_SIZEOF(got));
        TEST_ASSERT_TRUE(chacha20.key(g_work, key, nonce, EMBED_SIZEOF(nonce)));
        TEST_ASSERT_TRUE(chacha20.crypt(g_work, v->counter, got, got, EMBED_SIZEOF(got)));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, 64, v->keystream);
    }
}

void test_poly1305(void)
{
    for (embed_word i = 0; i < ROWS(KAT_POLY1305); i++)
    {
        const KatPoly *v = &KAT_POLY1305[i];
        embed_u8 key[32], msg[MAXB], want[16];
        unhex(v->key, key);
        embed_word mlen = unhex(v->msg, msg);
        unhex(v->tag, want);
        poly1305.begin(g_work, key);
        poly1305.take(g_work, msg, mlen);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, poly1305.finish(g_work), 16, v->tag);
    }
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
