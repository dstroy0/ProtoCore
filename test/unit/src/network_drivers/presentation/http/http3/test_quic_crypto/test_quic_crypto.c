// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for QUIC packet protection
// (network_drivers/presentation/http/http3/quic_crypto.h, RFC 9001 sec 5).
//
// RFC 9001 Appendix A publishes a complete, real handshake. It gives the Initial salt and each derived secret
// (A.1), and the client Initial packet with its header-protection sample and mask (A.2). It gives the whole server
// Initial packet in the clear and protected (A.3), and a Retry integrity tag (A.4).
//
// The main case is test_rfc9001_a3_server_initial. It protects the unprotected header and frames of the RFC, and
// requires all 135 octets of the protected packet of the RFC. Thus the AEAD nonce, the associated data, the offset
// of the header-protection sample and the mask must all be right at once. FIPS 197 Appendix C.1 and Test Case 4 of
// the GCM specification check the AES and GCM primitives under them.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
#include "server/core/worker/worker.h"
#include "spatium/spatium.h"
#include "src/crypto/aead/aes_gcm.h" // aes_gcm: the AEAD of the records
#include "src/crypto/kdf/hkdf.h"
#include "src/sha256.h"

#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero
#include <unity.h>

static embed_u8 quic_crypto_work[16]; // the borrow an entry takes; QuicCrypto never reads it

static embed_u8 tw[4096]; // the borrow every namespace call in this suite runs out of

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_work[PROTOCORE_QUIC_KEYS_BORROW];
static embed_u8 g_pkt[2048];
static embed_u8 g_plain[2048];

// Decode a hex string into @p buf, and skip each character that is not a hex digit. Return the octet count.
static embed_word hx(const char *s, embed_u8 *buf, embed_word cap)
{
    embed_word n = 0;
    int hi = -1;
    for (; *s; s++)
    {
        int v;
        if (*s >= '0' && *s <= '9')
        {
            v = *s - '0';
        }
        else if (*s >= 'a' && *s <= 'f')
        {
            v = *s - 'a' + 10;
        }
        else if (*s >= 'A' && *s <= 'F')
        {
            v = *s - 'A' + 10;
        }
        else
        {
            continue;
        }
        if (hi < 0)
        {
            hi = v;
        }
        else
        {
            TEST_ASSERT_TRUE(n < cap);
            buf[n++] = (embed_u8)((hi << 4) | v);
            hi = -1;
        }
    }
    TEST_ASSERT_EQUAL_INT(-1, hi);
    return n;
}

// The outcome of the last call of the AEAD.
static embed_bool g_aead_ok;

// One AEAD context for the tests, with a new key for each use. Thus a backend that attaches vendor state to a
// context does not collect one for each vector.
static embed_u8 g_gcm_ws[IDEMIP_AES_GCM_WORK_BYTES] __attribute__((aligned(8)));
static embed_bool g_gcm_live = EMBED_FALSE;

static embed_u8 *gcm(const embed_u8 *key)
{
    if (g_gcm_live)
    {
        mmgr_buf_zero(g_gcm_ws, IDEMIP_AES_GCM_WORK_BYTES);
    }
    g_gcm_live = EMBED_TRUE;
    g_aead_ok = aes_gcm.key(g_gcm_ws, key, IDEMIP_AES128_KEY_LEN);
    return g_gcm_ws;
}

// The derived AEAD context is opaque. Thus the test compares its output with the output of a context
// from the key that the RFC publishes.
static void same_aead_key(const embed_u8 expect_key[16], embed_u8 *derived_ctx)
{
    static embed_u8 ref_ws[IDEMIP_AES_GCM_WORK_BYTES] __attribute__((aligned(8)));
    embed_u8 nonce[12] = {0};
    embed_u8 pt[16] = {0};
    embed_u8 c1[16], t1[16], c2[16], t2[16];
    g_aead_ok = aes_gcm.key(ref_ws, expect_key, IDEMIP_AES128_KEY_LEN);
    embed_u8 *ref = ref_ws;
    g_aead_ok = aes_gcm.seal(ref,
                             &(AeadRecord){.nonce = nonce,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = EMBED_NULL,
                                           .aad_len = 0,
                                           .in = pt,
                                           .len = EMBED_SIZEOF(pt),
                                           .out = c1},
                             t1);
    g_aead_ok = aes_gcm.seal(derived_ctx,
                             &(AeadRecord){.nonce = nonce,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = EMBED_NULL,
                                           .aad_len = 0,
                                           .in = pt,
                                           .len = EMBED_SIZEOF(pt),
                                           .out = c2},
                             t2);
    TEST_ASSERT_EQUAL_MEMORY(c1, c2, 16);
    TEST_ASSERT_EQUAL_MEMORY(t1, t2, 16);
    mmgr_buf_zero(ref, IDEMIP_AES_GCM_WORK_BYTES);
}

// The header-protection context likewise: compare the mask block it produces.
static void same_hp_key(const embed_u8 expect_key[16], embed_u8 *derived_ctx)
{
    static embed_u8 ref[IDEMIP_AES_GCM_WORK_BYTES] __attribute__((aligned(8)));
    embed_u8 block[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    embed_u8 m1[16], m2[16];
    (void)aes.key(ref, expect_key, IDEMIP_AES128_KEY_LEN); // the key length is right
    aes.encrypt(ref, block, m1, 1u);
    aes.encrypt(derived_ctx, block, m2, 1u);
    TEST_ASSERT_EQUAL_MEMORY(m1, m2, 16);
    mmgr_buf_zero(ref, IDEMIP_AES128_WORK_BYTES);
}

// FIPS 197 Appendix C.1 (AES-128) publishes one worked example: PLAINTEXT
// 00112233445566778899aabbccddeeff under KEY 000102030405060708090a0b0c0d0e0f gives CIPHERTEXT
// 69c4e0d86a7b0430d8cdb78070b4c55a. Header protection is exactly this block operation.
void test_fips197_aes128_block(void)
{
    embed_u8 key[16], in[16], want[16], out[16];
    hx("000102030405060708090a0b0c0d0e0f", key, EMBED_SIZEOF(key));
    hx("00112233445566778899aabbccddeeff", in, EMBED_SIZEOF(in));
    hx("69c4e0d86a7b0430d8cdb78070b4c55a", want, EMBED_SIZEOF(want));

    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg,
                             .buf = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES,
                                                                                              protocore_secure_owner()),
                             .cap = IDEMIP_AES_GCM_WORK_BYTES);
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));
    (void)aes.key(w.buf, key, IDEMIP_AES128_KEY_LEN); // the key length is right
    aes.encrypt(w.buf, in, out, 1u);
    mmgr_buf_zero(w.buf, IDEMIP_AES128_WORK_BYTES);
    protocore_secure_guard()->buf_release(w.buf, protocore_secure_owner());
    TEST_ASSERT_EQUAL_MEMORY(want, out, 16);
}

// Test Case 4 of the GCM specification (McGrew and Viega, "The Galois/Counter Mode of Operation
// (GCM)"). Its plaintext is not block aligned, and it has 20 octets of additional authenticated
// data. Each QUIC packet has that shape.
void test_gcm_test_case_4(void)
{
    embed_u8 key[16], iv[12], pt[60], aad[20], want_ct[60], want_tag[16];
    hx("feffe9928665731c6d6a8f9467308308", key, EMBED_SIZEOF(key));
    hx("cafebabefacedbaddecaf888", iv, EMBED_SIZEOF(iv));
    hx("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
       "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
       pt, EMBED_SIZEOF(pt));
    hx("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad, EMBED_SIZEOF(aad));
    hx("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
       "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
       want_ct, EMBED_SIZEOF(want_ct));
    hx("5bc94fbc3221a5db94fae95ae7121a47", want_tag, EMBED_SIZEOF(want_tag));

    embed_u8 sealed[60 + 16];
    g_aead_ok = aes_gcm.seal(gcm(key),
                             &(AeadRecord){.nonce = iv,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = aad,
                                           .aad_len = EMBED_SIZEOF(aad),
                                           .in = pt,
                                           .len = EMBED_SIZEOF(pt),
                                           .out = sealed},
                             sealed + 60);
    TEST_ASSERT_EQUAL_MEMORY(want_ct, sealed, 60);
    TEST_ASSERT_EQUAL_MEMORY(want_tag, sealed + 60, 16);

    embed_u8 opened[60];
    g_aead_ok = aes_gcm.open(gcm(key),
                             &(AeadRecord){.nonce = iv,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = aad,
                                           .aad_len = EMBED_SIZEOF(aad),
                                           .in = sealed,
                                           .len = 60,
                                           .out = opened},
                             sealed + 60);
    TEST_ASSERT_TRUE(g_aead_ok);
    TEST_ASSERT_EQUAL_MEMORY(pt, opened, 60);

    // one flipped ciphertext bit must fail the tag check, and a failed open must write nothing
    sealed[0] ^= 0x01;
    g_aead_ok = aes_gcm.open(gcm(key),
                             &(AeadRecord){.nonce = iv,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = aad,
                                           .aad_len = EMBED_SIZEOF(aad),
                                           .in = sealed,
                                           .len = 60,
                                           .out = opened},
                             sealed + 60);
    TEST_ASSERT_FALSE(g_aead_ok);
    // and one flipped associated-data bit too, because the tag covers the header
    sealed[0] ^= 0x01;
    aad[0] ^= 0x01;
    g_aead_ok = aes_gcm.open(gcm(key),
                             &(AeadRecord){.nonce = iv,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = aad,
                                           .aad_len = EMBED_SIZEOF(aad),
                                           .in = sealed,
                                           .len = 60,
                                           .out = opened},
                             sealed + 60);
    TEST_ASSERT_FALSE(g_aead_ok);
}

// RFC 9001 sec 5.2 gives the version-1 Initial salt. Appendix A.1 gives the value of its extract for
// the connection ID 0x8394c8f03e515708, and each traffic secret that expands from it.
void test_rfc9001_a1_initial_secret_chain(void)
{
    embed_u8 salt[20], dcid[8], want_initial[32], want_client[32], want_server[32];
    hx("38762cf7f55934b34d179ae6a4c80cadccbb7f0a", salt, EMBED_SIZEOF(salt));
    hx("8394c8f03e515708", dcid, EMBED_SIZEOF(dcid));
    hx("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44", want_initial, 32);
    hx("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea", want_client, 32);
    hx("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b", want_server, 32);

    embed_u8 initial[32], client[32], server[32];
    (void)hkdf.extract(g_work, IDEMIP_SHA256_LEN, salt, EMBED_SIZEOF(salt), dcid, EMBED_SIZEOF(dcid), initial);
    TEST_ASSERT_EQUAL_MEMORY(want_initial, initial, 32);

    TEST_ASSERT_TRUE(hkdf.expand_label(g_work, IDEMIP_SHA256_LEN,
                                       &(HkdfLabel){.secret = initial, .prefix = "tls13 ", .label = "client in"},
                                       client, 32u));
    TEST_ASSERT_TRUE(hkdf.expand_label(g_work, IDEMIP_SHA256_LEN,
                                       &(HkdfLabel){.secret = initial, .prefix = "tls13 ", .label = "server in"},
                                       server, 32u));
    TEST_ASSERT_EQUAL_MEMORY(want_client, client, 32);
    TEST_ASSERT_EQUAL_MEMORY(want_server, server, 32);
}

// RFC 9001 A.1 also prints the three packet-protection values each direction expands to, under the
// sec 5.1 labels "quic key", "quic iv" and "quic hp".
void test_rfc9001_a1_packet_keys(void)
{
    embed_u8 dcid[8], ck[16], civ[12], chp[16], sk[16], siv[12], shp[16];
    hx("8394c8f03e515708", dcid, EMBED_SIZEOF(dcid));
    hx("1f369613dd76d5467730efcbe3b1a22d", ck, EMBED_SIZEOF(ck));
    hx("fa044b2f42a3fd3b46fb255c", civ, EMBED_SIZEOF(civ));
    hx("9f50449e04a0e810283a1e9933adedd2", chp, EMBED_SIZEOF(chp));
    hx("cf3a5331653c364c88f0f379b6067e37", sk, EMBED_SIZEOF(sk));
    hx("0ac1493ca1905853b0bba03e", siv, EMBED_SIZEOF(siv));
    hx("c206b8d9b9f0f37644430b490eeaa314", shp, EMBED_SIZEOF(shp));

    QuicInitialSecrets s;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, g_work, dcid, EMBED_SIZEOF(dcid), &s);
    TEST_ASSERT_EQUAL_MEMORY(civ, s.client.iv, 12);
    TEST_ASSERT_EQUAL_MEMORY(siv, s.server.iv, 12);
    same_aead_key(ck, s.client.gcm);
    same_aead_key(sk, s.server.gcm);
    same_hp_key(chp, s.client.header_key);
    same_hp_key(shp, s.server.header_key);
}

// RFC 9001 A.3, whole. It prints the unprotected header, the frames that the server sends and the
// final protected packet. The protect of the first must give the second octet for octet. The
// unprotect of that must give the frames back with packet number 1.
void test_rfc9001_a3_server_initial(void)
{
    static const char *const HDR = "c1000000010008f067a5502a4262b50040750001";
    static const char *const FRAMES = "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
                                      "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
                                      "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
                                      "020304";
    static const char *const PROTECTED = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
                                         "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
                                         "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
                                         "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
                                         "2158407dd074ee";
    embed_u8 dcid[8], want[256];
    hx("8394c8f03e515708", dcid, EMBED_SIZEOF(dcid));
    embed_word want_len = hx(PROTECTED, want, EMBED_SIZEOF(want));
    TEST_ASSERT_EQUAL_UINT(135u, want_len);

    QuicInitialSecrets s;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, g_work, dcid, EMBED_SIZEOF(dcid), &s);

    embed_word hdr_len = hx(HDR, g_pkt, EMBED_SIZEOF(g_pkt));
    TEST_ASSERT_EQUAL_UINT(20u, hdr_len);
    embed_word frames_len = hx(FRAMES, g_pkt + hdr_len, EMBED_SIZEOF(g_pkt) - hdr_len);
    TEST_ASSERT_EQUAL_UINT(99u, frames_len);

    // the header's Length field is 0x4075, a 2-octet varint holding 117 = 2 packet-number octets +
    // 99 frame octets + the 16-octet tag. Thus the packet number starts at offset 18
    embed_word quic_crypto_n = QuicCrypto.packet_protect(quic_crypto_work, g_pkt, EMBED_SIZEOF(g_pkt), 18, 2, 1,
                                                         frames_len, &s.server, EMBED_TRUE);
    embed_word n = quic_crypto_n;
    TEST_ASSERT_EQUAL_UINT(135u, n);
    TEST_ASSERT_EQUAL_MEMORY(want, g_pkt, 135);

    // and back: the protected packet opens to the same frames under packet number 1
    embed_u64 pn = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_pkt), .src = (want), .bytes = (want_len));
    quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, g_pkt, 18, 0x75, 0, &s.server, EMBED_TRUE, g_plain, &pn);
    embed_word pt = quic_crypto_n;
    TEST_ASSERT_EQUAL_UINT(99u, pt);
    TEST_ASSERT_EQUAL_HEX64(1u, pn);
    embed_u8 frames[128];
    (void)hx(FRAMES, frames, EMBED_SIZEOF(frames));
    TEST_ASSERT_EQUAL_MEMORY(frames, g_plain, 99);
}

// RFC 9001 A.2, the client Initial. Its payload is the printed CRYPTO frame, then PADDING frames to
// 1162 octets. The RFC gives the protected header and the 16-octet sample from the start of the
// protected payload. Thus the test checks both, and does not hold all 1200 octets.
void test_rfc9001_a2_client_initial(void)
{
    static const char *const HDR = "c300000001088394c8f03e5157080000449e00000002";
    static const char *const CRYPTO_FRAME = "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868"
                                            "04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578"
                                            "616d706c652e636f6dff01000100000a 00080006001d00170018001000070005"
                                            "04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba"
                                            "baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400"
                                            "0d0010000e0403050306030203080408 050806002d00020101001c0002400100"
                                            "3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000"
                                            "75300901100f088394c8f03e51570806 048000ffff";
    embed_u8 dcid[8];
    hx("8394c8f03e515708", dcid, EMBED_SIZEOF(dcid));

    QuicInitialSecrets s;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, g_work, dcid, EMBED_SIZEOF(dcid), &s);

    embed_word hdr_len = hx(HDR, g_pkt, EMBED_SIZEOF(g_pkt));
    TEST_ASSERT_EQUAL_UINT(22u, hdr_len);
    embed_word crypto_len = hx(CRYPTO_FRAME, g_pkt + hdr_len, EMBED_SIZEOF(g_pkt) - hdr_len);
    TEST_ASSERT_EQUAL_UINT(245u, crypto_len);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_pkt + hdr_len + crypto_len), .val = (embed_u8)(0),
               .bytes = (1162 - crypto_len)); // PADDING frames are zero octets

    // Length 0x449e = 1182 = 4 packet-number octets + 1162 payload + 16 tag. Thus pn_offset is 18
    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, g_pkt, EMBED_SIZEOF(g_pkt), 18, 4, 2, 1162, &s.client, EMBED_TRUE);
    embed_word n = quic_crypto_n;
    TEST_ASSERT_EQUAL_UINT(1200u, n);

    // "header = c000000001088394c8f03e5157080000449e7b9aec34"
    embed_u8 want_hdr[22];
    hx("c000000001088394c8f03e5157080000449e7b9aec34", want_hdr, EMBED_SIZEOF(want_hdr));
    TEST_ASSERT_EQUAL_MEMORY(want_hdr, g_pkt, 22);

    // "sample = d1b1c98dd7689fb8ec11d242b123dc9b" - the first 16 octets of the protected payload
    embed_u8 want_sample[16];
    hx("d1b1c98dd7689fb8ec11d242b123dc9b", want_sample, EMBED_SIZEOF(want_sample));
    TEST_ASSERT_EQUAL_MEMORY(want_sample, g_pkt + 22, 16);

    embed_u64 pn = 0;
    quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, g_pkt, 18, 0x49e, 0, &s.client, EMBED_TRUE, g_plain, &pn);
    embed_word pt = quic_crypto_n;
    TEST_ASSERT_EQUAL_UINT(1162u, pt);
    TEST_ASSERT_EQUAL_HEX64(2u, pn);
    embed_u8 frame[256];
    (void)hx(CRYPTO_FRAME, frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_EQUAL_MEMORY(frame, g_plain, 245);
    for (embed_word i = 245; i < 1162; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, g_plain[i]);
    }
}

// RFC 9001 A.4 prints a Retry packet. Its last 16 octets are the integrity tag of the Retry
// Pseudo-Packet (sec 5.8). The associated data of that tag begins with the original Destination
// Connection ID, which the Retry itself does not carry.
void test_rfc9001_a4_retry_integrity_tag(void)
{
    embed_u8 retry[64], odcid[8], tag[16];
    embed_word retry_len =
        hx("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba", retry, EMBED_SIZEOF(retry));
    TEST_ASSERT_EQUAL_UINT(36u, retry_len);
    hx("8394c8f03e515708", odcid, EMBED_SIZEOF(odcid));

    QuicCrypto.retry_integrity_tag(quic_crypto_work, odcid, EMBED_SIZEOF(odcid), retry, retry_len - 16, tag);
    TEST_ASSERT_EQUAL_MEMORY(retry + retry_len - 16, tag, 16);

    // the tag covers the ODCID. Thus a Retry bound to a different original connection fails
    embed_u8 other[8];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (other), .src = (odcid), .bytes = (EMBED_SIZEOF(other)));
    other[0] ^= 0x01;
    embed_u8 tag2[16];
    QuicCrypto.retry_integrity_tag(quic_crypto_work, other, EMBED_SIZEOF(other), retry, retry_len - 16, tag2);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (tag), .other = (tag2), .bytes = (16))) != 0);
}

// The size of the largest borrow that the secure pool can give now.
static embed_word secure_room(void)
{
    embed_word lo = 0u;
    embed_word hi = protocore_secure_guard()->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_secure_guard()->temporary_buf_alloc(mid, protocore_secure_owner());
        protocore_secure_guard()->buf_release(p, protocore_secure_owner());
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

// The Retry key gets its AES-GCM context from the secure pool. With no room for it, the tag is all zero, as for a bad
// input. Thus the peer drops the Retry, and the tag of RFC 9001 A.4 comes back when the pool has room again.
void test_a_full_secure_pool_gives_a_zero_retry_tag(void)
{
    embed_u8 retry[64];
    embed_u8 odcid[8];
    const embed_word retry_len =
        hx("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba", retry, EMBED_SIZEOF(retry));
    hx("8394c8f03e515708", odcid, EMBED_SIZEOF(odcid));
    embed_u8 tag[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tag, .val = 0xA5, .bytes = EMBED_SIZEOF(tag));

    void *const hog = protocore_secure_guard()->temporary_buf_alloc(secure_room(), protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(hog);
    QuicCrypto.retry_integrity_tag(quic_crypto_work, odcid, EMBED_SIZEOF(odcid), retry, retry_len - 16u, tag);
    protocore_secure_guard()->buf_release(hog, protocore_secure_owner());
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(tag),
                             EMBED_CALL(memor.run, MemoriaCfg, .src = tag, .bytes = EMBED_SIZEOF(tag), .val = 0));

    QuicCrypto.retry_integrity_tag(quic_crypto_work, odcid, EMBED_SIZEOF(odcid), retry, retry_len - 16u, tag);
    TEST_ASSERT_EQUAL_MEMORY(retry + retry_len - 16u, tag, 16);
}

// The unprotect refuses a changed packet, and does not decrypt it. Each octet of the protected packet
// is in the associated data or the ciphertext of the AEAD.
void test_tampered_packet_fails_authentication(void)
{
    embed_u8 dcid[8], pkt[256];
    hx("8394c8f03e515708", dcid, EMBED_SIZEOF(dcid));
    QuicInitialSecrets s;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, g_work, dcid, EMBED_SIZEOF(dcid), &s);

    embed_word want_len = hx("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
                             "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
                             "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
                             "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
                             "2158407dd074ee",
                             pkt, EMBED_SIZEOF(pkt));
    TEST_ASSERT_EQUAL_UINT(135u, want_len);

    // a flipped octet in the connection ID, in the associated data
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_pkt), .src = (pkt), .bytes = (want_len));
    g_pkt[10] ^= 0x01;
    embed_word quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, g_pkt, 18, 0x75, 0, &s.server, EMBED_TRUE, g_plain, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT((embed_word)-1, quic_crypto_n);

    // a flipped octet in the ciphertext
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_pkt), .src = (pkt), .bytes = (want_len));
    g_pkt[40] ^= 0x01;
    quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, g_pkt, 18, 0x75, 0, &s.server, EMBED_TRUE, g_plain, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT((embed_word)-1, quic_crypto_n);

    // a flipped octet in the authentication tag
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_pkt), .src = (pkt), .bytes = (want_len));
    g_pkt[want_len - 1] ^= 0x01;
    quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, g_pkt, 18, 0x75, 0, &s.server, EMBED_TRUE, g_plain, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT((embed_word)-1, quic_crypto_n);
}

// Bounds: a packet number outside the 1..4 octets of RFC 9000 sec 17.2 has no encoding. The protect
// refuses a destination too small for header + payload + tag. The unprotect refuses a Length field
// too small for the header-protection sample and a tag.
void test_parameter_bounds(void)
{
    embed_u8 dcid[8];
    hx("8394c8f03e515708", dcid, EMBED_SIZEOF(dcid));
    QuicInitialSecrets s;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, g_work, dcid, EMBED_SIZEOF(dcid), &s);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_pkt), .val = (embed_u8)(0), .bytes = (64));
    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, g_pkt, EMBED_SIZEOF(g_pkt), 18, 0, 1, 8, &s.server, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(0u, quic_crypto_n);
    quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, g_pkt, EMBED_SIZEOF(g_pkt), 18, 5, 1, 8, &s.server, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(0u, quic_crypto_n);
    // 18 + 2 + 8 + 16 = 44 octets needed
    quic_crypto_n = QuicCrypto.packet_protect(quic_crypto_work, g_pkt, 43, 18, 2, 1, 8, &s.server, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(0u, quic_crypto_n);
    quic_crypto_n = QuicCrypto.packet_protect(quic_crypto_work, g_pkt, 44, 18, 2, 1, 8, &s.server, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(44u, quic_crypto_n);

    quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, g_pkt, 18, 19, 0, &s.server, EMBED_TRUE, g_plain, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT((embed_word)-1, quic_crypto_n);
}

// A 1-RTT short header masks five bits of the first octet (RFC 9001 sec 5.4.1). The Packet Number
// Length of the short header has two bits, with the Key Phase above them. Thus protect and unprotect
// must agree on the form, and a round trip shows that they do.
void test_short_header_round_trip(void)
{
    embed_u8 dcid[8], payload[16];
    hx("8394c8f03e515708", dcid, EMBED_SIZEOF(dcid));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (payload), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(payload)));
    QuicInitialSecrets s;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, g_work, dcid, EMBED_SIZEOF(dcid), &s);

    // 0x42: short form, Fixed Bit, 3-octet packet number; then a 4-octet connection id
    g_pkt[0] = 0x42;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_pkt + 1), .val = (embed_u8)(0x11), .bytes = (4));
    g_pkt[5] = 0x00;
    g_pkt[6] = 0xbf;
    g_pkt[7] = 0xf4;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_pkt + 8), .src = (payload), .bytes = (EMBED_SIZEOF(payload)));

    embed_word quic_crypto_n = QuicCrypto.packet_protect(quic_crypto_work, g_pkt, EMBED_SIZEOF(g_pkt), 5, 3,
                                                         0x2700bff4ULL, EMBED_SIZEOF(payload), &s.server, EMBED_FALSE);
    embed_word n = quic_crypto_n;
    TEST_ASSERT_EQUAL_UINT(8u + 16u + 16u, n);
    TEST_ASSERT_TRUE(g_pkt[0] != 0x42); // the protect masks the first octet

    embed_u64 pn = 0;
    quic_crypto_n = QuicCrypto.packet_unprotect(quic_crypto_work, g_pkt, 5, 3 + 16 + 16, 0x2700bff3ULL, &s.server,
                                                EMBED_FALSE, g_plain, &pn);
    embed_word pt = quic_crypto_n;
    TEST_ASSERT_EQUAL_UINT(16u, pt);
    TEST_ASSERT_EQUAL_HEX64(0x2700bff4ULL, pn);
    TEST_ASSERT_EQUAL_MEMORY(payload, g_plain, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_HEX8(0x42, g_pkt[0]); // and unmasked again
}

void test_no_octet_of_a_secret_stays_in_the_region_of_the_keys(void)
{
    static EMBED_ALIGN(IDEMIP_ALIGN) embed_u8 region[PROTOCORE_QUIC_KEYS_BORROW];
    static const embed_u8 DCID[8] = {0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08};
    static QuicInitialSecrets secrets;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = region, .val = 0xA5u, .bytes = EMBED_SIZEOF(region));
    QuicCrypto.derive_initial_secrets(quic_crypto_work, region, DCID, EMBED_SIZEOF(DCID), &secrets);
    for (embed_word at = 0u; at < IDEMIP_HKDF_WORK_BYTES + 2u * IDEMIP_AES128_KEY_LEN; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, region[at]);
    }
}
