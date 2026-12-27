// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DTLS 1.3 record layer
// (network_drivers/presentation/security/dtls/dtls_record.h).
//
// RFC 9147 sec 4 Figure 3 lays the unified header out bit by bit: "0 0 1 C S L E E". Its sec 4.2.3 then encrypts the
// sequence number in place, with a mask taken from the ciphertext. Those two together are the main pair.
//
// The case test_rfc9147_4_unified_header reads every one of those bits from a sealed record. The case
// test_rfc9147_4_2_3_sequence_number_encryption shows that the on-wire sequence number is not the real one, and that
// the receiver still reconstructs it. With no test of both, a peer that conforms can reject the records, or the records
// leak the counter that a datagram protocol hides.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_record/dtls_record.h"

#include <unity.h>

static embed_u8 dtls_record_work[16]; // the borrow an entry takes; DtlsRecord never reads it

static DtlsRecordKeys g_keys;
static embed_u8 g_out[512];

// A 32-byte traffic secret. Arbitrary: every expectation below is a property of the record layout
// or a round trip, never a value copied out of some other implementation.
static const embed_u8 SECRET[32] = {0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3,
                                    0xab, 0xf4, 0x5e, 0x2d, 0x8f, 0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5,
                                    0x2e, 0x96, 0x00, 0x74, 0x6a, 0x0e, 0x27, 0xa5, 0x5a, 0x21};
static const embed_u8 MSG[24] = "the quick brown fox jump";

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_keys), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_keys)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(g_out)));
    DtlsRecord.keys_derive(dtls_record_work, &g_keys, DTLS_CIPHER_AES_128_GCM_SHA256, 3, SECRET);
}
void tearDown(void)
{
}

// RFC 9147 sec 4, Figure 2 gives the DTLSPlaintext struct below. The legacy_record_version is {254, 253} for all
// records except the initial ClientHello.
//
// `struct { ContentType type; ProtocolVersion legacy_record_version; uint16 epoch = 0; ... }`
//
// The rest is `uint48 sequence_number; uint16 length; opaque fragment[...];`.
void test_rfc9147_4_plaintext_record_layout(void)
{
    embed_word dtls_record_n =
        DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0x0102, 0x0000AABBCCDDull, MSG,
                                   EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out));
    embed_word n = dtls_record_n;
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_DTLS_PLAINTEXT_HDR_LEN + EMBED_SIZEOF(MSG), n);

    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DTLS_CT_HANDSHAKE, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFE, g_out[1]); // {254, 253} = DTLS 1.2
    TEST_ASSERT_EQUAL_HEX8(0xFD, g_out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x01, g_out[3]); // epoch, big-endian
    TEST_ASSERT_EQUAL_HEX8(0x02, g_out[4]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[5]); // uint48 sequence_number, big-endian
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[6]);
    TEST_ASSERT_EQUAL_HEX8(0xAA, g_out[7]);
    TEST_ASSERT_EQUAL_HEX8(0xBB, g_out[8]);
    TEST_ASSERT_EQUAL_HEX8(0xCC, g_out[9]);
    TEST_ASSERT_EQUAL_HEX8(0xDD, g_out[10]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[11]); // uint16 length
    TEST_ASSERT_EQUAL_HEX8(EMBED_SIZEOF(MSG), g_out[12]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(MSG, g_out + PROTOCORE_DTLS_PLAINTEXT_HDR_LEN, EMBED_SIZEOF(MSG));

    DtlsPlaintext view;
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, g_out, n, &view);
    TEST_ASSERT_EQUAL_UINT(n, dtls_record_n);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DTLS_CT_HANDSHAKE, view.content_type);
    TEST_ASSERT_EQUAL_HEX16(0x0102, view.epoch);
    TEST_ASSERT_EQUAL_UINT64(0x0000AABBCCDDull, view.seq);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(MSG), view.frag_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(MSG, view.fragment, EMBED_SIZEOF(MSG));
}

// sec 4: a receiver MUST ignore legacy_record_version for all purposes, and the initial ClientHello can carry {254,
// 255}. A parser that checks it refuses a legal ClientHello.
void test_legacy_record_version_is_ignored(void)
{
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, MSG,
                                                          EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out));
    embed_word n = dtls_record_n;
    g_out[1] = 0xFE;
    g_out[2] = 0xFF; // {254, 255}, the compatibility form

    DtlsPlaintext view;
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, g_out, n, &view);
    TEST_ASSERT_EQUAL_UINT(n, dtls_record_n);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(MSG), view.frag_len);

    g_out[1] = 0x00;
    g_out[2] = 0x00; // nonsense, still ignored
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, g_out, n, &view);
    TEST_ASSERT_EQUAL_UINT(n, dtls_record_n);
}

// A datagram shorter than the header, or shorter than the length field claims, is not a record. Bytes after the record
// belong to the next one in the same datagram. Sec 4: one transport datagram can include several records.
void test_plaintext_parse_bounds(void)
{
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_ACK, 0, 1, MSG,
                                                          EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out));
    embed_word n = dtls_record_n;
    DtlsPlaintext view;

    for (embed_word take = 0; take < n; take++)
    {
        embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, g_out, take, &view);
        TEST_ASSERT_EQUAL_UINT(0u, dtls_record_n);
    }
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, g_out, n, &view);
    TEST_ASSERT_EQUAL_UINT(n, dtls_record_n);
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, g_out, n + 40, &view);
    TEST_ASSERT_EQUAL_UINT(n, dtls_record_n);

    // A destination too small writes nothing.
    dtls_record_n =
        DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_ACK, 0, 1, MSG, EMBED_SIZEOF(MSG), g_out, n - 1);
    TEST_ASSERT_EQUAL_UINT(0u, dtls_record_n);
    dtls_record_n =
        DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_ACK, 0, 1, MSG, EMBED_SIZEOF(MSG), g_out, n);
    TEST_ASSERT_EQUAL_UINT(n, dtls_record_n);
}

// RFC 9147 sec 4 Figure 3: "|0|0|1|C|S|L|E E|". This build sets S (16-bit sequence number) and L (length present). It
// leaves C clear when the caller gives no connection id. It puts the low two bits of the epoch in E E. The header is
// then byte0 || seq16 || length16.
void test_rfc9147_4_unified_header(void)
{
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, 0x1234, PROTOCORE_DTLS_CT_APPLICATION_DATA,
                                                  MSG, EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    embed_word n = dtls_record_n;
    const embed_word hdr_len = 1 + 2 + 2;
    const embed_word enc_len = EMBED_SIZEOF(MSG) + 1 + PROTOCORE_DTLS_TAG_LEN;
    TEST_ASSERT_EQUAL_UINT(hdr_len + enc_len, n);

    TEST_ASSERT_EQUAL_HEX8(0x20, g_out[0] & 0xE0); // fixed bits 001
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[0] & 0x10); // C clear: no connection id
    TEST_ASSERT_EQUAL_HEX8(0x08, g_out[0] & 0x08); // S set: 16-bit sequence number
    TEST_ASSERT_EQUAL_HEX8(0x04, g_out[0] & 0x04); // L set: length present
    TEST_ASSERT_EQUAL_HEX8(0x03, g_out[0] & 0x03); // E E = epoch 3 & 3

    // "Length: Identical to the length field in a TLS 1.3 record" - the encrypted_record length.
    TEST_ASSERT_EQUAL_UINT(enc_len, ((embed_word)g_out[3] << 8) | g_out[4]);

    // An epoch whose low two bits are 0 gives E E = 00.
    DtlsRecordKeys e4;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&e4), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(e4)));
    DtlsRecord.keys_derive(dtls_record_work, &e4, DTLS_CIPHER_AES_128_GCM_SHA256, 4, SECRET);
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &e4, 1, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG,
                                       EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_n > 0);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[0] & 0x03);
}

// RFC 9147 sec 4.2.3: the sender also encrypts record sequence numbers, with `Mask = AES-ECB(sn_key,
// Ciphertext[0..15])` XORed with the on-the-wire sequence number. Thus the two header octets are not the counter. The
// receiver recovers it with the same mask.
void test_rfc9147_4_2_3_sequence_number_encryption(void)
{
    const embed_u64 SEQ = 0x1234;
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, SEQ, PROTOCORE_DTLS_CT_APPLICATION_DATA,
                                                  MSG, EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    embed_word n = dtls_record_n;
    TEST_ASSERT_TRUE(n > 0);

    // The header must NOT carry 0x12 0x34, because sec 4.2.3 encrypts the sequence number.
    TEST_ASSERT_FALSE(g_out[1] == 0x12 && g_out[2] == 0x34);

    embed_u8 pt[64];
    DtlsCiphertext info;
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, SEQ, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT64(SEQ, info.seq);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DTLS_CT_APPLICATION_DATA, info.content_type);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(MSG), info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(MSG, pt, EMBED_SIZEOF(MSG));
    TEST_ASSERT_EQUAL_HEX16(3, info.epoch);

    // The mask depends on the ciphertext. Thus two records with the same sequence number but different
    // content do not share the encrypted sequence-number octets.
    embed_u8 other[512];
    static const embed_u8 MSG2[24] = "THE QUICK BROWN FOX JUMP";
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, SEQ, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG2,
                                       EMBED_SIZEOF(MSG2), other, EMBED_SIZEOF(other), EMBED_NULL, 0);
    embed_word m = dtls_record_n;
    TEST_ASSERT_EQUAL_UINT(n, m);
    TEST_ASSERT_FALSE(other[1] == g_out[1] && other[2] == g_out[2]);
}

// sec 4.2.2: an implementation SHOULD reconstruct the full sequence number that is closest to one plus the sequence
// number of the highest record that it opened. Only 16 bits travel. Thus the receiver must rebuild a counter past 65535
// from its expectation.
void test_rfc9147_4_2_2_sequence_reconstruction(void)
{
    static const embed_u64 SEQS[] = {0, 1, 0xFFFF, 0x10000, 0x10001, 0x1FFFF, 0x123456, 0xFFFFFFFFull};
    embed_u8 pt[64];
    DtlsCiphertext info;

    for (embed_word i = 0; i < EMBED_SIZEOF(SEQS) / EMBED_SIZEOF(SEQS[0]); i++)
    {
        embed_word dtls_record_n =
            DtlsRecord.protect(dtls_record_work, &g_keys, SEQS[i], PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG,
                               EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
        embed_word n = dtls_record_n;
        TEST_ASSERT_TRUE(n > 0);
        // The receiver expects the next record after the previous one.
        embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &g_keys, SEQS[i], g_out, n, pt,
                                                         EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
        TEST_ASSERT_TRUE(dtls_record_ok);
        TEST_ASSERT_EQUAL_UINT64(SEQS[i], info.seq);
    }

    // Reordering inside the 16-bit window still resolves: a record 100 behind the expectation.
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &g_keys, 0x10000 - 100, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG,
                           EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    embed_word n = dtls_record_n;
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, 0x10000, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT64(0x10000ull - 100, info.seq);
}

// The sender builds the nonce over the full sequence number (sec 4.2.2). Thus a receiver that reconstructs a different
// one cannot open the record. The AEAD authenticates the counter, and does not only carry it.
void test_a_wrong_sequence_number_fails_deprotection(void)
{
    embed_u8 pt[64];
    DtlsCiphertext info;
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &g_keys, 0x10000, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG,
                           EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    embed_word n = dtls_record_n;
    TEST_ASSERT_TRUE(n > 0);

    // An expectation a whole 16-bit window away resolves to a different full number and fails.
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, 0x30000, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_FALSE(dtls_record_ok);
    // The right expectation still opens it.
    dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, 0x10000, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
}

// sec 4 Figure 3: the two low bits E (0x03) are the low-order two bits of the epoch. A receiver must open a record only
// with the epoch keys whose low bits match.
void test_epoch_bits_select_the_keys(void)
{
    embed_u8 pt[64];
    DtlsCiphertext info;
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, 7, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG,
                                                  EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    embed_word n = dtls_record_n;

    DtlsRecordKeys other;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&other), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(other)));
    DtlsRecord.keys_derive(dtls_record_work, &other, DTLS_CIPHER_AES_128_GCM_SHA256, 2, SECRET); // low bits 10, not 11
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &other, 7, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_FALSE(dtls_record_ok);

    // Epoch 7 shares the low two bits with epoch 3. Thus the header accepts it, and then the AEAD rejects it, because
    // the keys came from the secret of a different epoch.
    DtlsRecordKeys e7;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&e7), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(e7)));
    static const embed_u8 OTHER_SECRET[32] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                              0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                              0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00};
    DtlsRecord.keys_derive(dtls_record_work, &e7, DTLS_CIPHER_AES_128_GCM_SHA256, 7, OTHER_SECRET);
    dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &e7, 7, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_FALSE(dtls_record_ok);

    dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, 7, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
}

// sec 4 Figure 3 and RFC 9146: the C bit says that a connection id follows the first byte. The CID has no length prefix
// on the wire. Thus both ends must agree on its length from the handshake. The associated data of the AEAD covers it.
void test_rfc9146_connection_id(void)
{
    static const embed_u8 CID[4] = {0xde, 0xad, 0xbe, 0xef};
    static const embed_u8 WRONG_CID[4] = {0xde, 0xad, 0xbe, 0xee};
    embed_u8 pt[64];
    DtlsCiphertext info;

    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &g_keys, 5, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG, EMBED_SIZEOF(MSG),
                           g_out, EMBED_SIZEOF(g_out), CID, EMBED_SIZEOF(CID));
    embed_word n = dtls_record_n;
    TEST_ASSERT_EQUAL_UINT(1 + EMBED_SIZEOF(CID) + 2 + 2 + EMBED_SIZEOF(MSG) + 1 + PROTOCORE_DTLS_TAG_LEN, n);
    TEST_ASSERT_EQUAL_HEX8(0x10, g_out[0] & 0x10); // C set
    TEST_ASSERT_EQUAL_UINT8_ARRAY(CID, g_out + 1, EMBED_SIZEOF(CID));

    embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &g_keys, 5, g_out, n, pt, EMBED_SIZEOF(pt),
                                                     &info, CID, EMBED_SIZEOF(CID));
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(MSG), info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(MSG, pt, EMBED_SIZEOF(MSG));

    // Another endpoint's CID is not ours.
    dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &g_keys, 5, g_out, n, pt, EMBED_SIZEOF(pt), &info,
                                          WRONG_CID, EMBED_SIZEOF(WRONG_CID));
    TEST_ASSERT_FALSE(dtls_record_ok);
    // A receiver that expects no CID must refuse a record that carries one, and the opposite.
    dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, 5, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_FALSE(dtls_record_ok);

    dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, 5, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG,
                                       EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    embed_word m = dtls_record_n;
    dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &g_keys, 5, g_out, m, pt, EMBED_SIZEOF(pt), &info, CID,
                                          EMBED_SIZEOF(CID));
    TEST_ASSERT_FALSE(dtls_record_ok);

    // The code refuses a connection id wider than the header scratch, and does not truncate it.
    embed_u8 big[PROTOCORE_DTLS_CID_MAX + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x11), .bytes = (EMBED_SIZEOF(big)));
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, 5, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG,
                                       EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), big, EMBED_SIZEOF(big));
    TEST_ASSERT_EQUAL_UINT(0u, dtls_record_n);
    dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &g_keys, 5, g_out, m, pt, EMBED_SIZEOF(pt), &info, big,
                                          EMBED_SIZEOF(big));
    TEST_ASSERT_FALSE(dtls_record_ok);
}

// RFC 8446 sec 5.2, which sec 4 of RFC 9147 inherits. The true content type is the last non-zero octet of the inner
// plaintext. The own type field of the header is not there.
void test_inner_content_type_and_padding(void)
{
    embed_u8 pt[64];
    DtlsCiphertext info;

    static const embed_u8 TYPES[] = {PROTOCORE_DTLS_CT_CHANGE_CIPHER_SPEC, PROTOCORE_DTLS_CT_ALERT,
                                     PROTOCORE_DTLS_CT_HANDSHAKE, PROTOCORE_DTLS_CT_APPLICATION_DATA,
                                     PROTOCORE_DTLS_CT_ACK};
    for (embed_word i = 0; i < EMBED_SIZEOF(TYPES) / EMBED_SIZEOF(TYPES[0]); i++)
    {
        embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, i, TYPES[i], MSG, EMBED_SIZEOF(MSG),
                                                      g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
        embed_word n = dtls_record_n;
        TEST_ASSERT_TRUE(n > 0);
        embed_bool dtls_record_ok =
            DtlsRecord.unprotect(dtls_record_work, &g_keys, i, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
        TEST_ASSERT_TRUE(dtls_record_ok);
        TEST_ASSERT_EQUAL_HEX8(TYPES[i], info.content_type);
        TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(MSG), info.pt_len);
    }

    // A seal of "abc" || 0x17 under an outer type of 0x00 gives the same inner plaintext as a peer that pads by one
    // octet. That is content, content type, then a zero.
    static const embed_u8 INNER[4] = {'a', 'b', 'c', PROTOCORE_DTLS_CT_APPLICATION_DATA};
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, 9, 0x00, INNER, EMBED_SIZEOF(INNER), g_out,
                                                  EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    embed_word n = dtls_record_n;
    TEST_ASSERT_TRUE(n > 0);
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, 9, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DTLS_CT_APPLICATION_DATA, info.content_type);
    TEST_ASSERT_EQUAL_UINT(3u, info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("abc", pt, 3);

    // An inner plaintext that is all zeros names no content type: an invalid record (sec 4.5.2).
    static const embed_u8 ZERO = 0x00;
    dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &g_keys, 10, 0x00, &ZERO, 1, g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    n = dtls_record_n;
    TEST_ASSERT_TRUE(n > 0);
    dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, 10, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_FALSE(dtls_record_ok);
}

// sec 4.5.2 with sec 4.2.3: the receiver discards a bad record, as if the deprotection failed. A bad record has wrong
// fixed bits, is too short to carry the 16-byte sequence-number sample, or has a changed body.
void test_rfc9147_4_5_2_invalid_records(void)
{
    embed_u8 pt[64];
    DtlsCiphertext info;
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, 11, PROTOCORE_DTLS_CT_APPLICATION_DATA,
                                                  MSG, EMBED_SIZEOF(MSG), g_out, EMBED_SIZEOF(g_out), EMBED_NULL, 0);
    embed_word n = dtls_record_n;
    embed_u8 rec[128];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec), .src = (g_out), .bytes = (n));

    // The three high bits of the first byte of the unified header are 001.
    for (embed_u8 top = 0; top < 8; top++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec), .src = (g_out), .bytes = (n));
        rec[0] = (embed_u8)((rec[0] & 0x1F) | (embed_u8)(top << 5));
        embed_bool dtls_record_ok =
            DtlsRecord.unprotect(dtls_record_work, &g_keys, 11, rec, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
        embed_bool ok = dtls_record_ok;
        if (top == 1)
        {
            TEST_ASSERT_TRUE(ok); // 001 is the only accepted pattern
        }
        else
        {
            TEST_ASSERT_FALSE(ok);
        }
    }

    // The AEAD covers every octet of the record. The header is its associated data, and the body carries the tag. Thus
    // the receiver discards a record with a single flipped bit at each position.
    for (embed_word i = 0; i < n; i++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec), .src = (g_out), .bytes = (n));
        rec[i] ^= 0x01;
        embed_bool dtls_record_ok =
            DtlsRecord.unprotect(dtls_record_work, &g_keys, 11, rec, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
        TEST_ASSERT_FALSE_MESSAGE(dtls_record_ok, "a flipped bit must not deprotect");
    }

    // "This procedure requires the ciphertext length to be at least 16 bytes. Receivers MUST reject
    // shorter records": every truncation of this record is short of its own declared length.
    for (embed_word take = 0; take < n; take++)
    {
        embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &g_keys, 11, g_out, take, pt,
                                                         EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
        TEST_ASSERT_FALSE(dtls_record_ok);
    }

    // A destination too small for the recovered plaintext, and one too small for the record.
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(dtls_record_work, &g_keys, 11, g_out, n, pt, 4, &info, EMBED_NULL, 0);
    TEST_ASSERT_FALSE(dtls_record_ok);
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &g_keys, 11, PROTOCORE_DTLS_CT_APPLICATION_DATA, MSG,
                                       EMBED_SIZEOF(MSG), g_out, n - 1, EMBED_NULL, 0);
    TEST_ASSERT_EQUAL_UINT(0u, dtls_record_n);
}

// RFC 9147 sec 4.5.1: the receiver MUST verify that the sequence number of the record is new in that epoch. It uses a
// sliding window. The right edge is the highest accepted number, and the left edge rejects all older ones. The receiver
// MUST NOT update the window until the record opens correctly.
void test_rfc9147_4_5_1_replay_window(void)
{
    DtlsReplayWindow w;
    DtlsRecord.replay_init(dtls_record_work, &w);

    // The received record counter for an epoch MUST start at zero on the first use of the epoch. Before the first
    // record, every sequence number is new, also zero.
    embed_bool dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 1000);
    TEST_ASSERT_TRUE(dtls_record_ok);
    DtlsRecord.replay_mark(dtls_record_work, &w, 0);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 0);
    TEST_ASSERT_FALSE(dtls_record_ok); // now a duplicate

    // A number after the right edge is new. A gap is legal, and the skipped numbers stay acceptable.
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 5);
    TEST_ASSERT_TRUE(dtls_record_ok);
    DtlsRecord.replay_mark(dtls_record_work, &w, 5);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 5);
    TEST_ASSERT_FALSE(dtls_record_ok);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 3);
    TEST_ASSERT_TRUE(dtls_record_ok); // reordered, inside the window, not yet seen
    DtlsRecord.replay_mark(dtls_record_work, &w, 3);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 3);
    TEST_ASSERT_FALSE(dtls_record_ok);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 0);
    TEST_ASSERT_FALSE(dtls_record_ok);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 4);
    TEST_ASSERT_TRUE(dtls_record_ok);

    // The receiver rejects records with sequence numbers below the left edge of the window. The window is 64 wide. Thus
    // with the right edge at 5 + 64 = 69, 5 falls out, and 6 is the oldest that is still inside.
    DtlsRecord.replay_mark(dtls_record_work, &w, 69);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 5);
    TEST_ASSERT_FALSE(dtls_record_ok); // 69 - 5 = 64: outside
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 6);
    TEST_ASSERT_TRUE(dtls_record_ok); // 69 - 6 = 63: the oldest bit
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 69);
    TEST_ASSERT_FALSE(dtls_record_ok);

    // A jump of more than the window width clears everything behind it.
    DtlsRecord.replay_mark(dtls_record_work, &w, 1000);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 1000);
    TEST_ASSERT_FALSE(dtls_record_ok);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 6);
    TEST_ASSERT_FALSE(dtls_record_ok);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 936);
    TEST_ASSERT_FALSE(dtls_record_ok); // 1000 - 936 = 64: outside
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 937);
    TEST_ASSERT_TRUE(dtls_record_ok);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 1001);
    TEST_ASSERT_TRUE(dtls_record_ok);

    // Each epoch resets the sequence number space. Thus each epoch needs a separate sliding window. A new window shares
    // nothing with the old one.
    DtlsRecord.replay_init(dtls_record_work, &w);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
    dtls_record_ok = DtlsRecord.replay_check(dtls_record_work, &w, 1000);
    TEST_ASSERT_TRUE(dtls_record_ok);
}

// Protect, then unprotect, returns the plaintext unchanged for every length from empty to the limit of the destination.
// That also includes the one-octet inner plaintext, the minimum that the tag length sets.
void test_round_trip_over_lengths(void)
{
    embed_u8 src[200];
    embed_u8 pt[256];
    DtlsCiphertext info;
    for (embed_word i = 0; i < EMBED_SIZEOF(src); i++)
    {
        src[i] = (embed_u8)(i * 7 + 1);
    }

    for (embed_word len = 0; len <= EMBED_SIZEOF(src); len += 13)
    {
        embed_word dtls_record_n =
            DtlsRecord.protect(dtls_record_work, &g_keys, len, PROTOCORE_DTLS_CT_APPLICATION_DATA, src, len, g_out,
                               EMBED_SIZEOF(g_out), EMBED_NULL, 0);
        embed_word n = dtls_record_n;
        TEST_ASSERT_TRUE(n > 0);
        embed_bool dtls_record_ok =
            DtlsRecord.unprotect(dtls_record_work, &g_keys, len, g_out, n, pt, EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
        TEST_ASSERT_TRUE(dtls_record_ok);
        TEST_ASSERT_EQUAL_UINT(len, info.pt_len);
        TEST_ASSERT_EQUAL_HEX8(PROTOCORE_DTLS_CT_APPLICATION_DATA, info.content_type);
        if (len)
        {
            TEST_ASSERT_EQUAL_UINT8_ARRAY(src, pt, len);
        }
    }
}
