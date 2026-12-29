// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the TLS 1.3 record layer (network_drivers/tls/record/record.h).
//
// RFC 8448 sec 3 prints complete protected records from one real connection, with the traffic secrets that sealed them.
// The case test_rfc8448_protected_records seals three of them again: the client Finished, the client's 50-octet
// application_data, and the client's close_notify. It uses only those secrets and the plaintext that the trace prints,
// and compares the whole record byte for byte.
//
// That pins the header, the TLSInnerPlaintext content-type trailer, and the key and iv expansion of sec 7.3. Above all,
// it pins the sec 5.3 nonce: the alert is the second record under the application key. Thus it only matches if the
// sequence number advanced and entered the nonce.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/record/record.h"
#include "shared/octets/octets.h"

#include <unity.h>

#include "tls_record_kat.inc"

static TlsRecordKeys g_keys;
static embed_u8 g_out[512];

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_keys), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_keys)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(g_out)));
}
void tearDown(void)
{
}

// RFC 8448 sec 3 "derive secret 'tls13 c hs traffic'" - the client's handshake traffic secret.
static const embed_u8 C_HS_SECRET[32] = {0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3,
                                         0xab, 0xf4, 0x5e, 0x2d, 0x8f, 0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5,
                                         0x2e, 0x96, 0x00, 0x74, 0x6a, 0x0e, 0x27, 0xa5, 0x5a, 0x21};
// Its "iv expanded", the sec 7.3 HKDF-Expand-Label(secret, "iv", "", 12).
static const embed_u8 C_HS_IV[12] = {0x5b, 0xd3, 0xc7, 0x1b, 0x83, 0x6e, 0x0b, 0x76, 0xbb, 0x73, 0x26, 0x5f};

// "derive secret 'tls13 c ap traffic'" and its iv.
static const embed_u8 C_AP_SECRET[32] = {0x9e, 0x40, 0x64, 0x6c, 0xe7, 0x9a, 0x7f, 0x9d, 0xc0, 0x5a, 0xf8,
                                         0x88, 0x9b, 0xce, 0x65, 0x52, 0x87, 0x5a, 0xfa, 0x0b, 0x06, 0xdf,
                                         0x00, 0x87, 0xf7, 0x92, 0xeb, 0xb7, 0xc1, 0x75, 0x04, 0xa5};
static const embed_u8 C_AP_IV[12] = {0x5b, 0x78, 0x92, 0x3d, 0xee, 0x08, 0x57, 0x90, 0x33, 0xe5, 0x23, 0xd9};

// "{client} send handshake record", payload (36 octets) - the client Finished message.
static const embed_u8 CLIENT_FINISHED[36] = {0x14, 0x00, 0x00, 0x20, 0xa8, 0xec, 0x43, 0x6d, 0x67, 0x76, 0x34, 0xae,
                                             0x52, 0x5a, 0xc1, 0xfc, 0xeb, 0xe1, 0x1a, 0x03, 0x9e, 0xc1, 0x76, 0x94,
                                             0xfa, 0xc6, 0xe9, 0x85, 0x27, 0xb6, 0x42, 0xf2, 0xed, 0xd5, 0xce, 0x61};
// and its complete record (58 octets).
static const embed_u8 CLIENT_FINISHED_RECORD[58] = {
    0x17, 0x03, 0x03, 0x00, 0x35, 0x75, 0xec, 0x4d, 0xc2, 0x38, 0xcc, 0xe6, 0x0b, 0x29, 0x80,
    0x44, 0xa7, 0x1e, 0x21, 0x9c, 0x56, 0xcc, 0x77, 0xb0, 0x51, 0x7f, 0xe9, 0xb9, 0x3c, 0x7a,
    0x4b, 0xfc, 0x44, 0xd8, 0x7f, 0x38, 0xf8, 0x03, 0x38, 0xac, 0x98, 0xfc, 0x46, 0xde, 0xb3,
    0x84, 0xbd, 0x1c, 0xae, 0xac, 0xab, 0x68, 0x67, 0xd7, 0x26, 0xc4, 0x05, 0x46,
};

// "{client} send application_data record", payload (50 octets) and its complete record (72 octets).
static const embed_u8 APP_PAYLOAD[50] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21,
    0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31,
};
static const embed_u8 APP_RECORD[72] = {
    0x17, 0x03, 0x03, 0x00, 0x43, 0xa2, 0x3f, 0x70, 0x54, 0xb6, 0x2c, 0x94, 0xd0, 0xaf, 0xfa, 0xfe, 0x82, 0x28,
    0xba, 0x55, 0xcb, 0xef, 0xac, 0xea, 0x42, 0xf9, 0x14, 0xaa, 0x66, 0xbc, 0xab, 0x3f, 0x2b, 0x98, 0x19, 0xa8,
    0xa5, 0xb4, 0x6b, 0x39, 0x5b, 0xd5, 0x4a, 0x9a, 0x20, 0x44, 0x1e, 0x2b, 0x62, 0x97, 0x4e, 0x1f, 0x5a, 0x62,
    0x92, 0xa2, 0x97, 0x70, 0x14, 0xbd, 0x1e, 0x3d, 0xea, 0xe6, 0x3a, 0xee, 0xbb, 0x21, 0x69, 0x49, 0x15, 0xe4,
};

// "{client} send alert record", payload (2 octets) = close_notify, and its complete record.
static const embed_u8 ALERT_PAYLOAD[2] = {0x01, 0x00};
static const embed_u8 ALERT_RECORD[24] = {
    0x17, 0x03, 0x03, 0x00, 0x13, 0xc9, 0x87, 0x27, 0x60, 0x65, 0x56, 0x66,
    0xb7, 0x4d, 0x7f, 0xf1, 0x15, 0x3e, 0xfd, 0x6d, 0xb6, 0xd0, 0xb0, 0xe3,
};

// The trace's ServerHello TLSPlaintext record (95 octets): a 5-byte header over the 90-byte message.
static const embed_u8 SH_RECORD[95] = {
    0x16, 0x03, 0x03, 0x00, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03, 0xa6, 0xaf, 0x06, 0xa4, 0x12, 0x18, 0x60, 0xdc,
    0x5e, 0x6e, 0x60, 0x24, 0x9c, 0xd3, 0x4c, 0x95, 0x93, 0x0c, 0x8a, 0xc5, 0xcb, 0x14, 0x34, 0xda, 0xc1, 0x55, 0x77,
    0x2e, 0xd3, 0xe2, 0x69, 0x28, 0x00, 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,
    0xc9, 0x82, 0x88, 0x76, 0x11, 0x20, 0x95, 0xfe, 0x66, 0x76, 0x2b, 0xdb, 0xf7, 0xc6, 0x72, 0xe1, 0x56, 0xd6, 0xcc,
    0x25, 0x3b, 0x83, 0x3d, 0xf1, 0xdd, 0x69, 0xb1, 0xb0, 0x4e, 0x75, 0x1f, 0x0f, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
};

static void derive(const embed_u8 *secret)
{
    TlsRecordV.key.keys = &g_keys;
    TlsRecordV.key.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    TlsRecordV.key.secret = secret;
    TlsRecord.keys_derive(EMBED_NULL);
}

static void derive384(const embed_u8 *secret)
{
    TlsRecordV.key.keys = &g_keys;
    TlsRecordV.key.cipher = TLS_CIPHER_AES_256_GCM_SHA384;
    TlsRecordV.key.secret = secret;
    TlsRecord.keys_derive(EMBED_NULL);
}

static embed_word protect(embed_u8 type, const embed_u8 *pt, embed_word pt_len, embed_word cap)
{
    TlsRecordV.key.keys = &g_keys;
    TlsRecordV.content_type = type;
    TlsRecordV.sealed.pt = pt;
    TlsRecordV.sealed.pt_len = pt_len;
    TlsRecordV.out_args.out = g_out;
    TlsRecordV.out_args.out_cap = cap;
    TlsRecord.protect(EMBED_NULL);
    return TlsRecordV.n;
}

static embed_bool unprotect(const embed_u8 *rec, embed_word rec_len, embed_u8 *out, embed_word cap, TlsCiphertext *info)
{
    TlsRecordV.key.keys = &g_keys;
    TlsRecordV.sealed.rec = rec;
    TlsRecordV.sealed.rec_len = rec_len;
    TlsRecordV.sealed.info = info;
    TlsRecordV.out_args.out = out;
    TlsRecordV.out_args.out_cap = cap;
    TlsRecord.unprotect(EMBED_NULL);
    return TlsRecordV.ok;
}

// The three records the RFC 8448 client sends, rebuilt from its traffic secrets alone.
void test_rfc8448_protected_records(void)
{
    // Record 0 under the client handshake key: the Finished message.
    derive(C_HS_SECRET);
    TEST_ASSERT_TRUE(g_keys.ready);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(C_HS_IV, g_keys.iv, EMBED_SIZEOF(C_HS_IV));
    TEST_ASSERT_EQUAL_UINT64(0u, g_keys.seq);

    embed_word n =
        protect(PROTOCORE_TLS_CT_HANDSHAKE, CLIENT_FINISHED, EMBED_SIZEOF(CLIENT_FINISHED), EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(CLIENT_FINISHED_RECORD), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(CLIENT_FINISHED_RECORD, g_out, EMBED_SIZEOF(CLIENT_FINISHED_RECORD));
    TEST_ASSERT_EQUAL_UINT64(1u, g_keys.seq);

    // Record 0 under the client application key: 50 octets of application data.
    derive(C_AP_SECRET);
    TEST_ASSERT_TRUE(g_keys.ready);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(C_AP_IV, g_keys.iv, EMBED_SIZEOF(C_AP_IV));

    n = protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(APP_RECORD), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(APP_RECORD, g_out, EMBED_SIZEOF(APP_RECORD));

    // Record 1 under the same key: close_notify. RFC 8446 sec 5.3 never sends the sequence number. Thus this only
    // matches if the counter advanced into the nonce.
    TEST_ASSERT_EQUAL_UINT64(1u, g_keys.seq);
    n = protect(PROTOCORE_TLS_CT_ALERT, ALERT_PAYLOAD, EMBED_SIZEOF(ALERT_PAYLOAD), EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(ALERT_RECORD), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ALERT_RECORD, g_out, EMBED_SIZEOF(ALERT_RECORD));
    TEST_ASSERT_EQUAL_UINT64(2u, g_keys.seq);
}

// The receive side of the same three records. The peer opens them with the same secrets, and recovers the inner content
// type that RFC 8446 sec 5.2 hides inside the encryption.
void test_rfc8448_records_open_again(void)
{
    embed_u8 pt[128];
    TlsCiphertext info;

    derive(C_HS_SECRET);
    TEST_ASSERT_TRUE(
        unprotect(CLIENT_FINISHED_RECORD, EMBED_SIZEOF(CLIENT_FINISHED_RECORD), pt, EMBED_SIZEOF(pt), &info));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_HANDSHAKE, info.content_type);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(CLIENT_FINISHED), info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(CLIENT_FINISHED, pt, EMBED_SIZEOF(CLIENT_FINISHED));
    TEST_ASSERT_EQUAL_UINT64(1u, g_keys.seq);

    derive(C_AP_SECRET);
    TEST_ASSERT_TRUE(unprotect(APP_RECORD, EMBED_SIZEOF(APP_RECORD), pt, EMBED_SIZEOF(pt), &info));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_APPLICATION_DATA, info.content_type);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(APP_PAYLOAD), info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(APP_PAYLOAD, pt, EMBED_SIZEOF(APP_PAYLOAD));

    TEST_ASSERT_TRUE(unprotect(ALERT_RECORD, EMBED_SIZEOF(ALERT_RECORD), pt, EMBED_SIZEOF(pt), &info));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_ALERT, info.content_type);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(ALERT_PAYLOAD), info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ALERT_PAYLOAD, pt, EMBED_SIZEOF(ALERT_PAYLOAD));
    TEST_ASSERT_EQUAL_UINT64(2u, g_keys.seq);

    // A second open of the same record uses a different sequence number. Thus it no longer verifies. That makes the
    // counter part of the authentication, and not bookkeeping.
    TEST_ASSERT_FALSE(unprotect(ALERT_RECORD, EMBED_SIZEOF(ALERT_RECORD), pt, EMBED_SIZEOF(pt), &info));
    TEST_ASSERT_EQUAL_UINT64(2u, g_keys.seq); // a failed open does not advance the count
}

// tls_record_kat.inc holds a record that OpenSSL seals at sequence number 5, under a key and an IV from an
// independent HKDF-Expand-Label. The record layer must seal the same octets, and open them again.
void test_openssl_record_at_sequence_five(void)
{
    derive(KAT_SECRET);
    TEST_ASSERT_TRUE(g_keys.ready);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(KAT_IV, g_keys.iv, EMBED_SIZEOF(KAT_IV));

    g_keys.seq = KAT_SEQ;
    const embed_word n = protect(KAT_CT, KAT_PLAINTEXT, EMBED_SIZEOF(KAT_PLAINTEXT), EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(KAT_WIRE), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(KAT_WIRE, g_out, EMBED_SIZEOF(KAT_WIRE));

    embed_u8 pt[64];
    TlsCiphertext info;
    derive(KAT_SECRET);
    g_keys.seq = KAT_SEQ;
    TEST_ASSERT_TRUE(unprotect(KAT_WIRE, EMBED_SIZEOF(KAT_WIRE), pt, EMBED_SIZEOF(pt), &info));
    TEST_ASSERT_EQUAL_UINT8(KAT_CT, info.content_type);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(KAT_PLAINTEXT), info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(KAT_PLAINTEXT, pt, EMBED_SIZEOF(KAT_PLAINTEXT));
    TEST_ASSERT_EQUAL_UINT64(KAT_SEQ + 1u, g_keys.seq);
}

// RFC 8446 sec 5.1: "struct { ContentType type; ProtocolVersion legacy_record_version; uint16
// length; opaque fragment[TLSPlaintext.length]; } TLSPlaintext", with legacy_record_version 0x0303
// on everything after the first flight. The trace's ServerHello record is that shape.
void test_rfc8446_5_1_plaintext_record(void)
{
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.plain.fragment = SH_RECORD + PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    TlsRecordV.plain.frag_len = EMBED_SIZEOF(SH_RECORD) - PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    TlsRecordV.out_args.out = g_out;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_out);
    TlsRecord.plaintext_build(EMBED_NULL);

    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SH_RECORD), TlsRecordV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SH_RECORD, g_out, EMBED_SIZEOF(SH_RECORD));

    TlsPlaintext view;
    TlsRecordV.sealed.rec = SH_RECORD;
    TlsRecordV.sealed.rec_len = EMBED_SIZEOF(SH_RECORD);
    TlsRecordV.plain.view = &view;
    TlsRecord.plaintext_parse(EMBED_NULL);

    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SH_RECORD), TlsRecordV.n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_HANDSHAKE, view.content_type);
    TEST_ASSERT_EQUAL_UINT(90u, view.frag_len);
    TEST_ASSERT_EQUAL_HEX8(0x02, view.fragment[0]); // the ServerHello handshake type
}

// Sec 5.1 gives the length field 16 bits. Thus a record longer than the bytes from the stream is not yet a record; a
// header alone is not either. Neither is an error, but neither parses.
void test_plaintext_parse_waits_for_the_whole_record(void)
{
    TlsPlaintext view;
    TlsRecordV.plain.view = &view;
    TlsRecordV.out_args.out = g_out;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_out);

    for (embed_word take = 0; take < EMBED_SIZEOF(SH_RECORD); take++)
    {
        TlsRecordV.sealed.rec = SH_RECORD;
        TlsRecordV.sealed.rec_len = take;
        TlsRecord.plaintext_parse(EMBED_NULL);
        TEST_ASSERT_EQUAL_UINT(0u, TlsRecordV.n);
    }

    // Extra bytes after the record belong to the next one: the parse reports only its own length.
    embed_u8 stream[EMBED_SIZEOF(SH_RECORD) + 8];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (stream), .src = (SH_RECORD), .bytes = (EMBED_SIZEOF(SH_RECORD)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (stream + EMBED_SIZEOF(SH_RECORD)), .val = (embed_u8)(0x16), .bytes = (8));
    TlsRecordV.sealed.rec = stream;
    TlsRecordV.sealed.rec_len = EMBED_SIZEOF(stream);
    TlsRecord.plaintext_parse(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SH_RECORD), TlsRecordV.n);
}

// Sec 5.1: implementations MUST NOT send zero-length fragments of Handshake types. A zero-length plaintext record is
// still buildable for application_data. Sec 5.1 caps a fragment at 2^14 octets.
void test_plaintext_build_bounds(void)
{
    TlsRecordV.content_type = PROTOCORE_TLS_CT_APPLICATION_DATA;
    TlsRecordV.plain.fragment = EMBED_NULL;
    TlsRecordV.plain.frag_len = 0;
    TlsRecordV.out_args.out = g_out;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_out);
    TlsRecord.plaintext_build(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT((embed_word)PROTOCORE_TLS_PLAINTEXT_HDR_LEN, TlsRecordV.n);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_TLS_CT_APPLICATION_DATA, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x03, g_out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x03, g_out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[4]);

    // A destination one octet short writes nothing.
    TlsRecordV.plain.fragment = APP_PAYLOAD;
    TlsRecordV.plain.frag_len = EMBED_SIZEOF(APP_PAYLOAD);
    TlsRecordV.out_args.out_cap = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + EMBED_SIZEOF(APP_PAYLOAD) - 1;
    TlsRecord.plaintext_build(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(0u, TlsRecordV.n);

    TlsRecordV.out_args.out_cap = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + EMBED_SIZEOF(APP_PAYLOAD);
    TlsRecord.plaintext_build(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_TLS_PLAINTEXT_HDR_LEN + EMBED_SIZEOF(APP_PAYLOAD), TlsRecordV.n);

    // sec 5.1: "The length MUST NOT exceed 2^14 bytes."
    TlsRecordV.plain.frag_len = PROTOCORE_TLS_MAX_PLAINTEXT + 1;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_out);
    TlsRecord.plaintext_build(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(0u, TlsRecordV.n);
}

// RFC 8446 sec 5.2: the outer opaque_type field of the TLSCiphertext header is always 23 (application_data). The true
// type goes inside the encryption.
void test_rfc8446_5_2_outer_type_is_always_application_data(void)
{
    derive(C_AP_SECRET);
    static const embed_u8 MSG[4] = {0xde, 0xad, 0xbe, 0xef};

    for (embed_u8 type = PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC; type <= PROTOCORE_TLS_CT_APPLICATION_DATA; type++)
    {
        embed_word n = protect(type, MSG, EMBED_SIZEOF(MSG), EMBED_SIZEOF(g_out));
        TEST_ASSERT_EQUAL_UINT(PROTOCORE_TLS_PLAINTEXT_HDR_LEN + EMBED_SIZEOF(MSG) + 1 + PROTOCORE_TLS_TAG_LEN, n);
        TEST_ASSERT_EQUAL_HEX8(PROTOCORE_TLS_CT_APPLICATION_DATA, g_out[0]);
        TEST_ASSERT_EQUAL_HEX8(0x03, g_out[1]);
        TEST_ASSERT_EQUAL_HEX8(0x03, g_out[2]);
        TEST_ASSERT_EQUAL_UINT(n - PROTOCORE_TLS_PLAINTEXT_HDR_LEN, ((embed_word)g_out[3] << 8) | g_out[4]);
        // The sealed body reveals nothing of the real type in the clear.
        TEST_ASSERT_NOT_EQUAL(
            0, ((int)(protocore_octets_eq(g_out + PROTOCORE_TLS_PLAINTEXT_HDR_LEN, MSG, EMBED_SIZEOF(MSG)) ? 0 : 1)));
    }
}

// RFC 8446 sec 5.2: the receiver scans the field from the end toward the start, until it finds a non-zero octet. That
// octet is the content type. The zeros that the scan passes are padding, and are not part of the content.
void test_rfc8446_5_2_padding_is_stripped(void)
{
    // A seal of "abc" || 0x17 with an outer content type of 0x00 lays down the inner plaintext "abc" ||
    // application_data || 0x00. A peer that pads by one sends the same octets.
    static const embed_u8 INNER[4] = {'a', 'b', 'c', PROTOCORE_TLS_CT_APPLICATION_DATA};
    derive(C_AP_SECRET);
    embed_word n = protect(0x00, INNER, EMBED_SIZEOF(INNER), EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0);

    embed_u8 rec[128];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec), .src = (g_out), .bytes = (n));

    embed_u8 pt[128];
    TlsCiphertext info;
    derive(C_AP_SECRET); // fresh keys: the peer opens this as its record 0
    TEST_ASSERT_TRUE(unprotect(rec, n, pt, EMBED_SIZEOF(pt), &info));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_APPLICATION_DATA, info.content_type);
    TEST_ASSERT_EQUAL_UINT(3u, info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("abc", pt, 3);
}

// RFC 8446 sec 5.4: implementations MUST NOT send Handshake and Alert records with a zero-length
// TLSInnerPlaintext.content. If the scan finds no non-zero octet, the receiver MUST terminate the connection with an
// unexpected_message alert. This case tests both directions.
void test_rfc8446_5_4_zero_length_inner_content(void)
{
    derive(C_AP_SECRET);
    TEST_ASSERT_EQUAL_UINT(0u, protect(PROTOCORE_TLS_CT_HANDSHAKE, EMBED_NULL, 0, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT(0u, protect(PROTOCORE_TLS_CT_ALERT, EMBED_NULL, 0, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT64(0u, g_keys.seq); // a refused record does not consume a sequence number

    // application_data may be zero length: that is how a sender pads the stream.
    embed_word n = protect(PROTOCORE_TLS_CT_APPLICATION_DATA, EMBED_NULL, 0, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_TLS_PLAINTEXT_HDR_LEN + 1 + PROTOCORE_TLS_TAG_LEN, n);

    embed_u8 rec[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec), .src = (g_out), .bytes = (n));
    embed_u8 pt[64];
    TlsCiphertext info;
    derive(C_AP_SECRET);
    TEST_ASSERT_TRUE(unprotect(rec, n, pt, EMBED_SIZEOF(pt), &info));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_APPLICATION_DATA, info.content_type);
    TEST_ASSERT_EQUAL_UINT(0u, info.pt_len);

    // An inner plaintext that is all zeros names no content type at all. A seal of 0x00 with an outer type of 0x00
    // produces exactly that record, and the open of it must fail.
    static const embed_u8 ZERO = 0x00;
    derive(C_AP_SECRET);
    n = protect(0x00, &ZERO, 1, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > 0);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec), .src = (g_out), .bytes = (n));
    derive(C_AP_SECRET);
    TEST_ASSERT_FALSE(unprotect(rec, n, pt, EMBED_SIZEOF(pt), &info));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, TlsRecordV.alert);
    TEST_ASSERT_EQUAL_UINT64(0u, g_keys.seq);

    // A seal of the one octet of a type, with an outer type of 0x00, is a record of that type with no content.
    static const embed_u8 TYPES[2] = {PROTOCORE_TLS_CT_HANDSHAKE, PROTOCORE_TLS_CT_ALERT};
    for (embed_word at = 0; at < EMBED_SIZEOF(TYPES); at++)
    {
        derive(C_AP_SECRET);
        n = protect(0x00, &TYPES[at], 1, EMBED_SIZEOF(g_out));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec), .src = (g_out), .bytes = (n));
        derive(C_AP_SECRET);
        TEST_ASSERT_FALSE(unprotect(rec, n, pt, EMBED_SIZEOF(pt), &info));
        TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, TlsRecordV.alert);
    }
}

// RFC 8446 sec 5.2 names the record header as the AEAD's additional data. Thus the AEAD covers every octet of the
// record. The open must refuse a single flipped bit anywhere in it, and the sequence number must not move. A peer that
// could burn a counter with garbage would put the connection out of step.
void test_a_tampered_record_is_refused(void)
{
    embed_u8 rec[EMBED_SIZEOF(APP_RECORD)];
    embed_u8 pt[128];
    TlsCiphertext info;

    for (embed_word i = 0; i < EMBED_SIZEOF(APP_RECORD); i++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rec), .src = (APP_RECORD), .bytes = (EMBED_SIZEOF(rec)));
        rec[i] ^= 0x01;
        derive(C_AP_SECRET);
        TEST_ASSERT_FALSE_MESSAGE(unprotect(rec, EMBED_SIZEOF(rec), pt, EMBED_SIZEOF(pt), &info),
                                  "a flipped bit must not verify");
        TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_BAD_RECORD_MAC, TlsRecordV.alert);
        TEST_ASSERT_EQUAL_UINT64(0u, g_keys.seq);
    }
}

// A body shorter than the tag, a length field past the buffer, and a destination too small are all
// refused before the AEAD runs.
void test_malformed_ciphertext_is_refused(void)
{
    embed_u8 pt[128];
    TlsCiphertext info;
    derive(C_AP_SECRET);

    // Fewer bytes than the header.
    TEST_ASSERT_FALSE(unprotect(APP_RECORD, PROTOCORE_TLS_PLAINTEXT_HDR_LEN - 1, pt, EMBED_SIZEOF(pt), &info));
    // The declared body runs past what arrived.
    TEST_ASSERT_FALSE(unprotect(APP_RECORD, EMBED_SIZEOF(APP_RECORD) - 1, pt, EMBED_SIZEOF(pt), &info));

    // A body of exactly the tag length carries no inner plaintext.
    static const embed_u8 TAG_ONLY[PROTOCORE_TLS_PLAINTEXT_HDR_LEN + PROTOCORE_TLS_TAG_LEN] = {
        0x17, 0x03, 0x03, 0x00, PROTOCORE_TLS_TAG_LEN,
    };
    TEST_ASSERT_FALSE(unprotect(TAG_ONLY, EMBED_SIZEOF(TAG_ONLY), pt, EMBED_SIZEOF(pt), &info));

    // A destination too small for the recovered plaintext.
    TEST_ASSERT_FALSE(unprotect(APP_RECORD, EMBED_SIZEOF(APP_RECORD), pt, 4, &info));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_RECORD_OVERFLOW, TlsRecordV.alert);
    TEST_ASSERT_EQUAL_UINT64(0u, g_keys.seq);

    // A destination too small for the sealed record.
    TEST_ASSERT_EQUAL_UINT(0u, protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD),
                                       EMBED_SIZEOF(APP_RECORD) - 1));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(APP_RECORD), protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD,
                                                             EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(APP_RECORD)));
}

// An unkeyed direction protects and unprotects nothing. The record layer fails closed. It does not send a record in the
// clear under a header that claims encryption.
void test_unkeyed_direction_fails_closed(void)
{
    embed_u8 pt[128];
    TlsCiphertext info;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_keys), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_keys)));
    TEST_ASSERT_FALSE(g_keys.ready);

    TEST_ASSERT_EQUAL_UINT(
        0u, protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out)));
    TEST_ASSERT_FALSE(unprotect(APP_RECORD, EMBED_SIZEOF(APP_RECORD), pt, EMBED_SIZEOF(pt), &info));

    // A wipe of a keyed direction returns it to that state, and resets the counter (sec 5.3).
    derive(C_AP_SECRET);
    TEST_ASSERT_TRUE(g_keys.ready);
    (void)protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT64(1u, g_keys.seq);

    TlsRecordV.key.keys = &g_keys;
    TlsRecord.keys_wipe(EMBED_NULL);
    TEST_ASSERT_FALSE(g_keys.ready);
    TEST_ASSERT_EQUAL_UINT64(0u, g_keys.seq);
    for (embed_word i = 0; i < EMBED_SIZEOF(g_keys.iv); i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, g_keys.iv[i]);
    }
    TEST_ASSERT_EQUAL_UINT(
        0u, protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out)));
}

// Sec 5.3: each sequence number goes to zero at the start of a connection, and at each key change. Thus a rederive
// starts a new key generation, and reproduces record 0 exactly.
void test_rederiving_restarts_the_sequence(void)
{
    derive(C_AP_SECRET);
    embed_word first =
        protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out));
    embed_u8 saved[EMBED_SIZEOF(APP_RECORD)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (saved), .src = (g_out), .bytes = (first));

    (void)protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out));
    TEST_ASSERT_NOT_EQUAL(
        0, ((int)(protocore_octets_eq(saved, g_out, first) ? 0 : 1))); // record 1 differs: the nonce moved

    derive(C_AP_SECRET);
    TEST_ASSERT_EQUAL_UINT64(0u, g_keys.seq);
    embed_word again =
        protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(first, again);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(saved, g_out, first);
}

// ---- TLS_AES_256_GCM_SHA384 (0x1302) --------------------------------------
//
// RFC 8448's trace is 0x1301 throughout. Thus the cases above pin that suite and these pin the other. The AEAD itself
// is AES-256-GCM, already vector-tested against NIST/McGrew in its own suite. The new part here is that the record
// layer selects it, and expands the sec 7.3 key and iv at SHA-384.

// A 48-octet traffic secret, and the "key" and "iv" HKDF-Expand-Label produces from it at SHA-384.
// Same secret and same answers as test/vectors/openssl_hkdf_sha384_label.json rows 7 and 8, which
// openssl produced (tools/harness.py crypto hkdf384).
static const embed_u8 AP_SECRET_384[48] = {0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49, 0x50,
                                           0x57, 0x5e, 0x65, 0x6c, 0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d, 0xa4,
                                           0xab, 0xb2, 0xb9, 0xc0, 0xc7, 0xce, 0xd5, 0xdc, 0xe3, 0xea, 0xf1, 0xf8,
                                           0xff, 0x06, 0x0d, 0x14, 0x1b, 0x22, 0x29, 0x30, 0x37, 0x3e, 0x45, 0x4c};
static const embed_u8 AP_IV_384[12] = {0x56, 0xcb, 0x24, 0xb5, 0xcf, 0x79, 0xfc, 0xc2, 0x21, 0xef, 0x63, 0xfc};

// The write IV that the record layer expands must equal the IV that openssl expands from the same secret. The key is
// not readable back, because key_init consumes it and only the schedule stays resident. Thus the iv is the term that
// this case can compare directly. The round trip below covers the key.
void test_sha384_suite_expands_the_published_iv(void)
{
    derive384(AP_SECRET_384);
    TEST_ASSERT_TRUE(g_keys.ready);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(AP_IV_384, g_keys.iv, EMBED_SIZEOF(AP_IV_384));
    TEST_ASSERT_EQUAL_UINT64(0u, g_keys.seq);
}

// A record sealed under 0x1302 opens back to the same plaintext and inner content type.
void test_sha384_suite_round_trips_a_record(void)
{
    derive384(AP_SECRET_384);
    embed_word n =
        protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(n > EMBED_SIZEOF(APP_PAYLOAD));

    embed_u8 sealed[512];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (sealed), .src = (g_out), .bytes = (n));

    embed_u8 opened[512];
    TlsCiphertext info;
    derive384(AP_SECRET_384); // a fresh generation: the reader's sequence starts at zero too
    TEST_ASSERT_TRUE(unprotect(sealed, n, opened, EMBED_SIZEOF(opened), &info));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_APPLICATION_DATA, info.content_type);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(APP_PAYLOAD), info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(APP_PAYLOAD, opened, EMBED_SIZEOF(APP_PAYLOAD));
}

// The two suites are different keys over different AEADs. Thus a record sealed under one must not open
// under the other. Without this a build that ignored TlsRecordKeys::cipher would still round-trip.
void test_the_two_suites_do_not_open_each_other(void)
{
    derive384(AP_SECRET_384);
    embed_word n384 =
        protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out));
    embed_u8 sealed384[512];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (sealed384), .src = (g_out), .bytes = (n384));

    derive(C_AP_SECRET);
    embed_word n256 =
        protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out));
    embed_u8 sealed256[512];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (sealed256), .src = (g_out), .bytes = (n256));

    embed_u8 opened[512];
    TlsCiphertext info;

    derive(C_AP_SECRET);
    TEST_ASSERT_FALSE(unprotect(sealed384, n384, opened, EMBED_SIZEOF(opened), &info));

    derive384(AP_SECRET_384);
    TEST_ASSERT_FALSE(unprotect(sealed256, n256, opened, EMBED_SIZEOF(opened), &info));

    // And the two seals of the same plaintext are not the same bytes.
    TEST_ASSERT_TRUE(n384 != n256 || ((int)!protocore_octets_eq(sealed384, sealed256, n384)));
}

// The suite goes with the key. Thus a wipe of one leaves it with the same refusals as the other.
void test_sha384_suite_fails_closed_when_unkeyed(void)
{
    derive384(AP_SECRET_384);
    TlsRecordV.key.keys = &g_keys;
    TlsRecord.keys_wipe(EMBED_NULL);
    TEST_ASSERT_FALSE(g_keys.ready);
    TEST_ASSERT_EQUAL_UINT(
        0u, protect(PROTOCORE_TLS_CT_APPLICATION_DATA, APP_PAYLOAD, EMBED_SIZEOF(APP_PAYLOAD), EMBED_SIZEOF(g_out)));
}
