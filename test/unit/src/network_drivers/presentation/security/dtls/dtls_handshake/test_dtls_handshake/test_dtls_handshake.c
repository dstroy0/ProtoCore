// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_handshake/dtls_handshake.h"
#include "src/sha256.h"

#include <unity.h>

static embed_u8 dtls_handshake_work[16]; // the borrow an entry takes; DtlsHandshake never reads it

static embed_u8 tw[4096];

void setUp()
{
}
void tearDown()
{
}

void test_hs_header_roundtrip(void)
{
    embed_u8 frag[30];
    for (unsigned i = 0; i < EMBED_SIZEOF(frag); i++)
    {
        frag[i] = (embed_u8)(0x40 + i);
    }

    embed_u8 out[64];

    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, 1, 7, 100, 40, frag, EMBED_SIZEOF(frag), out, EMBED_SIZEOF(out));
    embed_word n = dtls_handshake_n;
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_DTLS_HS_HDR_LEN + EMBED_SIZEOF(frag), n);

    TEST_ASSERT_EQUAL_UINT8(1, out[0]);
    TEST_ASSERT_EQUAL_UINT8(0x64, out[3]);
    TEST_ASSERT_EQUAL_UINT8(0x07, out[5]);
    TEST_ASSERT_EQUAL_UINT8(0x28, out[8]);
    TEST_ASSERT_EQUAL_UINT8(0x1E, out[11]);

    DtlsHsHeader h;
    dtls_handshake_n = DtlsHandshake.header_parse(dtls_handshake_work, out, n, &h);
    embed_word consumed = dtls_handshake_n;
    TEST_ASSERT_EQUAL_size_t(n, consumed);
    TEST_ASSERT_EQUAL_UINT8(1, h.msg_type);
    TEST_ASSERT_EQUAL_UINT32(100, h.length);
    TEST_ASSERT_EQUAL_UINT16(7, h.msg_seq);
    TEST_ASSERT_EQUAL_UINT32(40, h.frag_offset);
    TEST_ASSERT_EQUAL_UINT32(30, h.frag_length);
    TEST_ASSERT_EQUAL_MEMORY(frag, h.fragment, EMBED_SIZEOF(frag));
}

void test_hs_header_parse_rejects(void)
{
    embed_u8 buf[32];
    DtlsHsHeader h;

    embed_word dtls_handshake_n = DtlsHandshake.header_parse(dtls_handshake_work, buf, 11, &h);
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(buf)));
    buf[0] = 1;
    buf[3] = 10;
    buf[8] = 8;
    buf[11] = 5;
    dtls_handshake_n = DtlsHandshake.header_parse(dtls_handshake_work, buf, EMBED_SIZEOF(buf), &h);
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(buf)));
    buf[0] = 1;
    buf[3] = 40;
    buf[11] = 20;
    dtls_handshake_n = DtlsHandshake.header_parse(dtls_handshake_work, buf, PROTOCORE_DTLS_HS_HDR_LEN + 4, &h);
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);
}

static int feed(DtlsHsReasm *r, embed_u8 msg_type, embed_u16 msg_seq, embed_u32 full_len, embed_u32 off,
                const embed_u8 *body, embed_u32 flen)
{
    embed_u8 rec[512];
    embed_word dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, msg_type, msg_seq, full_len, off,
                                                           body + off, flen, rec, EMBED_SIZEOF(rec));
    embed_word n = dtls_handshake_n;
    TEST_ASSERT_TRUE(n > 0);
    DtlsHsHeader h;
    dtls_handshake_n = DtlsHandshake.header_parse(dtls_handshake_work, rec, n, &h);
    TEST_ASSERT_EQUAL_size_t(n, dtls_handshake_n);
    return DtlsHandshake.reasm_add(dtls_handshake_work, r, &h);
}

static void fill(embed_u8 *b, embed_word n)
{
    for (embed_word i = 0; i < n; i++)
    {
        b[i] = (embed_u8)(i * 3 + 1);
    }
}

void test_hs_reasm_single_fragment(void)
{
    embed_u8 body[80];
    fill(body, EMBED_SIZEOF(body));
    embed_u8 buf[80];
    DtlsHsReasm r;
    DtlsHandshake.reasm_init(dtls_handshake_work, &r, 2, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_INT(1, feed(&r, 11, 2, EMBED_SIZEOF(body), 0, body, EMBED_SIZEOF(body)));
    TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(body), r.length);
    TEST_ASSERT_EQUAL_UINT8(11, r.msg_type);
    TEST_ASSERT_EQUAL_MEMORY(body, buf, EMBED_SIZEOF(body));
}

void test_hs_reasm_in_order(void)
{
    embed_u8 body[100];
    fill(body, EMBED_SIZEOF(body));
    embed_u8 buf[100];
    DtlsHsReasm r;
    DtlsHandshake.reasm_init(dtls_handshake_work, &r, 0, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 0, 100, 0, body, 40));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 0, 100, 40, body, 40));
    TEST_ASSERT_EQUAL_INT(1, feed(&r, 1, 0, 100, 80, body, 20));
    TEST_ASSERT_EQUAL_MEMORY(body, buf, EMBED_SIZEOF(body));
}

void test_hs_reasm_out_of_order(void)
{
    embed_u8 body[100];
    fill(body, EMBED_SIZEOF(body));
    embed_u8 buf[100];
    DtlsHsReasm r;
    DtlsHandshake.reasm_init(dtls_handshake_work, &r, 4, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 4, 100, 80, body, 20));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 4, 100, 0, body, 40));
    TEST_ASSERT_EQUAL_INT(1, feed(&r, 1, 4, 100, 40, body, 40));
    TEST_ASSERT_EQUAL_MEMORY(body, buf, EMBED_SIZEOF(body));
}

void test_hs_reasm_overlap_and_duplicate(void)
{
    embed_u8 body[100];
    fill(body, EMBED_SIZEOF(body));
    embed_u8 buf[100];
    DtlsHsReasm r;
    DtlsHandshake.reasm_init(dtls_handshake_work, &r, 1, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 1, 100, 0, body, 60));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 1, 100, 0, body, 60));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 1, 100, 30, body, 40));
    TEST_ASSERT_EQUAL_INT(1, feed(&r, 1, 1, 100, 55, body, 45));
    TEST_ASSERT_EQUAL_MEMORY(body, buf, EMBED_SIZEOF(body));
}

void test_hs_reasm_conflicting_overlap_aborts(void)
{
    embed_u8 body[100];
    fill(body, EMBED_SIZEOF(body));
    embed_u8 other[100];
    fill(other, EMBED_SIZEOF(other));
    other[40] ^= 0xFF;

    embed_u8 buf[100];
    DtlsHsReasm r;
    DtlsHandshake.reasm_init(dtls_handshake_work, &r, 1, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 1, 100, 0, body, 60));
    TEST_ASSERT_EQUAL_INT(-1, feed(&r, 1, 1, 100, 30, other, 40));

    DtlsHandshake.reasm_init(dtls_handshake_work, &r, 1, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 1, 100, 0, body, 60));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 1, 100, 41, other, 19));
}

void test_hs_reasm_wrong_msg_seq_ignored(void)
{
    embed_u8 body[40];
    fill(body, EMBED_SIZEOF(body));
    embed_u8 buf[40];
    DtlsHsReasm r;
    DtlsHandshake.reasm_init(dtls_handshake_work, &r, 5, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 6, 40, 0, body, 40));
    TEST_ASSERT_FALSE(r.active);
    TEST_ASSERT_EQUAL_INT(1, feed(&r, 1, 5, 40, 0, body, 40));
    TEST_ASSERT_EQUAL_MEMORY(body, buf, EMBED_SIZEOF(body));
}

void test_hs_reasm_empty_body(void)
{
    embed_u8 buf[16];
    DtlsHsReasm r;
    DtlsHandshake.reasm_init(dtls_handshake_work, &r, 0, buf, EMBED_SIZEOF(buf));

    TEST_ASSERT_EQUAL_INT(1, feed(&r, 22, 0, 0, 0, buf, 0));
    TEST_ASSERT_EQUAL_UINT32(0, r.length);
}

void test_hs_reasm_rejects(void)
{
    embed_u8 body[300];
    fill(body, EMBED_SIZEOF(body));

    {
        embed_u8 buf[32];
        DtlsHsReasm r;
        DtlsHandshake.reasm_init(dtls_handshake_work, &r, 0, buf, EMBED_SIZEOF(buf));
        TEST_ASSERT_EQUAL_INT(-1, feed(&r, 1, 0, 100, 0, body, 32));
    }

    {
        embed_u8 buf[256];
        DtlsHsReasm r;
        DtlsHandshake.reasm_init(dtls_handshake_work, &r, 0, buf, EMBED_SIZEOF(buf));
        TEST_ASSERT_EQUAL_INT(0, feed(&r, 1, 0, 100, 0, body, 40));
        DtlsHsHeader h = {1, 90, 0, 40, 10, body + 40};
        int dtls_handshake_n = DtlsHandshake.reasm_add(dtls_handshake_work, &r, &h);
        TEST_ASSERT_EQUAL_INT(-1, dtls_handshake_n);
    }

    {
        embed_u8 buf[256];
        DtlsHsReasm r;
        DtlsHandshake.reasm_init(dtls_handshake_work, &r, 0, buf, EMBED_SIZEOF(buf));
        int rc = 0;

        for (embed_u32 off = 0; off <= 2u * PROTOCORE_DTLS_HS_REASM_MAX_RANGES; off += 2)
        {
            rc = feed(&r, 1, 0, 100, off, body, 1);
        }
        TEST_ASSERT_EQUAL_INT(-1, rc);
    }
}

void test_ack_roundtrip(void)
{
    DtlsRecordNumber in[3] = {{2, 5}, {2, 6}, {3, 0x0102030405060708ull}};
    embed_u8 out[64];
    embed_word dtls_handshake_n = DtlsHandshake.ack_build(dtls_handshake_work, in, 3, out, EMBED_SIZEOF(out));
    embed_word n = dtls_handshake_n;
    TEST_ASSERT_EQUAL_size_t(2 + 3 * 16, n);
    TEST_ASSERT_EQUAL_UINT8(0x00, out[0]);
    TEST_ASSERT_EQUAL_UINT8(0x30, out[1]);
    TEST_ASSERT_EQUAL_UINT8(0x02, out[9]);
    TEST_ASSERT_EQUAL_UINT8(0x05, out[17]);

    DtlsRecordNumber back[4];
    embed_word count = 0;
    embed_bool dtls_handshake_ok = DtlsHandshake.ack_parse(dtls_handshake_work, out, n, back, 4, &count);
    TEST_ASSERT_TRUE(dtls_handshake_ok);
    TEST_ASSERT_EQUAL_size_t(3, count);
    for (unsigned i = 0; i < 3; i++)
    {
        TEST_ASSERT_EQUAL_UINT64(in[i].epoch, back[i].epoch);
        TEST_ASSERT_EQUAL_UINT64(in[i].seq, back[i].seq);
    }

    dtls_handshake_n = DtlsHandshake.ack_build(dtls_handshake_work, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    n = dtls_handshake_n;
    TEST_ASSERT_EQUAL_size_t(2, n);
    dtls_handshake_ok = DtlsHandshake.ack_parse(dtls_handshake_work, out, n, back, 4, &count);
    TEST_ASSERT_TRUE(dtls_handshake_ok);
    TEST_ASSERT_EQUAL_size_t(0, count);
}

void test_ack_parse_rejects(void)
{
    DtlsRecordNumber out[4];
    embed_word count = 0;
    embed_u8 buf[64];

    embed_bool dtls_handshake_ok = DtlsHandshake.ack_parse(dtls_handshake_work, buf, 1, out, 4, &count);
    TEST_ASSERT_FALSE(dtls_handshake_ok);

    buf[0] = 0x00;
    buf[1] = 0x08;
    dtls_handshake_ok = DtlsHandshake.ack_parse(dtls_handshake_work, buf, 10, out, 4, &count);
    TEST_ASSERT_FALSE(dtls_handshake_ok);

    buf[0] = 0x00;
    buf[1] = 0x10;
    dtls_handshake_ok = DtlsHandshake.ack_parse(dtls_handshake_work, buf, 10, out, 4, &count);
    TEST_ASSERT_FALSE(dtls_handshake_ok);

    DtlsRecordNumber many[3] = {{0, 1}, {0, 2}, {0, 3}};
    embed_word dtls_handshake_n = DtlsHandshake.ack_build(dtls_handshake_work, many, 3, buf, EMBED_SIZEOF(buf));
    embed_word n = dtls_handshake_n;
    dtls_handshake_ok = DtlsHandshake.ack_parse(dtls_handshake_work, buf, n, out, 2, &count);
    TEST_ASSERT_FALSE(dtls_handshake_ok);
}

static const embed_u8 COOKIE_KEY[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
                                        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                                        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const embed_u8 COOKIE_ADDR[4] = {0xC0, 0xA8, 0x01, 0x32};
static const embed_u64 COOKIE_TS = 0x1122334455667788ull;

static const embed_u8 COOKIE_PAYLOAD[34] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                            0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21};

static const embed_u8 COOKIE_WIRE[77] = {0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x22, 0x00, 0x01,
                                         0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                                         0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                                         0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0xe0, 0x4e, 0x06, 0x36, 0x1c, 0x71, 0xe3,
                                         0x64, 0x8f, 0x15, 0x4c, 0xc1, 0x4c, 0x8a, 0xaa, 0xbf, 0x1a, 0x2e, 0xa4, 0x06,
                                         0xca, 0x8f, 0xe2, 0x49, 0xcf, 0x1d, 0x4d, 0xa1, 0x65, 0xbc, 0x6e, 0x94};

void test_cookie_kat(void)
{
    embed_u8 out[PROTOCORE_DTLS_COOKIE_MAX];
    embed_word dtls_handshake_n = DtlsHandshake.cookie_make(dtls_handshake_work, tw, COOKIE_KEY, COOKIE_TS,
                                                            COOKIE_PAYLOAD, EMBED_SIZEOF(COOKIE_PAYLOAD), COOKIE_ADDR,
                                                            EMBED_SIZEOF(COOKIE_ADDR), out, EMBED_SIZEOF(out));
    embed_word n = dtls_handshake_n;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(COOKIE_WIRE), n);
    TEST_ASSERT_EQUAL_MEMORY(COOKIE_WIRE, out, EMBED_SIZEOF(COOKIE_WIRE));
}

void test_cookie_verify_accept_and_payload(void)
{
    embed_u8 payload[64];
    embed_word plen = 0;

    embed_bool dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 0, 0, COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR),
                                    COOKIE_WIRE, EMBED_SIZEOF(COOKIE_WIRE), payload, EMBED_SIZEOF(payload), &plen);
    TEST_ASSERT_TRUE(dtls_handshake_ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(COOKIE_PAYLOAD), plen);
    TEST_ASSERT_EQUAL_MEMORY(COOKIE_PAYLOAD, payload, plen);
}

void test_cookie_verify_rejects(void)
{
    embed_u8 payload[64];
    embed_word plen = 0;

    embed_u8 other_addr[4] = {0xC0, 0xA8, 0x01, 0x33};
    embed_bool dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 0, 0, other_addr, EMBED_SIZEOF(other_addr),
                                    COOKIE_WIRE, EMBED_SIZEOF(COOKIE_WIRE), payload, EMBED_SIZEOF(payload), &plen);
    TEST_ASSERT_FALSE(dtls_handshake_ok);

    embed_u8 bad[77];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (COOKIE_WIRE), .bytes = (EMBED_SIZEOF(bad)));
    bad[20] ^= 0x01;
    dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 0, 0, COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR),
                                    bad, EMBED_SIZEOF(bad), payload, EMBED_SIZEOF(payload), &plen);
    TEST_ASSERT_FALSE(dtls_handshake_ok);

    dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 0, 0, COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR),
                                    COOKIE_WIRE, 20, payload, EMBED_SIZEOF(payload), &plen);
    TEST_ASSERT_FALSE(dtls_handshake_ok);
}

void test_cookie_freshness(void)
{
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    const embed_u8 payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    embed_word dtls_handshake_n =
        DtlsHandshake.cookie_make(dtls_handshake_work, tw, COOKIE_KEY, 1000, payload, EMBED_SIZEOF(payload),
                                  COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR), cookie, EMBED_SIZEOF(cookie));
    embed_word n = dtls_handshake_n;
    TEST_ASSERT_TRUE(n > 0);

    embed_u8 out[16];
    embed_word plen = 0;

    embed_bool dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 1005, 10, COOKIE_ADDR,
                                    EMBED_SIZEOF(COOKIE_ADDR), cookie, n, out, EMBED_SIZEOF(out), &plen);
    TEST_ASSERT_TRUE(dtls_handshake_ok);

    dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 2000, 10, COOKIE_ADDR,
                                    EMBED_SIZEOF(COOKIE_ADDR), cookie, n, out, EMBED_SIZEOF(out), &plen);
    TEST_ASSERT_FALSE(dtls_handshake_ok);

    dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 999, 10, COOKIE_ADDR,
                                    EMBED_SIZEOF(COOKIE_ADDR), cookie, n, out, EMBED_SIZEOF(out), &plen);
    TEST_ASSERT_FALSE(dtls_handshake_ok);
}

void test_hs_frag_build_rejects(void)
{
    embed_u8 body[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    embed_u8 out[64];

    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, 1, 0, 0x1000000, 0, body, 8, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);
    dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, 1, 0, 100, 0x1000000, body, 8, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);
    dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, 1, 0, 100, 0, body, 0x1000000, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);

    dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, 1, 0, 10, 8, body, 5, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);

    dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, 1, 0, 8, 0, body, 8, out, PROTOCORE_DTLS_HS_HDR_LEN + 7);
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);

    dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, 1, 0, 8, 0, body, 8, out, PROTOCORE_DTLS_HS_HDR_LEN + 8);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_DTLS_HS_HDR_LEN + 8, dtls_handshake_n);
}

void test_hs_reasm_header_guards(void)
{
    embed_u8 body[64];
    fill(body, EMBED_SIZEOF(body));
    embed_u8 buf[64];

    {
        DtlsHsReasm r;
        DtlsHandshake.reasm_init(dtls_handshake_work, &r, 0, buf, EMBED_SIZEOF(buf));
        DtlsHsHeader h = {1, 40, 0, 30, 20, body};
        int dtls_handshake_n = DtlsHandshake.reasm_add(dtls_handshake_work, &r, &h);
        TEST_ASSERT_EQUAL_INT(-1, dtls_handshake_n);
    }

    {
        DtlsHsReasm r;
        DtlsHandshake.reasm_init(dtls_handshake_work, &r, 0, buf, EMBED_SIZEOF(buf));
        DtlsHsHeader empty = {1, 40, 0, 0, 0, body};
        embed_word dtls_handshake_n = DtlsHandshake.reasm_add(dtls_handshake_work, &r, &empty);
        TEST_ASSERT_EQUAL_INT(0, dtls_handshake_n);
        TEST_ASSERT_TRUE(r.active);
        TEST_ASSERT_EQUAL_INT(1, feed(&r, 1, 0, 40, 0, body, 40));
        TEST_ASSERT_EQUAL_MEMORY(body, buf, 40);
    }
}

void test_ack_build_rejects(void)
{
    embed_u8 out[64];

    embed_word dtls_handshake_n =
        DtlsHandshake.ack_build(dtls_handshake_work, EMBED_NULL, 4096, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);

    DtlsRecordNumber rns[2] = {{2, 1}, {2, 2}};
    dtls_handshake_n = DtlsHandshake.ack_build(dtls_handshake_work, rns, 2, out, 2 + 2 * 16 - 1);
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);
    dtls_handshake_n = DtlsHandshake.ack_build(dtls_handshake_work, rns, 2, out, 2 + 2 * 16);
    TEST_ASSERT_EQUAL_size_t(2 + 2 * 16, dtls_handshake_n);
}

void test_cookie_make_rejects(void)
{
    embed_u8 out[256];
    const embed_u8 payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    embed_word dtls_handshake_n =
        DtlsHandshake.cookie_make(dtls_handshake_work, tw, COOKIE_KEY, 1, EMBED_NULL, 0x10000, COOKIE_ADDR,
                                  EMBED_SIZEOF(COOKIE_ADDR), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);

    dtls_handshake_n = DtlsHandshake.cookie_make(dtls_handshake_work, tw, COOKIE_KEY, 1, payload, EMBED_SIZEOF(payload),
                                                 COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR), out, 20);
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);

    embed_u8 big[128];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(big)));
    dtls_handshake_n = DtlsHandshake.cookie_make(dtls_handshake_work, tw, COOKIE_KEY, 1, big, EMBED_SIZEOF(big),
                                                 COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, dtls_handshake_n);
}

void test_cookie_empty_payload_roundtrip(void)
{
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    embed_word dtls_handshake_n =
        DtlsHandshake.cookie_make(dtls_handshake_work, tw, COOKIE_KEY, 4242, EMBED_NULL, 0, COOKIE_ADDR,
                                  EMBED_SIZEOF(COOKIE_ADDR), cookie, EMBED_SIZEOF(cookie));
    embed_word n = dtls_handshake_n;
    TEST_ASSERT_EQUAL_size_t(1 + 8 + 2 + IDEMIP_SHA256_LEN, n);

    embed_u8 payload[4];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (payload), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(payload)));
    embed_word plen = 123;
    embed_bool dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 4242, 0, COOKIE_ADDR,
                                    EMBED_SIZEOF(COOKIE_ADDR), cookie, n, payload, EMBED_SIZEOF(payload), &plen);
    TEST_ASSERT_TRUE(dtls_handshake_ok);
    TEST_ASSERT_EQUAL_size_t(0, plen);
    TEST_ASSERT_EQUAL_UINT8(0xEE, payload[0]);
}

void test_cookie_verify_structural_rejects(void)
{
    embed_u8 payload[64];
    embed_word plen = 0;
    embed_u8 bad[EMBED_SIZEOF(COOKIE_WIRE)];

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (COOKIE_WIRE), .bytes = (EMBED_SIZEOF(bad)));
    bad[0] = 2;
    embed_bool dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 0, 0, COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR),
                                    bad, EMBED_SIZEOF(bad), payload, EMBED_SIZEOF(payload), &plen);
    TEST_ASSERT_FALSE(dtls_handshake_ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (COOKIE_WIRE), .bytes = (EMBED_SIZEOF(bad)));
    bad[10] = 0x21;
    dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 0, 0, COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR),
                                    bad, EMBED_SIZEOF(bad), payload, EMBED_SIZEOF(payload), &plen);
    TEST_ASSERT_FALSE(dtls_handshake_ok);

    embed_u8 small[16];
    dtls_handshake_ok =
        DtlsHandshake.cookie_verify(dtls_handshake_work, tw, COOKIE_KEY, 0, 0, COOKIE_ADDR, EMBED_SIZEOF(COOKIE_ADDR),
                                    COOKIE_WIRE, EMBED_SIZEOF(COOKIE_WIRE), small, EMBED_SIZEOF(small), &plen);
    TEST_ASSERT_FALSE(dtls_handshake_ok);
}
