// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "services/storage/wal/wal/wal.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

typedef struct
{
    int n;
    embed_u64 seq[16];
    embed_u32 len[16];
    embed_u8 first[16];
} Collected;
static void collect(embed_u64 seq, const embed_u8 *payload, embed_u32 len, void *ctx)
{
    Collected *c = (Collected *)ctx;
    if (c->n < 16)
    {
        c->seq[c->n] = seq;
        c->len[c->n] = len;
        c->first[c->n] = len ? payload[0] : 0;
        c->n++;
    }
}

void test_crc32_known_vector(void)
{

    TEST_ASSERT_EQUAL_HEX32(0xCBF43926u, protocore_wal_crc32((const embed_u8 *)"123456789", 9));
    TEST_ASSERT_EQUAL_HEX32(0x00000000u, protocore_wal_crc32((const embed_u8 *)"", 0));
}

void test_encode_replay_roundtrip(void)
{
    embed_u8 log[512];
    embed_word off = 0;
    const char *p0 = "alpha";
    const char *p1 = "bravo-payload";
    const char *p2 = "c";
    off += protocore_wal_record_encode(log + off, EMBED_SIZEOF(log) - off, 10, (const embed_u8 *)p0, 5);
    off += protocore_wal_record_encode(log + off, EMBED_SIZEOF(log) - off, 11, (const embed_u8 *)p1, 13);
    off += protocore_wal_record_encode(log + off, EMBED_SIZEOF(log) - off, 12, (const embed_u8 *)p2, 1);
    TEST_ASSERT_EQUAL_size_t((embed_word)(WAL_RECORD_HEADER * 3 + 5 + 13 + 1), off);

    Collected c = {0};
    embed_word durable = protocore_wal_replay(log, off, collect, &c);
    TEST_ASSERT_EQUAL_size_t(off, durable);
    TEST_ASSERT_EQUAL_INT(3, c.n);
    TEST_ASSERT_EQUAL_UINT64(10, c.seq[0]);
    TEST_ASSERT_EQUAL_UINT64(12, c.seq[2]);
    TEST_ASSERT_EQUAL_UINT32(13, c.len[1]);
    TEST_ASSERT_EQUAL_UINT8('a', c.first[0]);
    TEST_ASSERT_EQUAL_UINT8('b', c.first[1]);
}

void test_replay_recovers_to_last_good_on_corrupt_tail(void)
{
    embed_u8 log[512];
    embed_word r0 = protocore_wal_record_encode(log, EMBED_SIZEOF(log), 1, (const embed_u8 *)"one", 3);
    embed_word r1 = protocore_wal_record_encode(log + r0, EMBED_SIZEOF(log) - r0, 2, (const embed_u8 *)"two", 3);
    embed_word r2 =
        protocore_wal_record_encode(log + r0 + r1, EMBED_SIZEOF(log) - r0 - r1, 3, (const embed_u8 *)"three", 5);
    embed_word total = r0 + r1 + r2;

    log[r0 + r1 + WAL_RECORD_HEADER + 1] ^= 0xFF;

    Collected c = {0};
    embed_word durable = protocore_wal_replay(log, total, collect, &c);
    TEST_ASSERT_EQUAL_size_t(r0 + r1, durable);
    TEST_ASSERT_EQUAL_INT(2, c.n);
    TEST_ASSERT_EQUAL_UINT64(2, c.seq[1]);
}

void test_replay_stops_on_truncated_tail(void)
{
    embed_u8 log[512];
    embed_word r0 = protocore_wal_record_encode(log, EMBED_SIZEOF(log), 1, (const embed_u8 *)"one", 3);
    embed_word r1 = protocore_wal_record_encode(log + r0, EMBED_SIZEOF(log) - r0, 2, (const embed_u8 *)"twotwotwo", 9);
    embed_word total = r0 + r1;

    Collected c = {0};
    embed_word durable = protocore_wal_replay(log, total - 4, collect, &c);
    TEST_ASSERT_EQUAL_size_t(r0, durable);
    TEST_ASSERT_EQUAL_INT(1, c.n);
    TEST_ASSERT_EQUAL_UINT64(1, c.seq[0]);
}

// The length of a damaged record can be any number. A sum of 32 bits with it wraps, and the record must not pass for
// that.
void test_replay_stops_on_a_length_that_wraps(void)
{
    embed_u8 log[512];
    const embed_word first = protocore_wal_record_encode(log, EMBED_SIZEOF(log), 1, (const embed_u8 *)"one", 3);
    const embed_word second =
        protocore_wal_record_encode(log + first, EMBED_SIZEOF(log) - first, 2, (const embed_u8 *)"two", 3);
    for (embed_u32 less = 1u; less <= WAL_RECORD_HEADER + 1u; less++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = log + first + 12, .val = 0u - less, .width = MMGR_ENDIAN_32);
        Collected c = {0};
        TEST_ASSERT_EQUAL_size_t(first, protocore_wal_replay(log, first + second, collect, &c));
        TEST_ASSERT_EQUAL_INT(1, c.n);
        TEST_ASSERT_EQUAL_size_t(0u, protocore_wal_record_encode(log + first, EMBED_SIZEOF(log) - first, 2,
                                                                 (const embed_u8 *)"two", 0u - less));
    }
}

void test_encode_capacity_and_empty_payload(void)
{
    embed_u8 small[WAL_RECORD_HEADER + 3];

    TEST_ASSERT_EQUAL_size_t((embed_word)WAL_RECORD_HEADER + 3,
                             protocore_wal_record_encode(small, EMBED_SIZEOF(small), 1, (const embed_u8 *)"abc", 3));

    TEST_ASSERT_EQUAL_size_t(0,
                             protocore_wal_record_encode(small, EMBED_SIZEOF(small), 1, (const embed_u8 *)"abcd", 4));

    embed_u8 log[64];
    embed_word n = protocore_wal_record_encode(log, EMBED_SIZEOF(log), 99, EMBED_NULL, 0);
    TEST_ASSERT_EQUAL_size_t((embed_word)WAL_RECORD_HEADER, n);
    Collected c = {0};
    TEST_ASSERT_EQUAL_size_t(n, protocore_wal_replay(log, n, collect, &c));
    TEST_ASSERT_EQUAL_INT(1, c.n);
    TEST_ASSERT_EQUAL_UINT64(99, c.seq[0]);
    TEST_ASSERT_EQUAL_UINT32(0, c.len[0]);
}

void test_replay_empty_and_garbage(void)
{
    Collected c = {0};
    TEST_ASSERT_EQUAL_size_t(0, protocore_wal_replay(EMBED_NULL, 0, collect, &c));
    embed_u8 junk[40];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (junk), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(junk)));
    TEST_ASSERT_EQUAL_size_t(0, protocore_wal_replay(junk, EMBED_SIZEOF(junk), collect, &c));
    TEST_ASSERT_EQUAL_INT(0, c.n);
}

void test_encode_null_out_fails(void)
{
    TEST_ASSERT_EQUAL_size_t(0, protocore_wal_record_encode(EMBED_NULL, 64, 1, (const embed_u8 *)"x", 1));
}

void test_replay_null_callback(void)
{
    embed_u8 log[128];
    embed_word r0 = protocore_wal_record_encode(log, EMBED_SIZEOF(log), 1, (const embed_u8 *)"one", 3);
    embed_word r1 = protocore_wal_record_encode(log + r0, EMBED_SIZEOF(log) - r0, 2, (const embed_u8 *)"two", 3);
    embed_word total = r0 + r1;
    TEST_ASSERT_EQUAL_size_t(total, protocore_wal_replay(log, total, EMBED_NULL, EMBED_NULL));
}
