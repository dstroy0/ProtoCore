// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Siemens SIMATIC serial link (services/fieldbus/simatic/simatic.h).
//
// The main case is test_bcc_covers_stuffed_data_and_terminator. The Siemens SIMATIC S7-300 CP 341 manual defines the
// 3964R BCC in its "Block Checksum" section. The BCC is the even longitudinal parity, an EXOR of all data bytes. The
// calculation begins with the first byte of user data, and ends after the DLE ETX code. When DLE duplication occurs,
// the BCC calculation counts the DLE code twice.
//
// Those three rules fix the operation, the range and the treatment of the doubled DLE. A receiver that disagrees on any
// one of them NAKs every block.
//
// No text that this project has publishes the RK512 command / area byte values, and the CP-module manual is not online
// in full. Thus the telegram cases are category-3 properties: field ORDER, big-endian word encoding (Siemens words are
// big-endian), build-parse round trip, and fail-closed refusals. A note marks each one where it appears.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/simatic/simatic.h"

#include <unity.h>

// The state machine writes bytes through tx and delivers blocks through rx; this file captures both.
static embed_u8 g_tx[512];
static embed_word g_tx_n;
static embed_u8 g_rx[512];
static embed_word g_rx_n;
static int g_rx_calls;

static void cap_tx(void *user, embed_u8 b)
{
    (void)user;
    if (g_tx_n < EMBED_SIZEOF(g_tx))
    {
        g_tx[g_tx_n++] = b;
    }
}

static void cap_rx(void *user, const embed_u8 *d, embed_word n)
{
    (void)user;
    g_rx_calls++;
    g_rx_n = n < EMBED_SIZEOF(g_rx) ? n : EMBED_SIZEOF(g_rx);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_rx), .src = (d), .bytes = (g_rx_n));
}

void setUp(void)
{
    g_tx_n = 0;
    g_rx_n = 0;
    g_rx_calls = 0;
}
void tearDown(void)
{
}

// ---------------------------------------------------------------------------
// 3964R block framing
// ---------------------------------------------------------------------------

// CP 341 "Block Checksum": EXOR over the block from the first user-data byte through DLE ETX, with
// a duplicated DLE counted twice.
//
// Payload 'A' DLE 'B' stuffs to 41 10 10 42. Thus the checked range is 41 10 10 42 10 03. The
// expected BCC follows from the definition alone:
//
// ```
//   0x41 ^ 0x10 ^ 0x10 ^ 0x42 ^ 0x10 ^ 0x03
//   = 0x41 ^ 0x42 = 0x03          (the DLE pair cancels: 0x10 ^ 0x10 = 0)
//   0x03 ^ 0x10 = 0x13
//   0x13 ^ 0x03 = 0x10
// ```
void test_bcc_covers_stuffed_data_and_terminator(void)
{
    static const embed_u8 DATA[] = {0x41, SIMATIC_DLE, 0x42};
    static const embed_u8 WANT[] = {0x41, 0x10, 0x10, 0x42, SIMATIC_DLE, SIMATIC_ETX, 0x10};
    embed_u8 buf[16];

    SimaticV.build_block_3964r_args.buf = buf;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(buf);
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    embed_word n = SimaticV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    // the same value reached through the exported checksum over the checked range
    SimaticV.bcc_3964r_args.data = WANT;
    SimaticV.bcc_3964r_args.len = EMBED_SIZEOF(WANT) - 1;
    Simatic.bcc_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_HEX8(0x10, SimaticV.value);
}

// The doubled DLE contributes 0x10 ^ 0x10 = 0. Thus stuffing cannot change the checksum. Two payloads
// that differ only by an embedded DLE therefore share a BCC over their stuffed forms.
void test_doubled_dle_is_checksum_neutral(void)
{
    static const embed_u8 PAIR[] = {SIMATIC_DLE, SIMATIC_DLE};
    SimaticV.bcc_3964r_args.data = PAIR;
    SimaticV.bcc_3964r_args.len = EMBED_SIZEOF(PAIR);
    Simatic.bcc_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_HEX8(0x00, SimaticV.value);
    SimaticV.bcc_3964r_args.data = PAIR;
    SimaticV.bcc_3964r_args.len = 0;
    Simatic.bcc_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_HEX8(0x00, SimaticV.value); // empty range: the zero seed
}

// Without the "R", the block is only the stuffed data plus DLE ETX.
void test_block_without_bcc_ends_at_dle_etx(void)
{
    static const embed_u8 DATA[] = {0x41, 0x42};
    static const embed_u8 WANT[] = {0x41, 0x42, SIMATIC_DLE, SIMATIC_ETX};
    embed_u8 buf[16];
    SimaticV.build_block_3964r_args.buf = buf;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(buf);
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_FALSE;
    Simatic.build_block_3964r(protocore_simatic_span());
    embed_word n = SimaticV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));
}

// Stuffing gives transparency. Any payload, even one that is entirely control bytes, survives build then parse
// unchanged.
void test_block_round_trip_is_transparent(void)
{
    static const embed_u8 PAYLOADS[][6] = {
        {0x00, 0x01, 0x02, 0x03, 0x04, 0x05},
        {SIMATIC_DLE, SIMATIC_DLE, SIMATIC_DLE, SIMATIC_DLE, SIMATIC_DLE, SIMATIC_DLE},
        {SIMATIC_STX, SIMATIC_ETX, SIMATIC_NAK, SIMATIC_DLE, SIMATIC_ETX, 0xFF},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(PAYLOADS) / EMBED_SIZEOF(PAYLOADS[0]); i++)
    {
        for (int r = 0; r < 2; r++)
        {
            embed_bool with_bcc = r ? EMBED_TRUE : EMBED_FALSE;
            embed_u8 blk[32];
            embed_u8 out[16];
            embed_word olen = 0;
            SimaticV.build_block_3964r_args.buf = blk;
            SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(blk);
            SimaticV.build_block_3964r_args.data = PAYLOADS[i];
            SimaticV.build_block_3964r_args.len = 6;
            SimaticV.build_block_3964r_args.with_bcc = with_bcc;
            Simatic.build_block_3964r(protocore_simatic_span());
            embed_word n = SimaticV.n;
            TEST_ASSERT_NOT_EQUAL(0, n);
            SimaticV.parse_block_3964r_args.buf = blk;
            SimaticV.parse_block_3964r_args.len = n;
            SimaticV.parse_block_3964r_args.with_bcc = with_bcc;
            SimaticV.parse_block_3964r_args.out = out;
            SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
            SimaticV.parse_block_3964r_args.out_len = &olen;
            Simatic.parse_block_3964r(protocore_simatic_span());
            TEST_ASSERT_TRUE(SimaticV.ok);
            TEST_ASSERT_EQUAL_UINT(6u, olen);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOADS[i], out, 6);
        }
    }
}

// A single flipped bit anywhere in the block must change the BCC, or the check buys nothing. Walked
// over every byte of the checked range and every bit position.
void test_single_bit_flip_changes_the_bcc(void)
{
    static const embed_u8 BASE[] = {0x41, 0x10, 0x10, 0x42, SIMATIC_DLE, SIMATIC_ETX};
    SimaticV.bcc_3964r_args.data = BASE;
    SimaticV.bcc_3964r_args.len = EMBED_SIZEOF(BASE);
    Simatic.bcc_3964r(protocore_simatic_span());
    embed_u8 good = SimaticV.value;
    for (embed_word i = 0; i < EMBED_SIZEOF(BASE); i++)
    {
        for (int bit = 0; bit < 8; bit++)
        {
            embed_u8 copy[EMBED_SIZEOF(BASE)];
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (copy), .src = (BASE), .bytes = (EMBED_SIZEOF(BASE)));
            copy[i] ^= (embed_u8)(1u << bit);
            SimaticV.bcc_3964r_args.data = copy;
            SimaticV.bcc_3964r_args.len = EMBED_SIZEOF(copy);
            Simatic.bcc_3964r(protocore_simatic_span());
            TEST_ASSERT_NOT_EQUAL(good, SimaticV.value);
        }
    }
}

// The parser refuses a corrupted BCC, and does not deliver the block. The check fails closed.
void test_parse_refuses_a_wrong_bcc(void)
{
    static const embed_u8 DATA[] = {0x41, 0x42, 0x43};
    embed_u8 blk[16];
    embed_u8 out[16];
    embed_word olen = 0;
    SimaticV.build_block_3964r_args.buf = blk;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(blk);
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    embed_word n = SimaticV.n;
    SimaticV.parse_block_3964r_args.buf = blk;
    SimaticV.parse_block_3964r_args.len = n;
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.parse_block_3964r_args.out = out;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    blk[n - 1] ^= 0xFF;
    SimaticV.parse_block_3964r_args.buf = blk;
    SimaticV.parse_block_3964r_args.len = n;
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.parse_block_3964r_args.out = out;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
}

// The parser refuses framing errors. They are a DLE at the end, and a DLE before a byte that is neither DLE nor ETX.
// Others are no terminator at all, and no BCC byte.
void test_parse_refuses_bad_framing(void)
{
    embed_u8 out[16];
    embed_word olen = 0;

    static const embed_u8 DANGLING[] = {0x41, SIMATIC_DLE};
    SimaticV.parse_block_3964r_args.buf = DANGLING;
    SimaticV.parse_block_3964r_args.len = EMBED_SIZEOF(DANGLING);
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_FALSE;
    SimaticV.parse_block_3964r_args.out = out;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    static const embed_u8 ILLEGAL[] = {0x41, SIMATIC_DLE, SIMATIC_STX, SIMATIC_DLE, SIMATIC_ETX};
    SimaticV.parse_block_3964r_args.buf = ILLEGAL;
    SimaticV.parse_block_3964r_args.len = EMBED_SIZEOF(ILLEGAL);
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_FALSE;
    SimaticV.parse_block_3964r_args.out = out;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    static const embed_u8 NO_END[] = {0x41, 0x42, 0x43};
    SimaticV.parse_block_3964r_args.buf = NO_END;
    SimaticV.parse_block_3964r_args.len = EMBED_SIZEOF(NO_END);
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_FALSE;
    SimaticV.parse_block_3964r_args.out = out;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    static const embed_u8 NO_BCC[] = {0x41, SIMATIC_DLE, SIMATIC_ETX};
    SimaticV.parse_block_3964r_args.buf = NO_BCC;
    SimaticV.parse_block_3964r_args.len = EMBED_SIZEOF(NO_BCC);
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.parse_block_3964r_args.out = out;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
}

// The parser refuses a payload that does not fit the caller's destination, and does not truncate it. A block that does
// not fit the build buffer reports 0.
void test_bounds_are_refusals_not_truncations(void)
{
    static const embed_u8 DATA[] = {0x41, 0x42, 0x43, 0x44};
    embed_u8 blk[16];
    SimaticV.build_block_3964r_args.buf = blk;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(blk);
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    embed_word n = SimaticV.n;

    embed_u8 small[3];
    embed_word olen = 0;
    SimaticV.parse_block_3964r_args.buf = blk;
    SimaticV.parse_block_3964r_args.len = n;
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.parse_block_3964r_args.out = small;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(small);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    // exactly the room the block needs, then one byte short of it
    embed_u8 tight[7];
    SimaticV.build_block_3964r_args.buf = tight;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(tight);
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(7u, SimaticV.n);
    SimaticV.build_block_3964r_args.buf = tight;
    SimaticV.build_block_3964r_args.cap = 6;
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);

    SimaticV.build_block_3964r_args.buf = EMBED_NULL;
    SimaticV.build_block_3964r_args.cap = 16;
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);
    SimaticV.build_block_3964r_args.buf = blk;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(blk);
    SimaticV.build_block_3964r_args.data = EMBED_NULL;
    SimaticV.build_block_3964r_args.len = 4;
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);
    SimaticV.parse_block_3964r_args.buf = EMBED_NULL;
    SimaticV.parse_block_3964r_args.len = 4;
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.parse_block_3964r_args.out = small;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(small);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
    SimaticV.parse_block_3964r_args.buf = blk;
    SimaticV.parse_block_3964r_args.len = n;
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.parse_block_3964r_args.out = EMBED_NULL;
    SimaticV.parse_block_3964r_args.out_cap = 4;
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
    SimaticV.parse_block_3964r_args.buf = blk;
    SimaticV.parse_block_3964r_args.len = n;
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.parse_block_3964r_args.out = small;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(small);
    SimaticV.parse_block_3964r_args.out_len = EMBED_NULL;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
}

// ---------------------------------------------------------------------------
// 3964R link state machine
// ---------------------------------------------------------------------------

// The interactive handshake, in the order that the procedure defines. STX goes out and the partner's DLE comes in, then
// the block. Then the partner's DLE ends the job, and the link returns to idle.
void test_send_handshake_order(void)
{
    Simatic3964Ctx ctx;
    static const embed_u8 DATA[] = {0x41, 0x42};
    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_TRUE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());

    SimaticV.send_3964r_args.ctx = &ctx;
    SimaticV.send_3964r_args.data = DATA;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_UINT(1u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_STX, g_tx[0]);
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    SimaticV.rx_byte_3964r_args.ctx = &ctx;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_DLE;
    SimaticV.rx_byte_3964r_args.now_ms = 1;
    Simatic.rx_byte_3964r(protocore_simatic_span()); // connect acknowledged
    static const embed_u8 WANT[] = {SIMATIC_STX, 0x41, 0x42, SIMATIC_DLE, SIMATIC_ETX, 0x41 ^ 0x42 ^ 0x10 ^ 0x03};
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), g_tx_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, g_tx, EMBED_SIZEOF(WANT));

    SimaticV.rx_byte_3964r_args.ctx = &ctx;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_DLE;
    SimaticV.rx_byte_3964r_args.now_ms = 2;
    Simatic.rx_byte_3964r(protocore_simatic_span()); // block acknowledged
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
}

// The receive half. The link answers a partner STX with DLE, and collects the block. It acks a valid block with DLE,
// and hands it up exactly once.
void test_receive_acks_and_delivers(void)
{
    Simatic3964Ctx ctx;
    static const embed_u8 DATA[] = {0x41, SIMATIC_DLE, 0x42};
    embed_u8 blk[16];
    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_FALSE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());

    SimaticV.build_block_3964r_args.buf = blk;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(blk);
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    embed_word n = SimaticV.n;
    SimaticV.rx_byte_3964r_args.ctx = &ctx;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_STX;
    SimaticV.rx_byte_3964r_args.now_ms = 0;
    Simatic.rx_byte_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(1u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_DLE, g_tx[0]); // ready

    for (embed_word i = 0; i < n; i++)
    {
        SimaticV.rx_byte_3964r_args.ctx = &ctx;
        SimaticV.rx_byte_3964r_args.b = blk[i];
        SimaticV.rx_byte_3964r_args.now_ms = (embed_u32)(1 + i);
        Simatic.rx_byte_3964r(protocore_simatic_span());
    }
    TEST_ASSERT_EQUAL_UINT(2u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_DLE, g_tx[1]); // block acknowledged
    TEST_ASSERT_EQUAL_INT(1, g_rx_calls);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(DATA), g_rx_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, g_rx, EMBED_SIZEOF(DATA));
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
}

// The link NAKs a block whose BCC does not match, and never hands it up.
void test_receive_naks_a_bad_bcc(void)
{
    Simatic3964Ctx ctx;
    static const embed_u8 DATA[] = {0x41, 0x42};
    embed_u8 blk[16];
    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_FALSE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());

    SimaticV.build_block_3964r_args.buf = blk;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(blk);
    SimaticV.build_block_3964r_args.data = DATA;
    SimaticV.build_block_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    embed_word n = SimaticV.n;
    blk[n - 1] ^= 0x01;
    SimaticV.rx_byte_3964r_args.ctx = &ctx;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_STX;
    SimaticV.rx_byte_3964r_args.now_ms = 0;
    Simatic.rx_byte_3964r(protocore_simatic_span());
    for (embed_word i = 0; i < n; i++)
    {
        SimaticV.rx_byte_3964r_args.ctx = &ctx;
        SimaticV.rx_byte_3964r_args.b = blk[i];
        SimaticV.rx_byte_3964r_args.now_ms = (embed_u32)(1 + i);
        Simatic.rx_byte_3964r(protocore_simatic_span());
    }
    TEST_ASSERT_EQUAL_UINT(2u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_NAK, g_tx[1]);
    TEST_ASSERT_EQUAL_INT(0, g_rx_calls);
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
}

// On a simultaneous STX the low-priority station yields to receive and the high-priority one holds its send. The
// configuration sets one end of a link each way. Thus exactly one block moves.
void test_priority_arbitration_on_an_stx_collision(void)
{
    Simatic3964Ctx low;
    static const embed_u8 DATA[] = {0x41};
    SimaticV.init_3964r_args.ctx = &low;
    SimaticV.init_3964r_args.high_priority = EMBED_FALSE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.send_3964r_args.ctx = &low;
    SimaticV.send_3964r_args.data = DATA;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    SimaticV.rx_byte_3964r_args.ctx = &low;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_STX;
    SimaticV.rx_byte_3964r_args.now_ms = 1;
    Simatic.rx_byte_3964r(protocore_simatic_span()); // the partner's STX arrives too
    TEST_ASSERT_EQUAL_UINT(2u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_DLE, g_tx[1]); // yielded: answered ready

    setUp();
    Simatic3964Ctx high;
    SimaticV.init_3964r_args.ctx = &high;
    SimaticV.init_3964r_args.high_priority = EMBED_TRUE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.send_3964r_args.ctx = &high;
    SimaticV.send_3964r_args.data = DATA;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    SimaticV.rx_byte_3964r_args.ctx = &high;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_STX;
    SimaticV.rx_byte_3964r_args.now_ms = 1;
    Simatic.rx_byte_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(1u, g_tx_n); // the send waits: still only its own STX
}

// A NAK on the block restarts the transfer from STX, and the retry count has a bound. After SIMATIC_MAX_BLOCK_RETRY
// attempts, the link gives up and does not retry forever.
void test_block_nak_retries_are_bounded(void)
{
    Simatic3964Ctx ctx;
    static const embed_u8 DATA[] = {0x41};
    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_TRUE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.send_3964r_args.ctx = &ctx;
    SimaticV.send_3964r_args.data = DATA;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);

    int stx_count = 1;
    for (int i = 0; i < SIMATIC_MAX_BLOCK_RETRY + 2; i++)
    {
        SimaticV.idle_3964r_args.ctx = &ctx;
        Simatic.idle_3964r(protocore_simatic_span());
        if (SimaticV.ok)
        {
            break;
        }
        SimaticV.rx_byte_3964r_args.ctx = &ctx;
        SimaticV.rx_byte_3964r_args.b = SIMATIC_DLE;
        SimaticV.rx_byte_3964r_args.now_ms = 1;
        Simatic.rx_byte_3964r(protocore_simatic_span()); // connect
        SimaticV.rx_byte_3964r_args.ctx = &ctx;
        SimaticV.rx_byte_3964r_args.b = SIMATIC_NAK;
        SimaticV.rx_byte_3964r_args.now_ms = 2;
        Simatic.rx_byte_3964r(protocore_simatic_span()); // reject the block
        SimaticV.idle_3964r_args.ctx = &ctx;
        Simatic.idle_3964r(protocore_simatic_span());
        if (!SimaticV.ok)
        {
            stx_count++;
        }
    }
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_INT(SIMATIC_MAX_BLOCK_RETRY, stx_count);
}

// QVZ: no connect DLE inside the acknowledgement-delay window re-sends STX. The same bound applies to the reattempts,
// and the link ends idle.
void test_qvz_timeout_retries_then_gives_up(void)
{
    Simatic3964Ctx ctx;
    static const embed_u8 DATA[] = {0x41};
    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_TRUE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.send_3964r_args.ctx = &ctx;
    SimaticV.send_3964r_args.data = DATA;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);

    SimaticV.tick_3964r_args.ctx = &ctx;
    SimaticV.tick_3964r_args.now_ms = PROTOCORE_SIMATIC_QVZ_MS - 1;
    Simatic.tick_3964r(protocore_simatic_span()); // inside the window: nothing happens
    TEST_ASSERT_EQUAL_UINT(1u, g_tx_n);

    embed_u32 t = 0;
    for (int i = 0; i < SIMATIC_MAX_CONN_RETRY + 2; i++)
    {
        t += PROTOCORE_SIMATIC_QVZ_MS;
        SimaticV.tick_3964r_args.ctx = &ctx;
        SimaticV.tick_3964r_args.now_ms = t;
        Simatic.tick_3964r(protocore_simatic_span());
    }
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_UINT((embed_word)SIMATIC_MAX_CONN_RETRY, g_tx_n); // one STX per attempt
}

// ZVZ: a gap between characters of an inbound block aborts the receive with a NAK.
void test_zvz_inter_character_timeout_naks(void)
{
    Simatic3964Ctx ctx;
    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_FALSE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.rx_byte_3964r_args.ctx = &ctx;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_STX;
    SimaticV.rx_byte_3964r_args.now_ms = 0;
    Simatic.rx_byte_3964r(protocore_simatic_span());
    SimaticV.rx_byte_3964r_args.ctx = &ctx;
    SimaticV.rx_byte_3964r_args.b = 0x41;
    SimaticV.rx_byte_3964r_args.now_ms = 1;
    Simatic.rx_byte_3964r(protocore_simatic_span());
    SimaticV.tick_3964r_args.ctx = &ctx;
    SimaticV.tick_3964r_args.now_ms = 1 + PROTOCORE_SIMATIC_ZVZ_MS - 1;
    Simatic.tick_3964r(protocore_simatic_span());
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
    SimaticV.tick_3964r_args.ctx = &ctx;
    SimaticV.tick_3964r_args.now_ms = 1 + PROTOCORE_SIMATIC_ZVZ_MS;
    Simatic.tick_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_NAK, g_tx[g_tx_n - 1]);
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_INT(0, g_rx_calls);
}

// Half-duplex: one job at a time. The link refuses a payload that the block buffer cannot hold, up front.
void test_send_refuses_when_busy_or_unframeable(void)
{
    Simatic3964Ctx ctx;
    static const embed_u8 DATA[] = {0x41};
    embed_u8 big[PROTOCORE_SIMATIC_BLOCK_MAX];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x41), .bytes = (EMBED_SIZEOF(big)));

    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_TRUE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.send_3964r_args.ctx = &ctx;
    SimaticV.send_3964r_args.data = DATA;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    SimaticV.send_3964r_args.ctx = &ctx;
    SimaticV.send_3964r_args.data = DATA;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_TRUE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.send_3964r_args.ctx = &ctx;
    SimaticV.send_3964r_args.data = big;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(big);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok); // no room for DLE ETX BCC
}

// The call init leaves the link idle with no bytes out, and does not call through null callbacks.
void test_init_is_idle_and_null_callbacks_are_safe(void)
{
    Simatic3964Ctx ctx;
    static const embed_u8 DATA[] = {0x41};
    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_TRUE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = EMBED_NULL;
    SimaticV.init_3964r_args.rx = EMBED_NULL;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    SimaticV.send_3964r_args.ctx = &ctx;
    SimaticV.send_3964r_args.data = DATA;
    SimaticV.send_3964r_args.len = EMBED_SIZEOF(DATA);
    SimaticV.send_3964r_args.now_ms = 0;
    Simatic.send_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    SimaticV.rx_byte_3964r_args.ctx = &ctx;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_DLE;
    SimaticV.rx_byte_3964r_args.now_ms = 1;
    Simatic.rx_byte_3964r(protocore_simatic_span());
    SimaticV.rx_byte_3964r_args.ctx = &ctx;
    SimaticV.rx_byte_3964r_args.b = SIMATIC_DLE;
    SimaticV.rx_byte_3964r_args.now_ms = 2;
    Simatic.rx_byte_3964r(protocore_simatic_span());
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, g_tx_n); // nothing captured: the sink was null
}

// A tick while idle is a no-op. Thus a caller may drive it unconditionally.
void test_tick_while_idle_does_nothing(void)
{
    Simatic3964Ctx ctx;
    SimaticV.init_3964r_args.ctx = &ctx;
    SimaticV.init_3964r_args.high_priority = EMBED_TRUE;
    SimaticV.init_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.init_3964r_args.tx = cap_tx;
    SimaticV.init_3964r_args.rx = cap_rx;
    SimaticV.init_3964r_args.user = EMBED_NULL;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.tick_3964r_args.ctx = &ctx;
    SimaticV.tick_3964r_args.now_ms = 0;
    Simatic.tick_3964r(protocore_simatic_span());
    SimaticV.tick_3964r_args.ctx = &ctx;
    SimaticV.tick_3964r_args.now_ms = 1000000;
    Simatic.tick_3964r(protocore_simatic_span());
    SimaticV.idle_3964r_args.ctx = &ctx;
    Simatic.idle_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_UINT(0u, g_tx_n);
}

// ---------------------------------------------------------------------------
// RK512 telegrams - category-3 properties (see the file header)
// ---------------------------------------------------------------------------

// Siemens words are big-endian. Thus a word's high octet precedes its low octet everywhere in the
// telegram: in the address field, the count field and every data word.
void test_rk512_words_are_big_endian(void)
{
    static const embed_u16 WORDS[] = {0x1234, 0xABCD};
    embed_u8 buf[32];
    SimaticV.build_send_rk512_args.buf = buf;
    SimaticV.build_send_rk512_args.cap = EMBED_SIZEOF(buf);
    SimaticV.build_send_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_send_rk512_args.dbnr = 10;
    SimaticV.build_send_rk512_args.addr = 0x0102;
    SimaticV.build_send_rk512_args.words = WORDS;
    SimaticV.build_send_rk512_args.wcount = 2;
    Simatic.build_send_rk512(protocore_simatic_span());
    embed_word n = SimaticV.n;
    TEST_ASSERT_EQUAL_UINT(12u, n); // 8-byte header + 2 words

    TEST_ASSERT_EQUAL_HEX8(0x01, buf[4]); // addr high
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[5]); // addr low
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[6]); // count high
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[7]); // count low
    TEST_ASSERT_EQUAL_HEX8(0x12, buf[8]);
    TEST_ASSERT_EQUAL_HEX8(0x34, buf[9]);
    TEST_ASSERT_EQUAL_HEX8(0xAB, buf[10]);
    TEST_ASSERT_EQUAL_HEX8(0xCD, buf[11]);
}

// The header a builder emits is the header the parser reads back: every field survives.
void test_rk512_header_round_trip(void)
{
    static const Rk512Area AREAS[] = {RK512_AREA_DB, RK512_AREA_DX, RK512_AREA_MB, RK512_AREA_EB,
                                      RK512_AREA_AB, RK512_AREA_PB, RK512_AREA_ZB, RK512_AREA_TB};
    embed_u8 buf[32];
    Rk512Header h;
    for (embed_word i = 0; i < EMBED_SIZEOF(AREAS) / EMBED_SIZEOF(AREAS[0]); i++)
    {
        SimaticV.build_fetch_rk512_args.buf = buf;
        SimaticV.build_fetch_rk512_args.cap = EMBED_SIZEOF(buf);
        SimaticV.build_fetch_rk512_args.area = AREAS[i];
        SimaticV.build_fetch_rk512_args.dbnr = (embed_u8)i;
        SimaticV.build_fetch_rk512_args.addr = 0xBEEF;
        SimaticV.build_fetch_rk512_args.wcount = 0x00FF;
        Simatic.build_fetch_rk512(protocore_simatic_span());
        embed_word n = SimaticV.n;
        TEST_ASSERT_EQUAL_UINT(8u, n);
        SimaticV.parse_header_rk512_args.buf = buf;
        SimaticV.parse_header_rk512_args.len = n;
        SimaticV.parse_header_rk512_args.out = &h;
        Simatic.parse_header_rk512(protocore_simatic_span());
        TEST_ASSERT_TRUE(SimaticV.ok);
        TEST_ASSERT_EQUAL_INT(RK512_CMD_FETCH, h.cmd);
        TEST_ASSERT_EQUAL_INT(AREAS[i], h.area);
        TEST_ASSERT_EQUAL_UINT8((embed_u8)i, h.dbnr);
        TEST_ASSERT_EQUAL_HEX16(0xBEEF, h.addr);
        TEST_ASSERT_EQUAL_HEX16(0x00FF, h.count);
    }

    static const embed_u16 W[] = {0x0001};
    SimaticV.build_send_rk512_args.buf = buf;
    SimaticV.build_send_rk512_args.cap = EMBED_SIZEOF(buf);
    SimaticV.build_send_rk512_args.area = RK512_AREA_MB;
    SimaticV.build_send_rk512_args.dbnr = 3;
    SimaticV.build_send_rk512_args.addr = 7;
    SimaticV.build_send_rk512_args.words = W;
    SimaticV.build_send_rk512_args.wcount = 1;
    Simatic.build_send_rk512(protocore_simatic_span());
    embed_word sn = SimaticV.n;
    SimaticV.parse_header_rk512_args.buf = buf;
    SimaticV.parse_header_rk512_args.len = sn;
    SimaticV.parse_header_rk512_args.out = &h;
    Simatic.parse_header_rk512(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_INT(RK512_CMD_SEND, h.cmd);
    TEST_ASSERT_EQUAL_UINT16(1u, h.count);
}

// A reaction telegram carries the status word and, for a FETCH answer, the data words after it.
void test_rk512_reaction_carries_status_and_data(void)
{
    embed_u8 buf[16];
    embed_u16 status = 0xFFFF;
    const embed_u8 *data = (const embed_u8 *)0x1;
    embed_word dlen = 99;

    SimaticV.build_reaction_rk512_args.buf = buf;
    SimaticV.build_reaction_rk512_args.cap = EMBED_SIZEOF(buf);
    SimaticV.build_reaction_rk512_args.status = 0;
    Simatic.build_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(3u, SimaticV.n);
    SimaticV.parse_reaction_rk512_args.buf = buf;
    SimaticV.parse_reaction_rk512_args.len = 3;
    SimaticV.parse_reaction_rk512_args.status = &status;
    SimaticV.parse_reaction_rk512_args.data = &data;
    SimaticV.parse_reaction_rk512_args.dlen = &dlen;
    Simatic.parse_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0000, status);
    TEST_ASSERT_NULL(data);
    TEST_ASSERT_EQUAL_UINT(0u, dlen);

    // a non-zero status is a big-endian word like every other
    SimaticV.build_reaction_rk512_args.buf = buf;
    SimaticV.build_reaction_rk512_args.cap = EMBED_SIZEOF(buf);
    SimaticV.build_reaction_rk512_args.status = 0x1234;
    Simatic.build_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(3u, SimaticV.n);
    TEST_ASSERT_EQUAL_HEX8(0x12, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x34, buf[2]);

    // a FETCH answer appends the words the caller read
    buf[3] = 0xAA;
    buf[4] = 0xBB;
    SimaticV.parse_reaction_rk512_args.buf = buf;
    SimaticV.parse_reaction_rk512_args.len = 5;
    SimaticV.parse_reaction_rk512_args.status = &status;
    SimaticV.parse_reaction_rk512_args.data = &data;
    SimaticV.parse_reaction_rk512_args.dlen = &dlen;
    Simatic.parse_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x1234, status);
    TEST_ASSERT_EQUAL_UINT(2u, dlen);
    TEST_ASSERT_EQUAL_HEX8(0xAA, data[0]);
    TEST_ASSERT_EQUAL_HEX8(0xBB, data[1]);
}

// The parsers fail closed: a short telegram, an unknown command byte and an area code outside the
// defined range are all refused.
void test_rk512_parsers_fail_closed(void)
{
    embed_u8 buf[16];
    Rk512Header h;
    embed_u16 status = 0;

    SimaticV.build_fetch_rk512_args.buf = buf;
    SimaticV.build_fetch_rk512_args.cap = EMBED_SIZEOF(buf);
    SimaticV.build_fetch_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_fetch_rk512_args.dbnr = 1;
    SimaticV.build_fetch_rk512_args.addr = 0;
    SimaticV.build_fetch_rk512_args.wcount = 1;
    Simatic.build_fetch_rk512(protocore_simatic_span());
    embed_word n = SimaticV.n;
    for (embed_word short_len = 0; short_len < n; short_len++)
    {
        SimaticV.parse_header_rk512_args.buf = buf;
        SimaticV.parse_header_rk512_args.len = short_len;
        SimaticV.parse_header_rk512_args.out = &h;
        Simatic.parse_header_rk512(protocore_simatic_span());
        TEST_ASSERT_FALSE(SimaticV.ok);
    }

    buf[0] = (embed_u8)RK512_CMD_REACTION; // not a request command
    SimaticV.parse_header_rk512_args.buf = buf;
    SimaticV.parse_header_rk512_args.len = n;
    SimaticV.parse_header_rk512_args.out = &h;
    Simatic.parse_header_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    buf[0] = (embed_u8)RK512_CMD_FETCH;
    buf[2] = 0x00; // below RK512_AREA_DB
    SimaticV.parse_header_rk512_args.buf = buf;
    SimaticV.parse_header_rk512_args.len = n;
    SimaticV.parse_header_rk512_args.out = &h;
    Simatic.parse_header_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
    buf[2] = 0x09; // above RK512_AREA_TB
    SimaticV.parse_header_rk512_args.buf = buf;
    SimaticV.parse_header_rk512_args.len = n;
    SimaticV.parse_header_rk512_args.out = &h;
    Simatic.parse_header_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    SimaticV.parse_header_rk512_args.buf = EMBED_NULL;
    SimaticV.parse_header_rk512_args.len = n;
    SimaticV.parse_header_rk512_args.out = &h;
    Simatic.parse_header_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
    SimaticV.parse_header_rk512_args.buf = buf;
    SimaticV.parse_header_rk512_args.len = n;
    SimaticV.parse_header_rk512_args.out = EMBED_NULL;
    Simatic.parse_header_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);

    SimaticV.build_reaction_rk512_args.buf = buf;
    SimaticV.build_reaction_rk512_args.cap = EMBED_SIZEOF(buf);
    SimaticV.build_reaction_rk512_args.status = 0;
    Simatic.build_reaction_rk512(protocore_simatic_span());
    SimaticV.parse_reaction_rk512_args.buf = buf;
    SimaticV.parse_reaction_rk512_args.len = 2;
    SimaticV.parse_reaction_rk512_args.status = &status;
    SimaticV.parse_reaction_rk512_args.data = EMBED_NULL;
    SimaticV.parse_reaction_rk512_args.dlen = EMBED_NULL;
    Simatic.parse_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
    buf[0] = (embed_u8)RK512_CMD_SEND;
    SimaticV.parse_reaction_rk512_args.buf = buf;
    SimaticV.parse_reaction_rk512_args.len = 3;
    SimaticV.parse_reaction_rk512_args.status = &status;
    SimaticV.parse_reaction_rk512_args.data = EMBED_NULL;
    SimaticV.parse_reaction_rk512_args.dlen = EMBED_NULL;
    Simatic.parse_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
}

// The builders refuse and not overflow: one byte short of the exact need reports 0.
void test_rk512_builders_refuse_a_short_buffer(void)
{
    static const embed_u16 W[] = {0x0001, 0x0002};
    embed_u8 buf[16];
    SimaticV.build_send_rk512_args.buf = buf;
    SimaticV.build_send_rk512_args.cap = 12;
    SimaticV.build_send_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_send_rk512_args.dbnr = 0;
    SimaticV.build_send_rk512_args.addr = 0;
    SimaticV.build_send_rk512_args.words = W;
    SimaticV.build_send_rk512_args.wcount = 2;
    Simatic.build_send_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(12u, SimaticV.n);
    SimaticV.build_send_rk512_args.buf = buf;
    SimaticV.build_send_rk512_args.cap = 11;
    SimaticV.build_send_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_send_rk512_args.dbnr = 0;
    SimaticV.build_send_rk512_args.addr = 0;
    SimaticV.build_send_rk512_args.words = W;
    SimaticV.build_send_rk512_args.wcount = 2;
    Simatic.build_send_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);
    SimaticV.build_send_rk512_args.buf = buf;
    SimaticV.build_send_rk512_args.cap = 16;
    SimaticV.build_send_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_send_rk512_args.dbnr = 0;
    SimaticV.build_send_rk512_args.addr = 0;
    SimaticV.build_send_rk512_args.words = EMBED_NULL;
    SimaticV.build_send_rk512_args.wcount = 2;
    Simatic.build_send_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);
    SimaticV.build_send_rk512_args.buf = EMBED_NULL;
    SimaticV.build_send_rk512_args.cap = 16;
    SimaticV.build_send_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_send_rk512_args.dbnr = 0;
    SimaticV.build_send_rk512_args.addr = 0;
    SimaticV.build_send_rk512_args.words = W;
    SimaticV.build_send_rk512_args.wcount = 2;
    Simatic.build_send_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);

    SimaticV.build_fetch_rk512_args.buf = buf;
    SimaticV.build_fetch_rk512_args.cap = 8;
    SimaticV.build_fetch_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_fetch_rk512_args.dbnr = 0;
    SimaticV.build_fetch_rk512_args.addr = 0;
    SimaticV.build_fetch_rk512_args.wcount = 1;
    Simatic.build_fetch_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(8u, SimaticV.n);
    SimaticV.build_fetch_rk512_args.buf = buf;
    SimaticV.build_fetch_rk512_args.cap = 7;
    SimaticV.build_fetch_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_fetch_rk512_args.dbnr = 0;
    SimaticV.build_fetch_rk512_args.addr = 0;
    SimaticV.build_fetch_rk512_args.wcount = 1;
    Simatic.build_fetch_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);
    SimaticV.build_fetch_rk512_args.buf = EMBED_NULL;
    SimaticV.build_fetch_rk512_args.cap = 8;
    SimaticV.build_fetch_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_fetch_rk512_args.dbnr = 0;
    SimaticV.build_fetch_rk512_args.addr = 0;
    SimaticV.build_fetch_rk512_args.wcount = 1;
    Simatic.build_fetch_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);

    SimaticV.build_reaction_rk512_args.buf = buf;
    SimaticV.build_reaction_rk512_args.cap = 3;
    SimaticV.build_reaction_rk512_args.status = 0;
    Simatic.build_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(3u, SimaticV.n);
    SimaticV.build_reaction_rk512_args.buf = buf;
    SimaticV.build_reaction_rk512_args.cap = 2;
    SimaticV.build_reaction_rk512_args.status = 0;
    Simatic.build_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);
    SimaticV.build_reaction_rk512_args.buf = EMBED_NULL;
    SimaticV.build_reaction_rk512_args.cap = 3;
    SimaticV.build_reaction_rk512_args.status = 0;
    Simatic.build_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);
}

// A 3964R block payload carries an RK512 telegram. Thus a SEND whose words contain a DLE octet must arrive with those
// octets intact. This case composes the two layers.
void test_rk512_telegram_survives_3964r_framing(void)
{
    static const embed_u16 WORDS[] = {0x1010, 0x0310}; // DLE and ETX octets inside the data
    embed_u8 tel[32];
    embed_u8 blk[64];
    embed_u8 out[32];
    embed_word olen = 0;

    SimaticV.build_send_rk512_args.buf = tel;
    SimaticV.build_send_rk512_args.cap = EMBED_SIZEOF(tel);
    SimaticV.build_send_rk512_args.area = RK512_AREA_DB;
    SimaticV.build_send_rk512_args.dbnr = 5;
    SimaticV.build_send_rk512_args.addr = 0x0010;
    SimaticV.build_send_rk512_args.words = WORDS;
    SimaticV.build_send_rk512_args.wcount = 2;
    Simatic.build_send_rk512(protocore_simatic_span());
    embed_word tn = SimaticV.n;
    TEST_ASSERT_EQUAL_UINT(12u, tn);
    SimaticV.build_block_3964r_args.buf = blk;
    SimaticV.build_block_3964r_args.cap = EMBED_SIZEOF(blk);
    SimaticV.build_block_3964r_args.data = tel;
    SimaticV.build_block_3964r_args.len = tn;
    SimaticV.build_block_3964r_args.with_bcc = EMBED_TRUE;
    Simatic.build_block_3964r(protocore_simatic_span());
    embed_word bn = SimaticV.n;
    TEST_ASSERT_NOT_EQUAL(0, bn);
    SimaticV.parse_block_3964r_args.buf = blk;
    SimaticV.parse_block_3964r_args.len = bn;
    SimaticV.parse_block_3964r_args.with_bcc = EMBED_TRUE;
    SimaticV.parse_block_3964r_args.out = out;
    SimaticV.parse_block_3964r_args.out_cap = EMBED_SIZEOF(out);
    SimaticV.parse_block_3964r_args.out_len = &olen;
    Simatic.parse_block_3964r(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_UINT(tn, olen);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(tel, out, tn);

    Rk512Header h;
    SimaticV.parse_header_rk512_args.buf = out;
    SimaticV.parse_header_rk512_args.len = olen;
    SimaticV.parse_header_rk512_args.out = &h;
    Simatic.parse_header_rk512(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0010, h.addr);
    TEST_ASSERT_EQUAL_HEX16(2, h.count);
}

// ---------------------------------------------------------------------------
// The link through short calls
// ---------------------------------------------------------------------------

static Simatic3964Ctx s_link;

// Starts the link of the case.
static void link_begin(embed_bool high_priority, embed_bool with_bcc)
{
    SimaticV.init_3964r_args = (SimaticInit3964rArgs){
        .ctx = &s_link, .high_priority = high_priority, .with_bcc = with_bcc, .tx = cap_tx, .rx = cap_rx};
    Simatic.init_3964r(protocore_simatic_span());
}

static embed_bool link_send(const embed_u8 *data, embed_word len)
{
    SimaticV.send_3964r_args = (SimaticSend3964rArgs){.ctx = &s_link, .data = data, .len = len};
    Simatic.send_3964r(protocore_simatic_span());
    return SimaticV.ok;
}

// Gives the link @p len octets from the partner.
static void link_take(const embed_u8 *octets, embed_word len)
{
    for (embed_word i = 0u; i < len; i++)
    {
        SimaticV.rx_byte_3964r_args = (SimaticRxByte3964rArgs){.ctx = &s_link, .b = octets[i]};
        Simatic.rx_byte_3964r(protocore_simatic_span());
    }
}

static void link_tick(embed_u32 now_ms)
{
    SimaticV.tick_3964r_args = (SimaticTick3964rArgs){.ctx = &s_link, .now_ms = now_ms};
    Simatic.tick_3964r(protocore_simatic_span());
}

static embed_bool link_idle(void)
{
    SimaticV.idle_3964r_args.ctx = &s_link;
    Simatic.idle_3964r(protocore_simatic_span());
    return SimaticV.ok;
}

// CP 341 "Initialization Conflict": the device with the lower priority withdraws its send request. It can execute the
// request once the connection ends. Thus the block goes after the receive, and also after a receive that fails.
void test_the_station_that_yields_sends_its_block_after_the_receive(void)
{
    static const embed_u8 OWN[] = {0x41u};
    static const embed_u8 PARTNER[] = {SIMATIC_STX, 0x42u, SIMATIC_DLE, SIMATIC_ETX};
    static const embed_u8 WANT[] = {SIMATIC_STX, SIMATIC_DLE, SIMATIC_DLE, SIMATIC_STX,
                                    0x41u,       SIMATIC_DLE, SIMATIC_ETX};
    static const embed_u8 ACK[] = {SIMATIC_DLE};
    link_begin(EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_TRUE(link_send(OWN, EMBED_SIZEOF(OWN)));
    link_take(PARTNER, EMBED_SIZEOF(PARTNER));
    TEST_ASSERT_EQUAL_INT(1, g_rx_calls);
    TEST_ASSERT_EQUAL_HEX8(0x42u, g_rx[0]);
    TEST_ASSERT_FALSE(link_idle());
    link_take(ACK, EMBED_SIZEOF(ACK));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), g_tx_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, g_tx, EMBED_SIZEOF(WANT));
    link_take(ACK, EMBED_SIZEOF(ACK));
    TEST_ASSERT_TRUE(link_idle());

    // The partner stops in the middle of its block. The own block then starts with its STX.
    setUp();
    TEST_ASSERT_TRUE(link_send(OWN, EMBED_SIZEOF(OWN)));
    link_take(PARTNER, 2u);
    link_tick(PROTOCORE_SIMATIC_ZVZ_MS);
    TEST_ASSERT_EQUAL_UINT(4u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_NAK, g_tx[2]);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_STX, g_tx[3]);
    TEST_ASSERT_FALSE(link_idle());
}

// Each buffer below the size of the block gives no block. The payload has a DLE, and the block has it two times.
void test_each_short_buffer_gives_no_block(void)
{
    static const embed_u8 DATA[] = {0x41u, SIMATIC_DLE, 0x42u};
    embed_u8 buf[8];
    for (int with_bcc = 0; with_bcc < 2; with_bcc++)
    {
        const embed_word need = with_bcc != 0 ? 7u : 6u;
        for (embed_word cap = 0u; cap <= EMBED_SIZEOF(buf); cap++)
        {
            SimaticV.build_block_3964r_args = (SimaticBuildBlock3964rArgs){
                .buf = buf, .cap = cap, .data = DATA, .len = EMBED_SIZEOF(DATA), .with_bcc = with_bcc != 0};
            Simatic.build_block_3964r(protocore_simatic_span());
            TEST_ASSERT_EQUAL_UINT(cap < need ? 0u : need, SimaticV.n);
        }
    }
    // A block with no payload is DLE ETX alone.
    SimaticV.build_block_3964r_args = (SimaticBuildBlock3964rArgs){.buf = buf, .cap = EMBED_SIZEOF(buf)};
    Simatic.build_block_3964r(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(2u, SimaticV.n);
}

// A doubled DLE that finds the output full is a refusal.
void test_a_doubled_dle_past_the_output_is_refused(void)
{
    static const embed_u8 BLOCK[] = {SIMATIC_DLE, SIMATIC_DLE, SIMATIC_DLE, SIMATIC_ETX};
    embed_u8 out[1];
    embed_word olen = 0u;
    for (embed_word cap = 0u; cap <= EMBED_SIZEOF(out); cap++)
    {
        SimaticV.parse_block_3964r_args = (SimaticParseBlock3964rArgs){
            .buf = BLOCK, .len = EMBED_SIZEOF(BLOCK), .out = out, .out_cap = cap, .out_len = &olen};
        Simatic.parse_block_3964r(protocore_simatic_span());
        TEST_ASSERT_EQUAL(cap == 1u, SimaticV.ok);
    }
    TEST_ASSERT_EQUAL_UINT(1u, olen);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_DLE, out[0]);
}

// The link has no BCC, and DLE ETX ends the block. A link with no receive function takes the block and drops it.
void test_a_block_with_no_bcc_ends_at_etx(void)
{
    static const embed_u8 PARTNER[] = {SIMATIC_STX, 0x42u, SIMATIC_DLE, SIMATIC_DLE, SIMATIC_DLE, SIMATIC_ETX};
    link_begin(EMBED_TRUE, EMBED_FALSE);
    link_take(PARTNER, EMBED_SIZEOF(PARTNER));
    TEST_ASSERT_EQUAL_INT(1, g_rx_calls);
    TEST_ASSERT_EQUAL_UINT(2u, g_rx_n);
    TEST_ASSERT_TRUE(link_idle());

    s_link.rx = EMBED_NULL;
    link_take(PARTNER, EMBED_SIZEOF(PARTNER));
    TEST_ASSERT_EQUAL_INT(1, g_rx_calls);
    TEST_ASSERT_EQUAL_UINT(4u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_DLE, g_tx[3]);
}

// A control octet behind a DLE that is no DLE and no ETX is an error, and so is a block longer than the buffer.
void test_a_receive_with_an_error_gets_a_nak(void)
{
    static const embed_u8 WRONG[] = {SIMATIC_STX, 0x42u, SIMATIC_DLE, SIMATIC_NAK};
    static const embed_u8 START[] = {SIMATIC_STX};
    static const embed_u8 TEXT[] = {0x55u};
    link_begin(EMBED_TRUE, EMBED_TRUE);
    link_take(WRONG, EMBED_SIZEOF(WRONG));
    TEST_ASSERT_EQUAL_UINT(2u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_NAK, g_tx[1]);
    TEST_ASSERT_TRUE(link_idle());

    link_take(START, EMBED_SIZEOF(START));
    for (embed_word i = 0u; i < PROTOCORE_SIMATIC_BLOCK_MAX; i++)
    {
        link_take(TEXT, EMBED_SIZEOF(TEXT));
    }
    TEST_ASSERT_EQUAL_UINT(3u, g_tx_n);
    link_take(TEXT, EMBED_SIZEOF(TEXT));
    TEST_ASSERT_EQUAL_UINT(4u, g_tx_n);
    TEST_ASSERT_EQUAL_HEX8(SIMATIC_NAK, g_tx[3]);
    TEST_ASSERT_TRUE(link_idle());
    TEST_ASSERT_EQUAL_INT(0, g_rx_calls);
}

// An octet that the state does not name has no effect. The case gives a text octet to an idle link, before the
// connection and before the end of a block.
void test_an_octet_out_of_place_has_no_effect(void)
{
    static const embed_u8 TEXT[] = {0x55u};
    static const embed_u8 ACK[] = {SIMATIC_DLE};
    link_begin(EMBED_TRUE, EMBED_FALSE);
    link_take(TEXT, EMBED_SIZEOF(TEXT));
    TEST_ASSERT_TRUE(link_idle());
    TEST_ASSERT_TRUE(link_send(TEXT, EMBED_SIZEOF(TEXT)));
    link_take(TEXT, EMBED_SIZEOF(TEXT));
    TEST_ASSERT_EQUAL_UINT(1u, g_tx_n);
    link_take(ACK, EMBED_SIZEOF(ACK));
    TEST_ASSERT_EQUAL_UINT(4u, g_tx_n);
    link_take(TEXT, EMBED_SIZEOF(TEXT));
    TEST_ASSERT_FALSE(link_idle());
    link_take(ACK, EMBED_SIZEOF(ACK));
    TEST_ASSERT_TRUE(link_idle());
}

// A partner that answers each STX with NAK, or that never ends a block, gets a bounded count of attempts.
void test_a_partner_that_never_agrees_ends_the_job(void)
{
    static const embed_u8 TEXT[] = {0x55u};
    static const embed_u8 ACK[] = {SIMATIC_DLE};
    static const embed_u8 NAK[] = {SIMATIC_NAK};
    link_begin(EMBED_TRUE, EMBED_FALSE);
    TEST_ASSERT_TRUE(link_send(TEXT, EMBED_SIZEOF(TEXT)));
    for (int i = 0; i < SIMATIC_MAX_CONN_RETRY; i++)
    {
        TEST_ASSERT_FALSE(link_idle());
        link_take(NAK, EMBED_SIZEOF(NAK));
    }
    TEST_ASSERT_TRUE(link_idle());
    TEST_ASSERT_EQUAL_UINT((embed_word)SIMATIC_MAX_CONN_RETRY, g_tx_n);

    TEST_ASSERT_TRUE(link_send(TEXT, EMBED_SIZEOF(TEXT)));
    embed_u32 now_ms = 0u;
    for (int i = 0; i < SIMATIC_MAX_BLOCK_RETRY; i++)
    {
        TEST_ASSERT_FALSE(link_idle());
        link_take(ACK, EMBED_SIZEOF(ACK));
        now_ms += PROTOCORE_SIMATIC_QVZ_MS;
        link_tick(now_ms);
    }
    TEST_ASSERT_TRUE(link_idle());
}

// The RK512 entries refuse each absent operand. A SEND of no words is its header, and a reaction has two optional
// places for its data.
void test_rk512_absent_operands(void)
{
    static const embed_u8 REACTION[] = {(embed_u8)RK512_CMD_REACTION, 0x01u, 0x02u};
    embed_u8 buf[8];
    embed_u16 status = 0u;
    SimaticV.build_send_rk512_args =
        (SimaticBuildSendRk512Args){.buf = buf, .cap = EMBED_SIZEOF(buf), .area = RK512_AREA_DB, .dbnr = 1u};
    Simatic.build_send_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(8u, SimaticV.n);
    SimaticV.build_send_rk512_args.wcount = 1u;
    Simatic.build_send_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);
    SimaticV.build_send_rk512_args.buf = EMBED_NULL;
    Simatic.build_send_rk512(protocore_simatic_span());
    TEST_ASSERT_EQUAL_UINT(0u, SimaticV.n);

    SimaticV.parse_reaction_rk512_args =
        (SimaticParseReactionRk512Args){.buf = REACTION, .len = EMBED_SIZEOF(REACTION), .status = &status};
    Simatic.parse_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_TRUE(SimaticV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0102u, status);
    SimaticV.parse_reaction_rk512_args.status = EMBED_NULL;
    Simatic.parse_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
    SimaticV.parse_reaction_rk512_args =
        (SimaticParseReactionRk512Args){.buf = EMBED_NULL, .len = EMBED_SIZEOF(REACTION), .status = &status};
    Simatic.parse_reaction_rk512(protocore_simatic_span());
    TEST_ASSERT_FALSE(SimaticV.ok);
}
