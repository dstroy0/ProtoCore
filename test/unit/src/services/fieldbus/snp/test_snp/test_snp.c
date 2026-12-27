// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the GE Fanuc SNP frame codec (services/fieldbus/snp/snp.h).
//
// The load-bearing case is test_published_x_attach_block_check_codes. GE Fanuc GFK-0582D, "Series
// 90 PLC Serial Communications User's Manual", chapter 7 page 7-62 defines the Block Check Code as
// "successively exclusive OR-ing the next message byte and then rotating the cumulative BCC value
// left one bit", seeded at zero, over every byte of the message but the BCC itself. Pages 7-73 and
// 7-74 then print three complete X-Attach messages with their computed BCC octets: B2, A2 and 79.
// Those three octets are check values the standard publishes. So they pin the operation, the seed
// and the rotate that a plain sum or a plain XOR would both get wrong.
//
// SNP_ENQ / SNP_ACK / SNP_NAK / SNP_SOH / SNP_EOT are checked against Table 7-1 of the same manual.
// The [control][length][data][BCC] framing itself is this library's own carrier and not a form
// GFK-0582D publishes. Thus those cases are category-3 properties: round trip, fail-closed refusal.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/snp/snp.h"

#include <unity.h>

static embed_u8 snp_work[16]; // the borrow an entry takes; Snp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// GFK-0582D p. 7-73, "Explanation of X-Attach Command", byte by byte:
//
// ```
//   1     1B                        start of message
//   2     58                        SNP-X command 'X'
//   3-10  41 42 43 44 45 46 00 00   SNP ID of the target slave
//   11    00                        X-Attach request code (80 in the response)
//   12-18 00 00 00 00 00 00 00      not used
//   19    17                        end of block
//   20-23 00 00 00 00               not used
//   24    B2                        "Computed Block Check Code for this example"
// ```
//
// and p. 7-74 prints the broadcast form (SNP ID FF x8) inline as "17 00 00 00 00 79".
void test_published_x_attach_block_check_codes(void)
{
    static const embed_u8 X_ATTACH_REQUEST[23] = {0x1B, 0x58, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46,
                                                  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                                  0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 X_ATTACH_RESPONSE[23] = {0x1B, 0x58, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46,
                                                   0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
                                                   0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 X_ATTACH_BROADCAST[23] = {0x1B, 0x58, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                                    0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                                    0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00};

    SnpV.bcc_args.bytes = X_ATTACH_REQUEST;
    SnpV.bcc_args.len = EMBED_SIZEOF(X_ATTACH_REQUEST);
    Snp.bcc(snp_work);
    TEST_ASSERT_EQUAL_HEX8(0xB2, SnpV.value);
    SnpV.bcc_args.bytes = X_ATTACH_RESPONSE;
    SnpV.bcc_args.len = EMBED_SIZEOF(X_ATTACH_RESPONSE);
    Snp.bcc(snp_work);
    TEST_ASSERT_EQUAL_HEX8(0xA2, SnpV.value);
    SnpV.bcc_args.bytes = X_ATTACH_BROADCAST;
    SnpV.bcc_args.len = EMBED_SIZEOF(X_ATTACH_BROADCAST);
    Snp.bcc(snp_work);
    TEST_ASSERT_EQUAL_HEX8(0x79, SnpV.value);
}

// The rotate is what separates this BCC from an ordinary XOR: a byte with the top bit set carries
// that bit into the low end. From the p. 7-62 algorithm, one byte 0x80 gives
//   0x00 ^ 0x80 = 0x80, rotate left = 0x01
// where a shift would give 0x00 and a sum would give 0x80.
void test_rotate_wraps_the_top_bit_into_the_bottom(void)
{
    static const embed_u8 ONE[] = {0x80};
    SnpV.bcc_args.bytes = ONE;
    SnpV.bcc_args.len = EMBED_SIZEOF(ONE);
    Snp.bcc(snp_work);
    TEST_ASSERT_EQUAL_HEX8(0x01, SnpV.value);

    // 'A' 'B' 'C', stepped through the same algorithm:
    //
    // ```
    //   0x00 ^ 0x41 = 0x41, rot -> 0x82
    //   0x82 ^ 0x42 = 0xC0, rot -> 0x81
    //   0x81 ^ 0x43 = 0xC2, rot -> 0x85
    // ```
    static const embed_u8 ABC[] = {0x41, 0x42, 0x43};
    SnpV.bcc_args.bytes = ABC;
    SnpV.bcc_args.len = EMBED_SIZEOF(ABC);
    Snp.bcc(snp_work);
    TEST_ASSERT_EQUAL_HEX8(0x85, SnpV.value);
}

// The seed is zero. Thus an empty range checks to zero.
void test_empty_range_is_the_seed(void)
{
    SnpV.bcc_args.bytes = EMBED_NULL;
    SnpV.bcc_args.len = 0;
    Snp.bcc(snp_work);
    TEST_ASSERT_EQUAL_HEX8(0x00, SnpV.value);
}

// The rotate makes the code order-sensitive: two frames holding the same octets in a different
// order check differently, which a plain sum or a plain XOR could not detect.
void test_byte_order_changes_the_code(void)
{
    static const embed_u8 A[] = {0x01, 0x02, 0x04};
    static const embed_u8 B[] = {0x04, 0x02, 0x01};
    // One result member. Thus the first code is taken into a local before the second call lands.
    SnpV.bcc_args.bytes = A;
    SnpV.bcc_args.len = EMBED_SIZEOF(A);
    Snp.bcc(snp_work);
    const embed_u8 code_a = SnpV.value;

    SnpV.bcc_args.bytes = B;
    SnpV.bcc_args.len = EMBED_SIZEOF(B);
    Snp.bcc(snp_work);
    TEST_ASSERT_NOT_EQUAL(code_a, SnpV.value);
}

// GFK-0582D Table 7-1, "Control Characters Used in CCM Protocol": the hex value of each control
// character the Series 90 serial protocols exchange.
void test_control_characters_match_table_7_1(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x05, SNP_ENQ);
    TEST_ASSERT_EQUAL_HEX8(0x06, SNP_ACK);
    TEST_ASSERT_EQUAL_HEX8(0x15, SNP_NAK);
    TEST_ASSERT_EQUAL_HEX8(0x01, SNP_SOH);
    TEST_ASSERT_EQUAL_HEX8(0x04, SNP_EOT);
}

// Framing layout: control, then the data byte count, then the data, then the BCC over everything
// before it.
void test_frame_layout(void)
{
    static const embed_u8 DATA[] = {0xAA, 0xBB, 0xCC};
    embed_u8 out[16];
    SnpV.build_args.control = SNP_SOH;
    SnpV.build_args.data = DATA;
    SnpV.build_args.data_len = EMBED_SIZEOF(DATA);
    SnpV.build_args.out = out;
    SnpV.build_args.cap = EMBED_SIZEOF(out);
    Snp.build(snp_work);
    embed_word n = SnpV.n;
    TEST_ASSERT_EQUAL_UINT(2u + EMBED_SIZEOF(DATA) + 1u, n);
    TEST_ASSERT_EQUAL_HEX8(SNP_SOH, out[0]);
    TEST_ASSERT_EQUAL_HEX8(3, out[1]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, out + 2, EMBED_SIZEOF(DATA));
    SnpV.bcc_args.bytes = out;
    SnpV.bcc_args.len = 5;
    Snp.bcc(snp_work);
    TEST_ASSERT_EQUAL_HEX8(SnpV.value, out[5]);
}

// What was framed is what comes back, at both ends of the length field's range.
void test_round_trip(void)
{
    static const embed_word LENS[] = {0, 1, 2, 254, 255};
    embed_u8 data[255];
    embed_u8 frame[258];
    for (embed_word i = 0; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)(i * 7u + 3u);
    }
    for (embed_word k = 0; k < EMBED_SIZEOF(LENS) / EMBED_SIZEOF(LENS[0]); k++)
    {
        SnpFrame f;
        SnpV.build_args.control = SNP_ENQ;
        SnpV.build_args.data = LENS[k] ? data : EMBED_NULL;
        SnpV.build_args.data_len = LENS[k];
        SnpV.build_args.out = frame;
        SnpV.build_args.cap = EMBED_SIZEOF(frame);
        Snp.build(snp_work);
        embed_word n = SnpV.n;
        TEST_ASSERT_EQUAL_UINT(LENS[k] + 3u, n);
        SnpV.parse_args.frame = frame;
        SnpV.parse_args.len = n;
        SnpV.parse_args.out = &f;
        Snp.parse(snp_work);
        TEST_ASSERT_TRUE(SnpV.ok);
        TEST_ASSERT_EQUAL_HEX8(SNP_ENQ, f.control);
        TEST_ASSERT_EQUAL_UINT(LENS[k], f.data_len);
        if (LENS[k])
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(data, f.data, LENS[k]);
        }
        else
        {
            TEST_ASSERT_NULL(f.data);
        }
    }
}

// A single bit flipped anywhere in the frame is caught: the parse fails and not delivering the
// corrupted payload. Walked over every byte and every bit of a short frame.
void test_any_single_bit_flip_is_refused(void)
{
    static const embed_u8 DATA[] = {0x10, 0x20, 0x30, 0x40};
    embed_u8 good[16];
    SnpV.build_args.control = SNP_SOH;
    SnpV.build_args.data = DATA;
    SnpV.build_args.data_len = EMBED_SIZEOF(DATA);
    SnpV.build_args.out = good;
    SnpV.build_args.cap = EMBED_SIZEOF(good);
    Snp.build(snp_work);
    embed_word n = SnpV.n;
    for (embed_word i = 0; i < n; i++)
    {
        for (int bit = 0; bit < 8; bit++)
        {
            embed_u8 bad[16];
            SnpFrame f;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
            bad[i] ^= (embed_u8)(1u << bit);
            if (i == 1)
            {
                continue; // the length byte re-frames the buffer; covered separately
            }
            SnpV.parse_args.frame = bad;
            SnpV.parse_args.len = n;
            SnpV.parse_args.out = &f;
            Snp.parse(snp_work);
            TEST_ASSERT_FALSE(SnpV.ok);
        }
    }
}

// The length byte is what the parser trusts for the frame's extent. Thus a frame shorter than that
// length declares is refused and not read past its end.
void test_truncation_is_refused(void)
{
    static const embed_u8 DATA[] = {1, 2, 3, 4, 5, 6, 7, 8};
    embed_u8 frame[16];
    SnpV.build_args.control = SNP_SOH;
    SnpV.build_args.data = DATA;
    SnpV.build_args.data_len = EMBED_SIZEOF(DATA);
    SnpV.build_args.out = frame;
    SnpV.build_args.cap = EMBED_SIZEOF(frame);
    Snp.build(snp_work);
    embed_word n = SnpV.n;
    for (embed_word shorter = 0; shorter < n; shorter++)
    {
        SnpFrame f;
        SnpV.parse_args.frame = frame;
        SnpV.parse_args.len = shorter;
        SnpV.parse_args.out = &f;
        Snp.parse(snp_work);
        TEST_ASSERT_FALSE(SnpV.ok);
    }
    SnpFrame f;
    SnpV.parse_args.frame = frame;
    SnpV.parse_args.len = n;
    SnpV.parse_args.out = &f;
    Snp.parse(snp_work);
    TEST_ASSERT_TRUE(SnpV.ok);
}

// Trailing bytes past the framed length are not part of the frame and do not disturb the check.
void test_trailing_bytes_are_ignored(void)
{
    static const embed_u8 DATA[] = {0xDE, 0xAD};
    embed_u8 frame[16];
    SnpFrame f;
    SnpV.build_args.control = SNP_ACK;
    SnpV.build_args.data = DATA;
    SnpV.build_args.data_len = EMBED_SIZEOF(DATA);
    SnpV.build_args.out = frame;
    SnpV.build_args.cap = EMBED_SIZEOF(frame);
    Snp.build(snp_work);
    embed_word n = SnpV.n;
    frame[n] = 0xFF;
    frame[n + 1] = 0xFF;
    SnpV.parse_args.frame = frame;
    SnpV.parse_args.len = n + 2;
    SnpV.parse_args.out = &f;
    Snp.parse(snp_work);
    TEST_ASSERT_TRUE(SnpV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(DATA), f.data_len);
}

// The builder refuses and not truncating: one byte short of the exact need reports 0, and a
// payload longer than the 8-bit length field can name is refused outright.
void test_builder_refuses_bad_arguments(void)
{
    static const embed_u8 DATA[] = {1, 2, 3};
    embed_u8 out[16];
    embed_u8 big[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(big)));

    SnpV.build_args.control = SNP_SOH;
    SnpV.build_args.data = DATA;
    SnpV.build_args.data_len = EMBED_SIZEOF(DATA);
    SnpV.build_args.out = out;
    SnpV.build_args.cap = 6;
    Snp.build(snp_work);
    TEST_ASSERT_EQUAL_UINT(6u, SnpV.n);
    SnpV.build_args.control = SNP_SOH;
    SnpV.build_args.data = DATA;
    SnpV.build_args.data_len = EMBED_SIZEOF(DATA);
    SnpV.build_args.out = out;
    SnpV.build_args.cap = 5;
    Snp.build(snp_work);
    TEST_ASSERT_EQUAL_UINT(0u, SnpV.n);
    SnpV.build_args.control = SNP_SOH;
    SnpV.build_args.data = DATA;
    SnpV.build_args.data_len = EMBED_SIZEOF(DATA);
    SnpV.build_args.out = EMBED_NULL;
    SnpV.build_args.cap = 16;
    Snp.build(snp_work);
    TEST_ASSERT_EQUAL_UINT(0u, SnpV.n);
    SnpV.build_args.control = SNP_SOH;
    SnpV.build_args.data = EMBED_NULL;
    SnpV.build_args.data_len = 3;
    SnpV.build_args.out = out;
    SnpV.build_args.cap = 16;
    Snp.build(snp_work);
    TEST_ASSERT_EQUAL_UINT(0u, SnpV.n);
    SnpV.build_args.control = SNP_SOH;
    SnpV.build_args.data = big;
    SnpV.build_args.data_len = 256;
    SnpV.build_args.out = out;
    SnpV.build_args.cap = EMBED_SIZEOF(out);
    Snp.build(snp_work);
    TEST_ASSERT_EQUAL_UINT(0u, SnpV.n);
}

// The parser refuses null arguments and anything below the three-byte minimum frame.
void test_parser_refuses_bad_arguments(void)
{
    embed_u8 frame[8];
    SnpFrame f;
    SnpV.build_args.control = SNP_EOT;
    SnpV.build_args.data = EMBED_NULL;
    SnpV.build_args.data_len = 0;
    SnpV.build_args.out = frame;
    SnpV.build_args.cap = EMBED_SIZEOF(frame);
    Snp.build(snp_work);
    embed_word n = SnpV.n;
    TEST_ASSERT_EQUAL_UINT(3u, n);
    SnpV.parse_args.frame = EMBED_NULL;
    SnpV.parse_args.len = n;
    SnpV.parse_args.out = &f;
    Snp.parse(snp_work);
    TEST_ASSERT_FALSE(SnpV.ok);
    SnpV.parse_args.frame = frame;
    SnpV.parse_args.len = n;
    SnpV.parse_args.out = EMBED_NULL;
    Snp.parse(snp_work);
    TEST_ASSERT_FALSE(SnpV.ok);
    SnpV.parse_args.frame = frame;
    SnpV.parse_args.len = 2;
    SnpV.parse_args.out = &f;
    Snp.parse(snp_work);
    TEST_ASSERT_FALSE(SnpV.ok);
}
