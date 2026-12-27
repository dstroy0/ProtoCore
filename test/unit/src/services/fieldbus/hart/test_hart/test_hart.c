// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the HART / HART-IP codec (services/fieldbus/hart/hart.h).
//
// The main case is test_command_zero_frame. The primary master sends Command 0 (Read Unique
// Identifier) to poll address 0. The FieldComm protocol literature prints this frame exactly:
// 02 80 00 00 82. Each host sends it first. The check byte is the longitudinal XOR parity of the
// four octets before it.
//
// The derivation is below. Thus a codec with the wrong check span cannot give the frame by accident.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/hart/hart.h"

#include <unity.h>

static embed_u8 hart_work[16]; // the borrow an entry takes; Hart never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// The frame-type bits of the delimiter and the long-address bit are wire values.
void test_published_delimiter_bits(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x01u, HART_DELIM_BACK); // burst, field device unsolicited
    TEST_ASSERT_EQUAL_HEX8(0x02u, HART_DELIM_STX);  // master -> field device
    TEST_ASSERT_EQUAL_HEX8(0x06u, HART_DELIM_ACK);  // field device -> master
    TEST_ASSERT_EQUAL_HEX8(0x80u, HART_DELIM_LONG_ADDR);
    // The frame type occupies the low three bits. Thus the long-address bit never collides with it.
    TEST_ASSERT_EQUAL_HEX8(0x00u, (embed_u8)(HART_DELIM_LONG_ADDR & 0x07u));

    TEST_ASSERT_EQUAL_UINT8(0u, HARTIP_MSG_REQUEST);
    TEST_ASSERT_EQUAL_UINT8(1u, HARTIP_MSG_RESPONSE);
    TEST_ASSERT_EQUAL_UINT8(2u, HARTIP_MSG_PUBLISH);
    TEST_ASSERT_EQUAL_UINT8(0u, HARTIP_ID_SESSION_INIT);
    TEST_ASSERT_EQUAL_UINT8(1u, HARTIP_ID_SESSION_CLOSE);
    TEST_ASSERT_EQUAL_UINT8(2u, HARTIP_ID_KEEPALIVE);
    TEST_ASSERT_EQUAL_UINT8(3u, HARTIP_ID_TOKEN_PDU);
    TEST_ASSERT_EQUAL_size_t(8u, (embed_word)HARTIP_HEADER_LEN);
}

// Command 0, short address 0 (the poll address), primary master, no data:
//
// ```
//   02  STX, master -> field device
//   80  short address: bit 7 = primary master, bits 5..0 = polling address 0
//   00  command number 0
//   00  byte count
//   82  check byte = 0x02 ^ 0x80 ^ 0x00 ^ 0x00 = 0x82
// ```
//
// The preamble of 0xFF sync octets is transport, and the check does not cover it. Thus the build
// does not make it.
void test_command_zero_frame(void)
{
    static const embed_u8 ADDR[1] = {0x80};
    static const embed_u8 WANT[5] = {0x02, 0x80, 0x00, 0x00, 0x82};
    embed_u8 out[16];
    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = ADDR;
    HartV.build_args.addr_len = EMBED_SIZEOF(ADDR);
    HartV.build_args.command = 0;
    HartV.build_args.data = EMBED_NULL;
    HartV.build_args.data_len = 0;
    HartV.build_args.out = out;
    HartV.build_args.cap = EMBED_SIZEOF(out);
    Hart.build(hart_work);
    embed_word n = HartV.n;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    HartFrame f;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&f), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(f)));
    HartV.parse_args.frame = WANT;
    HartV.parse_args.len = EMBED_SIZEOF(WANT);
    HartV.parse_args.out = &f;
    Hart.parse(hart_work);
    TEST_ASSERT_TRUE(HartV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x02u, f.delimiter);
    TEST_ASSERT_EQUAL_size_t(1u, f.addr_len);
    TEST_ASSERT_EQUAL_HEX8(0x80u, f.addr[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, f.command);
    TEST_ASSERT_EQUAL_UINT8(0u, f.byte_count);
    TEST_ASSERT_NULL(f.data);
}

// A longitudinal XOR parity is self-inverse. Thus the frame with its check byte appended XORs to
// zero whatever the content. That is the property a receiver tests.
void test_checksum_folds_the_frame_to_zero(void)
{
    static const embed_u8 DATA[6] = {0xFE, 0x00, 0x18, 0x9A, 0x02, 0x01};
    static const embed_u8 ADDR[5] = {0x86, 0x1C, 0x11, 0x22, 0x33};
    embed_u8 out[32];
    HartV.build_args.delimiter = HART_DELIM_ACK | HART_DELIM_LONG_ADDR;
    HartV.build_args.addr = ADDR;
    HartV.build_args.addr_len = EMBED_SIZEOF(ADDR);
    HartV.build_args.command = 0;
    HartV.build_args.data = DATA;
    HartV.build_args.data_len = EMBED_SIZEOF(DATA);
    HartV.build_args.out = out;
    HartV.build_args.cap = EMBED_SIZEOF(out);
    Hart.build(hart_work);
    embed_word n = HartV.n;
    // delimiter + 5 address + command + byte count + 6 data + check = 15.
    TEST_ASSERT_EQUAL_size_t(15u, n);
    HartV.checksum_args.bytes = out;
    HartV.checksum_args.len = n;
    Hart.checksum(hart_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, HartV.value);

    // An empty span has nothing to fold.
    HartV.checksum_args.bytes = DATA;
    HartV.checksum_args.len = 0;
    Hart.checksum(hart_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, HartV.value);
}

// The long-address bit in the delimiter tells a parser that the address is five octets. The frame
// length does not. The same five data octets under a short delimiter parse into a different frame.
void test_long_address_is_driven_by_the_delimiter(void)
{
    static const embed_u8 ADDR5[5] = {0x86, 0x1C, 0x11, 0x22, 0x33};
    static const embed_u8 DATA[2] = {0xAA, 0xBB};
    embed_u8 out[32];
    HartV.build_args.delimiter = (embed_u8)(HART_DELIM_STX | HART_DELIM_LONG_ADDR);
    HartV.build_args.addr = ADDR5;
    HartV.build_args.addr_len = EMBED_SIZEOF(ADDR5);
    HartV.build_args.command = 3;
    HartV.build_args.data = DATA;
    HartV.build_args.data_len = EMBED_SIZEOF(DATA);
    HartV.build_args.out = out;
    HartV.build_args.cap = EMBED_SIZEOF(out);
    Hart.build(hart_work);
    embed_word n = HartV.n;
    TEST_ASSERT_EQUAL_size_t(11u, n); // 1 + 5 + 1 + 1 + 2 + 1
    TEST_ASSERT_EQUAL_HEX8(0x82u, out[0]);

    HartFrame f;
    HartV.parse_args.frame = out;
    HartV.parse_args.len = n;
    HartV.parse_args.out = &f;
    Hart.parse(hart_work);
    TEST_ASSERT_TRUE(HartV.ok);
    TEST_ASSERT_EQUAL_size_t(5u, f.addr_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ADDR5, f.addr, 5);
    TEST_ASSERT_EQUAL_HEX8(3u, f.command);
    TEST_ASSERT_EQUAL_UINT8(2u, f.byte_count);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, f.data, 2);

    // Only one and five are legal address widths.
    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = ADDR5;
    HartV.build_args.addr_len = 2;
    HartV.build_args.command = 0;
    HartV.build_args.data = EMBED_NULL;
    HartV.build_args.data_len = 0;
    HartV.build_args.out = out;
    HartV.build_args.cap = EMBED_SIZEOF(out);
    Hart.build(hart_work);
    TEST_ASSERT_EQUAL_size_t(0u, HartV.n);
    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = ADDR5;
    HartV.build_args.addr_len = 0;
    HartV.build_args.command = 0;
    HartV.build_args.data = EMBED_NULL;
    HartV.build_args.data_len = 0;
    HartV.build_args.out = out;
    HartV.build_args.cap = EMBED_SIZEOF(out);
    Hart.build(hart_work);
    TEST_ASSERT_EQUAL_size_t(0u, HartV.n);
    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = EMBED_NULL;
    HartV.build_args.addr_len = 1;
    HartV.build_args.command = 0;
    HartV.build_args.data = EMBED_NULL;
    HartV.build_args.data_len = 0;
    HartV.build_args.out = out;
    HartV.build_args.cap = EMBED_SIZEOF(out);
    Hart.build(hart_work);
    TEST_ASSERT_EQUAL_size_t(0u, HartV.n);
}

// A data length needs data. A frame must fit the capacity, and the byte count is one octet. The build refuses each
// of these and writes no frame.
void test_build_refuses_data_it_cannot_frame(void)
{
    static const embed_u8 ADDR[1] = {0x80};
    static embed_u8 data[256];
    static embed_u8 out[300];

    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = ADDR;
    HartV.build_args.addr_len = EMBED_SIZEOF(ADDR);
    HartV.build_args.command = 0;
    HartV.build_args.data = EMBED_NULL;
    HartV.build_args.data_len = 2;
    HartV.build_args.out = out;
    HartV.build_args.cap = EMBED_SIZEOF(out);
    Hart.build(hart_work);
    TEST_ASSERT_EQUAL_size_t(0u, HartV.n);

    // The frame of command 0 is five octets.
    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = ADDR;
    HartV.build_args.addr_len = EMBED_SIZEOF(ADDR);
    HartV.build_args.command = 0;
    HartV.build_args.data = EMBED_NULL;
    HartV.build_args.data_len = 0;
    HartV.build_args.out = out;
    HartV.build_args.cap = 4;
    Hart.build(hart_work);
    TEST_ASSERT_EQUAL_size_t(0u, HartV.n);

    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = ADDR;
    HartV.build_args.addr_len = EMBED_SIZEOF(ADDR);
    HartV.build_args.command = 0;
    HartV.build_args.data = data;
    HartV.build_args.data_len = EMBED_SIZEOF(data);
    HartV.build_args.out = out;
    HartV.build_args.cap = EMBED_SIZEOF(out);
    Hart.build(hart_work);
    TEST_ASSERT_EQUAL_size_t(0u, HartV.n);
}

// Every data length from empty to the widest this test carries survives build then parse.
void test_frame_round_trip(void)
{
    static const embed_u8 DATA[8] = {0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF, 0x55, 0xAA};
    static const embed_u8 ADDR[1] = {0x81};
    for (embed_word n = 0; n <= EMBED_SIZEOF(DATA); n++)
    {
        embed_u8 out[32];
        HartV.build_args.delimiter = HART_DELIM_ACK;
        HartV.build_args.addr = ADDR;
        HartV.build_args.addr_len = EMBED_SIZEOF(ADDR);
        HartV.build_args.command = 1;
        HartV.build_args.data = n ? DATA : EMBED_NULL;
        HartV.build_args.data_len = n;
        HartV.build_args.out = out;
        HartV.build_args.cap = EMBED_SIZEOF(out);
        Hart.build(hart_work);
        embed_word len = HartV.n;
        TEST_ASSERT_EQUAL_size_t(n + 5u, len);

        HartFrame f;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&f), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(f)));
        HartV.parse_args.frame = out;
        HartV.parse_args.len = len;
        HartV.parse_args.out = &f;
        Hart.parse(hart_work);
        TEST_ASSERT_TRUE(HartV.ok);
        TEST_ASSERT_EQUAL_UINT8((embed_u8)n, f.byte_count);
        TEST_ASSERT_EQUAL_size_t(n, f.data_len);
        if (n)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, f.data, n);
        }
        else
        {
            TEST_ASSERT_NULL(f.data);
        }
    }
}

// A single-bit change anywhere in the frame flips a check-byte bit. Thus the parser refuses it.
void test_single_bit_corruption_is_refused(void)
{
    static const embed_u8 ADDR[1] = {0x80};
    static const embed_u8 DATA[3] = {0x11, 0x22, 0x33};
    embed_u8 frame[16];
    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = ADDR;
    HartV.build_args.addr_len = EMBED_SIZEOF(ADDR);
    HartV.build_args.command = 6;
    HartV.build_args.data = DATA;
    HartV.build_args.data_len = EMBED_SIZEOF(DATA);
    HartV.build_args.out = frame;
    HartV.build_args.cap = EMBED_SIZEOF(frame);
    Hart.build(hart_work);
    embed_word len = HartV.n;

    for (embed_word i = 0; i < len; i++)
    {
        // The byte-count octet changes the length of the frame, and does not break parity. Thus the
        // case of the short frame tests it.
        if (i == 3)
        {
            continue;
        }
        embed_u8 bad[16];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (frame), .bytes = (len));
        bad[i] ^= 0x01;
        HartFrame f;
        HartV.parse_args.frame = bad;
        HartV.parse_args.len = len;
        HartV.parse_args.out = &f;
        Hart.parse(hart_work);
        TEST_ASSERT_FALSE(HartV.ok);
    }
}

// The parse refuses a byte count larger than the data that came, and reads nothing past the data.
void test_parse_refuses_a_truncated_frame(void)
{
    static const embed_u8 ADDR[1] = {0x80};
    static const embed_u8 DATA[4] = {1, 2, 3, 4};
    embed_u8 frame[16];
    HartV.build_args.delimiter = HART_DELIM_STX;
    HartV.build_args.addr = ADDR;
    HartV.build_args.addr_len = EMBED_SIZEOF(ADDR);
    HartV.build_args.command = 3;
    HartV.build_args.data = DATA;
    HartV.build_args.data_len = EMBED_SIZEOF(DATA);
    HartV.build_args.out = frame;
    HartV.build_args.cap = EMBED_SIZEOF(frame);
    Hart.build(hart_work);
    embed_word len = HartV.n;
    TEST_ASSERT_EQUAL_size_t(9u, len);

    HartFrame f;
    HartV.parse_args.frame = frame;
    HartV.parse_args.len = len;
    HartV.parse_args.out = &f;
    Hart.parse(hart_work);
    TEST_ASSERT_TRUE(HartV.ok);
    HartV.parse_args.frame = frame;
    HartV.parse_args.len = len - 1;
    HartV.parse_args.out = &f;
    Hart.parse(hart_work);
    TEST_ASSERT_FALSE(HartV.ok); // the frame has no check byte
    HartV.parse_args.frame = frame;
    HartV.parse_args.len = 4;
    HartV.parse_args.out = &f;
    Hart.parse(hart_work);
    TEST_ASSERT_FALSE(HartV.ok); // shorter than the smallest frame
    HartV.parse_args.frame = EMBED_NULL;
    HartV.parse_args.len = len;
    HartV.parse_args.out = &f;
    Hart.parse(hart_work);
    TEST_ASSERT_FALSE(HartV.ok);
    HartV.parse_args.frame = frame;
    HartV.parse_args.len = len;
    HartV.parse_args.out = EMBED_NULL;
    Hart.parse(hart_work);
    TEST_ASSERT_FALSE(HartV.ok);
}

// The HART-IP header is eight octets: version, message type, message id and status. Then come a
// big-endian sequence number and a big-endian byte count. The byte count includes the header.
void test_hartip_header_octets(void)
{
    static const embed_u8 WANT[8] = {
        0x01,       // protocol version 1
        0x00,       // message type: request
        0x03,       // message id 3: the token-pass PDU
        0x00,       // status
        0x12, 0x34, // sequence number, big-endian
        0x00, 0x0D, // byte count: 8 header + 5 payload = 13
    };
    embed_u8 out[16];
    HartV.ip_build_header_args.msg_type = HARTIP_MSG_REQUEST;
    HartV.ip_build_header_args.msg_id = HARTIP_ID_TOKEN_PDU;
    HartV.ip_build_header_args.status = 0;
    HartV.ip_build_header_args.seq = 0x1234;
    HartV.ip_build_header_args.total_len = 13;
    HartV.ip_build_header_args.out = out;
    HartV.ip_build_header_args.cap = EMBED_SIZEOF(out);
    Hart.ip_build_header(hart_work);
    TEST_ASSERT_EQUAL_size_t(8u, HartV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
    HartV.ip_build_header_args.msg_type = 0;
    HartV.ip_build_header_args.msg_id = 0;
    HartV.ip_build_header_args.status = 0;
    HartV.ip_build_header_args.seq = 0;
    HartV.ip_build_header_args.total_len = 8;
    HartV.ip_build_header_args.out = out;
    HartV.ip_build_header_args.cap = 7;
    Hart.ip_build_header(hart_work);
    TEST_ASSERT_EQUAL_size_t(0u, HartV.n);
    HartV.ip_build_header_args.msg_type = 0;
    HartV.ip_build_header_args.msg_id = 0;
    HartV.ip_build_header_args.status = 0;
    HartV.ip_build_header_args.seq = 0;
    HartV.ip_build_header_args.total_len = 8;
    HartV.ip_build_header_args.out = EMBED_NULL;
    HartV.ip_build_header_args.cap = EMBED_SIZEOF(out);
    Hart.ip_build_header(hart_work);
    TEST_ASSERT_EQUAL_size_t(0u, HartV.n);
}

// The header's byte count slices the payload, which for a token PDU is a whole HART frame.
void test_hartip_payload_slice(void)
{
    static const embed_u8 PDU[5] = {0x02, 0x80, 0x00, 0x00, 0x82}; // the command-0 frame
    embed_u8 msg[16];
    HartV.ip_build_header_args.msg_type = HARTIP_MSG_REQUEST;
    HartV.ip_build_header_args.msg_id = HARTIP_ID_TOKEN_PDU;
    HartV.ip_build_header_args.status = 0;
    HartV.ip_build_header_args.seq = 1;
    HartV.ip_build_header_args.total_len = (embed_u16)(8 + EMBED_SIZEOF(PDU));
    HartV.ip_build_header_args.out = msg;
    HartV.ip_build_header_args.cap = EMBED_SIZEOF(msg);
    Hart.ip_build_header(hart_work);
    TEST_ASSERT_EQUAL_size_t(8u, HartV.n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (msg + 8), .src = (PDU), .bytes = (EMBED_SIZEOF(PDU)));

    HartIpHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    HartV.ip_parse_header_args.buf = msg;
    HartV.ip_parse_header_args.len = 13;
    HartV.ip_parse_header_args.out = &h;
    Hart.ip_parse_header(hart_work);
    TEST_ASSERT_TRUE(HartV.ok);
    TEST_ASSERT_EQUAL_UINT8(1u, h.version);
    TEST_ASSERT_EQUAL_UINT8(HARTIP_MSG_REQUEST, h.msg_type);
    TEST_ASSERT_EQUAL_UINT8(HARTIP_ID_TOKEN_PDU, h.msg_id);
    TEST_ASSERT_EQUAL_UINT8(0u, h.status);
    TEST_ASSERT_EQUAL_HEX16(1u, h.seq);
    TEST_ASSERT_EQUAL_UINT16(13u, h.total_len);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PDU), h.payload_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PDU, h.payload, EMBED_SIZEOF(PDU));

    // The sliced payload is itself a valid HART frame.
    HartFrame f;
    HartV.parse_args.frame = h.payload;
    HartV.parse_args.len = h.payload_len;
    HartV.parse_args.out = &f;
    Hart.parse(hart_work);
    TEST_ASSERT_TRUE(HartV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x00u, f.command);
}

// The parse refuses a byte count below the header width, or above the octets that came. Each would
// give a payload slice that does not exist.
void test_hartip_refuses_impossible_byte_counts(void)
{
    embed_u8 msg[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(msg)));
    HartIpHeader h;

    msg[6] = 0x00;
    msg[7] = 0x07; // below the 8-octet header
    HartV.ip_parse_header_args.buf = msg;
    HartV.ip_parse_header_args.len = 16;
    HartV.ip_parse_header_args.out = &h;
    Hart.ip_parse_header(hart_work);
    TEST_ASSERT_FALSE(HartV.ok);

    msg[7] = 0x08; // exactly the header, no payload
    HartV.ip_parse_header_args.buf = msg;
    HartV.ip_parse_header_args.len = 16;
    HartV.ip_parse_header_args.out = &h;
    Hart.ip_parse_header(hart_work);
    TEST_ASSERT_TRUE(HartV.ok);
    TEST_ASSERT_EQUAL_size_t(0u, h.payload_len);
    TEST_ASSERT_NULL(h.payload);

    msg[7] = 0x11; // 17 octets declared, 16 present
    HartV.ip_parse_header_args.buf = msg;
    HartV.ip_parse_header_args.len = 16;
    HartV.ip_parse_header_args.out = &h;
    Hart.ip_parse_header(hart_work);
    TEST_ASSERT_FALSE(HartV.ok);

    msg[7] = 0x08;
    HartV.ip_parse_header_args.buf = msg;
    HartV.ip_parse_header_args.len = 7;
    HartV.ip_parse_header_args.out = &h;
    Hart.ip_parse_header(hart_work);
    TEST_ASSERT_FALSE(HartV.ok);
    HartV.ip_parse_header_args.buf = EMBED_NULL;
    HartV.ip_parse_header_args.len = 16;
    HartV.ip_parse_header_args.out = &h;
    Hart.ip_parse_header(hart_work);
    TEST_ASSERT_FALSE(HartV.ok);
    HartV.ip_parse_header_args.buf = msg;
    HartV.ip_parse_header_args.len = 16;
    HartV.ip_parse_header_args.out = EMBED_NULL;
    Hart.ip_parse_header(hart_work);
    TEST_ASSERT_FALSE(HartV.ok);
}
