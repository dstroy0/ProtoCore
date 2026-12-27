// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the MELSEC MC binary 3E codec (services/fieldbus/melsec/melsec.h).
//
// The main case is test_mitsubishi_batch_read_example. The MELSEC Communication Protocol Reference
// Manual (SH(NA)-080008, appendix 7 "Setting Examples") prints a complete binary 3E batch read
// request and its response. It prints them octet by octet, for M100 with two word points. The
// arrays below copy both exactly.
//
// That one example fixes each little-endian field of this codec.
// These are the 0x03FF destination module I/O number, the request data length, the command and the
// 3-octet head device. Thus a wrong byte order or a wrong offset cannot pass.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/melsec/melsec.h"

#include <unity.h>

static embed_u8 melsec_work[16]; // the borrow an entry takes; Melsec never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// SH(NA)-080008 appendix 7, "Device reading", binary code / 3E frame: batch read in word units
// (command 0401) of 2 points from M100, monitor timer 0010h (16 x 250 ms = 4 seconds).
static const embed_u8 MITSUBISHI_REQ[MELSEC_3E_READ_REQ_LEN] = {
    0x50, 0x00, // Subheader (request).
    0x00,       // Network number.
    0xFF,       // PC number.
    0xFF, 0x03, // Request destination module I/O number 03FFh.
    0x00,       // Request destination module station number.

    0x0C, 0x00,       // Request data length = 12.
    0x10, 0x00,       // Monitor timer 0010h.
    0x01, 0x04,       // Command 0401h.
    0x00, 0x00,       // Subcommand 0000h.
    0x64, 0x00, 0x00, // Head device number 100.

    0x90,       // Device code M.
    0x02, 0x00, // Number of device points = 2.
};

// The published response to that request: end code 0000h and 4 octets of read data.
static const embed_u8 MITSUBISHI_RES[] = {
    0xD0, 0x00,                               // Subheader (response).
    0x00, 0xFF, 0xFF, 0x03, 0x00, 0x06, 0x00, // Response data length = 6 (end code 2 + data 4).
    0x00, 0x00,                               // End code 0000h.
    0x34, 0x12, 0x02, 0x00,                   // Read data.
};

void test_mitsubishi_batch_read_example(void)
{
    embed_u8 buf[64];
    MelsecV.build_read_args.buf = buf;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_read_args.device_code = MELSEC_DEV_M;
    MelsecV.build_read_args.head_device = 100;
    MelsecV.build_read_args.points = 2;
    MelsecV.build_read_args.monitoring_timer = 0x0010;
    Melsec.build_read(melsec_work);
    embed_word n = MelsecV.n;
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MITSUBISHI_REQ, buf, MELSEC_3E_READ_REQ_LEN);

    MelsecResponse r;
    MelsecV.parse_response_args.buf = MITSUBISHI_RES;
    MelsecV.parse_response_args.len = EMBED_SIZEOF(MITSUBISHI_RES);
    MelsecV.parse_response_args.out = &r;
    Melsec.parse_response(melsec_work);
    TEST_ASSERT_TRUE(MelsecV.ok);
    TEST_ASSERT_EQUAL_HEX16(MELSEC_ENDCODE_OK, r.end_code);
    TEST_ASSERT_EQUAL_UINT(4u, r.data_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MITSUBISHI_RES + MELSEC_3E_RES_DATA_OFFSET, r.data, 4);
}

// SH(NA)-080008 chapter 8.1, "Data communication in binary code", gives the read of D350 and D351:
//
// ```
//     5EH 01H 00H  A8H  02H 00H  ABH 56H  0FH 17H
// ```
//
// That is head device 350 as three little-endian octets, device code A8h for D, then the point count.
// The device / head / points tail of a batch-read request has exactly that layout.
void test_head_device_and_device_code_layout(void)
{
    embed_u8 buf[64];
    MelsecV.build_read_args.buf = buf;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_read_args.device_code = MELSEC_DEV_D;
    MelsecV.build_read_args.head_device = 350;
    MelsecV.build_read_args.points = 2;
    MelsecV.build_read_args.monitoring_timer = 0;
    Melsec.build_read(melsec_work);
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, MelsecV.n);
    static const embed_u8 TAIL[6] = {0x5E, 0x01, 0x00, 0xA8, 0x02, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(TAIL, buf + 15, 6);

    // the head device number field is 24 bits wide. Thus its top octet carries bits 16..23
    MelsecV.build_read_args.buf = buf;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_read_args.device_code = MELSEC_DEV_D;
    MelsecV.build_read_args.head_device = 0xFFFFFFu;
    MelsecV.build_read_args.points = 1;
    MelsecV.build_read_args.monitoring_timer = 0;
    Melsec.build_read(melsec_work);
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, MelsecV.n);
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[15]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[16]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[17]);
    // a bit above bit 23 belongs to no field, and the build drops it
    MelsecV.build_read_args.buf = buf;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_read_args.device_code = MELSEC_DEV_D;
    MelsecV.build_read_args.head_device = 0x01000064u;
    MelsecV.build_read_args.points = 1;
    MelsecV.build_read_args.monitoring_timer = 0;
    Melsec.build_read(melsec_work);
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, MelsecV.n);
    TEST_ASSERT_EQUAL_HEX8(0x64, buf[15]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[16]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[17]);
}

// SH(NA)-080008 chapter 8.1, "Device code list": the binary device codes for the MELSEC-Q/L series.
void test_device_code_list(void)
{
    TEST_ASSERT_EQUAL_HEX8(0xA8, MELSEC_DEV_D); // Data register D.
    TEST_ASSERT_EQUAL_HEX8(0xAF, MELSEC_DEV_R); // File register R (block switching method).
    TEST_ASSERT_EQUAL_HEX8(0x90, MELSEC_DEV_M); // Internal bit device M.
    TEST_ASSERT_EQUAL_HEX8(0x98, MELSEC_DEV_S); // Step bit device S.
    TEST_ASSERT_EQUAL_HEX8(0x9C, MELSEC_DEV_X); // Input X.

    TEST_ASSERT_EQUAL_HEX8(0x9D, MELSEC_DEV_Y);  // Output Y.
    TEST_ASSERT_EQUAL_HEX8(0xC2, MELSEC_DEV_TN); // Timer current value TN.
    TEST_ASSERT_EQUAL_HEX8(0xC1, MELSEC_DEV_TS); // Timer contact TS.
    TEST_ASSERT_EQUAL_HEX8(0xC5, MELSEC_DEV_CN); // Counter current value CN.
    TEST_ASSERT_EQUAL_HEX8(0xC4, MELSEC_DEV_CS); // Counter contact CS.

    // The device code is one octet in the frame, written whatever it is.
    embed_u8 buf[64];
    for (embed_word i = 0; i < 4; i++)
    {
        static const embed_u8 CODES[4] = {MELSEC_DEV_D, MELSEC_DEV_M, MELSEC_DEV_X, MELSEC_DEV_CN};
        MelsecV.build_read_args.buf = buf;
        MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
        MelsecV.build_read_args.device_code = CODES[i];
        MelsecV.build_read_args.head_device = 0;
        MelsecV.build_read_args.points = 1;
        MelsecV.build_read_args.monitoring_timer = 0;
        Melsec.build_read(melsec_work);
        TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, MelsecV.n);
        TEST_ASSERT_EQUAL_HEX8(CODES[i], buf[18]);
    }
}

// SH(NA)-080008 chapter 5.3: the request data length counts the octets from the monitor timer to the
// end of the request data. For a batch read that is 12:
//
// ```
//   timer(2) + command(2) + subcommand(2) + head device(3) + device code(1) + points(2) = 12
// ```
//
// The whole request is the 9 routing octets before it and those 12, which is 21.
void test_request_data_length_counts_from_the_monitoring_timer(void)
{
    embed_u8 buf[64];
    MelsecV.build_read_args.buf = buf;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_read_args.device_code = MELSEC_DEV_D;
    MelsecV.build_read_args.head_device = 0;
    MelsecV.build_read_args.points = 1;
    MelsecV.build_read_args.monitoring_timer = 0;
    Melsec.build_read(melsec_work);
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, MelsecV.n);
    embed_u16 declared = (embed_u16)(buf[7] | (buf[8] << 8));
    TEST_ASSERT_EQUAL_UINT16(MELSEC_3E_READ_REQ_DATA_LEN, declared);
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, 9u + declared);
}

// SH(NA)-080008 chapter 5.3: batch write in word units is command 1401h. Its data length is the 12 of
// the read, and the write data octets, two for each word point.
void test_batch_write_command_and_length(void)
{
    static const embed_u8 DATA[4] = {0x34, 0x12, 0x02, 0x00};
    embed_u8 buf[64];
    MelsecV.build_write_args.buf = buf;
    MelsecV.build_write_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_write_args.device_code = MELSEC_DEV_D;
    MelsecV.build_write_args.head_device = 100;
    MelsecV.build_write_args.points = 2;
    MelsecV.build_write_args.monitoring_timer = 0x0010;
    MelsecV.build_write_args.data = DATA;
    MelsecV.build_write_args.data_len = EMBED_SIZEOF(DATA);
    Melsec.build_write(melsec_work);
    embed_word n = MelsecV.n;
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN + EMBED_SIZEOF(DATA), n);

    TEST_ASSERT_EQUAL_UINT16(MELSEC_3E_READ_REQ_DATA_LEN + EMBED_SIZEOF(DATA), (embed_u16)(buf[7] | (buf[8] << 8)));
    TEST_ASSERT_EQUAL_HEX8(0x01, buf[11]); // command 1401h, little-endian
    TEST_ASSERT_EQUAL_HEX8(0x14, buf[12]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[13]); // subcommand 0000h (word units)
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[14]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, buf + MELSEC_3E_READ_REQ_LEN, EMBED_SIZEOF(DATA));

    // the routing prefix and device tail are the same fields the read writes
    embed_u8 rd[64];
    MelsecV.build_read_args.buf = rd;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(rd);
    MelsecV.build_read_args.device_code = MELSEC_DEV_D;
    MelsecV.build_read_args.head_device = 100;
    MelsecV.build_read_args.points = 2;
    MelsecV.build_read_args.monitoring_timer = 0x0010;
    Melsec.build_read(melsec_work);
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, MelsecV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(rd, buf, 7);           // subheader + access route
    TEST_ASSERT_EQUAL_HEX8_ARRAY(rd + 15, buf + 15, 6); // head device + code + points
}

// SH(NA)-080008 chapter 5.3: a request with no write data is still a well-formed frame, and its
// data length falls back to the fixed 12.
void test_write_with_no_data(void)
{
    embed_u8 buf[64];
    MelsecV.build_write_args.buf = buf;
    MelsecV.build_write_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_write_args.device_code = MELSEC_DEV_D;
    MelsecV.build_write_args.head_device = 0;
    MelsecV.build_write_args.points = 0;
    MelsecV.build_write_args.monitoring_timer = 0;
    MelsecV.build_write_args.data = EMBED_NULL;
    MelsecV.build_write_args.data_len = 0;
    Melsec.build_write(melsec_work);
    embed_word n = MelsecV.n;
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, n);
    TEST_ASSERT_EQUAL_UINT16(MELSEC_3E_READ_REQ_DATA_LEN, (embed_u16)(buf[7] | (buf[8] << 8)));
}

// SH(NA)-080008 chapter 5.3: the monitor timer is a 2-octet value, low byte first. 0000h means that
// the module waits with no limit.
void test_monitoring_timer_is_little_endian(void)
{
    embed_u8 buf[64];
    MelsecV.build_read_args.buf = buf;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_read_args.device_code = MELSEC_DEV_D;
    MelsecV.build_read_args.head_device = 0;
    MelsecV.build_read_args.points = 1;
    MelsecV.build_read_args.monitoring_timer = 0x1234;
    Melsec.build_read(melsec_work);
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, MelsecV.n);
    TEST_ASSERT_EQUAL_HEX8(0x34, buf[9]);
    TEST_ASSERT_EQUAL_HEX8(0x12, buf[10]);

    MelsecV.build_read_args.buf = buf;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_read_args.device_code = MELSEC_DEV_D;
    MelsecV.build_read_args.head_device = 0;
    MelsecV.build_read_args.points = 1;
    MelsecV.build_read_args.monitoring_timer = 0;
    Melsec.build_read(melsec_work);
    TEST_ASSERT_EQUAL_UINT(MELSEC_3E_READ_REQ_LEN, MelsecV.n);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[9]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[10]);
}

// A response whose subheader is not D0 00 is not a 3E response.
void test_response_subheader_is_checked(void)
{
    embed_u8 bad[EMBED_SIZEOF(MITSUBISHI_RES)];
    MelsecResponse r;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (MITSUBISHI_RES), .bytes = (EMBED_SIZEOF(bad)));
    bad[0] = 0x50; // the request subheader, echoed back by mistake
    MelsecV.parse_response_args.buf = bad;
    MelsecV.parse_response_args.len = EMBED_SIZEOF(bad);
    MelsecV.parse_response_args.out = &r;
    Melsec.parse_response(melsec_work);
    TEST_ASSERT_FALSE(MelsecV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (MITSUBISHI_RES), .bytes = (EMBED_SIZEOF(bad)));
    bad[1] = 0x01;
    MelsecV.parse_response_args.buf = bad;
    MelsecV.parse_response_args.len = EMBED_SIZEOF(bad);
    MelsecV.parse_response_args.out = &r;
    Melsec.parse_response(melsec_work);
    TEST_ASSERT_FALSE(MelsecV.ok);
}

// SH(NA)-080008 chapter 5.3: at abnormal completion the end code carries the access target's error
// code and no read data follows. Thus the length field is the 2 end-code octets alone.
void test_error_end_code_response(void)
{
    static const embed_u8 ERR[] = {
        0xD0, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0x02, 0x00, // response data length = 2 (the end code only)
        0x51, 0xC0,                                           // end code C051h
    };
    MelsecResponse r;
    MelsecV.parse_response_args.buf = ERR;
    MelsecV.parse_response_args.len = EMBED_SIZEOF(ERR);
    MelsecV.parse_response_args.out = &r;
    Melsec.parse_response(melsec_work);
    TEST_ASSERT_TRUE(MelsecV.ok);
    TEST_ASSERT_EQUAL_HEX16(0xC051, r.end_code);
    TEST_ASSERT_EQUAL_UINT(0u, r.data_len);
}

// The response data length counts the end code. Thus it can never be below 2, and it must not claim
// more octets than the frame carries.
void test_response_length_field_is_validated(void)
{
    embed_u8 bad[EMBED_SIZEOF(MITSUBISHI_RES)];
    MelsecResponse r;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (MITSUBISHI_RES), .bytes = (EMBED_SIZEOF(bad)));
    bad[MELSEC_3E_RES_LEN_OFFSET] = 0x01; // shorter than the end code itself
    bad[MELSEC_3E_RES_LEN_OFFSET + 1] = 0x00;
    MelsecV.parse_response_args.buf = bad;
    MelsecV.parse_response_args.len = EMBED_SIZEOF(bad);
    MelsecV.parse_response_args.out = &r;
    Melsec.parse_response(melsec_work);
    TEST_ASSERT_FALSE(MelsecV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (MITSUBISHI_RES), .bytes = (EMBED_SIZEOF(bad)));
    bad[MELSEC_3E_RES_LEN_OFFSET] = 0x40; // claims 64 octets the frame does not hold
    MelsecV.parse_response_args.buf = bad;
    MelsecV.parse_response_args.len = EMBED_SIZEOF(bad);
    MelsecV.parse_response_args.out = &r;
    Melsec.parse_response(melsec_work);
    TEST_ASSERT_FALSE(MelsecV.ok);

    // the parse refuses a frame shorter than subheader..end code
    for (embed_word n = 0; n < MELSEC_3E_RES_MIN_LEN; n++)
    {
        MelsecV.parse_response_args.buf = MITSUBISHI_RES;
        MelsecV.parse_response_args.len = n;
        MelsecV.parse_response_args.out = &r;
        Melsec.parse_response(melsec_work);
        TEST_ASSERT_FALSE(MelsecV.ok);
    }
}

// The builders write nothing and report 0 when the buffer cannot hold the whole frame, or when a
// nonzero data length comes with a null pointer.
void test_builders_refuse_bad_arguments(void)
{
    embed_u8 buf[64];
    static const embed_u8 DATA[4] = {1, 2, 3, 4};

    for (embed_word cap = 0; cap < MELSEC_3E_READ_REQ_LEN; cap++)
    {
        MelsecV.build_read_args.buf = buf;
        MelsecV.build_read_args.cap = cap;
        MelsecV.build_read_args.device_code = MELSEC_DEV_D;
        MelsecV.build_read_args.head_device = 0;
        MelsecV.build_read_args.points = 1;
        MelsecV.build_read_args.monitoring_timer = 0;
        Melsec.build_read(melsec_work);
        TEST_ASSERT_EQUAL_UINT(0u, MelsecV.n);
    }
    MelsecV.build_read_args.buf = EMBED_NULL;
    MelsecV.build_read_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_read_args.device_code = MELSEC_DEV_D;
    MelsecV.build_read_args.head_device = 0;
    MelsecV.build_read_args.points = 1;
    MelsecV.build_read_args.monitoring_timer = 0;
    Melsec.build_read(melsec_work);
    TEST_ASSERT_EQUAL_UINT(0u, MelsecV.n);

    MelsecV.build_write_args.buf = buf;
    MelsecV.build_write_args.cap = MELSEC_3E_READ_REQ_LEN + 3;
    MelsecV.build_write_args.device_code = MELSEC_DEV_D;
    MelsecV.build_write_args.head_device = 0;
    MelsecV.build_write_args.points = 2;
    MelsecV.build_write_args.monitoring_timer = 0;
    MelsecV.build_write_args.data = DATA;
    MelsecV.build_write_args.data_len = EMBED_SIZEOF(DATA);
    Melsec.build_write(melsec_work);
    TEST_ASSERT_EQUAL_UINT(0u, MelsecV.n);
    MelsecV.build_write_args.buf = buf;
    MelsecV.build_write_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_write_args.device_code = MELSEC_DEV_D;
    MelsecV.build_write_args.head_device = 0;
    MelsecV.build_write_args.points = 2;
    MelsecV.build_write_args.monitoring_timer = 0;
    MelsecV.build_write_args.data = EMBED_NULL;
    MelsecV.build_write_args.data_len = 4;
    Melsec.build_write(melsec_work);
    TEST_ASSERT_EQUAL_UINT(0u, MelsecV.n);
    // A write with no buffer is a refusal.
    MelsecV.build_write_args.buf = EMBED_NULL;
    MelsecV.build_write_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_write_args.device_code = MELSEC_DEV_D;
    MelsecV.build_write_args.head_device = 0;
    MelsecV.build_write_args.points = 2;
    MelsecV.build_write_args.monitoring_timer = 0;
    MelsecV.build_write_args.data = DATA;
    MelsecV.build_write_args.data_len = EMBED_SIZEOF(DATA);
    Melsec.build_write(melsec_work);
    TEST_ASSERT_EQUAL_UINT(0u, MelsecV.n);
    // the request-length field is 16 bits. Thus the write data cannot exceed 0xFFFF minus the fixed 12
    MelsecV.build_write_args.buf = buf;
    MelsecV.build_write_args.cap = EMBED_SIZEOF(buf);
    MelsecV.build_write_args.device_code = MELSEC_DEV_D;
    MelsecV.build_write_args.head_device = 0;
    MelsecV.build_write_args.points = 2;
    MelsecV.build_write_args.monitoring_timer = 0;
    MelsecV.build_write_args.data = DATA;
    MelsecV.build_write_args.data_len = (embed_word)0xFFFFu - MELSEC_3E_READ_REQ_DATA_LEN + 1u;
    Melsec.build_write(melsec_work);
    TEST_ASSERT_EQUAL_UINT(0u, MelsecV.n);

    MelsecResponse r;
    MelsecV.parse_response_args.buf = EMBED_NULL;
    MelsecV.parse_response_args.len = EMBED_SIZEOF(MITSUBISHI_RES);
    MelsecV.parse_response_args.out = &r;
    Melsec.parse_response(melsec_work);
    TEST_ASSERT_FALSE(MelsecV.ok);
    MelsecV.parse_response_args.buf = MITSUBISHI_RES;
    MelsecV.parse_response_args.len = EMBED_SIZEOF(MITSUBISHI_RES);
    MelsecV.parse_response_args.out = EMBED_NULL;
    Melsec.parse_response(melsec_work);
    TEST_ASSERT_FALSE(MelsecV.ok);
}
