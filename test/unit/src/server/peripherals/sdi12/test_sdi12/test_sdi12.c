// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SDI-12 sensor-bus codec (server/peripherals/sdi12/sdi12.h).
//
// Expected values come from the SDI-12 specification. Table 5 gives the command / response set, and
// Table 7 gives the aI! identification field widths. Tables 9 / 10 give the aM! atttn and aC! atttnn
// timing responses, and Table 11 gives the data-value form. Section 4.4.12 gives the CRC-16 and its
// three-character ASCII encoding.
//
// test_spec_crc_vectors is the main case. Section 4.4.12.3 prints five complete data-plus-CRC
// responses, and section 4.4.8.1 a sixth. Thus the case checks the CRC against octets that the
// standard publishes, and not against the output of this implementation. A second case checks the
// CRC-16/ARC check value for "123456789" from the CRC catalog, as an independent second anchor.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "server/peripherals/sdi12/sdi12.h"

#include <unity.h>

static embed_u8 sdi12_work[16]; // the borrow an entry takes; Sdi12 never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// SDI-12 spec section 4.4.12.3 and 4.4.8.1: each data response and the three CRC octets the sensor
// appends to it, printed in the standard.
void test_spec_crc_vectors(void)
{
    static const char *const CASES[6] = {
        "0+3.14OqZ",                          // 4.4.12.3 a
        "0+3.14+2.718+1.414Ipz",              // 4.4.12.3 b
        "0+1.11+2.22+3.33+4.44+5.55+6.66I]q", // 4.4.12.3 c, first group
        "0+7.77+8.88+9.99IvW",                // 4.4.12.3 c, second group
        "0+3.14+2.718IWO",                    // 4.4.12.3 d
        "0AP@",                               // 4.4.8.1: address only, no data
    };
    for (embed_word i = 0; i < 6; i++)
    {
        const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (CASES[i]), .cap = MMGR_CARCER_MAX);
        Sdi12V.check_crc_args.resp = CASES[i];
        Sdi12V.check_crc_args.len = n;
        Sdi12.check_crc(sdi12_work);
        TEST_ASSERT_TRUE_MESSAGE(Sdi12V.ok, CASES[i]);

        // and the encoder reproduces those same three octets from the data before them
        char enc[SDI12_CRC_CHARS];
        // The case keeps the checksum before the encode: both report through the one namespace.
        Sdi12V.crc16_args.data = (const embed_u8 *)CASES[i];
        Sdi12V.crc16_args.len = n - SDI12_CRC_CHARS;
        Sdi12.crc16(sdi12_work);
        const embed_u16 crc = Sdi12V.crc;
        Sdi12V.crc_encode_args.crc = crc;
        Sdi12V.crc_encode_args.out = enc;
        Sdi12.crc_encode(sdi12_work);
        TEST_ASSERT_EQUAL_CHAR_ARRAY(CASES[i] + n - SDI12_CRC_CHARS, enc, SDI12_CRC_CHARS);
    }
}

// Section 4.4.12.1 defines the CRC as initial value zero, reflected, polynomial 0xA001. That is
// CRC-16/ARC in the CRC catalog. Its published check value is the CRC of the nine octets "123456789",
// 0xBB3D. The encoding of 4.4.12.2 gives:
//
// ```
//   1st = 0x40 | (0xBB3D >> 12)         = 0x40 | 0x0B = 0x4B = 'K'
//   2nd = 0x40 | ((0xBB3D >> 6) & 0x3F) = 0x40 | 0x2C = 0x6C = 'l'
//   3rd = 0x40 | (0xBB3D & 0x3F)        = 0x40 | 0x3D = 0x7D = '}'
// ```
void test_crc16_arc_check_value(void)
{
    static const embed_u8 CHECK[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    Sdi12V.crc16_args.data = CHECK;
    Sdi12V.crc16_args.len = EMBED_SIZEOF(CHECK);
    Sdi12.crc16(sdi12_work);
    TEST_ASSERT_EQUAL_HEX16(0xBB3D, Sdi12V.crc);
    TEST_ASSERT_EQUAL_HEX16(0xA001, SDI12_CRC_POLY);
    TEST_ASSERT_EQUAL_INT(3, SDI12_CRC_CHARS);

    char enc[SDI12_CRC_CHARS];
    Sdi12V.crc_encode_args.crc = 0xBB3D;
    Sdi12V.crc_encode_args.out = enc;
    Sdi12.crc_encode(sdi12_work);
    TEST_ASSERT_EQUAL_CHAR('K', enc[0]);
    TEST_ASSERT_EQUAL_CHAR('l', enc[1]);
    TEST_ASSERT_EQUAL_CHAR('}', enc[2]);
}

// Section 4.4.12.2 ORs 0x40 into three six-bit-or-less fields. Thus every octet lands in 0x40..0x7F -
// printable ASCII. Thus the CRC goes on the same 7-bit line as the data.
void test_crc_encoding_is_always_printable(void)
{
    static const embed_u16 CRCS[5] = {0x0000, 0xFFFF, 0xBB3D, 0x8000, 0x0FFF};
    for (embed_word i = 0; i < 5; i++)
    {
        char enc[SDI12_CRC_CHARS];
        Sdi12V.crc_encode_args.crc = CRCS[i];
        Sdi12V.crc_encode_args.out = enc;
        Sdi12.crc_encode(sdi12_work);
        for (int c = 0; c < SDI12_CRC_CHARS; c++)
        {
            TEST_ASSERT_TRUE((embed_u8)enc[c] >= 0x40 && (embed_u8)enc[c] <= 0x7F);
        }
        // and the three fields are the CRC's own bits, per the published algorithm
        TEST_ASSERT_EQUAL_HEX8(0x40 | (CRCS[i] >> 12), (embed_u8)enc[0]);
        TEST_ASSERT_EQUAL_HEX8(0x40 | ((CRCS[i] >> 6) & 0x3F), (embed_u8)enc[1]);
        TEST_ASSERT_EQUAL_HEX8(0x40 | (CRCS[i] & 0x3F), (embed_u8)enc[2]);
    }
}

// A corrupted octet must fail the check, or the CRC buys nothing.
void test_corrupt_data_fails_the_crc(void)
{
    char resp[32];
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (resp), .src = ("0+3.14OqZ"), .cap = MMGR_CARCER_MAX);
    Sdi12V.check_crc_args.resp = resp;
    Sdi12V.check_crc_args.len = 9;
    Sdi12.check_crc(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);

    // section 4.4.12.2 puts the CRC before the <CR><LF>, which the check trims
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (resp), .src = ("0+3.14OqZ\r\n"), .cap = MMGR_CARCER_MAX);
    Sdi12V.check_crc_args.resp = resp;
    Sdi12V.check_crc_args.len = 11;
    Sdi12.check_crc(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);

    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (resp), .src = ("0+3.15OqZ"),
               .cap = MMGR_CARCER_MAX); // one data digit moved
    Sdi12V.check_crc_args.resp = resp;
    Sdi12V.check_crc_args.len = 9;
    Sdi12.check_crc(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (resp), .src = ("0+3.14OqY"),
               .cap = MMGR_CARCER_MAX); // one CRC octet moved
    Sdi12V.check_crc_args.resp = resp;
    Sdi12V.check_crc_args.len = 9;
    Sdi12.check_crc(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);

    Sdi12V.check_crc_args.resp = EMBED_NULL;
    Sdi12V.check_crc_args.len = 9;
    Sdi12.check_crc(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
    Sdi12V.check_crc_args.resp = "OqZ";
    Sdi12V.check_crc_args.len = 3;
    Sdi12.check_crc(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok); // CRC but no data octet
    Sdi12V.check_crc_args.resp = "\r\n";
    Sdi12V.check_crc_args.len = 2;
    Sdi12.check_crc(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok); // nothing left after the trim
}

// Table 5: the basic command set. Every command starts with the address and ends with '!'.
void test_spec_command_set(void)
{
    char buf[16];

    Sdi12V.build_ack_args.buf = buf;
    Sdi12V.build_ack_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_ack_args.addr = '0';
    Sdi12.build_ack(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(2, Sdi12V.n);
    TEST_ASSERT_EQUAL_STRING("0!", buf); // section 4.4.1.1 example
    Sdi12V.build_ack_args.buf = buf;
    Sdi12V.build_ack_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_ack_args.addr = '1';
    Sdi12.build_ack(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("1!", buf);

    Sdi12V.build_identify_args.buf = buf;
    Sdi12V.build_identify_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_identify_args.addr = '0';
    Sdi12.build_identify(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(3, Sdi12V.n);
    TEST_ASSERT_EQUAL_STRING("0I!", buf);

    Sdi12V.build_measure_args.buf = buf;
    Sdi12V.build_measure_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_measure_args.addr = '0';
    Sdi12V.build_measure_args.with_crc = EMBED_FALSE;
    Sdi12.build_measure(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("0M!", buf);
    Sdi12V.build_measure_args.buf = buf;
    Sdi12V.build_measure_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_measure_args.addr = '0';
    Sdi12V.build_measure_args.with_crc = EMBED_TRUE;
    Sdi12.build_measure(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("0MC!", buf); // section 4.4.12: the letter with a C appended

    Sdi12V.build_concurrent_args.buf = buf;
    Sdi12V.build_concurrent_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_concurrent_args.addr = '1';
    Sdi12V.build_concurrent_args.with_crc = EMBED_FALSE;
    Sdi12.build_concurrent(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("1C!", buf);
    Sdi12V.build_concurrent_args.buf = buf;
    Sdi12V.build_concurrent_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_concurrent_args.addr = '1';
    Sdi12V.build_concurrent_args.with_crc = EMBED_TRUE;
    Sdi12.build_concurrent(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("1CC!", buf);

    Sdi12V.build_verify_args.buf = buf;
    Sdi12V.build_verify_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_verify_args.addr = '7';
    Sdi12.build_verify(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("7V!", buf);

    Sdi12V.build_change_address_args.buf = buf;
    Sdi12V.build_change_address_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_change_address_args.addr = '0';
    Sdi12V.build_change_address_args.new_addr = '5';
    Sdi12.build_change_address(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("0A5!", buf); // Table 8, aAb!

    // section 4.4.3: '?' is the wild card address used with the acknowledge active command
    Sdi12V.build_query_address_args.buf = buf;
    Sdi12V.build_query_address_args.cap = EMBED_SIZEOF(buf);
    Sdi12.build_query_address(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(2, Sdi12V.n);
    TEST_ASSERT_EQUAL_STRING("?!", buf);
}

// Table 5 again: the indexed families aD0!..aD9!, aM1!..aM9!, aC1!..aC9! and aR0!..aR9!. Each has a
// form that requests a CRC, with a 'C' after the command letter.
void test_spec_indexed_commands(void)
{
    char buf[16];

    // aD0! to aD9!
    for (embed_u8 d = 0; d <= 9; d++)
    {
        char want[5] = {'0', 'D', (char)('0' + d), '!', '\0'};
        Sdi12V.build_data_args.buf = buf;
        Sdi12V.build_data_args.cap = EMBED_SIZEOF(buf);
        Sdi12V.build_data_args.addr = '0';
        Sdi12V.build_data_args.d_index = d;
        Sdi12.build_data(sdi12_work);
        TEST_ASSERT_EQUAL_size_t(4, Sdi12V.n);
        TEST_ASSERT_EQUAL_STRING(want, buf);
    }
    // section 4.4.8: the send data commands stop at D9
    Sdi12V.build_data_args.buf = buf;
    Sdi12V.build_data_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_data_args.addr = '0';
    Sdi12V.build_data_args.d_index = 10;
    Sdi12.build_data(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n);

    // aM1! and its form with a CRC
    Sdi12V.build_measure_additional_args.buf = buf;
    Sdi12V.build_measure_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_measure_additional_args.addr = '0';
    Sdi12V.build_measure_additional_args.m_index = 1;
    Sdi12V.build_measure_additional_args.with_crc = EMBED_FALSE;
    Sdi12.build_measure_additional(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("0M1!", buf);
    Sdi12V.build_measure_additional_args.buf = buf;
    Sdi12V.build_measure_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_measure_additional_args.addr = '3';
    Sdi12V.build_measure_additional_args.m_index = 9;
    Sdi12V.build_measure_additional_args.with_crc = EMBED_FALSE;
    Sdi12.build_measure_additional(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("3M9!", buf);
    Sdi12V.build_measure_additional_args.buf = buf;
    Sdi12V.build_measure_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_measure_additional_args.addr = '1';
    Sdi12V.build_measure_additional_args.m_index = 2;
    Sdi12V.build_measure_additional_args.with_crc = EMBED_TRUE;
    Sdi12.build_measure_additional(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("1MC2!", buf);

    // aC1! and its form with a CRC
    Sdi12V.build_concurrent_additional_args.buf = buf;
    Sdi12V.build_concurrent_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_concurrent_additional_args.addr = '0';
    Sdi12V.build_concurrent_additional_args.c_index = 1;
    Sdi12V.build_concurrent_additional_args.with_crc = EMBED_FALSE;
    Sdi12.build_concurrent_additional(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("0C1!", buf);
    Sdi12V.build_concurrent_additional_args.buf = buf;
    Sdi12V.build_concurrent_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_concurrent_additional_args.addr = '2';
    Sdi12V.build_concurrent_additional_args.c_index = 4;
    Sdi12V.build_concurrent_additional_args.with_crc = EMBED_TRUE;
    Sdi12.build_concurrent_additional(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("2CC4!", buf);

    // aR0! and its form with a CRC
    Sdi12V.build_continuous_args.buf = buf;
    Sdi12V.build_continuous_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_continuous_args.addr = '0';
    Sdi12V.build_continuous_args.r_index = 0;
    Sdi12V.build_continuous_args.with_crc = EMBED_FALSE;
    Sdi12.build_continuous(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("0R0!", buf);
    Sdi12V.build_continuous_args.buf = buf;
    Sdi12V.build_continuous_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_continuous_args.addr = '2';
    Sdi12V.build_continuous_args.r_index = 5;
    Sdi12V.build_continuous_args.with_crc = EMBED_FALSE;
    Sdi12.build_continuous(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("2R5!", buf);
    Sdi12V.build_continuous_args.buf = buf;
    Sdi12V.build_continuous_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_continuous_args.addr = '1';
    Sdi12V.build_continuous_args.r_index = 3;
    Sdi12V.build_continuous_args.with_crc = EMBED_TRUE;
    Sdi12.build_continuous(sdi12_work);
    TEST_ASSERT_EQUAL_STRING("1RC3!", buf);

    // Table 5 gives M and C indices 1..9 (index 0 is the base aM! / aC!) and R indices 0..9.
    Sdi12V.build_measure_additional_args.buf = buf;
    Sdi12V.build_measure_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_measure_additional_args.addr = '0';
    Sdi12V.build_measure_additional_args.m_index = 0;
    Sdi12V.build_measure_additional_args.with_crc = EMBED_FALSE;
    Sdi12.build_measure_additional(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n);
    Sdi12V.build_measure_additional_args.buf = buf;
    Sdi12V.build_measure_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_measure_additional_args.addr = '0';
    Sdi12V.build_measure_additional_args.m_index = 10;
    Sdi12V.build_measure_additional_args.with_crc = EMBED_FALSE;
    Sdi12.build_measure_additional(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n);
    Sdi12V.build_concurrent_additional_args.buf = buf;
    Sdi12V.build_concurrent_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_concurrent_additional_args.addr = '0';
    Sdi12V.build_concurrent_additional_args.c_index = 0;
    Sdi12V.build_concurrent_additional_args.with_crc = EMBED_FALSE;
    Sdi12.build_concurrent_additional(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n);
    Sdi12V.build_concurrent_additional_args.buf = buf;
    Sdi12V.build_concurrent_additional_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_concurrent_additional_args.addr = '0';
    Sdi12V.build_concurrent_additional_args.c_index = 10;
    Sdi12V.build_concurrent_additional_args.with_crc = EMBED_FALSE;
    Sdi12.build_concurrent_additional(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n);
    Sdi12V.build_continuous_args.buf = buf;
    Sdi12V.build_continuous_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_continuous_args.addr = '0';
    Sdi12V.build_continuous_args.r_index = 10;
    Sdi12V.build_continuous_args.with_crc = EMBED_FALSE;
    Sdi12.build_continuous(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n);
}

// Table 9: the aM! response is atttn, ttt the seconds until the data is ready and n the number of
// values. Every case here is a response the specification prints in section 4.4.5 or 4.4.8.4.
void test_spec_measurement_responses(void)
{
    struct
    {
        const char *resp;
        char addr;
        embed_u16 ready;
        embed_u8 values;
    } static const CASES[5] = {
        {"00001\r\n", '0', 0, 1},  // 4.4.8.4 a: one value, immediately available
        {"00053\r\n", '0', 5, 3},  // 4.4.8.4 b: three values in 5 seconds
        {"00359\r\n", '0', 35, 9}, // 4.4.8.4 c: nine values in 35 seconds
        {"00012\r\n", '0', 1, 2},  // 4.4.8.4 d: two values in 1 second
        {"00101\r\n", '0', 10, 1}, // 4.4.5: "one data value will be ready in 10 seconds"
    };
    for (embed_word i = 0; i < 5; i++)
    {
        char addr = 0;
        embed_u16 ready = 0xFFFF;
        embed_u8 n = 0xFF;
        Sdi12V.parse_measure_args.resp = CASES[i].resp;
        Sdi12V.parse_measure_args.len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (CASES[i].resp), .cap = MMGR_CARCER_MAX);
        Sdi12V.parse_measure_args.addr = &addr;
        Sdi12V.parse_measure_args.ready_sec = &ready;
        Sdi12V.parse_measure_args.num_values = &n;
        Sdi12.parse_measure(sdi12_work);
        TEST_ASSERT_TRUE_MESSAGE(Sdi12V.ok, CASES[i].resp);
        TEST_ASSERT_EQUAL_CHAR(CASES[i].addr, addr);
        TEST_ASSERT_EQUAL_UINT16(CASES[i].ready, ready);
        TEST_ASSERT_EQUAL_UINT8(CASES[i].values, n);
    }
}

// Table 10: the aC! response is atttnn - the same ttt, but a two-digit value count, which section
// 4.4.7 caps at 20. A parser that reads only one digit reports 2 values where the sensor made 20.
void test_spec_concurrent_response_has_two_count_digits(void)
{
    char addr = 0;
    embed_u16 ready = 0;
    embed_u8 n = 0;
    Sdi12V.parse_measure_args.resp = "001320\r\n";
    Sdi12V.parse_measure_args.len = 8;
    Sdi12V.parse_measure_args.addr = &addr;
    Sdi12V.parse_measure_args.ready_sec = &ready;
    Sdi12V.parse_measure_args.num_values = &n;
    Sdi12.parse_measure(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_CHAR('0', addr);
    TEST_ASSERT_EQUAL_UINT16(13, ready);
    TEST_ASSERT_EQUAL_UINT8(20, n);

    // and the ttt field keeps its full three-digit range
    Sdi12V.parse_measure_args.resp = "099901\r\n";
    Sdi12V.parse_measure_args.len = 8;
    Sdi12V.parse_measure_args.addr = EMBED_NULL;
    Sdi12V.parse_measure_args.ready_sec = &ready;
    Sdi12V.parse_measure_args.num_values = &n;
    Sdi12.parse_measure(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_UINT16(999, ready);
    TEST_ASSERT_EQUAL_UINT8(1, n);
}

// The three outputs are each optional. The parse refuses a malformed timing response. It does not
// decode half of it into a wait that the recorder then honors.
void test_measurement_response_edges(void)
{
    char addr = 0;
    embed_u16 ready = 0;
    embed_u8 n = 0;
    Sdi12V.parse_measure_args.resp = "00122\r\n";
    Sdi12V.parse_measure_args.len = 7;
    Sdi12V.parse_measure_args.addr = EMBED_NULL;
    Sdi12V.parse_measure_args.ready_sec = EMBED_NULL;
    Sdi12V.parse_measure_args.num_values = EMBED_NULL;
    Sdi12.parse_measure(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);

    Sdi12V.parse_measure_args.resp = EMBED_NULL;
    Sdi12V.parse_measure_args.len = 7;
    Sdi12V.parse_measure_args.addr = &addr;
    Sdi12V.parse_measure_args.ready_sec = &ready;
    Sdi12V.parse_measure_args.num_values = &n;
    Sdi12.parse_measure(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
    Sdi12V.parse_measure_args.resp = "012";
    Sdi12V.parse_measure_args.len = 3;
    Sdi12V.parse_measure_args.addr = &addr;
    Sdi12V.parse_measure_args.ready_sec = &ready;
    Sdi12V.parse_measure_args.num_values = &n;
    Sdi12.parse_measure(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok); // shorter than atttn
    Sdi12V.parse_measure_args.resp = "0X122";
    Sdi12V.parse_measure_args.len = 5;
    Sdi12V.parse_measure_args.addr = &addr;
    Sdi12V.parse_measure_args.ready_sec = &ready;
    Sdi12V.parse_measure_args.num_values = &n;
    Sdi12.parse_measure(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok); // non-digit in ttt
    Sdi12V.parse_measure_args.resp = "0120X";
    Sdi12V.parse_measure_args.len = 5;
    Sdi12V.parse_measure_args.addr = &addr;
    Sdi12V.parse_measure_args.ready_sec = &ready;
    Sdi12V.parse_measure_args.num_values = &n;
    Sdi12.parse_measure(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok); // non-digit count
}

// Table 11: a value is pd.d - a polarity sign, digits, an optional decimal point, digits. The sign
// separates one value from the next. Thus a run of them needs no other delimiter. Sections 4.4.8.2
// and 4.4.8.4 print the responses below.
void test_spec_data_responses(void)
{
    Sdi12Value v[8];
    embed_word n = 0;

    // 4.4.8.2 / 4.4.8.4 a: one value
    Sdi12V.parse_values_args.resp = "0+3.14\r\n";
    Sdi12V.parse_values_args.len = 8;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(1, n);
    TEST_ASSERT_EQUAL_INT32(314, v[0].digits);
    TEST_ASSERT_EQUAL_UINT8(2, v[0].decimals);

    // 4.4.8.4 b: three values
    Sdi12V.parse_values_args.resp = "0+3.14+2.718+1.414\r\n";
    Sdi12V.parse_values_args.len = 20;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(3, n);
    TEST_ASSERT_EQUAL_INT32(314, v[0].digits);
    TEST_ASSERT_EQUAL_UINT8(2, v[0].decimals);
    TEST_ASSERT_EQUAL_INT32(2718, v[1].digits);
    TEST_ASSERT_EQUAL_UINT8(3, v[1].decimals);
    TEST_ASSERT_EQUAL_INT32(1414, v[2].digits);
    TEST_ASSERT_EQUAL_UINT8(3, v[2].decimals);

    // 4.4.8.4 c, first group: six values
    const char *six = "0+1.11+2.22+3.33+4.44+5.55+6.66\r\n";
    Sdi12V.parse_values_args.resp = six;
    Sdi12V.parse_values_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (six), .cap = MMGR_CARCER_MAX);
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(6, n);
    TEST_ASSERT_EQUAL_INT32(111, v[0].digits);
    TEST_ASSERT_EQUAL_UINT8(2, v[0].decimals);
    TEST_ASSERT_EQUAL_INT32(666, v[5].digits);
    TEST_ASSERT_EQUAL_UINT8(2, v[5].decimals);

    // a negative value, since Table 11's polarity sign is either + or -
    Sdi12V.parse_values_args.resp = "0+3.14-2.5+0.001\r\n";
    Sdi12V.parse_values_args.len = 18;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(3, n);
    TEST_ASSERT_EQUAL_INT32(314, v[0].digits);
    TEST_ASSERT_EQUAL_UINT8(2, v[0].decimals);
    TEST_ASSERT_EQUAL_INT32(-25, v[1].digits);
    TEST_ASSERT_EQUAL_UINT8(1, v[1].decimals);
    TEST_ASSERT_EQUAL_INT32(1, v[2].digits);
    TEST_ASSERT_EQUAL_UINT8(3, v[2].decimals);
}

// The CRC octets sit between the last value and the <CR><LF>, and they never begin with a sign. Thus
// the splitter walks past them instead of decoding one as a value.
void test_values_ignore_the_appended_crc(void)
{
    Sdi12Value v[8];
    embed_word n = 0;
    const char *resp = "0+3.14+2.718+1.414Ipz\r\n"; // section 4.4.12.3 b
    Sdi12V.parse_values_args.resp = resp;
    Sdi12V.parse_values_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (resp), .cap = MMGR_CARCER_MAX);
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(3, n);
    TEST_ASSERT_EQUAL_INT32(1414, v[2].digits);
    TEST_ASSERT_EQUAL_UINT8(3, v[2].decimals);
}

// Each value of 9 digits is exact. A longer one, or a second point, gives no wrong value.
void test_a_value_keeps_each_digit(void)
{
    Sdi12Value v[8];
    embed_word n = 0;
    Sdi12V.parse_values_args.resp = "0-999999999+0.00000001+7.\r\n";
    Sdi12V.parse_values_args.len = 26;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(3, n);
    TEST_ASSERT_EQUAL_INT32(-999999999, v[0].digits);
    TEST_ASSERT_EQUAL_UINT8(0, v[0].decimals);
    TEST_ASSERT_EQUAL_INT32(1, v[1].digits);
    TEST_ASSERT_EQUAL_UINT8(8, v[1].decimals);
    TEST_ASSERT_EQUAL_INT32(7, v[2].digits);
    TEST_ASSERT_EQUAL_UINT8(0, v[2].decimals);

    Sdi12V.parse_values_args.resp = "0+1.2.3\r\n";
    Sdi12V.parse_values_args.len = 9;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(1, n);
    TEST_ASSERT_EQUAL_INT32(12, v[0].digits);

    Sdi12V.parse_values_args.resp = "0+1234567890\r\n";
    Sdi12V.parse_values_args.len = 14;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
}

// The parse never overruns the array of the caller, and the response needs no terminator.
void test_values_are_bounded(void)
{
    Sdi12Value v[8];
    embed_word n = 0;
    Sdi12V.parse_values_args.resp = "0+1+2+3\r\n";
    Sdi12V.parse_values_args.len = 9;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 2;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(2, n);
    TEST_ASSERT_EQUAL_INT32(1, v[0].digits);
    TEST_ASSERT_EQUAL_UINT8(0, v[0].decimals);
    TEST_ASSERT_EQUAL_INT32(2, v[1].digits);
    TEST_ASSERT_EQUAL_UINT8(0, v[1].decimals);

    Sdi12V.parse_values_args.resp = "0+1.57"; // the length ends the value, and the 7 is behind it
    Sdi12V.parse_values_args.len = 5;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(1, n);

    Sdi12V.parse_values_args.resp = "0\r\n";
    Sdi12V.parse_values_args.len = 3;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok); // an aborted measurement
    TEST_ASSERT_EQUAL_size_t(0, n);

    Sdi12V.parse_values_args.resp = EMBED_NULL;
    Sdi12V.parse_values_args.len = 3;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
    Sdi12V.parse_values_args.resp = "0+1";
    Sdi12V.parse_values_args.len = 3;
    Sdi12V.parse_values_args.out = EMBED_NULL;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
    Sdi12V.parse_values_args.resp = "0+1";
    Sdi12V.parse_values_args.len = 3;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = EMBED_NULL;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);

    // a sign with no digits after it is not a value
    Sdi12V.parse_values_args.resp = "0-X+2.5\r\n";
    Sdi12V.parse_values_args.len = 9;
    Sdi12V.parse_values_args.out = v;
    Sdi12V.parse_values_args.max = 8;
    Sdi12V.parse_values_args.n = &n;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(1, n);
    TEST_ASSERT_EQUAL_INT32(25, v[0].digits);
    TEST_ASSERT_EQUAL_UINT8(1, v[0].decimals);

    // A plus sign with no digits is not a value either. A bare LF also ends the values.
    Sdi12V.parse_values_args.resp = "0+X+2.5\n+9";
    Sdi12V.parse_values_args.len = 10;
    Sdi12.parse_values(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_size_t(1, n);
    TEST_ASSERT_EQUAL_INT32(25, v[0].digits);
    TEST_ASSERT_EQUAL_UINT8(1, v[0].decimals);

    // A measure response with no CR LF ends at its length.
    embed_u8 count = 0u;
    Sdi12V.parse_measure_args.resp = "00122";
    Sdi12V.parse_measure_args.len = 5;
    Sdi12V.parse_measure_args.addr = EMBED_NULL;
    Sdi12V.parse_measure_args.ready_sec = EMBED_NULL;
    Sdi12V.parse_measure_args.num_values = &count;
    Sdi12.parse_measure(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_UINT8(2u, count);
}

// Table 7: the aI! response is a | ll | cccccccc | mmmmmm | vvv | optional. Thus the fixed part is
// 1 + 2 + 8 + 6 + 3 = 20 octets, and the parse reads each field at its own offset. The spec's own example of
// the version encoding is "version 1.3 is encoded as 13".
void test_spec_identify_field_widths(void)
{
    Sdi12Identity id;
    // vendor and model space-padded to their widths, the way the spec pads short values
    const char *resp = "013ACMEINC SNS1001.0";
    TEST_ASSERT_EQUAL_size_t(20, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (resp), .cap = MMGR_CARCER_MAX));
    Sdi12V.parse_identify_args.resp = resp;
    Sdi12V.parse_identify_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (resp), .cap = MMGR_CARCER_MAX);
    Sdi12V.parse_identify_args.out = &id;
    Sdi12.parse_identify(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_CHAR('0', id.addr);
    TEST_ASSERT_EQUAL_STRING("13", id.sdi_version);
    TEST_ASSERT_EQUAL_STRING("ACMEINC ", id.vendor);
    TEST_ASSERT_EQUAL_STRING("SNS100", id.model);
    TEST_ASSERT_EQUAL_STRING("1.0", id.sensor_version);

    // Table 7's optional field, up to 13 characters, follows the 20 and is not part of any field
    const char *with_opt = "114MYVENDORMODEL92.5SERIAL0001";
    Sdi12V.parse_identify_args.resp = with_opt;
    Sdi12V.parse_identify_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (with_opt), .cap = MMGR_CARCER_MAX);
    Sdi12V.parse_identify_args.out = &id;
    Sdi12.parse_identify(sdi12_work);
    TEST_ASSERT_TRUE(Sdi12V.ok);
    TEST_ASSERT_EQUAL_CHAR('1', id.addr);
    TEST_ASSERT_EQUAL_STRING("14", id.sdi_version);
    TEST_ASSERT_EQUAL_STRING("MYVENDOR", id.vendor);
    TEST_ASSERT_EQUAL_STRING("MODEL9", id.model);
    TEST_ASSERT_EQUAL_STRING("2.5", id.sensor_version);

    // the parse refuses one octet short of the fixed part, and reads nothing past the buffer
    Sdi12V.parse_identify_args.resp = resp;
    Sdi12V.parse_identify_args.len = 19;
    Sdi12V.parse_identify_args.out = &id;
    Sdi12.parse_identify(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
    Sdi12V.parse_identify_args.resp = EMBED_NULL;
    Sdi12V.parse_identify_args.len = 20;
    Sdi12V.parse_identify_args.out = &id;
    Sdi12.parse_identify(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
    Sdi12V.parse_identify_args.resp = resp;
    Sdi12V.parse_identify_args.len = 20;
    Sdi12V.parse_identify_args.out = EMBED_NULL;
    Sdi12.parse_identify(sdi12_work);
    TEST_ASSERT_FALSE(Sdi12V.ok);
}

// The build writes a command whole and NUL-terminated, or not at all. Half a command on a 1200-baud
// line is a different command.
void test_build_refuses_a_short_buffer(void)
{
    char buf[16];
    buf[0] = 'x';
    Sdi12V.build_args.buf = EMBED_NULL;
    Sdi12V.build_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_args.addr = '0';
    Sdi12V.build_args.body = "M";
    Sdi12.build(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n);
    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = EMBED_SIZEOF(buf);
    Sdi12V.build_args.addr = '0';
    Sdi12V.build_args.body = EMBED_NULL;
    Sdi12.build(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n);
    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = 3;
    Sdi12V.build_args.addr = '0';
    Sdi12V.build_args.body = "M";
    Sdi12.build(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(0, Sdi12V.n); // "0M!" plus the NUL needs 4
    TEST_ASSERT_EQUAL_CHAR('x', buf[0]);
    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = 4;
    Sdi12V.build_args.addr = '0';
    Sdi12V.build_args.body = "M";
    Sdi12.build(sdi12_work);
    TEST_ASSERT_EQUAL_size_t(3, Sdi12V.n);
    TEST_ASSERT_EQUAL_STRING("0M!", buf);
}
