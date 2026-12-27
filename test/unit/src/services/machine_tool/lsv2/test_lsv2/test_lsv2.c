// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Heidenhain LSV/2 telegram codec (services/machine_tool/lsv2/lsv2.h).
//
// Heidenhain publishes no open LSV/2 wire document. Thus no standard-published vector is obtainable.
// Expectations come from the framing lsv2.h states (a 4-octet big-endian payload-length prefix, a
// 4-character ASCII mnemonic, then the payload, with the length counting the payload ONLY) and from
// PROPERTIES: build then parse is the identity, a stream re-frames on the consumed count, a
// telegram short of its declared payload is refused, and a full buffer is never half-written.
//
// lsv2.h gives the eight octets of the empty acknowledgement: `00 00 00 00 'T' '_' 'O' 'K'`. The case
// test_bare_t_ok_is_eight_octets compares them. They show that the length does not count the mnemonic, that the length
// is big-endian, and that the mnemonic has no NUL.

#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/lsv2/lsv2.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// The mnemonic is four octets and is not NUL-terminated.
static void assert_mnemonic(const Lsv2Telegram *t, const char *want4)
{
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(want4, t->mnemonic, PROTOCORE_LSV2_MNEMONIC_LEN, want4);
}

// The documented empty acknowledgement, byte for byte, in both directions.
void test_bare_t_ok_is_eight_octets(void)
{
    static const embed_u8 WIRE[] = {0x00, 0x00, 0x00, 0x00, 'T', '_', 'O', 'K'};
    Lsv2Telegram t;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(protocore_lsv2_parse(WIRE, EMBED_SIZEOF(WIRE), &t, &consumed));
    assert_mnemonic(&t, PROTOCORE_LSV2_RSP_OK);
    TEST_ASSERT_EQUAL_size_t(0u, t.payload_len);
    TEST_ASSERT_NULL(t.payload);
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_LSV2_HEADER_LEN, consumed);
    TEST_ASSERT_TRUE(protocore_lsv2_is_ok(&t));

    embed_u8 buf[16];
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WIRE),
                             protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_OK, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WIRE, buf, EMBED_SIZEOF(WIRE));
}

// The 4-octet prefix is the payload length alone, big-endian. Thus the telegram is 8 + payload_len.
void test_length_prefix_counts_only_the_payload(void)
{
    static const embed_u8 PAYLOAD[] = {0xDE, 0xAD, 0xBE};
    embed_u8 buf[32];
    embed_word n =
        protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_CMD_STATUS, PAYLOAD, EMBED_SIZEOF(PAYLOAD));
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_LSV2_HEADER_LEN + EMBED_SIZEOF(PAYLOAD), n);

    static const embed_u8 WANT[] = {0x00, 0x00, 0x00, 0x03, 'R', '_', 'S', 'T', 0xDE, 0xAD, 0xBE};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    Lsv2Telegram t;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(protocore_lsv2_parse(buf, n, &t, &consumed));
    assert_mnemonic(&t, PROTOCORE_LSV2_CMD_STATUS);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PAYLOAD), t.payload_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, t.payload, EMBED_SIZEOF(PAYLOAD));
    TEST_ASSERT_EQUAL_size_t(n, consumed);
}

// A_LG carries the privilege group as a NUL-terminated string. Thus "INSPECT" is 8 payload octets.
void test_login_payload_is_a_nul_terminated_group(void)
{
    embed_u8 buf[32];
    embed_word n = protocore_lsv2_build_login(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_LOGIN_INSPECT, EMBED_NULL);
    static const embed_u8 WANT[] = {0x00, 0x00, 0x00, 0x08, 'A', '_', 'L', 'G',
                                    'I',  'N',  'S',  'P',  'E', 'C', 'T', 0x00};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, n);
}

// With a password the payload is two NUL-terminated strings back to back.
void test_login_appends_the_password_as_a_second_string(void)
{
    embed_u8 buf[64];
    embed_word n = protocore_lsv2_build_login(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_LOGIN_PLCDEBUG, "807667");
    // payload = 9 ("PLCDEBUG" + NUL) + 7 ("807667" + NUL) = 16 = 0x10
    static const embed_u8 WANT[] = {0x00, 0x00, 0x00, 0x10, 'A',  '_', 'L', 'G', 'P', 'L', 'C', 'D',
                                    'E',  'B',  'U',  'G',  0x00, '8', '0', '7', '6', '6', '7', 0x00};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, n);
}

// A_LO with no group is an empty payload: log out of everything.
void test_logout_with_and_without_a_group(void)
{
    embed_u8 buf[32];
    static const embed_u8 BARE[] = {0x00, 0x00, 0x00, 0x00, 'A', '_', 'L', 'O'};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(BARE), protocore_lsv2_build_logout(buf, EMBED_SIZEOF(buf), EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BARE, buf, EMBED_SIZEOF(BARE));

    // an empty string is the same as none
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(BARE), protocore_lsv2_build_logout(buf, EMBED_SIZEOF(buf), ""));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BARE, buf, EMBED_SIZEOF(BARE));

    static const embed_u8 WITH[] = {0x00, 0x00, 0x00, 0x05, 'A', '_', 'L', 'O', 'F', 'I', 'L', 'E', 0x00};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WITH),
                             protocore_lsv2_build_logout(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_LOGIN_FILE));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WITH, buf, EMBED_SIZEOF(WITH));
}

// A file command is its mnemonic plus the NUL-terminated name.
void test_filename_command_frames_the_name(void)
{
    embed_u8 buf[64];
    embed_word n = protocore_lsv2_build_filename(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_CMD_FILE_LOAD, "TNC:\\test.H");
    static const embed_u8 WANT[] = {0x00, 0x00, 0x00, 0x0C, 'R', '_', 'F', 'L', 'T', 'N',
                                    'C',  ':',  '\\', 't',  'e', 's', 't', '.', 'H', 0x00};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, n);
}

// R_RI takes its selector as a 2-octet big-endian argument: 23 is 0x00 0x17, 26 is 0x00 0x1A.
void test_run_info_selector_is_big_endian(void)
{
    embed_u8 buf[32];
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_LSV2_HEADER_LEN + 2,
                             protocore_lsv2_build_run_info(buf, EMBED_SIZEOF(buf), LSV2_RI_EXEC_STATE));
    static const embed_u8 WANT23[] = {0x00, 0x00, 0x00, 0x02, 'R', '_', 'R', 'I', 0x00, 0x17};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT23, buf, EMBED_SIZEOF(WANT23));

    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_LSV2_HEADER_LEN + 2,
                             protocore_lsv2_build_run_info(buf, EMBED_SIZEOF(buf), LSV2_RI_PGM_STATE));
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[8]);
    TEST_ASSERT_EQUAL_HEX8(0x1A, buf[9]);

    // a selector above 255 puts its high octet first
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_LSV2_HEADER_LEN + 2,
                             protocore_lsv2_build_run_info(buf, EMBED_SIZEOF(buf), 0x1234));
    TEST_ASSERT_EQUAL_HEX8(0x12, buf[8]);
    TEST_ASSERT_EQUAL_HEX8(0x34, buf[9]);
}

// Two telegrams arriving in one read: the consumed count is what lets the caller reach the second.
void test_stream_reframes_on_the_consumed_count(void)
{
    embed_u8 wire[64];
    embed_word first = protocore_lsv2_build_run_info(wire, EMBED_SIZEOF(wire), LSV2_RI_OVERRIDE);
    embed_word second =
        protocore_lsv2_build(wire + first, EMBED_SIZEOF(wire) - first, PROTOCORE_LSV2_RSP_OK, EMBED_NULL, 0);
    embed_word total = first + second;

    Lsv2Telegram t;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(protocore_lsv2_parse(wire, total, &t, &consumed));
    assert_mnemonic(&t, PROTOCORE_LSV2_CMD_RUN_INFO);
    TEST_ASSERT_EQUAL_size_t(first, consumed);

    embed_word consumed2 = 0;
    TEST_ASSERT_TRUE(protocore_lsv2_parse(wire + consumed, total - consumed, &t, &consumed2));
    assert_mnemonic(&t, PROTOCORE_LSV2_RSP_OK);
    TEST_ASSERT_EQUAL_size_t(second, consumed2);
    TEST_ASSERT_EQUAL_size_t(total, consumed + consumed2);
}

// Fewer octets than the header, or fewer than the declared payload, is "not yet" and not a
// telegram with a short payload.
void test_incomplete_telegram_is_refused(void)
{
    embed_u8 buf[32];
    embed_word n = protocore_lsv2_build_run_info(buf, EMBED_SIZEOF(buf), LSV2_RI_SELECTED_PGM);
    Lsv2Telegram t;
    embed_word consumed = 12345;

    TEST_ASSERT_FALSE(protocore_lsv2_parse(buf, n - 1, &t, &consumed));
    TEST_ASSERT_FALSE(protocore_lsv2_parse(buf, (embed_word)PROTOCORE_LSV2_HEADER_LEN - 1, &t, &consumed));
    TEST_ASSERT_FALSE(protocore_lsv2_parse(EMBED_NULL, n, &t, &consumed));
    TEST_ASSERT_EQUAL_size_t(12345u, consumed); // untouched on refusal
    TEST_ASSERT_TRUE(protocore_lsv2_parse(buf, n, &t, &consumed));
    TEST_ASSERT_EQUAL_size_t(n, consumed);
}

// T_ER and T_BD carry an error class then an error code, exactly two octets.
void test_error_payload_is_class_then_code(void)
{
    embed_u8 buf[32];
    static const embed_u8 ERR[] = {0x03, 0x0B};
    Lsv2Telegram t;
    embed_u8 cls = 0;
    embed_u8 code = 0;

    embed_word n = protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_ERROR, ERR, EMBED_SIZEOF(ERR));
    TEST_ASSERT_TRUE(protocore_lsv2_parse(buf, n, &t, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_lsv2_is_error(&t));
    TEST_ASSERT_FALSE(protocore_lsv2_is_ok(&t));
    TEST_ASSERT_TRUE(protocore_lsv2_error(&t, &cls, &code));
    TEST_ASSERT_EQUAL_HEX8(0x03, cls);
    TEST_ASSERT_EQUAL_HEX8(0x0B, code);

    // the transfer error is the same shape
    n = protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_XFER_ERR, ERR, EMBED_SIZEOF(ERR));
    TEST_ASSERT_TRUE(protocore_lsv2_parse(buf, n, &t, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_lsv2_is_error(&t));
    TEST_ASSERT_TRUE(protocore_lsv2_error(&t, &cls, &code));

    // a payload of any other length is not a decodable error
    n = protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_ERROR, ERR, 1);
    TEST_ASSERT_TRUE(protocore_lsv2_parse(buf, n, &t, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_lsv2_is_error(&t));
    TEST_ASSERT_FALSE(protocore_lsv2_error(&t, &cls, &code));
}

// T_OK is not an error and a data reply is neither.
void test_response_mnemonics_are_discriminated(void)
{
    embed_u8 buf[32];
    Lsv2Telegram t;

    TEST_ASSERT_TRUE(protocore_lsv2_parse(
        buf, protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_OK, EMBED_NULL, 0), &t, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_lsv2_is_ok(&t));
    TEST_ASSERT_FALSE(protocore_lsv2_is_error(&t));
    TEST_ASSERT_TRUE(protocore_lsv2_is(&t, PROTOCORE_LSV2_RSP_OK));
    TEST_ASSERT_FALSE(protocore_lsv2_is(&t, PROTOCORE_LSV2_RSP_FIN));

    static const embed_u8 DATA[] = {0x01};
    TEST_ASSERT_TRUE(protocore_lsv2_parse(
        buf, protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_RUN_INFO, DATA, EMBED_SIZEOF(DATA)), &t,
        EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_lsv2_is_ok(&t));
    TEST_ASSERT_FALSE(protocore_lsv2_is_error(&t));
    TEST_ASSERT_TRUE(protocore_lsv2_is(&t, PROTOCORE_LSV2_RSP_RUN_INFO));
}

// A buffer that cannot hold header plus payload reports 0 and is never partly framed.
void test_builders_refuse_a_short_buffer(void)
{
    embed_u8 buf[32];
    static const embed_u8 PAYLOAD[] = {1, 2, 3, 4};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(buf)));

    TEST_ASSERT_EQUAL_size_t(
        0u, protocore_lsv2_build(buf, PROTOCORE_LSV2_HEADER_LEN - 1, PROTOCORE_LSV2_RSP_OK, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build(buf, PROTOCORE_LSV2_HEADER_LEN + 3, PROTOCORE_LSV2_CMD_STATUS,
                                                      PAYLOAD, EMBED_SIZEOF(PAYLOAD)));
    TEST_ASSERT_EQUAL_size_t(0u,
                             protocore_lsv2_build(EMBED_NULL, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_OK, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_size_t(
        0u, protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_OK, EMBED_NULL, 1)); // no payload
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build_run_info(buf, PROTOCORE_LSV2_HEADER_LEN + 1, LSV2_RI_OVERRIDE));
    // "INSPECT" needs 8 payload octets; 7 available past the header
    TEST_ASSERT_EQUAL_size_t(
        0u, protocore_lsv2_build_login(buf, PROTOCORE_LSV2_HEADER_LEN + 7, PROTOCORE_LSV2_LOGIN_INSPECT, EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(
        0u, protocore_lsv2_build_filename(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_CMD_FILE_LOAD, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8(0x5A, buf[0]); // header never written on refusal
}

// The length prefix has 32 bits. A sum with the length wraps in 32 bits, and the reader must refuse it on each target.
void test_a_length_near_two_to_the_32_is_refused(void)
{
    static const embed_u8 WIRE[12] = {0xFF, 0xFF, 0xFF, 0xFC, 'T', '_', 'O', 'K', 0x01, 0x02, 0x03, 0x04};
    Lsv2Telegram t;
    embed_word consumed = 12345u;
    TEST_ASSERT_FALSE(protocore_lsv2_parse(WIRE, EMBED_SIZEOF(WIRE), &t, &consumed));
    TEST_ASSERT_EQUAL_size_t(12345u, consumed);
}

// Each capacity that is too small for a telegram gives no telegram, for each builder that takes a text.
void test_each_short_capacity_is_refused(void)
{
    embed_u8 buf[32];
    const embed_word LOGIN = PROTOCORE_LSV2_HEADER_LEN + EMBED_SIZEOF("INSPECT") + EMBED_SIZEOF("pw");
    const embed_word LOGOUT = PROTOCORE_LSV2_HEADER_LEN + EMBED_SIZEOF("INSPECT");
    const embed_word NAME = PROTOCORE_LSV2_HEADER_LEN + EMBED_SIZEOF("A.H");
    for (embed_word cap = 0u; cap <= LOGIN; cap++)
    {
        TEST_ASSERT_EQUAL_size_t(cap < LOGIN ? 0u : LOGIN, protocore_lsv2_build_login(buf, cap, "INSPECT", "pw"));
        TEST_ASSERT_EQUAL_size_t(cap < LOGOUT ? 0u : LOGOUT, protocore_lsv2_build_logout(buf, cap, "INSPECT"));
        TEST_ASSERT_EQUAL_size_t(cap < NAME ? 0u : NAME, protocore_lsv2_build_filename(buf, cap, "R_FL", "A.H"));
    }
}

// An absent argument gives no telegram. A length that has more than 32 bits does not fit in the header.
void test_absent_arguments_are_refused(void)
{
    static const embed_u8 PAYLOAD[2] = {1, 2};
    embed_u8 buf[32];
    Lsv2Telegram t;
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build(EMBED_NULL, EMBED_SIZEOF(buf), "T_OK", EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build(buf, EMBED_SIZEOF(buf), EMBED_NULL, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build(buf, EMBED_SIZEOF(buf), "T_OK", EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build(buf, PROTOCORE_WORD_MAX, "T_OK", PAYLOAD, PROTOCORE_WORD_MAX));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build_login(EMBED_NULL, EMBED_SIZEOF(buf), "INSPECT", EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build_login(buf, EMBED_SIZEOF(buf), EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build_logout(EMBED_NULL, EMBED_SIZEOF(buf), EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_LSV2_HEADER_LEN,
                             protocore_lsv2_build_logout(buf, EMBED_SIZEOF(buf), ""));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build_filename(EMBED_NULL, EMBED_SIZEOF(buf), "R_FL", "A.H"));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build_filename(buf, EMBED_SIZEOF(buf), EMBED_NULL, "A.H"));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build_filename(buf, EMBED_SIZEOF(buf), "R_FL", EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_lsv2_build_run_info(EMBED_NULL, EMBED_SIZEOF(buf), 1u));

    TEST_ASSERT_FALSE(protocore_lsv2_parse(PAYLOAD, EMBED_SIZEOF(PAYLOAD), EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_lsv2_parse(EMBED_NULL, EMBED_SIZEOF(buf), &t, EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(8u,
                             protocore_lsv2_build(buf, EMBED_SIZEOF(buf), PROTOCORE_LSV2_RSP_ERROR, EMBED_NULL, 0u));
    TEST_ASSERT_TRUE(protocore_lsv2_parse(buf, 8u, &t, EMBED_NULL)); // the consumed count is an optional output
    TEST_ASSERT_FALSE(protocore_lsv2_is(EMBED_NULL, "T_OK"));
    TEST_ASSERT_FALSE(protocore_lsv2_is(&t, EMBED_NULL));
}

// The class and the code of an error are optional outputs. An error telegram without its two octets has none.
void test_error_outputs_are_optional(void)
{
    static const embed_u8 ERROR_PAYLOAD[2] = {3, 9};
    embed_u8 value = 0u;
    Lsv2Telegram t = {.payload = ERROR_PAYLOAD, .payload_len = EMBED_SIZEOF(ERROR_PAYLOAD)};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = t.mnemonic, .src = PROTOCORE_LSV2_RSP_ERROR,
               .bytes = PROTOCORE_LSV2_MNEMONIC_LEN);
    TEST_ASSERT_TRUE(protocore_lsv2_error(&t, &value, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT8(3u, value);
    TEST_ASSERT_TRUE(protocore_lsv2_error(&t, EMBED_NULL, &value));
    TEST_ASSERT_EQUAL_UINT8(9u, value);
    t.payload = EMBED_NULL;
    TEST_ASSERT_FALSE(protocore_lsv2_error(&t, &value, &value));
    t.payload = ERROR_PAYLOAD;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = t.mnemonic, .src = PROTOCORE_LSV2_RSP_OK,
               .bytes = PROTOCORE_LSV2_MNEMONIC_LEN);
    TEST_ASSERT_FALSE(protocore_lsv2_error(&t, &value, &value)); // no error telegram
}
