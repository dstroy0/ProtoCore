// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the EnOcean ESP3 serial codec (services/radio/enocean/enocean.h).
//
// The main case is test_esp3_crc8_published_table. Section 3.3 of the EnOcean Serial Protocol 3
// specification states the generator G(x) = x^8 + x^2 + x^1 + x^0. It prints the table
// u8CRC8Table[256] of that generator. Its entry at index i is the CRC-8 of the single octet i.
//
// That parameter set is CRC-8/SMBUS of the CRC catalog: width 8, poly 0x07, init 0x00, no
// reflection, no final XOR. Its published check value over the ASCII string "123456789" is 0xF4.
// The cases test both anchors. A wrong polynomial, a reflected variant or a nonzero init passes a
// build-then-parse round trip. It still refuses each telegram of a real gateway.
//
// EnOcean publishes ESP3 and the ERP1 telegram layout in its own specifications, and the IETF does
// not. The telegram in test_esp3_published_crc_octets has CRC octets from the table of the
// specification, by hand. Its comment shows the lookup chain.

#include "memoria_operor/memoria_operor.h"
#include "services/radio/enocean/enocean.h"

#include <unity.h>

static embed_u8 enocean_work[16]; // the borrow an entry takes; Enocean never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// ESP3 section 3.3 prints u8CRC8Table[256] verbatim. Entry i is the CRC-8 of the one octet i. Thus
// each pair below is a value the specification publishes.
void test_esp3_crc8_published_table(void)
{
    struct
    {
        embed_u8 octet;
        embed_u8 crc;
    } static const TABLE[] = {
        {0x00, 0x00}, {0x01, 0x07}, {0x02, 0x0E}, {0x03, 0x09}, {0x04, 0x1C}, {0x07, 0x15},
        {0x08, 0x38}, {0x0F, 0x2D}, {0x10, 0x70}, {0x14, 0x6C}, {0x20, 0xE0}, {0x40, 0xC7},
        {0x55, 0xAC}, {0x7A, 0x61}, {0x80, 0x89}, {0xF6, 0xCC}, {0xFF, 0xF3},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(TABLE) / EMBED_SIZEOF(TABLE[0]); i++)
    {
        const embed_u8 one = TABLE[i].octet;
        embed_u8 enocean_value = Enocean.esp3_crc8(enocean_work, &one, 1);
        TEST_ASSERT_EQUAL_HEX8(TABLE[i].crc, enocean_value);
    }

    // The published check value of the CRC catalog for CRC-8/SMBUS: the CRC of the nine ASCII characters "123456789" is
    // 0xF4.
    embed_u8 enocean_value = Enocean.esp3_crc8(enocean_work, (const embed_u8 *)"123456789", 9);
    TEST_ASSERT_EQUAL_HEX8(0xF4, enocean_value);

    // An empty message leaves the register at its init value, 0x00.
    enocean_value = Enocean.esp3_crc8(enocean_work, (const embed_u8 *)"", 0);
    TEST_ASSERT_EQUAL_HEX8(0x00, enocean_value);
}

// ESP3 section 1.7: SYNC 0x55, then the 4-octet header. The header has the DATA length big-endian,
// the OPTIONAL_DATA length and the PACKET type. Then come CRC8H over those four, DATA,
// OPTIONAL_DATA, and CRC8D over both.
//
// The smallest RADIO_ERP1-typed telegram, with its CRC octets taken through the spec's own table
// T (crc starts at 0, crc = T[crc XOR octet] per octet):
//
// ```
//   header {0x00, 0x01, 0x00, 0x01}
//     T[0x00 ^ 0x00] = T[0x00] = 0x00
//     T[0x00 ^ 0x01] = T[0x01] = 0x07
//     T[0x07 ^ 0x00] = T[0x07] = 0x15
//     T[0x15 ^ 0x01] = T[0x14] = 0x6C   -> CRC8H
//   data {0x00}
//     T[0x00 ^ 0x00] = T[0x00] = 0x00   -> CRC8D
// ```
void test_esp3_published_crc_octets(void)
{
    static const embed_u8 DATA[1] = {0x00};
    static const embed_u8 WANT[] = {0x55, 0x00, 0x01, 0x00, 0x01, 0x6C, 0x00, 0x00};
    embed_u8 out[32];
    embed_u16 enocean_u16 =
        Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, 1, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    const embed_u16 n = enocean_u16;
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
}

// The field offsets that a gateway reads. They are sync, DATA length big-endian, OPTIONAL_DATA
// length, type and CRC8H over the four header octets. Then come the two payload regions, and CRC8D
// over both of them.
void test_esp3_telegram_field_offsets(void)
{
    static const embed_u8 DATA[7] = {0xF6, 0x50, 0x00, 0x29, 0x26, 0x8C, 0x30};
    static const embed_u8 OPT[3] = {0x01, 0xFF, 0xFF};
    embed_u8 out[64];
    embed_u16 enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, EMBED_SIZEOF(DATA), OPT,
                                               EMBED_SIZEOF(OPT), out, EMBED_SIZEOF(out));
    const embed_u16 n = enocean_u16;
    TEST_ASSERT_EQUAL_UINT16(6 + 7 + 3 + 1, n);

    TEST_ASSERT_EQUAL_HEX8(ESP3_SYNC, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[1]); // DATA length, high octet first
    TEST_ASSERT_EQUAL_HEX8(0x07, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x03, out[3]); // OPTIONAL_DATA length
    TEST_ASSERT_EQUAL_HEX8(0x01, out[4]); // PACKET type RADIO_ERP1
    embed_u8 enocean_value = Enocean.esp3_crc8(enocean_work, &out[1], 4);
    TEST_ASSERT_EQUAL_HEX8(enocean_value, out[5]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, out + 6, EMBED_SIZEOF(DATA));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(OPT, out + 6 + EMBED_SIZEOF(DATA), EMBED_SIZEOF(OPT));
    enocean_value = Enocean.esp3_crc8(enocean_work, &out[6], 10);
    TEST_ASSERT_EQUAL_HEX8(enocean_value, out[16]);
}

// A build of a telegram and a frame of it give back the same type and the same two regions. The
// pointers of the packet point into the octets of the caller.
void test_esp3_build_parse_round_trip(void)
{
    static const embed_u8 DATA[7] = {0xF6, 0x50, 0x00, 0x29, 0x26, 0x8C, 0x30};
    static const embed_u8 OPT[2] = {0x01, 0x02};
    embed_u8 wire[64];
    embed_u16 enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, EMBED_SIZEOF(DATA), OPT,
                                               EMBED_SIZEOF(OPT), wire, EMBED_SIZEOF(wire));
    const embed_u16 n = enocean_u16;

    protocore_esp3_packet p;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
    int enocean_n = Enocean.esp3_parse(enocean_work, wire, n, &p);
    TEST_ASSERT_EQUAL_INT((int)n, enocean_n);
    TEST_ASSERT_EQUAL_HEX8(ESP3_RADIO_ERP1, p.type);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(DATA), p.data_len);
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(OPT), p.opt_len);
    TEST_ASSERT_EQUAL_PTR(wire + 6, p.data);
    TEST_ASSERT_EQUAL_PTR(wire + 6 + EMBED_SIZEOF(DATA), p.opt);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, p.data, EMBED_SIZEOF(DATA));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(OPT, p.opt, EMBED_SIZEOF(OPT));

    // Every ESP3 packet type frames the same way; only the type octet differs.
    static const protocore_esp3_type TYPES[] = {ESP3_RADIO_ERP1, ESP3_RESPONSE,       ESP3_RADIO_SUB_TEL,
                                                ESP3_EVENT,      ESP3_COMMON_COMMAND, ESP3_SMART_ACK,
                                                ESP3_REMOTE_MAN, ESP3_RADIO_ERP2};
    for (embed_word i = 0; i < EMBED_SIZEOF(TYPES) / EMBED_SIZEOF(TYPES[0]); i++)
    {
        embed_u16 enocean_u16 =
            Enocean.esp3_build(enocean_work, TYPES[i], DATA, 1, EMBED_NULL, 0, wire, EMBED_SIZEOF(wire));
        const embed_u16 m = enocean_u16;
        int enocean_n = Enocean.esp3_parse(enocean_work, wire, m, &p);
        TEST_ASSERT_EQUAL_INT((int)m, enocean_n);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)TYPES[i], (embed_u8)p.type);
    }
}

// A telegram arrives one UART octet at a time. Thus the frame call reports "not yet" for every
// prefix and the whole length only once the last octet is in.
void test_esp3_parse_waits_for_the_whole_telegram(void)
{
    static const embed_u8 DATA[4] = {0xA5, 0x01, 0x02, 0x03};
    embed_u8 wire[32];
    protocore_esp3_packet p;
    embed_u16 enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, EMBED_SIZEOF(DATA), EMBED_NULL, 0,
                                               wire, EMBED_SIZEOF(wire));
    const embed_u16 n = enocean_u16;

    for (embed_u16 k = 1; k < n; k++)
    {
        int enocean_n = Enocean.esp3_parse(enocean_work, wire, k, &p);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, enocean_n, "partial telegram");
    }
    int enocean_n = Enocean.esp3_parse(enocean_work, wire, n, &p);
    TEST_ASSERT_EQUAL_INT((int)n, enocean_n);

    // The parse leaves the octets after the telegram for the next frame call.
    wire[n] = 0x55;
    enocean_n = Enocean.esp3_parse(enocean_work, wire, (embed_u16)(n + 1), &p);
    TEST_ASSERT_EQUAL_INT((int)n, enocean_n);

    // A caller without a packet still learns the length of the telegram.
    enocean_n = Enocean.esp3_parse(enocean_work, wire, n, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT((int)n, enocean_n);

    enocean_n = Enocean.esp3_parse(enocean_work, EMBED_NULL, 10, &p);
    TEST_ASSERT_EQUAL_INT(0, enocean_n);
    enocean_n = Enocean.esp3_parse(enocean_work, wire, 0, &p);
    TEST_ASSERT_EQUAL_INT(0, enocean_n);
}

// ESP3 section 1.6: a 0x55 whose header CRC does not check is not a SYNC BYTE. Thus the decoder
// drops one octet and looks for the next 0x55. Each corruption below reports that. The decoder
// steps over the junk, and still finds the telegram.
void test_esp3_resynchronizes_on_a_bad_frame(void)
{
    static const embed_u8 DATA[4] = {0xA5, 0x01, 0x02, 0x03};
    embed_u8 stream[64];
    protocore_esp3_packet p;

    // Not a sync octet at all.
    stream[0] = 0x00;
    int enocean_n = Enocean.esp3_parse(enocean_work, stream, 1, &p);
    TEST_ASSERT_EQUAL_INT(-1, enocean_n);

    // A false 0x55 with four plausible header octets. Its CRC8H is not the 0x6C that those octets
    // require. The real telegram comes six octets later.
    stream[0] = 0x55;
    stream[1] = 0x00;
    stream[2] = 0x01;
    stream[3] = 0x00;
    stream[4] = 0x01;
    stream[5] = 0x00;
    embed_u16 enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, EMBED_SIZEOF(DATA), EMBED_NULL, 0,
                                               stream + 6, EMBED_SIZEOF(stream) - 6);
    const embed_u16 n = enocean_u16;
    enocean_n = Enocean.esp3_parse(enocean_work, stream, (embed_u16)(6 + n), &p);
    TEST_ASSERT_EQUAL_INT(-1, enocean_n);
    enocean_n = Enocean.esp3_parse(enocean_work, stream + 6, n, &p);
    TEST_ASSERT_EQUAL_INT((int)n, enocean_n);

    // A corrupted data octet fails CRC8D. CRC8D has this purpose.
    embed_u8 wire[32];
    enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, EMBED_SIZEOF(DATA), EMBED_NULL, 0, wire,
                                     EMBED_SIZEOF(wire));
    const embed_u16 m = enocean_u16;
    wire[7] ^= 0x01;
    enocean_n = Enocean.esp3_parse(enocean_work, wire, m, &p);
    TEST_ASSERT_EQUAL_INT(-1, enocean_n);

    // A DATA length past the limit of this build is implausible. Thus the decoder finds the next sync,
    // and does not wait for octets that never come.
    static const embed_u8 TOO_LONG[6] = {0x55, 0x02, 0x01, 0x00, 0x01, 0x00}; // DATA length 513
    enocean_n = Enocean.esp3_parse(enocean_work, TOO_LONG, EMBED_SIZEOF(TOO_LONG), &p);
    TEST_ASSERT_EQUAL_INT(-1, enocean_n);
}

// A build writes the whole telegram or nothing.
void test_esp3_build_fails_closed(void)
{
    static const embed_u8 DATA[4] = {1, 2, 3, 4};
    embed_u8 out[16];
    embed_u16 enocean_u16 =
        Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, 4, EMBED_NULL, 0, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, enocean_u16);
    enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, 4, EMBED_NULL, 0, out, 10);
    TEST_ASSERT_EQUAL_UINT16(0, enocean_u16); // needs 11
    enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, DATA, 4, EMBED_NULL, 0, out, 11);
    TEST_ASSERT_EQUAL_UINT16(11, enocean_u16);
    enocean_u16 = Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, EMBED_NULL, PROTOCORE_ENOCEAN_MAX_DATA + 1,
                                     EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, enocean_u16);
}

// An ERP1 telegram is RORG, a payload for that RORG, the 4-octet sender id most significant octet
// first, then the status octet. Thus the payload is always the length less those six.
void test_erp1_field_layout(void)
{
    // RPS (0xF6, rocker switches) carries one payload octet.
    static const embed_u8 RPS[7] = {0xF6, 0x50, 0x00, 0x29, 0x26, 0x8C, 0x30};
    protocore_erp1 e;
    embed_bool enocean_ok = Enocean.erp1_parse(enocean_work, RPS, EMBED_SIZEOF(RPS), &e);
    TEST_ASSERT_TRUE(enocean_ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_ERP_RORG_RPS, e.rorg);
    TEST_ASSERT_EQUAL_UINT8(1, e.payload_len);
    TEST_ASSERT_EQUAL_PTR(RPS + 1, e.payload);
    TEST_ASSERT_EQUAL_HEX8(0x50, e.payload[0]);
    TEST_ASSERT_EQUAL_HEX32(0x0029268Cu, e.sender_id); // big-endian, octets 2..5
    TEST_ASSERT_EQUAL_HEX8(0x30, e.status);

    // 4BS (0xA5, sensors) carries four.
    static const embed_u8 FOURBS[10] = {0xA5, 0x08, 0x28, 0x46, 0x0F, 0x01, 0x82, 0x5D, 0x8B, 0x00};
    enocean_ok = Enocean.erp1_parse(enocean_work, FOURBS, EMBED_SIZEOF(FOURBS), &e);
    TEST_ASSERT_TRUE(enocean_ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_ERP_RORG_4BS, e.rorg);
    TEST_ASSERT_EQUAL_UINT8(4, e.payload_len);
    TEST_ASSERT_EQUAL_HEX32(0x01825D8Bu, e.sender_id);
    TEST_ASSERT_EQUAL_HEX8(0x00, e.status);

    // A telegram with no payload at all is still six octets: RORG, sender id, status.
    static const embed_u8 BARE[6] = {0xD2, 0x11, 0x22, 0x33, 0x44, 0x20};
    enocean_ok = Enocean.erp1_parse(enocean_work, BARE, EMBED_SIZEOF(BARE), &e);
    TEST_ASSERT_TRUE(enocean_ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_ERP_RORG_VLD, e.rorg);
    TEST_ASSERT_EQUAL_UINT8(0, e.payload_len);
    TEST_ASSERT_NULL(e.payload);
    TEST_ASSERT_EQUAL_HEX32(0x11223344u, e.sender_id);
}

// Build then decode returns every field unchanged, for each payload width the common RORGs use.
void test_erp1_round_trip(void)
{
    static const embed_u8 PAYLOAD[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    static const embed_u8 RORGS[] = {PROTOCORE_ERP_RORG_RPS, PROTOCORE_ERP_RORG_1BS, PROTOCORE_ERP_RORG_4BS,
                                     PROTOCORE_ERP_RORG_VLD, PROTOCORE_ERP_RORG_MSC, PROTOCORE_ERP_RORG_ADT,
                                     PROTOCORE_ERP_RORG_UTE};
    for (embed_word i = 0; i < EMBED_SIZEOF(RORGS); i++)
    {
        for (embed_u8 plen = 0; plen <= 4; plen++)
        {
            embed_u8 out[16];
            embed_u16 enocean_u16 =
                Enocean.erp1_build(enocean_work, out, EMBED_SIZEOF(out), RORGS[i], PAYLOAD, plen, 0xFEDCBA98u, 0x30);
            const embed_u16 n = enocean_u16;
            TEST_ASSERT_EQUAL_UINT16((embed_u16)(1 + plen + 5), n);

            protocore_erp1 e;
            embed_bool enocean_ok = Enocean.erp1_parse(enocean_work, out, n, &e);
            TEST_ASSERT_TRUE(enocean_ok);
            TEST_ASSERT_EQUAL_HEX8(RORGS[i], e.rorg);
            TEST_ASSERT_EQUAL_UINT8(plen, e.payload_len);
            TEST_ASSERT_EQUAL_HEX32(0xFEDCBA98u, e.sender_id);
            TEST_ASSERT_EQUAL_HEX8(0x30, e.status);
            if (plen)
            {
                TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, e.payload, plen);
            }
        }
    }
}

// Fewer than the six fixed octets is not an ERP1 telegram. The sender id would come from the memory
// after the buffer.
void test_erp1_fails_closed(void)
{
    static const embed_u8 FIVE[5] = {0xF6, 0x00, 0x29, 0x26, 0x8C};
    protocore_erp1 e;
    embed_bool enocean_ok = Enocean.erp1_parse(enocean_work, FIVE, EMBED_SIZEOF(FIVE), &e);
    TEST_ASSERT_FALSE(enocean_ok);
    enocean_ok = Enocean.erp1_parse(enocean_work, EMBED_NULL, 6, &e);
    TEST_ASSERT_FALSE(enocean_ok);
    enocean_ok = Enocean.erp1_parse(enocean_work, FIVE, 6, EMBED_NULL);
    TEST_ASSERT_FALSE(enocean_ok);

    static const embed_u8 PAYLOAD[4] = {1, 2, 3, 4};
    embed_u8 out[16];
    embed_u16 enocean_u16 = Enocean.erp1_build(enocean_work, EMBED_NULL, EMBED_SIZEOF(out), 0xF6, PAYLOAD, 4, 1, 0);
    TEST_ASSERT_EQUAL_UINT16(0, enocean_u16);
    enocean_u16 = Enocean.erp1_build(enocean_work, out, EMBED_SIZEOF(out), 0xF6, EMBED_NULL, 4, 1, 0);
    TEST_ASSERT_EQUAL_UINT16(0, enocean_u16); // length, no payload
    enocean_u16 = Enocean.erp1_build(enocean_work, out, 9, 0xF6, PAYLOAD, 4, 1, 0);
    TEST_ASSERT_EQUAL_UINT16(0, enocean_u16); // needs 10
    enocean_u16 = Enocean.erp1_build(enocean_work, out, 10, 0xF6, PAYLOAD, 4, 1, 0);
    TEST_ASSERT_EQUAL_UINT16(10, enocean_u16);
}

// An ERP1 telegram is the DATA field of a RADIO_ERP1 packet. Thus the two layers nest: build the
// radio telegram, wrap it, frame it back out and decode it again.
void test_erp1_inside_an_esp3_packet(void)
{
    static const embed_u8 PAYLOAD[1] = {0x50};
    embed_u8 erp1[16];
    embed_u16 enocean_u16 = Enocean.erp1_build(enocean_work, erp1, EMBED_SIZEOF(erp1), PROTOCORE_ERP_RORG_RPS, PAYLOAD,
                                               1, 0x0029268Cu, 0x30);
    const embed_u16 elen = enocean_u16;

    embed_u8 wire[64];
    enocean_u16 =
        Enocean.esp3_build(enocean_work, ESP3_RADIO_ERP1, erp1, elen, EMBED_NULL, 0, wire, EMBED_SIZEOF(wire));
    const embed_u16 wlen = enocean_u16;

    protocore_esp3_packet p;
    int enocean_n = Enocean.esp3_parse(enocean_work, wire, wlen, &p);
    TEST_ASSERT_EQUAL_INT((int)wlen, enocean_n);
    TEST_ASSERT_EQUAL_HEX8(ESP3_RADIO_ERP1, p.type);

    protocore_erp1 e;
    embed_bool enocean_ok = Enocean.erp1_parse(enocean_work, p.data, p.data_len, &e);
    TEST_ASSERT_TRUE(enocean_ok);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_ERP_RORG_RPS, e.rorg);
    TEST_ASSERT_EQUAL_HEX8(0x50, e.payload[0]);
    TEST_ASSERT_EQUAL_HEX32(0x0029268Cu, e.sender_id);
    TEST_ASSERT_EQUAL_HEX8(0x30, e.status);
}
