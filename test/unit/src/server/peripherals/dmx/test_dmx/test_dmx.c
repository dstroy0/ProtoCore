// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DMX512 + RDM codec (server/peripherals/dmx/dmx.h).
//
// The standard is ANSI E1.20-2010 (RDM over DMX512). Table 6-2 fixes the packet format. Sec 6.2.3 defines the Message
// Length as the count of octets in the RDM Packet, with the START Code and without the Checksum. Sec 6.2.11 defines the
// Checksum as the modulo-0x10000 additive sum of that same span. Tables 7-1 and 7-2 give the DISC_UNIQUE_BRANCH
// response encode and decode. Sec 10.5.1 gives the 0x13-octet DEVICE_INFO block, and Appendix A gives every constant.
//
// The main case is test_e120_table_6_6_checksum_example. E1.20 Table 6-6 prints a whole packet, octet by octet, with
// its checksum 0x066A. An exact copy of those 27 octets makes the builder trustworthy. A wrong field offset, a wrong
// endianness, or a checksum over the wrong span all move that number.

#include "memoria_operor/memoria_operor.h"
#include "server/peripherals/dmx/dmx.h"

#include <unity.h>

static embed_u8 dmx_work[16]; // the borrow an entry takes; Dmx never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// ANSI E1.20-2010 Table 6-6, "Checksum Usage Example", octet by octet:
//
// ```
//   0 START Code 0xCC   1 Sub START Code 0x01   2 Message Length 0x19
//   3-8   Destination UID 0x123456789abc
//   9-14  Source UID      0xcba987654321
//   15 TN 0x00   16 Port ID 0x01   17 Message Count 0x00   18-19 Sub-Device 0x0000
//   20 Command Class 0x20 (GET_COMMAND)   21-22 PID 0x0030 (STATUS_MESSAGES)
//   23 PDL 0x01   24 PD 0x04 (STATUS_ERROR)   25-26 Checksum 0x066A
// ```
void test_e120_table_6_6_checksum_example(void)
{
    static const embed_u8 WANT[27] = {0xCC, 0x01, 0x19, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC,
                                      0xCB, 0xA9, 0x87, 0x65, 0x43, 0x21, 0x00, 0x01, 0x00,
                                      0x00, 0x00, 0x20, 0x00, 0x30, 0x01, 0x04, 0x06, 0x6A};
    static const embed_u8 PD[1] = {0x04};

    RdmPacket p;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
    p.dest_uid = 0x123456789ABCULL;
    p.src_uid = 0xCBA987654321ULL;
    p.tn = 0x00u;
    p.port_id = 0x01u;
    p.msg_count = 0x00u;
    p.sub_device = 0x0000u;
    p.cc = RDM_CC_GET;
    p.pid = 0x0030u;

    embed_u8 buf[32];
    DmxV.rdm_build_args.buf = buf;
    DmxV.rdm_build_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = PD;
    DmxV.rdm_build_args.pdl = 1u;
    Dmx.rdm_build(dmx_work);
    embed_word n = DmxV.n;
    TEST_ASSERT_EQUAL_size_t(27u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 27u);

    // 6.2.11: the checksum is the additive sum of octets 0 through 24.
    DmxV.rdm_checksum_args.buf = WANT;
    DmxV.rdm_checksum_args.len = 25u;
    Dmx.rdm_checksum(dmx_work);
    TEST_ASSERT_EQUAL_HEX16(0x066Au, DmxV.checksum);

    // The same octets parse back to the same fields, checksum and all.
    RdmPacket g;
    embed_word consumed = 0u;
    DmxV.rdm_parse_args.buf = WANT;
    DmxV.rdm_parse_args.len = EMBED_SIZEOF(WANT);
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &consumed;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_TRUE(DmxV.ok);
    TEST_ASSERT_EQUAL_size_t(27u, consumed);
    TEST_ASSERT_EQUAL_HEX64(0x123456789ABCULL, g.dest_uid);
    TEST_ASSERT_EQUAL_HEX64(0xCBA987654321ULL, g.src_uid);
    TEST_ASSERT_EQUAL_HEX8(0x00u, g.tn);
    TEST_ASSERT_EQUAL_HEX8(0x01u, g.port_id);
    TEST_ASSERT_EQUAL_HEX8(0x00u, g.msg_count);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, g.sub_device);
    TEST_ASSERT_EQUAL_HEX8(0x20u, g.cc);
    TEST_ASSERT_EQUAL_HEX16(0x0030u, g.pid);
    TEST_ASSERT_EQUAL_UINT8(1u, g.pdl);
    TEST_ASSERT_EQUAL_HEX8(0x04u, g.pdata[0]);
}

// Appendix A: START Codes, Table A-1 Command Class Defines, Table A-2 Response Type Defines, and
// the Parameter ID values from Table A-3.
void test_e120_appendix_a_constants(void)
{
    TEST_ASSERT_EQUAL_HEX8(0xCCu, RDM_SC);     // SC_RDM
    TEST_ASSERT_EQUAL_HEX8(0x01u, RDM_SUB_SC); // SC_SUB_MESSAGE

    TEST_ASSERT_EQUAL_HEX8(0x10u, RDM_CC_DISCOVERY);
    TEST_ASSERT_EQUAL_HEX8(0x11u, RDM_CC_DISCOVERY_RESPONSE);
    TEST_ASSERT_EQUAL_HEX8(0x20u, RDM_CC_GET);
    TEST_ASSERT_EQUAL_HEX8(0x21u, RDM_CC_GET_RESPONSE);
    TEST_ASSERT_EQUAL_HEX8(0x30u, RDM_CC_SET);
    TEST_ASSERT_EQUAL_HEX8(0x31u, RDM_CC_SET_RESPONSE);

    TEST_ASSERT_EQUAL_HEX8(0x00u, RDM_RESPONSE_ACK);
    TEST_ASSERT_EQUAL_HEX8(0x01u, RDM_RESPONSE_ACK_TIMER);
    TEST_ASSERT_EQUAL_HEX8(0x02u, RDM_RESPONSE_NACK_REASON);
    TEST_ASSERT_EQUAL_HEX8(0x03u, RDM_RESPONSE_ACK_OVERFLOW);

    TEST_ASSERT_EQUAL_HEX16(0x0001u, RDM_PID_DISC_UNIQUE_BRANCH);
    TEST_ASSERT_EQUAL_HEX16(0x0002u, RDM_PID_DISC_MUTE);
    TEST_ASSERT_EQUAL_HEX16(0x0003u, RDM_PID_DISC_UN_MUTE);
    TEST_ASSERT_EQUAL_HEX16(0x0050u, RDM_PID_SUPPORTED_PARAMETERS);
    TEST_ASSERT_EQUAL_HEX16(0x0060u, RDM_PID_DEVICE_INFO);
    TEST_ASSERT_EQUAL_HEX16(0x00F0u, RDM_PID_DMX_START_ADDRESS);
    TEST_ASSERT_EQUAL_HEX16(0x1000u, RDM_PID_IDENTIFY_DEVICE);
}

// Sec 6.2.3: the Message Length field points to the `Checksum High Slot`, and its range is 24 to 255. Thus octet 2 is
// 24 + PDL, and the packet is that plus the two checksum octets. The checksum lands at exactly the octet that the
// length names.
void test_e120_message_length_points_at_the_checksum_high_slot(void)
{
    static const embed_u8 PD[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    for (embed_u8 pdl = 0u; pdl <= 8u; pdl++)
    {
        RdmPacket p;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
        p.cc = RDM_CC_SET;
        p.pid = RDM_PID_DMX_START_ADDRESS;

        embed_u8 buf[64];
        DmxV.rdm_build_args.buf = buf;
        DmxV.rdm_build_args.cap = EMBED_SIZEOF(buf);
        DmxV.rdm_build_args.p = &p;
        DmxV.rdm_build_args.pdata = pdl ? PD : EMBED_NULL;
        DmxV.rdm_build_args.pdl = pdl;
        Dmx.rdm_build(dmx_work);
        embed_word n = DmxV.n;
        TEST_ASSERT_EQUAL_size_t((embed_word)RDM_OVERHEAD + pdl, n);
        TEST_ASSERT_EQUAL_UINT8((embed_u8)(24u + pdl), buf[2]);
        TEST_ASSERT_EQUAL_UINT8(pdl, buf[23]);
        TEST_ASSERT_EQUAL_size_t((embed_word)buf[2] + 2u, n);

        DmxV.rdm_checksum_args.buf = buf;
        DmxV.rdm_checksum_args.len = buf[2];
        Dmx.rdm_checksum(dmx_work);
        embed_u16 cs = DmxV.checksum;
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(cs >> 8), buf[buf[2]]);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(cs & 0xFFu), buf[buf[2] + 1u]);

        RdmPacket g;
        DmxV.rdm_parse_args.buf = buf;
        DmxV.rdm_parse_args.len = n;
        DmxV.rdm_parse_args.out = &g;
        DmxV.rdm_parse_args.consumed = EMBED_NULL;
        Dmx.rdm_parse(dmx_work);
        TEST_ASSERT_TRUE(DmxV.ok);
        TEST_ASSERT_EQUAL_UINT8(pdl, g.pdl);
        if (pdl)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(PD, g.pdata, pdl);
        }
        else
        {
            TEST_ASSERT_NULL(g.pdata);
        }
    }
}

// A UID is 48 bits: the 16-bit Manufacturer ID above the 32-bit Device ID (E1.20 sec 5.1). It goes on the wire
// big-endian (6.1 Byte Ordering: most significant byte first).
void test_e120_uid_is_manufacturer_above_device(void)
{
    DmxV.rdm_uid_args.manufacturer = 0x1234u;
    DmxV.rdm_uid_args.device = 0x56789ABCu;
    Dmx.rdm_uid(dmx_work);
    TEST_ASSERT_EQUAL_HEX64(0x123456789ABCULL, DmxV.uid);
    DmxV.rdm_uid_args.manufacturer = 0xFFFFu;
    DmxV.rdm_uid_args.device = 0xFFFFFFFFu;
    Dmx.rdm_uid(dmx_work);
    TEST_ASSERT_EQUAL_HEX64(0xFFFFFFFFFFFFULL, DmxV.uid); // BROADCAST_ALL_DEVICES_ID
    DmxV.rdm_uid_args.manufacturer = 0x7A70u;
    DmxV.rdm_uid_args.device = 0xFFFFFFFFu;
    Dmx.rdm_uid(dmx_work);
    TEST_ASSERT_EQUAL_HEX64(0x7A70FFFFFFFFULL, DmxV.uid); // ALL_DEVICES_ID for 0x7A70

    RdmPacket p;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
    DmxV.rdm_uid_args.manufacturer = 0x1234u;
    DmxV.rdm_uid_args.device = 0x56789ABCu;
    Dmx.rdm_uid(dmx_work);
    p.dest_uid = DmxV.uid;
    DmxV.rdm_uid_args.manufacturer = 0x7A70u;
    DmxV.rdm_uid_args.device = 0x000000AAu;
    Dmx.rdm_uid(dmx_work);
    p.src_uid = DmxV.uid;
    p.cc = RDM_CC_GET;
    p.pid = RDM_PID_DEVICE_INFO;
    embed_u8 buf[32];
    DmxV.rdm_build_args.buf = buf;
    DmxV.rdm_build_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = EMBED_NULL;
    DmxV.rdm_build_args.pdl = 0u;
    Dmx.rdm_build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(RDM_OVERHEAD, DmxV.n);
    static const embed_u8 DEST[6] = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
    static const embed_u8 SRC[6] = {0x7A, 0x70, 0x00, 0x00, 0x00, 0xAA};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DEST, buf + 3, 6u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SRC, buf + 9, 6u);
}

// E1.20 Table 7-1: a preamble of 0xFE, a 0xAA separator, then each UID octet MSB first as a pair
// (byte | 0xAA, byte | 0x55). Then comes the 16-bit additive sum of those 12 encoded octets, sent the
// same way. For UID 0x123456789ABC, the octets are as follows:
//
// ```
//   0x12 -> BA 57   0x34 -> BE 75   0x56 -> FE 57
//   0x78 -> FA 7D   0x9A -> BA DF   0xBC -> BE FD
//   sum = BA+57+BE+75+FE+57+FA+7D+BA+DF+BE+FD = 0x0864
//   0x08 -> AA 5D   0x64 -> EE 75
// ```
void test_e120_table_7_1_discovery_response_encoding(void)
{
    static const embed_u8 EUID_ECS[16] = {0xBA, 0x57, 0xBE, 0x75, 0xFE, 0x57, 0xFA, 0x7D,
                                          0xBA, 0xDF, 0xBE, 0xFD, 0xAA, 0x5D, 0xEE, 0x75};
    const embed_u64 uid = 0x123456789ABCULL;

    embed_u8 buf[32];
    // Table 7-1 shows the full seven preamble octets; 7.5 allows 0 to 7.
    DmxV.rdm_build_disc_response_args.buf = buf;
    DmxV.rdm_build_disc_response_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_disc_response_args.uid = uid;
    DmxV.rdm_build_disc_response_args.preamble_len = 7u;
    Dmx.rdm_build_disc_response(dmx_work);
    embed_word n = DmxV.n;
    TEST_ASSERT_EQUAL_size_t(24u, n); // 7 preamble + separator + 12 EUID + 4 ECS
    for (embed_word i = 0; i < 7u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0xFEu, buf[i]);
    }
    TEST_ASSERT_EQUAL_HEX8(0xAAu, buf[7]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(EUID_ECS, buf + 8, 16u);

    // The checksum octets carry the sum of the twelve encoded UID octets, 0x0864.
    DmxV.rdm_checksum_args.buf = EUID_ECS;
    DmxV.rdm_checksum_args.len = 12u;
    Dmx.rdm_checksum(dmx_work);
    embed_u16 sum = DmxV.checksum;
    TEST_ASSERT_EQUAL_HEX16(0x0864u, sum);

    // Every legal preamble length shortens only the preamble; the encoded body never moves.
    for (embed_u8 pre = 0u; pre <= 7u; pre++)
    {
        DmxV.rdm_build_disc_response_args.buf = buf;
        DmxV.rdm_build_disc_response_args.cap = EMBED_SIZEOF(buf);
        DmxV.rdm_build_disc_response_args.uid = uid;
        DmxV.rdm_build_disc_response_args.preamble_len = pre;
        Dmx.rdm_build_disc_response(dmx_work);
        embed_word m = DmxV.n;
        TEST_ASSERT_EQUAL_size_t((embed_word)pre + 17u, m);
        TEST_ASSERT_EQUAL_HEX8(0xAAu, buf[pre]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(EUID_ECS, buf + pre + 1u, 16u);
    }
}

// E1.20 Table 7-2: a bit-wise AND of each encoded pair gives the decoded octets. A valid response requires that the
// recovered checksum matches the checksum of the EUID.
void test_e120_table_7_2_discovery_response_decoding(void)
{
    // The Table 7-1 response for 0x123456789ABC, written out and not rebuilt.
    static const embed_u8 RESP[24] = {0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xAA, 0xBA, 0x57, 0xBE, 0x75,
                                      0xFE, 0x57, 0xFA, 0x7D, 0xBA, 0xDF, 0xBE, 0xFD, 0xAA, 0x5D, 0xEE, 0x75};
    embed_u64 uid = 0u;
    DmxV.rdm_decode_disc_response_args.buf = RESP;
    DmxV.rdm_decode_disc_response_args.len = EMBED_SIZEOF(RESP);
    DmxV.rdm_decode_disc_response_args.uid = &uid;
    Dmx.rdm_decode_disc_response(dmx_work);
    TEST_ASSERT_TRUE(DmxV.ok);
    TEST_ASSERT_EQUAL_HEX64(0x123456789ABCULL, uid);

    // 7.5: "The controller shall be able to process response packets with 0-7 bytes of preamble."
    for (embed_word drop = 0u; drop <= 7u; drop++)
    {
        uid = 0u;
        DmxV.rdm_decode_disc_response_args.buf = RESP + drop;
        DmxV.rdm_decode_disc_response_args.len = EMBED_SIZEOF(RESP) - drop;
        DmxV.rdm_decode_disc_response_args.uid = &uid;
        Dmx.rdm_decode_disc_response(dmx_work);
        TEST_ASSERT_TRUE(DmxV.ok);
        TEST_ASSERT_EQUAL_HEX64(0x123456789ABCULL, uid);
    }

    // The preamble is seven octets at most. Thus an eighth 0xFE is in the place of the separator. A buffer of preamble
    // alone has no separator.
    static const embed_u8 EIGHT[9] = {0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xAA};
    static const embed_u8 PREAMBLE_ONLY[3] = {0xFE, 0xFE, 0xFE};
    DmxV.rdm_decode_disc_response_args.buf = EIGHT;
    DmxV.rdm_decode_disc_response_args.len = EMBED_SIZEOF(EIGHT);
    DmxV.rdm_decode_disc_response_args.uid = &uid;
    Dmx.rdm_decode_disc_response(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_decode_disc_response_args.buf = PREAMBLE_ONLY;
    DmxV.rdm_decode_disc_response_args.len = EMBED_SIZEOF(PREAMBLE_ONLY);
    DmxV.rdm_decode_disc_response_args.uid = &uid;
    Dmx.rdm_decode_disc_response(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);

    // A single flipped encoded octet breaks the sum. Thus the decoder discards the response.
    for (embed_word i = 8u; i < 20u; i++)
    {
        embed_u8 bad[24];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (RESP), .bytes = (EMBED_SIZEOF(RESP)));
        bad[i] ^= 0x10u;
        DmxV.rdm_decode_disc_response_args.buf = bad;
        DmxV.rdm_decode_disc_response_args.len = EMBED_SIZEOF(bad);
        DmxV.rdm_decode_disc_response_args.uid = &uid;
        Dmx.rdm_decode_disc_response(dmx_work);
        TEST_ASSERT_FALSE_MESSAGE(DmxV.ok, "corrupt EUID accepted");
    }

    // Without the 0xAA separator there is no response, and 16 encoded octets must be present.
    static const embed_u8 NOSEP[8] = {0xFE, 0xFE, 0xFE, 0x00, 0x00, 0x00, 0x00, 0x00};
    DmxV.rdm_decode_disc_response_args.buf = NOSEP;
    DmxV.rdm_decode_disc_response_args.len = EMBED_SIZEOF(NOSEP);
    DmxV.rdm_decode_disc_response_args.uid = &uid;
    Dmx.rdm_decode_disc_response(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_decode_disc_response_args.buf = RESP;
    DmxV.rdm_decode_disc_response_args.len = 23u;
    DmxV.rdm_decode_disc_response_args.uid = &uid;
    Dmx.rdm_decode_disc_response(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_decode_disc_response_args.buf = EMBED_NULL;
    DmxV.rdm_decode_disc_response_args.len = EMBED_SIZEOF(RESP);
    DmxV.rdm_decode_disc_response_args.uid = &uid;
    Dmx.rdm_decode_disc_response(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_decode_disc_response_args.buf = RESP;
    DmxV.rdm_decode_disc_response_args.len = EMBED_SIZEOF(RESP);
    DmxV.rdm_decode_disc_response_args.uid = EMBED_NULL;
    Dmx.rdm_decode_disc_response(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
}

// Builder and decoder are inverses over the whole UID space sampled across every octet position.
void test_discovery_response_round_trips(void)
{
    static const embed_u64 UID[] = {
        0x000000000000ULL, 0xFFFFFFFFFFFFULL, 0x123456789ABCULL, 0x7A70000000AAULL, 0x010204081020ULL,
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(UID) / EMBED_SIZEOF(UID[0]); i++)
    {
        embed_u8 buf[32];
        embed_u64 back = 0u;
        DmxV.rdm_build_disc_response_args.buf = buf;
        DmxV.rdm_build_disc_response_args.cap = EMBED_SIZEOF(buf);
        DmxV.rdm_build_disc_response_args.uid = UID[i];
        DmxV.rdm_build_disc_response_args.preamble_len = (embed_u8)(i % 8u);
        Dmx.rdm_build_disc_response(dmx_work);
        embed_word n = DmxV.n;
        TEST_ASSERT_TRUE(n > 0u);
        DmxV.rdm_decode_disc_response_args.buf = buf;
        DmxV.rdm_decode_disc_response_args.len = n;
        DmxV.rdm_decode_disc_response_args.uid = &back;
        Dmx.rdm_decode_disc_response(dmx_work);
        TEST_ASSERT_TRUE(DmxV.ok);
        TEST_ASSERT_EQUAL_HEX64(UID[i], back);
    }
}

// Sec 7.5 allows 0 to 7 preamble octets. Thus 8 has no encoding, and a buffer that cannot hold the whole response gets
// nothing.
void test_discovery_response_builder_guards(void)
{
    embed_u8 buf[32];
    DmxV.rdm_build_disc_response_args.buf = buf;
    DmxV.rdm_build_disc_response_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_disc_response_args.uid = 1ULL;
    DmxV.rdm_build_disc_response_args.preamble_len = 8u;
    Dmx.rdm_build_disc_response(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_disc_response_args.buf = buf;
    DmxV.rdm_build_disc_response_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_disc_response_args.uid = 1ULL;
    DmxV.rdm_build_disc_response_args.preamble_len = 255u;
    Dmx.rdm_build_disc_response(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_disc_response_args.buf = EMBED_NULL;
    DmxV.rdm_build_disc_response_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_disc_response_args.uid = 1ULL;
    DmxV.rdm_build_disc_response_args.preamble_len = 7u;
    Dmx.rdm_build_disc_response(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_disc_response_args.buf = buf;
    DmxV.rdm_build_disc_response_args.cap = 23u;
    DmxV.rdm_build_disc_response_args.uid = 1ULL;
    DmxV.rdm_build_disc_response_args.preamble_len = 7u;
    Dmx.rdm_build_disc_response(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n); // needs 24
    DmxV.rdm_build_disc_response_args.buf = buf;
    DmxV.rdm_build_disc_response_args.cap = 24u;
    DmxV.rdm_build_disc_response_args.uid = 1ULL;
    DmxV.rdm_build_disc_response_args.preamble_len = 7u;
    Dmx.rdm_build_disc_response(dmx_work);
    TEST_ASSERT_EQUAL_size_t(24u, DmxV.n);
}

// E1.20 sec 10.5.1: the DEVICE_INFO GET response carries PDL 0x13 = 19 octets. The first fields are RDM Protocol
// Version (16), Device Model ID (16), Product Category (16) and Software Version ID (32). The next fields are DMX512
// Footprint (16), DMX512 Personality (16), DMX512 Start Address (16), Sub-Device Count (16) and Sensor Count (8). All
// are big-endian, as 6.1 requires. The version of this standard is 1.0. Thus an E1.20 responder reports protocol
// version major 1, minor 0.
void test_e120_device_info_block(void)
{
    TEST_ASSERT_EQUAL_INT(0x13, PROTOCORE_RDM_DEVICE_INFO_PDL);

    RdmDeviceInfo in;
    in.proto_major = 1u;
    in.proto_minor = 0u;
    in.device_model_id = 0x1234u;
    in.product_category = 0x0100u;
    in.software_version_id = 0x0A0B0C0Du;
    in.dmx_footprint = 3u;
    in.current_personality = 1u;
    in.personality_count = 4u;
    in.dmx_start_address = 100u;
    in.sub_device_count = 0u;
    in.sensor_count = 2u;

    static const embed_u8 WANT[19] = {0x01, 0x00,             // protocol version 1.0
                                      0x12, 0x34,             // device model id
                                      0x01, 0x00,             // product category
                                      0x0A, 0x0B, 0x0C, 0x0D, // software version id
                                      0x00, 0x03,             // DMX512 footprint
                                      0x01, 0x04,             // personality: current, count
                                      0x00, 0x64,             // DMX512 start address 100
                                      0x00, 0x00,             // sub-device count
                                      0x02};                  // sensor count
    embed_u8 pd[24];
    DmxV.rdm_build_device_info_args.pdata = pd;
    DmxV.rdm_build_device_info_args.cap = EMBED_SIZEOF(pd);
    DmxV.rdm_build_device_info_args.info = &in;
    Dmx.rdm_build_device_info(dmx_work);
    TEST_ASSERT_EQUAL_size_t(19u, DmxV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, pd, 19u);

    RdmDeviceInfo out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));
    DmxV.rdm_parse_device_info_args.pdata = WANT;
    DmxV.rdm_parse_device_info_args.pdl = 19u;
    DmxV.rdm_parse_device_info_args.out = &out;
    Dmx.rdm_parse_device_info(dmx_work);
    TEST_ASSERT_TRUE(DmxV.ok);
    TEST_ASSERT_EQUAL_UINT8(1u, out.proto_major);
    TEST_ASSERT_EQUAL_UINT8(0u, out.proto_minor);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, out.device_model_id);
    TEST_ASSERT_EQUAL_HEX16(0x0100u, out.product_category);
    TEST_ASSERT_EQUAL_HEX32(0x0A0B0C0Du, out.software_version_id);
    TEST_ASSERT_EQUAL_UINT16(3u, out.dmx_footprint);
    TEST_ASSERT_EQUAL_UINT8(1u, out.current_personality);
    TEST_ASSERT_EQUAL_UINT8(4u, out.personality_count);
    TEST_ASSERT_EQUAL_UINT16(100u, out.dmx_start_address);
    TEST_ASSERT_EQUAL_UINT16(0u, out.sub_device_count);
    TEST_ASSERT_EQUAL_UINT8(2u, out.sensor_count);

    // 10.6.3: 0xFFFF is the start address of a device that uses no DMX512 data octets.
    in.dmx_start_address = 0xFFFFu;
    DmxV.rdm_build_device_info_args.pdata = pd;
    DmxV.rdm_build_device_info_args.cap = EMBED_SIZEOF(pd);
    DmxV.rdm_build_device_info_args.info = &in;
    Dmx.rdm_build_device_info(dmx_work);
    TEST_ASSERT_EQUAL_size_t(19u, DmxV.n);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, pd[14]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, pd[15]);

    // A block shorter than the standard's PDL is not a DEVICE_INFO.
    DmxV.rdm_build_device_info_args.pdata = pd;
    DmxV.rdm_build_device_info_args.cap = 18u;
    DmxV.rdm_build_device_info_args.info = &in;
    Dmx.rdm_build_device_info(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_device_info_args.pdata = EMBED_NULL;
    DmxV.rdm_build_device_info_args.cap = EMBED_SIZEOF(pd);
    DmxV.rdm_build_device_info_args.info = &in;
    Dmx.rdm_build_device_info(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_device_info_args.pdata = pd;
    DmxV.rdm_build_device_info_args.cap = EMBED_SIZEOF(pd);
    DmxV.rdm_build_device_info_args.info = EMBED_NULL;
    Dmx.rdm_build_device_info(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_parse_device_info_args.pdata = WANT;
    DmxV.rdm_parse_device_info_args.pdl = 18u;
    DmxV.rdm_parse_device_info_args.out = &out;
    Dmx.rdm_parse_device_info(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_parse_device_info_args.pdata = EMBED_NULL;
    DmxV.rdm_parse_device_info_args.pdl = 19u;
    DmxV.rdm_parse_device_info_args.out = &out;
    Dmx.rdm_parse_device_info(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_parse_device_info_args.pdata = WANT;
    DmxV.rdm_parse_device_info_args.pdl = 19u;
    DmxV.rdm_parse_device_info_args.out = EMBED_NULL;
    Dmx.rdm_parse_device_info(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
}

// A DEVICE_INFO block carried as the parameter data of a real GET_COMMAND_RESPONSE comes back out
// of the packet unchanged.
void test_device_info_rides_a_get_response_packet(void)
{
    RdmDeviceInfo in;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&in), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(in)));
    in.proto_major = 1u;
    in.device_model_id = 0xBEEFu;
    in.dmx_footprint = 512u;
    in.dmx_start_address = 1u;
    in.current_personality = 1u;
    in.personality_count = 1u;

    embed_u8 pd[19];
    DmxV.rdm_build_device_info_args.pdata = pd;
    DmxV.rdm_build_device_info_args.cap = EMBED_SIZEOF(pd);
    DmxV.rdm_build_device_info_args.info = &in;
    Dmx.rdm_build_device_info(dmx_work);
    TEST_ASSERT_EQUAL_size_t(19u, DmxV.n);

    RdmPacket p;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
    DmxV.rdm_uid_args.manufacturer = 0x7A70u;
    DmxV.rdm_uid_args.device = 0x000000AAu;
    Dmx.rdm_uid(dmx_work);
    p.dest_uid = DmxV.uid;
    DmxV.rdm_uid_args.manufacturer = 0x4444u;
    DmxV.rdm_uid_args.device = 0x00000001u;
    Dmx.rdm_uid(dmx_work);
    p.src_uid = DmxV.uid;
    p.port_id = RDM_RESPONSE_ACK;
    p.cc = RDM_CC_GET_RESPONSE;
    p.pid = RDM_PID_DEVICE_INFO;

    embed_u8 buf[64];
    DmxV.rdm_build_args.buf = buf;
    DmxV.rdm_build_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = pd;
    DmxV.rdm_build_args.pdl = 19u;
    Dmx.rdm_build(dmx_work);
    embed_word n = DmxV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)RDM_OVERHEAD + 19u, n);
    TEST_ASSERT_EQUAL_UINT8(43u, buf[2]); // message length 24 + 19

    RdmPacket g;
    DmxV.rdm_parse_args.buf = buf;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = EMBED_NULL;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_TRUE(DmxV.ok);
    TEST_ASSERT_EQUAL_HEX8(RDM_CC_GET_RESPONSE, g.cc);
    TEST_ASSERT_EQUAL_HEX8(RDM_RESPONSE_ACK, g.port_id);
    RdmDeviceInfo out;
    DmxV.rdm_parse_device_info_args.pdata = g.pdata;
    DmxV.rdm_parse_device_info_args.pdl = g.pdl;
    DmxV.rdm_parse_device_info_args.out = &out;
    Dmx.rdm_parse_device_info(dmx_work);
    TEST_ASSERT_TRUE(DmxV.ok);
    TEST_ASSERT_EQUAL_HEX16(0xBEEFu, out.device_model_id);
    TEST_ASSERT_EQUAL_UINT16(512u, out.dmx_footprint);
}

// Sec 6.2.11: if the checksum field in the packet does not match the calculated checksum, the receiver discards the
// packet. Sec 6.2.1 and 6.2.2 require the two start codes.
void test_e120_parse_discards_malformed_packets(void)
{
    RdmPacket p;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
    p.cc = RDM_CC_GET;
    p.pid = RDM_PID_IDENTIFY_DEVICE;
    embed_u8 good[64];
    DmxV.rdm_build_args.buf = good;
    DmxV.rdm_build_args.cap = EMBED_SIZEOF(good);
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = EMBED_NULL;
    DmxV.rdm_build_args.pdl = 0u;
    Dmx.rdm_build(dmx_work);
    embed_word n = DmxV.n;

    RdmPacket g;
    embed_word c;
    embed_u8 bad[64];

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
    bad[n - 1u] ^= 0xFFu; // checksum low corrupted
    DmxV.rdm_parse_args.buf = bad;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
    bad[n - 2u] ^= 0xFFu; // checksum high corrupted
    DmxV.rdm_parse_args.buf = bad;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
    bad[0] = 0x00u; // not SC_RDM
    DmxV.rdm_parse_args.buf = bad;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
    bad[1] = 0xAAu; // not SC_SUB_MESSAGE
    DmxV.rdm_parse_args.buf = bad;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
    bad[2] = 23u; // 6.2.3: the message length range starts at 24
    DmxV.rdm_parse_args.buf = bad;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
    bad[23] = 5u; // PDL claims 5 octets the message length does not account for
    DmxV.rdm_parse_args.buf = bad;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (n));
    bad[2] = 40u; // a length that agrees with its PDL but runs past the buffer
    bad[23] = 16u;
    DmxV.rdm_parse_args.buf = bad;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);

    DmxV.rdm_parse_args.buf = good;
    DmxV.rdm_parse_args.len = RDM_OVERHEAD - 1u;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_parse_args.buf = EMBED_NULL;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_parse_args.buf = good;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = EMBED_NULL;
    DmxV.rdm_parse_args.consumed = &c;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_FALSE(DmxV.ok);
    DmxV.rdm_parse_args.buf = good;
    DmxV.rdm_parse_args.len = n;
    DmxV.rdm_parse_args.out = &g;
    DmxV.rdm_parse_args.consumed = EMBED_NULL;
    Dmx.rdm_parse(dmx_work);
    TEST_ASSERT_TRUE(DmxV.ok); // consumed is optional
}

void test_rdm_build_guards(void)
{
    RdmPacket p;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&p), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(p)));
    p.cc = RDM_CC_GET;
    p.pid = RDM_PID_DEVICE_INFO;
    embed_u8 buf[64];
    static const embed_u8 PD[2] = {1, 2};

    DmxV.rdm_build_args.buf = EMBED_NULL;
    DmxV.rdm_build_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = EMBED_NULL;
    DmxV.rdm_build_args.pdl = 0u;
    Dmx.rdm_build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_args.buf = buf;
    DmxV.rdm_build_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_args.p = EMBED_NULL;
    DmxV.rdm_build_args.pdata = EMBED_NULL;
    DmxV.rdm_build_args.pdl = 0u;
    Dmx.rdm_build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_args.buf = buf;
    DmxV.rdm_build_args.cap = EMBED_SIZEOF(buf);
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = EMBED_NULL;
    DmxV.rdm_build_args.pdl = 2u;
    Dmx.rdm_build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_args.buf = buf;
    DmxV.rdm_build_args.cap = RDM_OVERHEAD - 1u;
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = EMBED_NULL;
    DmxV.rdm_build_args.pdl = 0u;
    Dmx.rdm_build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.rdm_build_args.buf = buf;
    DmxV.rdm_build_args.cap = RDM_OVERHEAD;
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = EMBED_NULL;
    DmxV.rdm_build_args.pdl = 0u;
    Dmx.rdm_build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(RDM_OVERHEAD, DmxV.n);
    DmxV.rdm_build_args.buf = buf;
    DmxV.rdm_build_args.cap = RDM_OVERHEAD + 1u;
    DmxV.rdm_build_args.p = &p;
    DmxV.rdm_build_args.pdata = PD;
    DmxV.rdm_build_args.pdl = 2u;
    Dmx.rdm_build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
}

// ANSI E1.11 (DMX512-A): the packet body is a start code followed by up to 512 data octets. The EMBED_NULL start code
// 0x00 marks dimmer data. Channel numbers start at 1. Thus channel n is at offset n.
void test_e111_slot_array(void)
{
    static const embed_u8 CH[4] = {10u, 20u, 30u, 255u};
    embed_u8 buf[8];
    DmxV.build_args.buf = buf;
    DmxV.build_args.cap = EMBED_SIZEOF(buf);
    DmxV.build_args.start_code = DMX_SC_DIMMER;
    DmxV.build_args.channels = CH;
    DmxV.build_args.n = 4u;
    Dmx.build(dmx_work);
    embed_word n = DmxV.n;
    TEST_ASSERT_EQUAL_size_t(5u, n);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CH, buf + 1, 4u);

    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = n;
    DmxV.get_channel_args.ch = 1u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(10u, DmxV.u8);
    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = n;
    DmxV.get_channel_args.ch = 2u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(20u, DmxV.u8);
    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = n;
    DmxV.get_channel_args.ch = 4u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(255u, DmxV.u8);
    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = n;
    DmxV.get_channel_args.ch = 0u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(0u, DmxV.u8); // octet 0 is the start code
    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = n;
    DmxV.get_channel_args.ch = 5u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(0u, DmxV.u8); // past the packet

    // A start code other than 0x00 goes through unchanged: RDM uses the same wire as SC 0xCC.
    DmxV.build_args.buf = buf;
    DmxV.build_args.cap = EMBED_SIZEOF(buf);
    DmxV.build_args.start_code = RDM_SC;
    DmxV.build_args.channels = CH;
    DmxV.build_args.n = 4u;
    Dmx.build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(5u, DmxV.n);
    TEST_ASSERT_EQUAL_HEX8(0xCCu, buf[0]);
}

// A full universe is 512 data octets. Thus 512 builds and 513 does not.
void test_e111_universe_is_512_slots(void)
{
    static embed_u8 src[DMX_MAX_CHANNELS];
    static embed_u8 buf[DMX_MAX_CHANNELS + 1u];
    for (embed_u16 i = 0; i < DMX_MAX_CHANNELS; i++)
    {
        src[i] = (embed_u8)(i & 0xFFu);
    }
    DmxV.build_args.buf = buf;
    DmxV.build_args.cap = EMBED_SIZEOF(buf);
    DmxV.build_args.start_code = DMX_SC_DIMMER;
    DmxV.build_args.channels = src;
    DmxV.build_args.n = DMX_MAX_CHANNELS;
    Dmx.build(dmx_work);
    embed_word n = DmxV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)DMX_MAX_CHANNELS + 1u, n);
    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = n;
    DmxV.get_channel_args.ch = 1u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(src[0], DmxV.u8);
    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = n;
    DmxV.get_channel_args.ch = DMX_MAX_CHANNELS;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(src[DMX_MAX_CHANNELS - 1u], DmxV.u8);
    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = n;
    DmxV.get_channel_args.ch = DMX_MAX_CHANNELS + 1u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(0u, DmxV.u8);

    DmxV.build_args.buf = buf;
    DmxV.build_args.cap = EMBED_SIZEOF(buf);
    DmxV.build_args.start_code = DMX_SC_DIMMER;
    DmxV.build_args.channels = src;
    DmxV.build_args.n = DMX_MAX_CHANNELS + 1u;
    Dmx.build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
}

void test_dmx_build_guards(void)
{
    static const embed_u8 CH[4] = {1u, 2u, 3u, 4u};
    embed_u8 buf[8];
    DmxV.build_args.buf = EMBED_NULL;
    DmxV.build_args.cap = EMBED_SIZEOF(buf);
    DmxV.build_args.start_code = DMX_SC_DIMMER;
    DmxV.build_args.channels = CH;
    DmxV.build_args.n = 4u;
    Dmx.build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);
    DmxV.build_args.buf = buf;
    DmxV.build_args.cap = 4u;
    DmxV.build_args.start_code = DMX_SC_DIMMER;
    DmxV.build_args.channels = CH;
    DmxV.build_args.n = 4u;
    Dmx.build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n); // needs 5
    DmxV.build_args.buf = buf;
    DmxV.build_args.cap = EMBED_SIZEOF(buf);
    DmxV.build_args.start_code = DMX_SC_DIMMER;
    DmxV.build_args.channels = EMBED_NULL;
    DmxV.build_args.n = 4u;
    Dmx.build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(0u, DmxV.n);

    // A packet with no data octets is legal: the start code alone.
    DmxV.build_args.buf = buf;
    DmxV.build_args.cap = EMBED_SIZEOF(buf);
    DmxV.build_args.start_code = DMX_SC_DIMMER;
    DmxV.build_args.channels = EMBED_NULL;
    DmxV.build_args.n = 0u;
    Dmx.build(dmx_work);
    TEST_ASSERT_EQUAL_size_t(1u, DmxV.n);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[0]);

    DmxV.get_channel_args.buf = EMBED_NULL;
    DmxV.get_channel_args.len = 8u;
    DmxV.get_channel_args.ch = 1u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(0u, DmxV.u8);
    DmxV.get_channel_args.buf = buf;
    DmxV.get_channel_args.len = 8u;
    DmxV.get_channel_args.ch = DMX_MAX_CHANNELS + 1u;
    Dmx.get_channel(dmx_work);
    TEST_ASSERT_EQUAL_UINT8(0u, DmxV.u8);
}
