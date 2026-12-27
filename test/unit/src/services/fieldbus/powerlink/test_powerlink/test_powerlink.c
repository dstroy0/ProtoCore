// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Ethernet POWERLINK basic frame codec (services/fieldbus/powerlink/powerlink.h).
//
// The load-bearing case is test_epsg_message_type_ids: EPSG DS 301 V1.5.1 App. 3.1 is a normative
// constant table assigning SoC 01h, PReq 03h, PRes 04h, SoA 05h and ASnd 06h, and section 4.5's
// Node ID table assigns 240 to C_ADR_MN_DEF_NODE_ID and 255 to C_ADR_BROADCAST. Section 4.6.1.1.1
// fixes the basic frame as MessageType, Destination, Source, Payload - one octet each for the
// first three - so those five numbers plus that order are the whole wire contract a POWERLINK
// managing node has to get right for a controlled node to answer it.

#include "services/fieldbus/powerlink/powerlink.h"

#include <unity.h>

static embed_u8 powerlink_work[16]; // the borrow an entry takes; Powerlink never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// EPSG DS 301 V1.5.1 App. 3.1 "POWERLINK Message Type Ids" and section 4.5's Node ID assignment.
void test_epsg_message_type_ids(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x01, EPL_MSG_SOC);
    TEST_ASSERT_EQUAL_HEX8(0x03, EPL_MSG_PREQ);
    TEST_ASSERT_EQUAL_HEX8(0x04, EPL_MSG_PRES);
    TEST_ASSERT_EQUAL_HEX8(0x05, EPL_MSG_SOA);
    TEST_ASSERT_EQUAL_HEX8(0x06, EPL_MSG_ASND);
    TEST_ASSERT_EQUAL_HEX8(240, EPL_NODE_MN);
    TEST_ASSERT_EQUAL_HEX8(255, EPL_NODE_BROADCAST);
}

// EPSG DS 301 section 4.6.1.1.1: the POWERLINK basic frame is MessageType (octet 0), Destination
// (octet 1), Source (octet 2), then the payload. Section 4.6.1.1.2 gives SoC a broadcast
// destination and the MN as source, with no payload the codec carries.
void test_soc_frame(void)
{
    embed_u8 out[16];
    PowerlinkV.soc_args.source = EPL_NODE_MN;
    PowerlinkV.soc_args.out = out;
    PowerlinkV.soc_args.cap = EMBED_SIZEOF(out);
    Powerlink.soc(powerlink_work);
    embed_word n = PowerlinkV.n;
    TEST_ASSERT_EQUAL_UINT(3u, n);
    static const embed_u8 WANT[3] = {EPL_MSG_SOC, EPL_NODE_BROADCAST, EPL_NODE_MN};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, 3);

    EplFrame f;
    PowerlinkV.parse_args.frame = out;
    PowerlinkV.parse_args.len = n;
    PowerlinkV.parse_args.out = &f;
    Powerlink.parse(powerlink_work);
    TEST_ASSERT_TRUE(PowerlinkV.ok);
    TEST_ASSERT_EQUAL_HEX8(EPL_MSG_SOC, f.msg_type);
    TEST_ASSERT_EQUAL_HEX8(EPL_NODE_BROADCAST, f.dest);
    TEST_ASSERT_EQUAL_HEX8(EPL_NODE_MN, f.source);
    TEST_ASSERT_EQUAL_UINT(0u, f.payload_len);
    TEST_ASSERT_NULL(f.payload);
}

// EPSG DS 301 section 4.6.1.1.3: PReq is unicast from the MN to one CN and carries that CN's
// output process image. Node IDs 1..239 are the regular CNs.
void test_preq_frame(void)
{
    static const embed_u8 PDO[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    embed_u8 out[16];
    PowerlinkV.preq_args.dest_cn = 7;
    PowerlinkV.preq_args.source = EPL_NODE_MN;
    PowerlinkV.preq_args.pdo = PDO;
    PowerlinkV.preq_args.pdo_len = EMBED_SIZEOF(PDO);
    PowerlinkV.preq_args.out = out;
    PowerlinkV.preq_args.cap = EMBED_SIZEOF(out);
    Powerlink.preq(powerlink_work);
    embed_word n = PowerlinkV.n;
    TEST_ASSERT_EQUAL_UINT(3u + EMBED_SIZEOF(PDO), n);
    TEST_ASSERT_EQUAL_HEX8(EPL_MSG_PREQ, out[0]);
    TEST_ASSERT_EQUAL_HEX8(7, out[1]); // unicast to the CN
    TEST_ASSERT_EQUAL_HEX8(EPL_NODE_MN, out[2]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PDO, out + 3, EMBED_SIZEOF(PDO));

    EplFrame f;
    PowerlinkV.parse_args.frame = out;
    PowerlinkV.parse_args.len = n;
    PowerlinkV.parse_args.out = &f;
    Powerlink.parse(powerlink_work);
    TEST_ASSERT_TRUE(PowerlinkV.ok);
    TEST_ASSERT_EQUAL_HEX8(EPL_MSG_PREQ, f.msg_type);
    TEST_ASSERT_EQUAL_HEX8(7, f.dest);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PDO), f.payload_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PDO, f.payload, EMBED_SIZEOF(PDO));
    TEST_ASSERT_EQUAL_PTR(out + 3, f.payload); // the payload points into the frame, not a copy
}

// EPSG DS 301 section 4.6.1.1.4: PRes is multicast from the CN. Thus its destination is the broadcast
// node id and its source is the answering CN.
void test_pres_frame(void)
{
    static const embed_u8 PDO[2] = {0x12, 0x34};
    embed_u8 out[16];
    PowerlinkV.pres_args.source_cn = 7;
    PowerlinkV.pres_args.pdo = PDO;
    PowerlinkV.pres_args.pdo_len = EMBED_SIZEOF(PDO);
    PowerlinkV.pres_args.out = out;
    PowerlinkV.pres_args.cap = EMBED_SIZEOF(out);
    Powerlink.pres(powerlink_work);
    embed_word n = PowerlinkV.n;
    TEST_ASSERT_EQUAL_UINT(5u, n);
    TEST_ASSERT_EQUAL_HEX8(EPL_MSG_PRES, out[0]);
    TEST_ASSERT_EQUAL_HEX8(EPL_NODE_BROADCAST, out[1]);
    TEST_ASSERT_EQUAL_HEX8(7, out[2]);

    EplFrame f;
    PowerlinkV.parse_args.frame = out;
    PowerlinkV.parse_args.len = n;
    PowerlinkV.parse_args.out = &f;
    Powerlink.parse(powerlink_work);
    TEST_ASSERT_TRUE(PowerlinkV.ok);
    TEST_ASSERT_EQUAL_HEX8(7, f.source);
    TEST_ASSERT_EQUAL_HEX8(EPL_NODE_BROADCAST, f.dest);
}

// EPSG DS 301 section 4.6.1.1.5: SoA is multicast from the MN and opens the asynchronous phase. Its
// payload is the SoA field block, which may be absent for a bare invite.
void test_soa_frame(void)
{
    embed_u8 out[16];
    PowerlinkV.soa_args.source = EPL_NODE_MN;
    PowerlinkV.soa_args.payload = EMBED_NULL;
    PowerlinkV.soa_args.payload_len = 0;
    PowerlinkV.soa_args.out = out;
    PowerlinkV.soa_args.cap = EMBED_SIZEOF(out);
    Powerlink.soa(powerlink_work);
    embed_word n = PowerlinkV.n;
    TEST_ASSERT_EQUAL_UINT(3u, n);
    static const embed_u8 BARE[3] = {EPL_MSG_SOA, EPL_NODE_BROADCAST, EPL_NODE_MN};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BARE, out, 3);

    static const embed_u8 FIELDS[3] = {0x05, 0x01, 0x20}; // NMT status, requested service, target
    PowerlinkV.soa_args.source = EPL_NODE_MN;
    PowerlinkV.soa_args.payload = FIELDS;
    PowerlinkV.soa_args.payload_len = EMBED_SIZEOF(FIELDS);
    PowerlinkV.soa_args.out = out;
    PowerlinkV.soa_args.cap = EMBED_SIZEOF(out);
    Powerlink.soa(powerlink_work);
    n = PowerlinkV.n;
    TEST_ASSERT_EQUAL_UINT(6u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(FIELDS, out + 3, EMBED_SIZEOF(FIELDS));
}

// EPSG DS 301 section 4.6.1.1.6: ASnd carries the asynchronous service block and may be addressed
// to one node or broadcast.
void test_asnd_frame(void)
{
    static const embed_u8 SERVICE[3] = {0x01, 0xAA, 0xBB}; // service id + service data
    embed_u8 out[16];

    PowerlinkV.asnd_args.dest = 1;
    PowerlinkV.asnd_args.source = 240;
    PowerlinkV.asnd_args.payload = SERVICE;
    PowerlinkV.asnd_args.payload_len = EMBED_SIZEOF(SERVICE);
    PowerlinkV.asnd_args.out = out;
    PowerlinkV.asnd_args.cap = EMBED_SIZEOF(out);
    Powerlink.asnd(powerlink_work);
    embed_word n = PowerlinkV.n;
    TEST_ASSERT_EQUAL_UINT(6u, n);
    TEST_ASSERT_EQUAL_HEX8(EPL_MSG_ASND, out[0]);
    TEST_ASSERT_EQUAL_HEX8(1, out[1]);
    TEST_ASSERT_EQUAL_HEX8(240, out[2]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SERVICE, out + 3, EMBED_SIZEOF(SERVICE));

    PowerlinkV.asnd_args.dest = EPL_NODE_BROADCAST;
    PowerlinkV.asnd_args.source = 5;
    PowerlinkV.asnd_args.payload = SERVICE;
    PowerlinkV.asnd_args.payload_len = EMBED_SIZEOF(SERVICE);
    PowerlinkV.asnd_args.out = out;
    PowerlinkV.asnd_args.cap = EMBED_SIZEOF(out);
    Powerlink.asnd(powerlink_work);
    n = PowerlinkV.n;
    TEST_ASSERT_EQUAL_UINT(6u, n);
    TEST_ASSERT_EQUAL_HEX8(EPL_NODE_BROADCAST, out[1]);
}

// Whatever a frame carries, parsing what was built returns the same three header octets and the
// same payload octets, for every message type and every payload length up to the buffer.
void test_build_parse_round_trip(void)
{
    static const embed_u8 TYPES[5] = {EPL_MSG_SOC, EPL_MSG_PREQ, EPL_MSG_PRES, EPL_MSG_SOA, EPL_MSG_ASND};
    embed_u8 payload[32];
    for (embed_word i = 0; i < EMBED_SIZEOF(payload); i++)
    {
        payload[i] = (embed_u8)(i * 7 + 1);
    }

    for (embed_word t = 0; t < EMBED_SIZEOF(TYPES); t++)
    {
        for (embed_word len = 0; len <= EMBED_SIZEOF(payload); len++)
        {
            embed_u8 out[64];
            PowerlinkV.build_args.msg_type = TYPES[t];
            PowerlinkV.build_args.dest = 0x2A;
            PowerlinkV.build_args.source = 0xF0;
            PowerlinkV.build_args.payload = len ? payload : EMBED_NULL;
            PowerlinkV.build_args.payload_len = len;
            PowerlinkV.build_args.out = out;
            PowerlinkV.build_args.cap = EMBED_SIZEOF(out);
            Powerlink.build(powerlink_work);
            embed_word n = PowerlinkV.n;
            TEST_ASSERT_EQUAL_UINT(3u + len, n);

            EplFrame f;
            PowerlinkV.parse_args.frame = out;
            PowerlinkV.parse_args.len = n;
            PowerlinkV.parse_args.out = &f;
            Powerlink.parse(powerlink_work);
            TEST_ASSERT_TRUE(PowerlinkV.ok);
            TEST_ASSERT_EQUAL_HEX8(TYPES[t], f.msg_type);
            TEST_ASSERT_EQUAL_HEX8(0x2A, f.dest);
            TEST_ASSERT_EQUAL_HEX8(0xF0, f.source);
            TEST_ASSERT_EQUAL_UINT(len, f.payload_len);
            if (len)
            {
                TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, f.payload, len);
            }
        }
    }
}

// App. 3.1 ends with "ID values not listed by the table are reserved". Thus a frame carrying a
// message type this profile does not define is not an EPL basic frame. 02h and 07h..0Dh sit either
// side of the ids the codec implements.
void test_parse_refuses_an_undefined_message_type(void)
{
    EplFrame f;
    static const embed_u8 UNDEFINED[] = {0x00, 0x02, 0x07, 0x08, 0x0D, 0x7F, 0xFF};
    for (embed_word i = 0; i < EMBED_SIZEOF(UNDEFINED); i++)
    {
        embed_u8 frame[4] = {UNDEFINED[i], EPL_NODE_BROADCAST, EPL_NODE_MN, 0x00};
        PowerlinkV.parse_args.frame = frame;
        PowerlinkV.parse_args.len = EMBED_SIZEOF(frame);
        PowerlinkV.parse_args.out = &f;
        Powerlink.parse(powerlink_work);
        TEST_ASSERT_FALSE_MESSAGE(PowerlinkV.ok, "undefined message type accepted");
    }
}

// The three header octets are mandatory. Thus anything shorter is not a frame.
void test_parse_refuses_a_short_frame(void)
{
    static const embed_u8 FRAME[3] = {EPL_MSG_SOC, EPL_NODE_BROADCAST, EPL_NODE_MN};
    EplFrame f;
    for (embed_word n = 0; n < 3; n++)
    {
        PowerlinkV.parse_args.frame = FRAME;
        PowerlinkV.parse_args.len = n;
        PowerlinkV.parse_args.out = &f;
        Powerlink.parse(powerlink_work);
        TEST_ASSERT_FALSE(PowerlinkV.ok);
    }
    PowerlinkV.parse_args.frame = FRAME;
    PowerlinkV.parse_args.len = 3;
    PowerlinkV.parse_args.out = &f;
    Powerlink.parse(powerlink_work);
    TEST_ASSERT_TRUE(PowerlinkV.ok);
    PowerlinkV.parse_args.frame = EMBED_NULL;
    PowerlinkV.parse_args.len = 3;
    PowerlinkV.parse_args.out = &f;
    Powerlink.parse(powerlink_work);
    TEST_ASSERT_FALSE(PowerlinkV.ok);
    PowerlinkV.parse_args.frame = FRAME;
    PowerlinkV.parse_args.len = 3;
    PowerlinkV.parse_args.out = EMBED_NULL;
    Powerlink.parse(powerlink_work);
    TEST_ASSERT_FALSE(PowerlinkV.ok);
}

// A builder given less room than the 3-octet header plus the payload writes nothing and reports 0,
// and a nonzero payload length with a null pointer is refused and not dereferenced.
void test_build_refuses_bad_arguments(void)
{
    static const embed_u8 PDO[4] = {1, 2, 3, 4};
    embed_u8 out[16];

    for (embed_word cap = 0; cap < 3 + EMBED_SIZEOF(PDO); cap++)
    {
        PowerlinkV.build_args.msg_type = EPL_MSG_PREQ;
        PowerlinkV.build_args.dest = 1;
        PowerlinkV.build_args.source = 240;
        PowerlinkV.build_args.payload = PDO;
        PowerlinkV.build_args.payload_len = EMBED_SIZEOF(PDO);
        PowerlinkV.build_args.out = out;
        PowerlinkV.build_args.cap = cap;
        Powerlink.build(powerlink_work);
        TEST_ASSERT_EQUAL_UINT(0u, PowerlinkV.n);
    }
    PowerlinkV.build_args.msg_type = EPL_MSG_PREQ;
    PowerlinkV.build_args.dest = 1;
    PowerlinkV.build_args.source = 240;
    PowerlinkV.build_args.payload = PDO;
    PowerlinkV.build_args.payload_len = EMBED_SIZEOF(PDO);
    PowerlinkV.build_args.out = out;
    PowerlinkV.build_args.cap = 7;
    Powerlink.build(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(7u, PowerlinkV.n);

    PowerlinkV.build_args.msg_type = EPL_MSG_PREQ;
    PowerlinkV.build_args.dest = 1;
    PowerlinkV.build_args.source = 240;
    PowerlinkV.build_args.payload = EMBED_NULL;
    PowerlinkV.build_args.payload_len = 4;
    PowerlinkV.build_args.out = out;
    PowerlinkV.build_args.cap = EMBED_SIZEOF(out);
    Powerlink.build(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(0u, PowerlinkV.n);
    PowerlinkV.build_args.msg_type = EPL_MSG_SOC;
    PowerlinkV.build_args.dest = 255;
    PowerlinkV.build_args.source = 240;
    PowerlinkV.build_args.payload = EMBED_NULL;
    PowerlinkV.build_args.payload_len = 0;
    PowerlinkV.build_args.out = EMBED_NULL;
    PowerlinkV.build_args.cap = EMBED_SIZEOF(out);
    Powerlink.build(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(0u, PowerlinkV.n);

    // the convenience builders inherit the same refusal
    PowerlinkV.soc_args.source = EPL_NODE_MN;
    PowerlinkV.soc_args.out = out;
    PowerlinkV.soc_args.cap = 2;
    Powerlink.soc(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(0u, PowerlinkV.n);
    PowerlinkV.pres_args.source_cn = 7;
    PowerlinkV.pres_args.pdo = PDO;
    PowerlinkV.pres_args.pdo_len = EMBED_SIZEOF(PDO);
    PowerlinkV.pres_args.out = out;
    PowerlinkV.pres_args.cap = 6;
    Powerlink.pres(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(0u, PowerlinkV.n);
    PowerlinkV.soa_args.source = EPL_NODE_MN;
    PowerlinkV.soa_args.payload = PDO;
    PowerlinkV.soa_args.payload_len = EMBED_SIZEOF(PDO);
    PowerlinkV.soa_args.out = out;
    PowerlinkV.soa_args.cap = 6;
    Powerlink.soa(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(0u, PowerlinkV.n);
    PowerlinkV.asnd_args.dest = 1;
    PowerlinkV.asnd_args.source = 240;
    PowerlinkV.asnd_args.payload = PDO;
    PowerlinkV.asnd_args.payload_len = EMBED_SIZEOF(PDO);
    PowerlinkV.asnd_args.out = out;
    PowerlinkV.asnd_args.cap = 6;
    Powerlink.asnd(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(0u, PowerlinkV.n);
}

// One isochronous cycle as EPSG DS 301 section 4.2.4 schedules it: the MN multicasts a SoC, polls
// each CN with a PReq, each CN answers with a PRes carrying its process image, and a SoA closes the
// isochronous phase. Every frame in the sequence parses back to the node it was addressed to.
void test_isochronous_cycle_sequence(void)
{
    embed_u8 buf[32];
    EplFrame f;

    PowerlinkV.soc_args.source = EPL_NODE_MN;
    PowerlinkV.soc_args.out = buf;
    PowerlinkV.soc_args.cap = EMBED_SIZEOF(buf);
    Powerlink.soc(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(3u, PowerlinkV.n);
    PowerlinkV.parse_args.frame = buf;
    PowerlinkV.parse_args.len = 3;
    PowerlinkV.parse_args.out = &f;
    Powerlink.parse(powerlink_work);
    TEST_ASSERT_TRUE(PowerlinkV.ok);
    TEST_ASSERT_EQUAL_HEX8(EPL_MSG_SOC, f.msg_type);

    for (embed_u8 cn = 1; cn <= 3; cn++)
    {
        embed_u8 outputs[2] = {cn, (embed_u8)(cn * 2)};
        PowerlinkV.preq_args.dest_cn = cn;
        PowerlinkV.preq_args.source = EPL_NODE_MN;
        PowerlinkV.preq_args.pdo = outputs;
        PowerlinkV.preq_args.pdo_len = EMBED_SIZEOF(outputs);
        PowerlinkV.preq_args.out = buf;
        PowerlinkV.preq_args.cap = EMBED_SIZEOF(buf);
        Powerlink.preq(powerlink_work);
        embed_word n = PowerlinkV.n;
        PowerlinkV.parse_args.frame = buf;
        PowerlinkV.parse_args.len = n;
        PowerlinkV.parse_args.out = &f;
        Powerlink.parse(powerlink_work);
        TEST_ASSERT_TRUE(PowerlinkV.ok);
        TEST_ASSERT_EQUAL_HEX8(EPL_MSG_PREQ, f.msg_type);
        TEST_ASSERT_EQUAL_HEX8(cn, f.dest);
        TEST_ASSERT_EQUAL_HEX8(EPL_NODE_MN, f.source);

        embed_u8 inputs[2] = {(embed_u8)(cn + 100), 0};
        PowerlinkV.pres_args.source_cn = cn;
        PowerlinkV.pres_args.pdo = inputs;
        PowerlinkV.pres_args.pdo_len = EMBED_SIZEOF(inputs);
        PowerlinkV.pres_args.out = buf;
        PowerlinkV.pres_args.cap = EMBED_SIZEOF(buf);
        Powerlink.pres(powerlink_work);
        n = PowerlinkV.n;
        PowerlinkV.parse_args.frame = buf;
        PowerlinkV.parse_args.len = n;
        PowerlinkV.parse_args.out = &f;
        Powerlink.parse(powerlink_work);
        TEST_ASSERT_TRUE(PowerlinkV.ok);
        TEST_ASSERT_EQUAL_HEX8(EPL_MSG_PRES, f.msg_type);
        TEST_ASSERT_EQUAL_HEX8(cn, f.source);
        TEST_ASSERT_EQUAL_HEX8(EPL_NODE_BROADCAST, f.dest);
        TEST_ASSERT_EQUAL_HEX8((embed_u8)(cn + 100), f.payload[0]);
    }

    PowerlinkV.soa_args.source = EPL_NODE_MN;
    PowerlinkV.soa_args.payload = EMBED_NULL;
    PowerlinkV.soa_args.payload_len = 0;
    PowerlinkV.soa_args.out = buf;
    PowerlinkV.soa_args.cap = EMBED_SIZEOF(buf);
    Powerlink.soa(powerlink_work);
    TEST_ASSERT_EQUAL_UINT(3u, PowerlinkV.n);
    PowerlinkV.parse_args.frame = buf;
    PowerlinkV.parse_args.len = 3;
    PowerlinkV.parse_args.out = &f;
    Powerlink.parse(powerlink_work);
    TEST_ASSERT_TRUE(PowerlinkV.ok);
    TEST_ASSERT_EQUAL_HEX8(EPL_MSG_SOA, f.msg_type);
}
