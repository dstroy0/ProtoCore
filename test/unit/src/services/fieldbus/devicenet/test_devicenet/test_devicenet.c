// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DeviceNet link adaptation (services/fieldbus/devicenet/devicenet.h).
//
// The DeviceNet CAN Identifier Fields table of ODVA gives each message group its part of the 11-bit identifiers: Group
// 1 0x000-0x3FF, Group 2 0x400-0x5FF, Group 3 0x600-0x7BF, Group 4 0x7C0-0x7EF. The identifiers 0x7F0-0x7FF are not
// valid. The case test_group_ranges_match_the_identifier_allocation has the first and the last identifier of each
// group. An identifier out of its group is the identifier of another message on the bus.

#include "services/fieldbus/devicenet/devicenet.h"
#include "shared/can/can.h"

#include <unity.h>

static embed_u8 devicenet_work[16]; // the borrow an entry takes; Devicenet never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// The published group bases and the field widths behind them.
void test_published_constants(void)
{
    TEST_ASSERT_EQUAL_HEX32(0x000u, DEVICENET_G1_BASE);
    TEST_ASSERT_EQUAL_HEX32(0x400u, DEVICENET_G2_BASE);
    TEST_ASSERT_EQUAL_HEX32(0x600u, DEVICENET_G3_BASE);
    TEST_ASSERT_EQUAL_HEX32(0x7C0u, DEVICENET_G4_BASE);
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, DEVICENET_MAC_MASK); // MAC IDs are 6 bits, 0..63

    TEST_ASSERT_EQUAL_HEX8(0x80u, DEVICENET_HDR_FRAG);
    TEST_ASSERT_EQUAL_HEX8(0x40u, DEVICENET_HDR_XID);
    TEST_ASSERT_EQUAL_HEX8(0x00u, DEVICENET_FRAG_FIRST);
    TEST_ASSERT_EQUAL_HEX8(0x40u, DEVICENET_FRAG_MIDDLE);
    TEST_ASSERT_EQUAL_HEX8(0x80u, DEVICENET_FRAG_LAST);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, DEVICENET_FRAG_ACK);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, DEVICENET_FRAG_TYPE_MASK);
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, DEVICENET_FRAG_COUNT_MASK);
    // The type and count fields partition the octet.
    TEST_ASSERT_EQUAL_HEX8(0xFFu, DEVICENET_FRAG_TYPE_MASK | DEVICENET_FRAG_COUNT_MASK);
    TEST_ASSERT_EQUAL_HEX8(0x00u, DEVICENET_FRAG_TYPE_MASK & DEVICENET_FRAG_COUNT_MASK);

    TEST_ASSERT_EQUAL_UINT8(3u, DEVICENET_G2_EXPLICIT_RESPONSE);
    TEST_ASSERT_EQUAL_UINT8(4u, DEVICENET_G2_UNCONNECTED_EXPLICIT_REQ);
    TEST_ASSERT_EQUAL_UINT8(5u, DEVICENET_G2_POLL_COMMAND);
    TEST_ASSERT_EQUAL_UINT8(7u, DEVICENET_G2_DUP_MAC_CHECK);
}

// Each group's first and last identifier, computed from the bit layout:
//
// ```
//   Group 1  0 MsgID(4) MAC(6)  -> lowest (0,0) = 0x000, highest (15,63) = (15<<6)|63 = 0x3FF
//   Group 2  10 MAC(6) MsgID(3) -> lowest (0,0) = 0x400, highest (7,63)  = 0x400|(63<<3)|7 = 0x5FF
//   Group 3  11 MsgID(3) MAC(6) -> lowest (0,0) = 0x600, highest (6,63)  = 0x600|(6<<6)|63 = 0x7BF
//   Group 4  11111 MsgID(6)     -> lowest 0     = 0x7C0, highest 0x2F    = 0x7EF
// ```
void test_group_ranges_match_the_identifier_allocation(void)
{
    struct
    {
        DeviceNetGroup group;
        embed_u8 msg_id;
        embed_u8 mac_id;
        embed_u32 id;
    } static const EDGES[] = {
        {DEVICENET_GROUP_1, 0, 0, 0x000u},  {DEVICENET_GROUP_1, 15, 63, 0x3FFu},  {DEVICENET_GROUP_2, 0, 0, 0x400u},
        {DEVICENET_GROUP_2, 7, 63, 0x5FFu}, {DEVICENET_GROUP_3, 0, 0, 0x600u},    {DEVICENET_GROUP_3, 6, 63, 0x7BFu},
        {DEVICENET_GROUP_4, 0, 0, 0x7C0u},  {DEVICENET_GROUP_4, 0x2F, 0, 0x7EFu},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(EDGES) / EMBED_SIZEOF(EDGES[0]); i++)
    {
        embed_u32 id = 0xFFFFFFFFu;
        DevicenetV.encode_id_args.id = &id;
        DevicenetV.encode_id_args.group = EDGES[i].group;
        DevicenetV.encode_id_args.msg_id = EDGES[i].msg_id;
        DevicenetV.encode_id_args.mac_id = EDGES[i].mac_id;
        Devicenet.encode_id(devicenet_work);
        TEST_ASSERT_TRUE_MESSAGE(DevicenetV.ok, "encode refused a legal identifier");
        TEST_ASSERT_EQUAL_HEX32(EDGES[i].id, id);

        DeviceNetId out;
        DevicenetV.decode_id_args.can_id = id;
        DevicenetV.decode_id_args.out = &out;
        Devicenet.decode_id(devicenet_work);
        TEST_ASSERT_TRUE(DevicenetV.ok);
        TEST_ASSERT_EQUAL_INT_MESSAGE(EDGES[i].group, out.group, "identifier decoded into the wrong group");
        TEST_ASSERT_EQUAL_UINT8(EDGES[i].msg_id, out.msg_id);
        if (EDGES[i].group != DEVICENET_GROUP_4) // Group 4 carries no MAC id
        {
            TEST_ASSERT_EQUAL_UINT8(EDGES[i].mac_id, out.mac_id);
        }
    }
}

// Group 3's published range ends at 0x7BF. Thus message id 7 has no identifier: 0x600 | (7 << 6) is
// 0x7C0, which the allocation gives to Group 4. Encoding it would put the frame in another group's
// range, where a Group 4 receiver would answer it.
void test_group_three_message_id_seven_has_no_identifier(void)
{
    embed_u32 id = 0;
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_3;
    DevicenetV.encode_id_args.msg_id = 6;
    DevicenetV.encode_id_args.mac_id = 63;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x7BFu, id); // the top of Group 3

    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_3;
    DevicenetV.encode_id_args.msg_id = 7;
    DevicenetV.encode_id_args.mac_id = 0;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_3;
    DevicenetV.encode_id_args.msg_id = 7;
    DevicenetV.encode_id_args.mac_id = 63;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
}

// Everything the encoder emits must decode back to the group, message id and MAC id it was given.
void test_identifier_round_trip(void)
{
    for (embed_u32 msg = 0; msg <= 15u; msg++)
    {
        for (embed_u32 mac = 0; mac <= 63u; mac += 7u)
        {
            embed_u32 id;
            DeviceNetId out;
            DevicenetV.encode_id_args.id = &id;
            DevicenetV.encode_id_args.group = DEVICENET_GROUP_1;
            DevicenetV.encode_id_args.msg_id = (embed_u8)msg;
            DevicenetV.encode_id_args.mac_id = (embed_u8)mac;
            Devicenet.encode_id(devicenet_work);
            TEST_ASSERT_TRUE(DevicenetV.ok);
            TEST_ASSERT_TRUE(id <= 0x3FFu);
            DevicenetV.decode_id_args.can_id = id;
            DevicenetV.decode_id_args.out = &out;
            Devicenet.decode_id(devicenet_work);
            TEST_ASSERT_TRUE(DevicenetV.ok);
            TEST_ASSERT_EQUAL_INT(DEVICENET_GROUP_1, out.group);
            TEST_ASSERT_EQUAL_UINT8((embed_u8)msg, out.msg_id);
            TEST_ASSERT_EQUAL_UINT8((embed_u8)mac, out.mac_id);
        }
    }
    for (embed_u32 msg = 0; msg <= 7u; msg++)
    {
        for (embed_u32 mac = 0; mac <= 63u; mac += 7u)
        {
            embed_u32 id;
            DeviceNetId out;
            DevicenetV.encode_id_args.id = &id;
            DevicenetV.encode_id_args.group = DEVICENET_GROUP_2;
            DevicenetV.encode_id_args.msg_id = (embed_u8)msg;
            DevicenetV.encode_id_args.mac_id = (embed_u8)mac;
            Devicenet.encode_id(devicenet_work);
            TEST_ASSERT_TRUE(DevicenetV.ok);
            TEST_ASSERT_TRUE(id >= 0x400u && id <= 0x5FFu);
            DevicenetV.decode_id_args.can_id = id;
            DevicenetV.decode_id_args.out = &out;
            Devicenet.decode_id(devicenet_work);
            TEST_ASSERT_TRUE(DevicenetV.ok);
            TEST_ASSERT_EQUAL_INT(DEVICENET_GROUP_2, out.group);
            TEST_ASSERT_EQUAL_UINT8((embed_u8)msg, out.msg_id);
            TEST_ASSERT_EQUAL_UINT8((embed_u8)mac, out.mac_id);
        }
    }
    for (embed_u32 msg = 0; msg <= 6u; msg++)
    {
        for (embed_u32 mac = 0; mac <= 63u; mac += 7u)
        {
            embed_u32 id;
            DeviceNetId out;
            DevicenetV.encode_id_args.id = &id;
            DevicenetV.encode_id_args.group = DEVICENET_GROUP_3;
            DevicenetV.encode_id_args.msg_id = (embed_u8)msg;
            DevicenetV.encode_id_args.mac_id = (embed_u8)mac;
            Devicenet.encode_id(devicenet_work);
            TEST_ASSERT_TRUE(DevicenetV.ok);
            TEST_ASSERT_TRUE(id >= 0x600u && id <= 0x7BFu);
            DevicenetV.decode_id_args.can_id = id;
            DevicenetV.decode_id_args.out = &out;
            Devicenet.decode_id(devicenet_work);
            TEST_ASSERT_TRUE(DevicenetV.ok);
            TEST_ASSERT_EQUAL_INT(DEVICENET_GROUP_3, out.group);
            TEST_ASSERT_EQUAL_UINT8((embed_u8)msg, out.msg_id);
            TEST_ASSERT_EQUAL_UINT8((embed_u8)mac, out.mac_id);
        }
    }
    for (embed_u32 msg = 0; msg <= 0x2Fu; msg++)
    {
        embed_u32 id;
        DeviceNetId out;
        DevicenetV.encode_id_args.id = &id;
        DevicenetV.encode_id_args.group = DEVICENET_GROUP_4;
        DevicenetV.encode_id_args.msg_id = (embed_u8)msg;
        DevicenetV.encode_id_args.mac_id = 0;
        Devicenet.encode_id(devicenet_work);
        TEST_ASSERT_TRUE(DevicenetV.ok);
        TEST_ASSERT_TRUE(id >= 0x7C0u && id <= 0x7EFu);
        DevicenetV.decode_id_args.can_id = id;
        DevicenetV.decode_id_args.out = &out;
        Devicenet.decode_id(devicenet_work);
        TEST_ASSERT_TRUE(DevicenetV.ok);
        TEST_ASSERT_EQUAL_INT(DEVICENET_GROUP_4, out.group);
        TEST_ASSERT_EQUAL_UINT8((embed_u8)msg, out.msg_id);
    }
}

// The Duplicate MAC ID Check message every node sends at power-up: Group 2, message id 7, carrying
// the node's own MAC id. MAC 63 lands on 0x400 | (63 << 3) | 7 = 0x5FF, the top of Group 2.
void test_duplicate_mac_id_check_identifier(void)
{
    embed_u32 id = 0;
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_2;
    DevicenetV.encode_id_args.msg_id = DEVICENET_G2_DUP_MAC_CHECK;
    DevicenetV.encode_id_args.mac_id = 0;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x407u, id);

    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_2;
    DevicenetV.encode_id_args.msg_id = DEVICENET_G2_DUP_MAC_CHECK;
    DevicenetV.encode_id_args.mac_id = 63;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x5FFu, id);

    // A master's explicit request to slave MAC 5: 0x400 | (5 << 3) | 4 = 0x42C.
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_2;
    DevicenetV.encode_id_args.msg_id = DEVICENET_G2_UNCONNECTED_EXPLICIT_REQ;
    DevicenetV.encode_id_args.mac_id = 5;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x42Cu, id);
    // The slave's response on message id 3: 0x400 | (5 << 3) | 3 = 0x42B.
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_2;
    DevicenetV.encode_id_args.msg_id = DEVICENET_G2_EXPLICIT_RESPONSE;
    DevicenetV.encode_id_args.mac_id = 5;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x42Bu, id);
}

// Identifiers 0x7F0-0x7FF are outside every group and are refused, as are out-of-range fields.
void test_invalid_identifiers_and_fields(void)
{
    DeviceNetId out;
    DevicenetV.decode_id_args.can_id = 0x7EFu;
    DevicenetV.decode_id_args.out = &out;
    Devicenet.decode_id(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    DevicenetV.decode_id_args.can_id = 0x7F0u;
    DevicenetV.decode_id_args.out = &out;
    Devicenet.decode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.decode_id_args.can_id = 0x7FFu;
    DevicenetV.decode_id_args.out = &out;
    Devicenet.decode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.decode_id_args.can_id = 0x600u;
    DevicenetV.decode_id_args.out = EMBED_NULL;
    Devicenet.decode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);

    embed_u32 id;
    DevicenetV.encode_id_args.id = EMBED_NULL;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_1;
    DevicenetV.encode_id_args.msg_id = 0;
    DevicenetV.encode_id_args.mac_id = 0;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_1;
    DevicenetV.encode_id_args.msg_id = 0;
    DevicenetV.encode_id_args.mac_id = 64;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok); // MAC is 6 bits
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_1;
    DevicenetV.encode_id_args.msg_id = 16;
    DevicenetV.encode_id_args.mac_id = 0;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok); // Group 1 msg id is 4 bits
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_2;
    DevicenetV.encode_id_args.msg_id = 8;
    DevicenetV.encode_id_args.mac_id = 0;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok); // Group 2 msg id is 3 bits
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = DEVICENET_GROUP_4;
    DevicenetV.encode_id_args.msg_id = 0x30u;
    DevicenetV.encode_id_args.mac_id = 0;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok); // Group 4 tops out at 0x2F
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = (DeviceNetGroup)0;
    DevicenetV.encode_id_args.msg_id = 0;
    DevicenetV.encode_id_args.mac_id = 0;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = (DeviceNetGroup)5;
    DevicenetV.encode_id_args.msg_id = 0;
    DevicenetV.encode_id_args.mac_id = 0;
    Devicenet.encode_id(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
}

// The explicit-message header octet is FRAG | XID | MAC id, with the MAC clipped to its 6 bits.
void test_message_header_octet(void)
{
    DevicenetV.msg_header_args.frag = EMBED_FALSE;
    DevicenetV.msg_header_args.xid = EMBED_FALSE;
    DevicenetV.msg_header_args.mac_id = 0;
    Devicenet.msg_header(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, DevicenetV.value);
    DevicenetV.msg_header_args.frag = EMBED_FALSE;
    DevicenetV.msg_header_args.xid = EMBED_FALSE;
    DevicenetV.msg_header_args.mac_id = 5;
    Devicenet.msg_header(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x05u, DevicenetV.value);
    DevicenetV.msg_header_args.frag = EMBED_FALSE;
    DevicenetV.msg_header_args.xid = EMBED_TRUE;
    DevicenetV.msg_header_args.mac_id = 5;
    Devicenet.msg_header(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x45u, DevicenetV.value);
    DevicenetV.msg_header_args.frag = EMBED_TRUE;
    DevicenetV.msg_header_args.xid = EMBED_FALSE;
    DevicenetV.msg_header_args.mac_id = 5;
    Devicenet.msg_header(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x85u, DevicenetV.value);
    DevicenetV.msg_header_args.frag = EMBED_TRUE;
    DevicenetV.msg_header_args.xid = EMBED_TRUE;
    DevicenetV.msg_header_args.mac_id = 5;
    Devicenet.msg_header(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0xC5u, DevicenetV.value);
    DevicenetV.msg_header_args.frag = EMBED_FALSE;
    DevicenetV.msg_header_args.xid = EMBED_FALSE;
    DevicenetV.msg_header_args.mac_id = 63;
    Devicenet.msg_header(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, DevicenetV.value);
    // A MAC id wider than six bits cannot reach the flag bits.
    DevicenetV.msg_header_args.frag = EMBED_FALSE;
    DevicenetV.msg_header_args.xid = EMBED_FALSE;
    DevicenetV.msg_header_args.mac_id = 0xFF;
    Devicenet.msg_header(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, DevicenetV.value);
}

// The fragmentation octet is type in the top two bits, a modulo-64 count in the low six.
void test_fragmentation_octet(void)
{
    DevicenetV.frag_octet_args.type = DEVICENET_FRAG_FIRST;
    DevicenetV.frag_octet_args.count = 0;
    Devicenet.frag_octet(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, DevicenetV.value);
    DevicenetV.frag_octet_args.type = DEVICENET_FRAG_MIDDLE;
    DevicenetV.frag_octet_args.count = 1;
    Devicenet.frag_octet(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x41u, DevicenetV.value);
    DevicenetV.frag_octet_args.type = DEVICENET_FRAG_LAST;
    DevicenetV.frag_octet_args.count = 2;
    Devicenet.frag_octet(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x82u, DevicenetV.value);
    DevicenetV.frag_octet_args.type = DEVICENET_FRAG_ACK;
    DevicenetV.frag_octet_args.count = 63;
    Devicenet.frag_octet(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, DevicenetV.value);
    // Neither field can overflow into the other.
    DevicenetV.frag_octet_args.type = DEVICENET_FRAG_LAST;
    DevicenetV.frag_octet_args.count = 64;
    Devicenet.frag_octet(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x80u, DevicenetV.value);
    DevicenetV.frag_octet_args.type = 0x3Fu;
    DevicenetV.frag_octet_args.count = 63;
    Devicenet.frag_octet(devicenet_work);
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, DevicenetV.value);
}

// A whole explicit message in one frame: the header octet then the CIP request, with FRAG clear.
// The body is a Get_Attribute_Single for the Identity Object's Vendor ID.
void test_single_frame_explicit_message(void)
{
    static const embed_u8 CIP[6] = {0x0E, 0x02, 0x20, 0x01, 0x24, 0x01};
    CanFrame f;
    DevicenetV.build_explicit_args.out = &f;
    DevicenetV.build_explicit_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_explicit_args.msg_id = DEVICENET_G2_UNCONNECTED_EXPLICIT_REQ;
    DevicenetV.build_explicit_args.mac_id = 5;
    DevicenetV.build_explicit_args.body = CIP;
    DevicenetV.build_explicit_args.body_len = EMBED_SIZEOF(CIP);
    Devicenet.build_explicit(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x42Cu, f.id);
    TEST_ASSERT_FALSE(f.extended);
    TEST_ASSERT_FALSE(f.rtr);
    TEST_ASSERT_EQUAL_UINT8(7u, f.dlc);       // 1 header octet + 6 body octets
    TEST_ASSERT_EQUAL_HEX8(0x05u, f.data[0]); // FRAG clear, XID clear, MAC 5
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CIP, f.data + 1, 6);

    // The header octet plus the body must fit the 8-octet CAN payload.
    static const embed_u8 SEVEN[7] = {1, 2, 3, 4, 5, 6, 7};
    DevicenetV.build_explicit_args.out = &f;
    DevicenetV.build_explicit_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_explicit_args.msg_id = 4;
    DevicenetV.build_explicit_args.mac_id = 5;
    DevicenetV.build_explicit_args.body = SEVEN;
    DevicenetV.build_explicit_args.body_len = 7;
    Devicenet.build_explicit(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_UINT8(8u, f.dlc);
    static const embed_u8 EIGHT[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    DevicenetV.build_explicit_args.out = &f;
    DevicenetV.build_explicit_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_explicit_args.msg_id = 4;
    DevicenetV.build_explicit_args.mac_id = 5;
    DevicenetV.build_explicit_args.body = EIGHT;
    DevicenetV.build_explicit_args.body_len = 8;
    Devicenet.build_explicit(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);

    DevicenetV.build_explicit_args.out = &f;
    DevicenetV.build_explicit_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_explicit_args.msg_id = 4;
    DevicenetV.build_explicit_args.mac_id = 5;
    DevicenetV.build_explicit_args.body = EMBED_NULL;
    DevicenetV.build_explicit_args.body_len = 0;
    Devicenet.build_explicit(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_UINT8(1u, f.dlc);
    DevicenetV.build_explicit_args.out = EMBED_NULL;
    DevicenetV.build_explicit_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_explicit_args.msg_id = 4;
    DevicenetV.build_explicit_args.mac_id = 5;
    DevicenetV.build_explicit_args.body = CIP;
    DevicenetV.build_explicit_args.body_len = 6;
    Devicenet.build_explicit(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_explicit_args.out = &f;
    DevicenetV.build_explicit_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_explicit_args.msg_id = 4;
    DevicenetV.build_explicit_args.mac_id = 5;
    DevicenetV.build_explicit_args.body = EMBED_NULL;
    DevicenetV.build_explicit_args.body_len = 3;
    Devicenet.build_explicit(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_explicit_args.out = &f;
    DevicenetV.build_explicit_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_explicit_args.msg_id = 8;
    DevicenetV.build_explicit_args.mac_id = 5;
    DevicenetV.build_explicit_args.body = CIP;
    DevicenetV.build_explicit_args.body_len = 6;
    Devicenet.build_explicit(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok); // bad msg id
}

// A fragment frame is header octet + fragmentation octet + up to 6 data octets: the two overhead
// octets are what cap the payload at 6 and not 7.
void test_fragment_frame_layout(void)
{
    static const embed_u8 SIX[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    CanFrame f;
    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_TRUE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 0;
    DevicenetV.build_fragment_args.data = SIX;
    DevicenetV.build_fragment_args.data_len = EMBED_SIZEOF(SIX);
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x42Cu, f.id);
    TEST_ASSERT_EQUAL_UINT8(8u, f.dlc);
    TEST_ASSERT_EQUAL_HEX8(0xC5u, f.data[0]); // FRAG | XID | MAC 5
    TEST_ASSERT_EQUAL_HEX8(0x00u, f.data[1]); // FIRST, count 0
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SIX, f.data + 2, 6);

    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_LAST;
    DevicenetV.build_fragment_args.frag_count = 3;
    DevicenetV.build_fragment_args.data = SIX;
    DevicenetV.build_fragment_args.data_len = 2;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_UINT8(4u, f.dlc);
    TEST_ASSERT_EQUAL_HEX8(0x85u, f.data[0]); // FRAG set, XID clear
    TEST_ASSERT_EQUAL_HEX8(0x83u, f.data[1]); // LAST, count 3

    static const embed_u8 SEVEN[7] = {1, 2, 3, 4, 5, 6, 7};
    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 0;
    DevicenetV.build_fragment_args.data = SEVEN;
    DevicenetV.build_fragment_args.data_len = 7;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = 0x10u;
    DevicenetV.build_fragment_args.frag_count = 0;
    DevicenetV.build_fragment_args.data = SIX;
    DevicenetV.build_fragment_args.data_len = 6;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 64;
    DevicenetV.build_fragment_args.data = SIX;
    DevicenetV.build_fragment_args.data_len = 6;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 0;
    DevicenetV.build_fragment_args.data = EMBED_NULL;
    DevicenetV.build_fragment_args.data_len = 4;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.out = EMBED_NULL;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 0;
    DevicenetV.build_fragment_args.data = SIX;
    DevicenetV.build_fragment_args.data_len = 6;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 8;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 0;
    DevicenetV.build_fragment_args.data = SIX;
    DevicenetV.build_fragment_args.data_len = 6;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
}

// A message with FRAG clear is complete in one frame, and the reassembled body excludes the header
// octet.
void test_unfragmented_message_completes_immediately(void)
{
    static const embed_u8 BODY[5] = {0x05, 0x0E, 0x02, 0x20, 0x01}; // header octet + 4 body octets
    DeviceNetFragRx rx;
    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = BODY;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(BODY);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_COMPLETE, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT16(4u, rx.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BODY + 1, rx.buf, 4);

    // A header octet alone is a complete, empty message.
    static const embed_u8 BARE[1] = {0x05};
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = BARE;
    DevicenetV.frag_feed_args.body_len = 1;
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_COMPLETE, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT16(0u, rx.len);

    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = BODY;
    DevicenetV.frag_feed_args.body_len = 0;
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_IGNORED, DevicenetV.frag);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = EMBED_NULL;
    DevicenetV.frag_feed_args.body_len = 5;
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_IGNORED, DevicenetV.frag);
    DevicenetV.frag_feed_args.rx = EMBED_NULL;
    DevicenetV.frag_feed_args.body = BODY;
    DevicenetV.frag_feed_args.body_len = 5;
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_IGNORED, DevicenetV.frag);
    DevicenetV.frag_reset_args.rx = EMBED_NULL;
    Devicenet.frag_reset(devicenet_work); // must not fault
}

// A fragmented message: the fragment counts must run 0, 1, 2, ... and the reassembled body is the
// concatenation of the data after each fragmentation octet. What the builder splits, the
// reassembler must rejoin.
void test_fragmented_message_reassembly(void)
{
    static const embed_u8 SRC[14] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                     0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D};
    CanFrame f;
    DeviceNetFragRx rx;
    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);

    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 0;
    DevicenetV.build_fragment_args.data = SRC;
    DevicenetV.build_fragment_args.data_len = 6;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = f.data;
    DevicenetV.frag_feed_args.body_len = f.dlc;
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, DevicenetV.frag);
    TEST_ASSERT_TRUE(rx.active);
    TEST_ASSERT_EQUAL_UINT8(1u, rx.next_count);

    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_MIDDLE;
    DevicenetV.build_fragment_args.frag_count = 1;
    DevicenetV.build_fragment_args.data = SRC + 6;
    DevicenetV.build_fragment_args.data_len = 6;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = f.data;
    DevicenetV.frag_feed_args.body_len = f.dlc;
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_PROGRESS, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT8(2u, rx.next_count);

    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 4;
    DevicenetV.build_fragment_args.mac_id = 5;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_LAST;
    DevicenetV.build_fragment_args.frag_count = 2;
    DevicenetV.build_fragment_args.data = SRC + 12;
    DevicenetV.build_fragment_args.data_len = 2;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = f.data;
    DevicenetV.frag_feed_args.body_len = f.dlc;
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_COMPLETE, DevicenetV.frag);
    TEST_ASSERT_FALSE(rx.active);
    TEST_ASSERT_EQUAL_UINT16(14u, rx.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SRC, rx.buf, 14);
}

// A count that skips, a middle or last fragment with no first one, and an acknowledge fragment are
// each handled without letting the wrong octets into the reassembled body.
void test_reassembly_refusals(void)
{
    static const embed_u8 FIRST[8] = {0x85, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    static const embed_u8 MIDDLE_1[8] = {0x85, 0x41, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC};
    static const embed_u8 MIDDLE_2[4] = {0x85, 0x42, 0xDD, 0xEE};
    static const embed_u8 LAST_2[4] = {0x85, 0x82, 0xDD, 0xEE};
    DeviceNetFragRx rx;

    // A middle fragment with no first one is an error.
    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = MIDDLE_1;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(MIDDLE_1);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_ERR, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT16(0u, rx.len);

    // A last fragment with no first one is an error too.
    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = LAST_2;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(LAST_2);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_ERR, DevicenetV.frag);

    // A skipped count aborts the message and not splicing the wrong octets in.
    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = FIRST;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(FIRST);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, DevicenetV.frag);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = MIDDLE_2;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(MIDDLE_2);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_ERR, DevicenetV.frag);
    TEST_ASSERT_FALSE(rx.active);
    TEST_ASSERT_EQUAL_UINT16(0u, rx.len);

    // FRAG set with no fragmentation octet at all.
    static const embed_u8 STUB[1] = {0x85};
    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = STUB;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(STUB);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_ERR, DevicenetV.frag);

    // An acknowledge fragment is flow control and contributes no data.
    static const embed_u8 ACK[2] = {0x85, 0xC1};
    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = FIRST;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(FIRST);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, DevicenetV.frag);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = ACK;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(ACK);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_IGNORED, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT16(6u, rx.len); // unchanged by the acknowledge
    TEST_ASSERT_TRUE(rx.active);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = MIDDLE_1;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(MIDDLE_1);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_PROGRESS, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT16(12u, rx.len);
}

// A new first fragment restarts the message: whatever the previous, abandoned one accumulated
// is discarded and not prefixed onto the new body.
void test_a_new_first_fragment_restarts_the_message(void)
{
    static const embed_u8 FIRST[8] = {0x85, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    static const embed_u8 FIRST_AGAIN[4] = {0x85, 0x00, 0xAA, 0xBB};
    static const embed_u8 LAST_1[4] = {0x85, 0x81, 0xCC, 0xDD};
    DeviceNetFragRx rx;

    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = FIRST;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(FIRST);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT16(6u, rx.len);

    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = FIRST_AGAIN;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(FIRST_AGAIN);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT16(2u, rx.len);
    TEST_ASSERT_EQUAL_HEX8(0xAAu, rx.buf[0]);

    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = LAST_1;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(LAST_1);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_COMPLETE, DevicenetV.frag);
    static const embed_u8 WANT[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    TEST_ASSERT_EQUAL_UINT16(4u, rx.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, rx.buf, 4);
}

// The count is modulo 64. Thus a long message wraps 63 -> 0 and not stalling.
void test_fragment_count_wraps_at_sixty_four(void)
{
    static const embed_u8 FIRST_63[4] = {0x85, 0x3F, 0x11, 0x22}; // FIRST with count 63
    static const embed_u8 MIDDLE_0[4] = {0x85, 0x40, 0x33, 0x44}; // MIDDLE with count 0
    static const embed_u8 LAST_1[4] = {0x85, 0x81, 0x55, 0x66};
    DeviceNetFragRx rx;
    DevicenetV.frag_reset_args.rx = &rx;
    Devicenet.frag_reset(devicenet_work);

    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = FIRST_63;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(FIRST_63);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT8(0u, rx.next_count); // (63 + 1) mod 64
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = MIDDLE_0;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(MIDDLE_0);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_PROGRESS, DevicenetV.frag);
    TEST_ASSERT_EQUAL_UINT8(1u, rx.next_count);
    DevicenetV.frag_feed_args.rx = &rx;
    DevicenetV.frag_feed_args.body = LAST_1;
    DevicenetV.frag_feed_args.body_len = EMBED_SIZEOF(LAST_1);
    Devicenet.frag_feed(devicenet_work);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_COMPLETE, DevicenetV.frag);
    static const embed_u8 WANT[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    TEST_ASSERT_EQUAL_UINT16(6u, rx.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, rx.buf, 6);
}

static DeviceNetFragResult feed(DeviceNetFragRx *rx, const embed_u8 *body, embed_u8 len)
{
    DevicenetV.frag_feed_args.rx = rx;
    DevicenetV.frag_feed_args.body = body;
    DevicenetV.frag_feed_args.body_len = len;
    Devicenet.frag_feed(devicenet_work);
    return DevicenetV.frag;
}

// A message that fills the buffer is whole. One more octet ends the reassembly, in a middle and in a last fragment.
void test_a_message_past_the_buffer_is_refused(void)
{
    static const embed_u8 TYPES[2] = {DEVICENET_FRAG_MIDDLE, DEVICENET_FRAG_LAST};
    static embed_u8 body[2u + 0xFFu - 2u];
    for (embed_word i = 0u; i < 2u; i++)
    {
        for (embed_word extra = 0u; extra < 2u; extra++)
        {
            DeviceNetFragRx rx = {0};
            body[0] = DEVICENET_HDR_FRAG;
            body[1] = DEVICENET_FRAG_FIRST;
            TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, feed(&rx, body, 2u));
            embed_word left = PROTOCORE_DEVICENET_MSG_MAX;
            embed_u8 count = 1u;
            while (left > 200u)
            {
                body[1] = (embed_u8)(DEVICENET_FRAG_MIDDLE | (count++ & DEVICENET_FRAG_COUNT_MASK));
                TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_PROGRESS, feed(&rx, body, 102u));
                left -= 100u;
            }
            body[1] = (embed_u8)(TYPES[i] | (count & DEVICENET_FRAG_COUNT_MASK));
            const DeviceNetFragResult whole = i == 0u ? DEVICENET_FRAG_PROGRESS : DEVICENET_FRAG_COMPLETE;
            TEST_ASSERT_EQUAL_INT(extra == 0u ? whole : DEVICENET_FRAG_ERR,
                                  feed(&rx, body, (embed_u8)(2u + left + extra)));
            TEST_ASSERT_EQUAL_UINT16(extra == 0u ? PROTOCORE_DEVICENET_MSG_MAX : 0u, rx.len);
        }
    }
}

// A fragment can have no data. A last fragment out of sequence ends the reassembly, and a reset takes no EMBED_NULL.
void test_empty_fragments_and_a_last_one_out_of_sequence(void)
{
    static const embed_u8 FIRST[2] = {DEVICENET_HDR_FRAG, DEVICENET_FRAG_FIRST};
    static const embed_u8 MIDDLE[2] = {DEVICENET_HDR_FRAG, DEVICENET_FRAG_MIDDLE | 1u};
    static const embed_u8 LAST[2] = {DEVICENET_HDR_FRAG, DEVICENET_FRAG_LAST | 2u};
    DeviceNetFragRx rx = {0};
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, feed(&rx, FIRST, EMBED_SIZEOF(FIRST)));
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_PROGRESS, feed(&rx, MIDDLE, EMBED_SIZEOF(MIDDLE)));
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_COMPLETE, feed(&rx, LAST, EMBED_SIZEOF(LAST)));
    TEST_ASSERT_EQUAL_UINT16(0u, rx.len);
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_STARTED, feed(&rx, FIRST, EMBED_SIZEOF(FIRST)));
    TEST_ASSERT_EQUAL_INT(DEVICENET_FRAG_ERR, feed(&rx, LAST, EMBED_SIZEOF(LAST)));
    TEST_ASSERT_FALSE(rx.active);
    DevicenetV.frag_reset_args.rx = EMBED_NULL;
    Devicenet.frag_reset(devicenet_work);
}

// Each operand of a fragment out of its range gives no frame.
void test_each_operand_of_a_fragment_out_of_range(void)
{
    static const embed_u8 DATA[7] = {0};
    CanFrame f;
    DevicenetV.build_fragment_args.out = &f;
    DevicenetV.build_fragment_args.group = DEVICENET_GROUP_2;
    DevicenetV.build_fragment_args.msg_id = 3u;
    DevicenetV.build_fragment_args.mac_id = 5u;
    DevicenetV.build_fragment_args.xid = EMBED_FALSE;
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 0u;
    DevicenetV.build_fragment_args.data = EMBED_NULL;
    DevicenetV.build_fragment_args.data_len = 0u;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_TRUE(DevicenetV.ok);
    TEST_ASSERT_EQUAL_UINT8(2u, f.dlc);
    DevicenetV.build_fragment_args.data_len = 1u;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.data = DATA;
    DevicenetV.build_fragment_args.data_len = EMBED_SIZEOF(DATA);
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.data_len = 6u;
    DevicenetV.build_fragment_args.frag_type = 0x20u;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.frag_type = DEVICENET_FRAG_FIRST;
    DevicenetV.build_fragment_args.frag_count = 0x40u;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.frag_count = 0u;
    DevicenetV.build_fragment_args.mac_id = 64u;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
    DevicenetV.build_fragment_args.out = EMBED_NULL;
    Devicenet.build_fragment(devicenet_work);
    TEST_ASSERT_FALSE(DevicenetV.ok);
}
