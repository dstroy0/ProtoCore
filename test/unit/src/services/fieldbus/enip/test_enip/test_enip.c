// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the EtherNet/IP encapsulation codec (services/fieldbus/enip/enip.h).
//
// The source is the ODVA EtherNet/IP specification, Volume 2 chapter 2. It gives an encapsulation header of 24 octets,
// and each field of it is little-endian. It also gives the command codes and the item types of the Common Packet
// Format. RegisterSession is the first message that an originator sends. The case test_register_session_octets compares
// its 28 octets with the table of the fields.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/enip/enip.h"

#include <unity.h>

static embed_u8 enip_work[16]; // the borrow an entry takes; Enip never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static const embed_u8 CTX[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

// Volume 2 chapter 2 command-code and CPF item-type registries, and the fixed header width.
void test_published_registry_values(void)
{
    TEST_ASSERT_EQUAL_size_t(24u, (embed_word)EIP_HEADER_SIZE);

    TEST_ASSERT_EQUAL_HEX16(0x0004u, EIP_CMD_LIST_SERVICES);
    TEST_ASSERT_EQUAL_HEX16(0x0063u, EIP_CMD_LIST_IDENTITY);
    TEST_ASSERT_EQUAL_HEX16(0x0064u, EIP_CMD_LIST_INTERFACES);
    TEST_ASSERT_EQUAL_HEX16(0x0065u, EIP_CMD_REGISTER_SESSION);
    TEST_ASSERT_EQUAL_HEX16(0x0066u, EIP_CMD_UNREGISTER_SESSION);
    TEST_ASSERT_EQUAL_HEX16(0x006Fu, EIP_CMD_SEND_RR_DATA);
    TEST_ASSERT_EQUAL_HEX16(0x0070u, EIP_CMD_SEND_UNIT_DATA);
    TEST_ASSERT_EQUAL_HEX32(0x00000000u, EIP_STATUS_SUCCESS);

    TEST_ASSERT_EQUAL_HEX16(0x0000u, EIP_CPF_NULL);
    TEST_ASSERT_EQUAL_HEX16(0x000Cu, EIP_CPF_LIST_IDENTITY);
    TEST_ASSERT_EQUAL_HEX16(0x00A1u, EIP_CPF_CONNECTED_ADDRESS);
    TEST_ASSERT_EQUAL_HEX16(0x00B1u, EIP_CPF_CONNECTED_DATA);
    TEST_ASSERT_EQUAL_HEX16(0x00B2u, EIP_CPF_UNCONNECTED_DATA);
}

// RegisterSession, laid out from the header field table:
//
// ```
//   [0..1]   command        0x0065 little-endian -> 65 00
//   [2..3]   length         4 octets of command data -> 04 00
//   [4..7]   session handle 0 (the target assigns it in the reply)
//   [8..11]  status         0
//   [12..19] sender context echoed verbatim by the target
//   [20..23] options        0
//   [24..25] protocol version 1 -> 01 00
//   [26..27] options flags    0 -> 00 00
// ```
void test_register_session_octets(void)
{
    static const embed_u8 WANT[28] = {
        0x65, 0x00,                                     // command
        0x04, 0x00,                                     // length
        0x00, 0x00, 0x00, 0x00,                         // session handle
        0x00, 0x00, 0x00, 0x00,                         // status
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // sender context
        0x00, 0x00, 0x00, 0x00,                         // options
        0x01, 0x00,                                     // protocol version
        0x00, 0x00,                                     // options flags
    };
    embed_u8 buf[64];
    EnipV.build_register_session_args.buf = buf;
    EnipV.build_register_session_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_register_session_args.sender_context = CTX;
    Enip.build_register_session(enip_work);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), EnipV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    // A null context is the same request with eight zero octets.
    static const embed_u8 ZEROS[8] = {0};
    EnipV.build_register_session_args.buf = buf;
    EnipV.build_register_session_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_register_session_args.sender_context = EMBED_NULL;
    Enip.build_register_session(enip_work);
    TEST_ASSERT_EQUAL_size_t(28u, EnipV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ZEROS, buf + 12, 8);
}

// UnRegisterSession and ListIdentity have no data after the header. UnRegisterSession names the session that it
// closes. An originator sends ListIdentity before it has a session.
void test_headers_without_command_data(void)
{
    embed_u8 buf[64];

    EnipV.build_unregister_session_args.buf = buf;
    EnipV.build_unregister_session_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_unregister_session_args.session_handle = 0x11223344u;
    EnipV.build_unregister_session_args.sender_context = CTX;
    Enip.build_unregister_session(enip_work);
    TEST_ASSERT_EQUAL_size_t(24u, EnipV.n);
    static const embed_u8 UNREG[8] = {0x66, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(UNREG, buf, EMBED_SIZEOF(UNREG)); // command, length 0, handle little-endian

    EnipV.build_list_identity_args.buf = buf;
    EnipV.build_list_identity_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_list_identity_args.sender_context = CTX;
    Enip.build_list_identity(enip_work);
    TEST_ASSERT_EQUAL_size_t(24u, EnipV.n);
    static const embed_u8 LISTID[8] = {0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LISTID, buf, EMBED_SIZEOF(LISTID));
}

// SendRRData wraps an unconnected CIP message in the Common Packet Format:
//
// ```
//   interface handle(4)=0, timeout(2), item count(2)=2,
//   Null Address item   { type 0x0000, length 0 },
//   Unconnected Data item { type 0x00B2, length = CIP octets }, then the CIP message.
// ```
//
// With a 4-octet CIP request the command data is 4+2+2+4+4+4 = 20 octets. Thus length is 0x0014.
void test_send_rr_data_common_packet_format(void)
{
    static const embed_u8 CIP[4] = {0x0E, 0x03, 0x20, 0x01};
    // The header has SendRRData, 20 octets of command data, the session handle 0x87654321 and the status. The sender
    // context of 8 octets and the options follow. The data has the interface handle of CIP, a timeout of 10 s and a
    // count of two items. The Null Address item has no octets, and the Unconnected Data item has the 4 octets of the
    // CIP message.
    static const embed_u8 WANT[44] = {
        0x6F, 0x00,                                     //
        0x14, 0x00,                                     //
        0x21, 0x43, 0x65, 0x87,                         //
        0x00, 0x00, 0x00, 0x00,                         //
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, //
        0x00, 0x00, 0x00, 0x00,                         //
        0x00, 0x00, 0x00, 0x00,                         //
        0x0A, 0x00,                                     //
        0x02, 0x00,                                     //
        0x00, 0x00, 0x00, 0x00,                         //
        0xB2, 0x00, 0x04, 0x00,                         //
        0x0E, 0x03, 0x20, 0x01,                         //
    };
    embed_u8 buf[64];
    EnipV.build_send_rr_data_args.buf = buf;
    EnipV.build_send_rr_data_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_send_rr_data_args.session_handle = 0x87654321u;
    EnipV.build_send_rr_data_args.sender_context = CTX;
    EnipV.build_send_rr_data_args.timeout = 10;
    EnipV.build_send_rr_data_args.cip = CIP;
    EnipV.build_send_rr_data_args.cip_len = EMBED_SIZEOF(CIP);
    Enip.build_send_rr_data(enip_work);
    embed_word n = EnipV.n;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    // The reply extractor walks the same CPF and hands back exactly the CIP octets.
    EipHeader h;
    const embed_u8 *data = EMBED_NULL;
    embed_word data_len = 0;
    EnipV.parse_args.buf = buf;
    EnipV.parse_args.len = n;
    EnipV.parse_args.out = &h;
    EnipV.parse_args.data = &data;
    EnipV.parse_args.data_len = &data_len;
    Enip.parse(enip_work);
    TEST_ASSERT_TRUE(EnipV.ok);
    TEST_ASSERT_EQUAL_HEX16(EIP_CMD_SEND_RR_DATA, h.command);
    TEST_ASSERT_EQUAL_HEX32(0x87654321u, h.session_handle);
    TEST_ASSERT_EQUAL_size_t(20u, data_len);

    const embed_u8 *cip = EMBED_NULL;
    embed_word cip_len = 0;
    EnipV.parse_send_rr_data_args.data = data;
    EnipV.parse_send_rr_data_args.data_len = data_len;
    EnipV.parse_send_rr_data_args.cip = &cip;
    EnipV.parse_send_rr_data_args.cip_len = &cip_len;
    Enip.parse_send_rr_data(enip_work);
    TEST_ASSERT_TRUE(EnipV.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(CIP), cip_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CIP, cip, EMBED_SIZEOF(CIP));
}

// Each header field comes back from a parse of the message with the same value. The target must echo the eight octets
// of the context, because an originator uses them to match a reply to its request.
void test_header_round_trip(void)
{
    EipHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    h.command = EIP_CMD_SEND_UNIT_DATA;
    h.session_handle = 0xDEADBEEFu;
    h.status = 0x00000064u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (h.sender_context), .src = (CTX), .bytes = (8));
    h.options = 0xA5A5A5A5u;

    static const embed_u8 DATA[3] = {0xAA, 0xBB, 0xCC};
    embed_u8 buf[64];
    EnipV.build_args.buf = buf;
    EnipV.build_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_args.h = &h;
    EnipV.build_args.data = DATA;
    EnipV.build_args.data_len = EMBED_SIZEOF(DATA);
    Enip.build(enip_work);
    embed_word n = EnipV.n;
    TEST_ASSERT_EQUAL_size_t(27u, n);

    EipHeader got;
    const embed_u8 *data = EMBED_NULL;
    embed_word data_len = 0;
    EnipV.parse_args.buf = buf;
    EnipV.parse_args.len = n;
    EnipV.parse_args.out = &got;
    EnipV.parse_args.data = &data;
    EnipV.parse_args.data_len = &data_len;
    Enip.parse(enip_work);
    TEST_ASSERT_TRUE(EnipV.ok);
    TEST_ASSERT_EQUAL_HEX16(h.command, got.command);
    TEST_ASSERT_EQUAL_UINT16(3u, got.length);
    TEST_ASSERT_EQUAL_HEX32(h.session_handle, got.session_handle);
    TEST_ASSERT_EQUAL_HEX32(h.status, got.status);
    TEST_ASSERT_EQUAL_HEX32(h.options, got.options);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CTX, got.sender_context, 8);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(DATA), data_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, data, EMBED_SIZEOF(DATA));
}

// The parse refuses a header whose Length is past the octets that arrived. Thus it gives no data past the end of the
// buffer.
void test_parse_refuses_a_truncated_message(void)
{
    static const embed_u8 DATA[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    EipHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    h.command = EIP_CMD_SEND_RR_DATA;

    embed_u8 buf[64];
    EnipV.build_args.buf = buf;
    EnipV.build_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_args.h = &h;
    EnipV.build_args.data = DATA;
    EnipV.build_args.data_len = EMBED_SIZEOF(DATA);
    Enip.build(enip_work);
    embed_word n = EnipV.n;
    TEST_ASSERT_EQUAL_size_t(32u, n);

    EipHeader got;
    EnipV.parse_args.buf = buf;
    EnipV.parse_args.len = n;
    EnipV.parse_args.out = &got;
    EnipV.parse_args.data = EMBED_NULL;
    EnipV.parse_args.data_len = EMBED_NULL;
    Enip.parse(enip_work);
    TEST_ASSERT_TRUE(EnipV.ok);
    EnipV.parse_args.buf = buf;
    EnipV.parse_args.len = n - 1;
    EnipV.parse_args.out = &got;
    EnipV.parse_args.data = EMBED_NULL;
    EnipV.parse_args.data_len = EMBED_NULL;
    Enip.parse(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok); // one octet short
    EnipV.parse_args.buf = buf;
    EnipV.parse_args.len = 23;
    EnipV.parse_args.out = &got;
    EnipV.parse_args.data = EMBED_NULL;
    EnipV.parse_args.data_len = EMBED_NULL;
    Enip.parse(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok); // shorter than the header
    EnipV.parse_args.buf = EMBED_NULL;
    EnipV.parse_args.len = n;
    EnipV.parse_args.out = &got;
    EnipV.parse_args.data = EMBED_NULL;
    EnipV.parse_args.data_len = EMBED_NULL;
    Enip.parse(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
}

// A ListIdentity reply item, laid out from Volume 2's identity-item field table:
//
// ```
//   protocol version(2), CIP socket address(16), vendor id(2), device type(2), product code(2),
//   revision major(1) minor(1), status(2), serial number(4), name length(1), name, state(1).
// ```
//
// Vendor 1 is Rockwell Automation in the ODVA vendor-ID registry and device type 0x000C is the
// Communications Adapter profile. Thus this is a plausible reply as well as a well-formed one.
void test_list_identity_item(void)
{
    static const embed_u8 NAME[6] = {'1', '7', '5', '6', '-', 'E'};
    embed_u8 item[34 + EMBED_SIZEOF(NAME)];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (item), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(item)));
    item[0] = 0x01;
    item[1] = 0x00; // protocol version 1
    // item[2..17] is the 16-octet socket address; left zero, the codec does not reinterpret it.
    item[18] = 0x01;
    item[19] = 0x00; // vendor id 1
    item[20] = 0x0C;
    item[21] = 0x00; // device type 0x000C
    item[22] = 0x34;
    item[23] = 0x12; // product code 0x1234
    item[24] = 0x02; // revision major
    item[25] = 0x05; // revision minor
    item[26] = 0x30;
    item[27] = 0x00; // status 0x0030
    item[28] = 0x78;
    item[29] = 0x56;
    item[30] = 0x34;
    item[31] = 0x12; // serial 0x12345678 little-endian
    item[32] = (embed_u8)EMBED_SIZEOF(NAME);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (item + 33), .src = (NAME), .bytes = (EMBED_SIZEOF(NAME)));
    item[33 + EMBED_SIZEOF(NAME)] = 0x03; // device state

    // The CPF block: item count, then the item's type, length and body.
    embed_u8 block[6 + EMBED_SIZEOF(item)];
    block[0] = 0x01;
    block[1] = 0x00;
    block[2] = 0x0C;
    block[3] = 0x00;
    block[4] = (embed_u8)(EMBED_SIZEOF(item) & 0xFF);
    block[5] = (embed_u8)(EMBED_SIZEOF(item) >> 8);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (block + 6), .src = (item), .bytes = (EMBED_SIZEOF(item)));

    EipIdentity id;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&id), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(id)));
    EnipV.parse_list_identity_args.data = block;
    EnipV.parse_list_identity_args.data_len = EMBED_SIZEOF(block);
    EnipV.parse_list_identity_args.out = &id;
    Enip.parse_list_identity(enip_work);
    TEST_ASSERT_TRUE(EnipV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0001u, id.protocol_version);
    TEST_ASSERT_EQUAL_HEX16(0x0001u, id.vendor_id);
    TEST_ASSERT_EQUAL_HEX16(0x000Cu, id.device_type);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, id.product_code);
    TEST_ASSERT_EQUAL_HEX8(0x02u, id.revision_major);
    TEST_ASSERT_EQUAL_HEX8(0x05u, id.revision_minor);
    TEST_ASSERT_EQUAL_HEX16(0x0030u, id.status);
    TEST_ASSERT_EQUAL_HEX32(0x12345678u, id.serial_number);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)EMBED_SIZEOF(NAME), id.product_name_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NAME, (const embed_u8 *)id.product_name, EMBED_SIZEOF(NAME));
    TEST_ASSERT_EQUAL_HEX8(0x03u, id.state);

    // The parse refuses an item that ends inside the name.
    block[4] = 33;
    EnipV.parse_list_identity_args.data = block;
    EnipV.parse_list_identity_args.data_len = EMBED_SIZEOF(block);
    EnipV.parse_list_identity_args.out = &id;
    Enip.parse_list_identity(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
}

// The walk refuses a CPF block with no item of the type that the caller asks for.
void test_cpf_walk_refuses_a_missing_item(void)
{
    // interface handle(4) + timeout(2) + count(2)=1 + a Connected Data item with two octets.
    static const embed_u8 DATA[16] = {
        0x00, 0x00, 0x00, 0x00, // interface handle
        0x00, 0x00,             // timeout
        0x01, 0x00,             // one item
        0xB1, 0x00, 0x02, 0x00, // Connected Data item, length 2
        0xAA, 0xBB,             //
        0x00, 0x00,             // two octets after the last item, and they are no item
    };
    const embed_u8 *cip = (const embed_u8 *)1;
    embed_word cip_len = 99;
    EnipV.parse_send_rr_data_args.data = DATA;
    EnipV.parse_send_rr_data_args.data_len = 14;
    EnipV.parse_send_rr_data_args.cip = &cip;
    EnipV.parse_send_rr_data_args.cip_len = &cip_len;
    Enip.parse_send_rr_data(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);

    // The walk also refuses an item with a length past the block.
    static const embed_u8 OVERRUN[12] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0xB2, 0x00, 0xFF, 0x00};
    EnipV.parse_send_rr_data_args.data = OVERRUN;
    EnipV.parse_send_rr_data_args.data_len = EMBED_SIZEOF(OVERRUN);
    EnipV.parse_send_rr_data_args.cip = &cip;
    EnipV.parse_send_rr_data_args.cip_len = &cip_len;
    Enip.parse_send_rr_data(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);

    EnipV.parse_send_rr_data_args.data = DATA;
    EnipV.parse_send_rr_data_args.data_len = 7;
    EnipV.parse_send_rr_data_args.cip = &cip;
    EnipV.parse_send_rr_data_args.cip_len = &cip_len;
    Enip.parse_send_rr_data(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok); // shorter than the CPF preamble
}

// A buffer that cannot hold header plus command data yields 0 and not a partial message.
void test_builders_refuse_a_short_buffer(void)
{
    embed_u8 buf[64];
    static const embed_u8 CIP[4] = {0x0E, 0x03, 0x20, 0x01};

    EnipV.build_register_session_args.buf = buf;
    EnipV.build_register_session_args.cap = 27;
    EnipV.build_register_session_args.sender_context = CTX;
    Enip.build_register_session(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_register_session_args.buf = buf;
    EnipV.build_register_session_args.cap = 28;
    EnipV.build_register_session_args.sender_context = CTX;
    Enip.build_register_session(enip_work);
    TEST_ASSERT_EQUAL_size_t(28u, EnipV.n);
    EnipV.build_list_identity_args.buf = buf;
    EnipV.build_list_identity_args.cap = 23;
    EnipV.build_list_identity_args.sender_context = CTX;
    Enip.build_list_identity(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_send_rr_data_args.buf = buf;
    EnipV.build_send_rr_data_args.cap = 43;
    EnipV.build_send_rr_data_args.session_handle = 1u;
    EnipV.build_send_rr_data_args.sender_context = CTX;
    EnipV.build_send_rr_data_args.timeout = 10;
    EnipV.build_send_rr_data_args.cip = CIP;
    EnipV.build_send_rr_data_args.cip_len = EMBED_SIZEOF(CIP);
    Enip.build_send_rr_data(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_send_rr_data_args.buf = buf;
    EnipV.build_send_rr_data_args.cap = 44;
    EnipV.build_send_rr_data_args.session_handle = 1u;
    EnipV.build_send_rr_data_args.sender_context = CTX;
    EnipV.build_send_rr_data_args.timeout = 10;
    EnipV.build_send_rr_data_args.cip = CIP;
    EnipV.build_send_rr_data_args.cip_len = EMBED_SIZEOF(CIP);
    Enip.build_send_rr_data(enip_work);
    TEST_ASSERT_EQUAL_size_t(44u, EnipV.n);
    EnipV.build_send_rr_data_args.buf = buf;
    EnipV.build_send_rr_data_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_send_rr_data_args.session_handle = 1u;
    EnipV.build_send_rr_data_args.sender_context = CTX;
    EnipV.build_send_rr_data_args.timeout = 10;
    EnipV.build_send_rr_data_args.cip = EMBED_NULL;
    EnipV.build_send_rr_data_args.cip_len = 4;
    Enip.build_send_rr_data(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);

    EipHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    EnipV.build_args.buf = EMBED_NULL;
    EnipV.build_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_args.h = &h;
    EnipV.build_args.data = EMBED_NULL;
    EnipV.build_args.data_len = 0;
    Enip.build(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_args.buf = buf;
    EnipV.build_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_args.h = EMBED_NULL;
    EnipV.build_args.data = EMBED_NULL;
    EnipV.build_args.data_len = 0;
    Enip.build(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_args.buf = buf;
    EnipV.build_args.cap = EMBED_SIZEOF(buf);
    EnipV.build_args.h = &h;
    EnipV.build_args.data = EMBED_NULL;
    EnipV.build_args.data_len = 4;
    Enip.build(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
}

// A message with no context of the sender has eight octets of zero there. Each builder gives 0 for each capacity below
// its message.
void test_builders_with_no_sender_context(void)
{
    static const embed_u8 ZERO[8] = {0};
    static const embed_word SIZE[4] = {28u, 24u, 40u, 24u};
    void (*const EACH[4])(const embed_u8 *) = {Enip.build_register_session, Enip.build_unregister_session,
                                               Enip.build_send_rr_data, Enip.build_list_identity};
    embed_u8 buf[64];
    for (embed_word k = 0u; k < 4u; k++)
    {
        for (embed_word cap = 0u; cap <= EMBED_SIZEOF(buf); cap++)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0xA5, .bytes = EMBED_SIZEOF(buf));
            EnipV.build_register_session_args = (EnipBuildRegisterSessionArgs){.buf = buf, .cap = cap};
            EnipV.build_unregister_session_args = (EnipBuildUnregisterSessionArgs){.buf = buf, .cap = cap};
            EnipV.build_send_rr_data_args = (EnipBuildSendRrDataArgs){.buf = buf, .cap = cap};
            EnipV.build_list_identity_args = (EnipBuildListIdentityArgs){.buf = buf, .cap = cap};
            EACH[k](enip_work);
            TEST_ASSERT_EQUAL_size_t(cap < SIZE[k] ? 0u : SIZE[k], EnipV.n);
        }
        TEST_ASSERT_EQUAL_UINT8_ARRAY(ZERO, buf + 12, EMBED_SIZEOF(ZERO));
    }
}

// The length field of the header has 16 bits, and the length of the message must fit it.
void test_a_payload_past_the_length_field_is_refused(void)
{
    static embed_u8 cip[0x10000];
    static embed_u8 buf[0x10100];
    EipHeader h = {.command = EIP_CMD_SEND_RR_DATA};
    EnipV.build_args =
        (EnipBuildArgs){.buf = buf, .cap = EMBED_SIZEOF(buf), .h = &h, .data = cip, .data_len = EMBED_SIZEOF(cip) - 1u};
    Enip.build(enip_work);
    TEST_ASSERT_EQUAL_size_t((embed_word)EIP_HEADER_SIZE + 0xFFFFu, EnipV.n);
    EnipV.build_args.data_len = EMBED_SIZEOF(cip);
    Enip.build(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_args.data_len = 1u;
    EnipV.build_args.data = EMBED_NULL;
    Enip.build(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_args.h = EMBED_NULL;
    Enip.build(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);

    EnipV.build_send_rr_data_args =
        (EnipBuildSendRrDataArgs){.buf = buf, .cap = EMBED_SIZEOF(buf), .cip = cip, .cip_len = 0xFFFFu - 16u};
    Enip.build_send_rr_data(enip_work);
    TEST_ASSERT_EQUAL_size_t((embed_word)EIP_HEADER_SIZE + 0xFFFFu, EnipV.n);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[3]);
    EnipV.build_send_rr_data_args.cip_len++;
    Enip.build_send_rr_data(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_send_rr_data_args.cip = EMBED_NULL;
    Enip.build_send_rr_data(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
    EnipV.build_send_rr_data_args.buf = EMBED_NULL;
    Enip.build_send_rr_data(enip_work);
    TEST_ASSERT_EQUAL_size_t(0u, EnipV.n);
}

// Each reader gives its answer with no place for the optional results, and refuses an absent operand.
void test_readers_with_absent_operands(void)
{
    embed_u8 buf[24] = {0};
    EipHeader h;
    EnipV.parse_args = (EnipParseArgs){.buf = buf, .len = EMBED_SIZEOF(buf), .out = &h};
    Enip.parse(enip_work);
    TEST_ASSERT_TRUE(EnipV.ok);
    EnipV.parse_args.out = EMBED_NULL;
    Enip.parse(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
    EnipV.parse_args = (EnipParseArgs){.buf = EMBED_NULL, .len = EMBED_SIZEOF(buf), .out = &h};
    Enip.parse(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);

    // One item: unconnected data with one octet.
    static const embed_u8 RR[13] = {0, 0, 0, 0, 0, 0, 1, 0, 0xB2, 0x00, 1, 0, 0x55};
    EnipV.parse_send_rr_data_args = (EnipParseSendRrDataArgs){.data = RR, .data_len = EMBED_SIZEOF(RR)};
    Enip.parse_send_rr_data(enip_work);
    TEST_ASSERT_TRUE(EnipV.ok);
    // Each length below the whole message is an error.
    for (embed_word len = 0u; len < EMBED_SIZEOF(RR); len++)
    {
        EnipV.parse_send_rr_data_args.data_len = len;
        Enip.parse_send_rr_data(enip_work);
        TEST_ASSERT_FALSE(EnipV.ok);
    }
    EnipV.parse_send_rr_data_args = (EnipParseSendRrDataArgs){.data = EMBED_NULL, .data_len = EMBED_SIZEOF(RR)};
    Enip.parse_send_rr_data(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
}

// An identity item comes behind another item. Each length below the whole message is an error, and so is an item that
// is too short for its fields or for its name.
void test_an_identity_that_ends_early_is_refused(void)
{
    embed_u8 msg[2 + 4 + 1 + 4 + 36] = {2, 0, 0x99, 0, 1, 0, 0x77, 0x0C, 0, 36, 0};
    embed_u8 *const item = msg + 11;
    EipIdentity id;
    item[32] = 2u; // the length of the name
    item[33] = 'P';
    item[34] = 'C';
    item[35] = 3u; // the state
    EnipV.parse_list_identity_args =
        (EnipParseListIdentityArgs){.data = msg, .data_len = EMBED_SIZEOF(msg), .out = &id};
    Enip.parse_list_identity(enip_work);
    TEST_ASSERT_TRUE(EnipV.ok);
    TEST_ASSERT_EQUAL_UINT8(2u, id.product_name_len);
    TEST_ASSERT_EQUAL_UINT8(3u, id.state);
    for (embed_word len = 0u; len < EMBED_SIZEOF(msg); len++)
    {
        EnipV.parse_list_identity_args.data_len = len;
        Enip.parse_list_identity(enip_work);
        TEST_ASSERT_FALSE(EnipV.ok);
    }
    EnipV.parse_list_identity_args.data_len = EMBED_SIZEOF(msg);
    msg[7] = 0x0Du; // no item is an identity
    Enip.parse_list_identity(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
    msg[7] = 0x0Cu;
    item[32] = 3u; // the name takes the place of the state
    Enip.parse_list_identity(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
    msg[9] = 32u; // the item ends before the length of the name
    Enip.parse_list_identity(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
    EnipV.parse_list_identity_args.out = EMBED_NULL;
    Enip.parse_list_identity(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
    EnipV.parse_list_identity_args =
        (EnipParseListIdentityArgs){.data = EMBED_NULL, .data_len = EMBED_SIZEOF(msg), .out = &id};
    Enip.parse_list_identity(enip_work);
    TEST_ASSERT_FALSE(EnipV.ok);
}
