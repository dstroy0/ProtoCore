// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Bluetooth ATT codec and the GATT characteristic bridge
// (services/radio/ble_gatt/ble_gatt.h).
//
// test_core_spec_att_pdu_layout is the load-bearing case. The Bluetooth Core Specification, Vol 3
// Part F, gives each ATT PDU a one-octet Attribute Opcode from the sec 3.4.8 opcode summary
// (Error Response 0x01, Read Request 0x0A, Read Response 0x0B, Write Request 0x12, Write Response
// 0x13, Handle Value Notification 0x1B) followed by fixed fields, and every multi-octet field
// including the Attribute Handle goes on the wire least significant octet first. Handle 0x0025
// written 0x25 0x00 and not 0x00 0x25 is what makes the difference between addressing the intended
// attribute and addressing an unrelated one.
//
// The Core Specification is not an IETF document and is not cached in this repository. Thus the
// opcode and error-code values were checked against the published spec's own numbering as it is
// reproduced in an independent implementation of it. The characteristic property bits are the
// Vol 3 Part G sec 3.3.1.1 Characteristic Properties field, and 0x2A37 / 0x2A6E are Bluetooth SIG
// assigned numbers (Heart Rate Measurement, Temperature).

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "services/radio/ble_gatt/ble_gatt.h"

#include <unity.h>

static embed_u8 ble_gatt_work[16]; // the borrow an entry takes; BleGatt never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Vol 3 Part F sec 3.4.8: opcode first, then the PDU's fixed fields, the Attribute Handle
// little-endian. Handle 0x1234 makes both octets distinct. Thus an endianness slip cannot pass.
void test_core_spec_att_pdu_layout(void)
{
    embed_u8 out[16];

    // Read Request: [0x0A][handle:2]
    static const embed_u8 READ_REQ[] = {0x0A, 0x34, 0x12};
    embed_word ble_gatt_n = BleGatt.att_read_req(ble_gatt_work, 0x1234, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(READ_REQ), ble_gatt_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(READ_REQ, out, EMBED_SIZEOF(READ_REQ));

    // Read Response: [0x0B][value...] - no handle, the request already named it
    static const embed_u8 VAL[3] = {0xDE, 0xAD, 0xBE};
    static const embed_u8 READ_RSP[] = {0x0B, 0xDE, 0xAD, 0xBE};
    ble_gatt_n = BleGatt.att_read_rsp(ble_gatt_work, VAL, EMBED_SIZEOF(VAL), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(READ_RSP), ble_gatt_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(READ_RSP, out, EMBED_SIZEOF(READ_RSP));

    // Write Request: [0x12][handle:2][value...]
    static const embed_u8 WRITE_REQ[] = {0x12, 0x34, 0x12, 0xDE, 0xAD, 0xBE};
    ble_gatt_n = BleGatt.att_write_req(ble_gatt_work, 0x1234, VAL, EMBED_SIZEOF(VAL), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WRITE_REQ), ble_gatt_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WRITE_REQ, out, EMBED_SIZEOF(WRITE_REQ));

    // Handle Value Notification: [0x1B][handle:2][value...] - the same shape under another opcode
    static const embed_u8 NOTIFY[] = {0x1B, 0x34, 0x12, 0xDE, 0xAD, 0xBE};
    ble_gatt_n = BleGatt.att_notify(ble_gatt_work, 0x1234, VAL, EMBED_SIZEOF(VAL), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(NOTIFY), ble_gatt_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NOTIFY, out, EMBED_SIZEOF(NOTIFY));

    // Error Response: [0x01][request opcode][handle:2][error code], five octets, always
    // (Vol 3 Part F sec 3.4.1.1). 0x0A is the Attribute Not Found error code.
    static const embed_u8 ERROR_RSP[] = {0x01, 0x0A, 0x34, 0x12, 0x0A};
    ble_gatt_n = BleGatt.att_error_rsp(ble_gatt_work, ATT_OP_READ_REQ, 0x1234, 0x0A, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(ERROR_RSP), ble_gatt_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ERROR_RSP, out, EMBED_SIZEOF(ERROR_RSP));
}

// The opcode constants this codec emits are the spec's own numbering.
void test_core_spec_opcode_values(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x01, ATT_OP_ERROR_RSP);
    TEST_ASSERT_EQUAL_HEX8(0x0A, ATT_OP_READ_REQ);
    TEST_ASSERT_EQUAL_HEX8(0x0B, ATT_OP_READ_RSP);
    TEST_ASSERT_EQUAL_HEX8(0x12, ATT_OP_WRITE_REQ);
    TEST_ASSERT_EQUAL_HEX8(0x13, ATT_OP_WRITE_RSP);
    TEST_ASSERT_EQUAL_HEX8(0x1B, ATT_OP_HANDLE_VALUE_NTF);

    // Vol 3 Part F sec 3.3.1 splits the opcode into a 6-bit Method with the Command Flag at bit 6
    // and the Authentication Signature Flag at bit 7. Thus every request and response above has both
    // high bits clear.
    static const embed_u8 OPS[] = {ATT_OP_ERROR_RSP, ATT_OP_READ_REQ,  ATT_OP_READ_RSP,
                                   ATT_OP_WRITE_REQ, ATT_OP_WRITE_RSP, ATT_OP_HANDLE_VALUE_NTF};
    for (embed_word i = 0; i < EMBED_SIZEOF(OPS); i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, OPS[i] & 0xC0);
    }
}

// Vol 3 Part G sec 3.3.1.1: the Characteristic Properties field is a bit field, one bit per
// permitted operation. Thus a characteristic that is both readable and notifiable carries both bits
// and no other.
void test_core_spec_characteristic_property_bits(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x02, GATT_PROP_READ);
    TEST_ASSERT_EQUAL_HEX8(0x04, GATT_PROP_WRITE_NR);
    TEST_ASSERT_EQUAL_HEX8(0x08, GATT_PROP_WRITE);
    TEST_ASSERT_EQUAL_HEX8(0x10, GATT_PROP_NOTIFY);
    TEST_ASSERT_EQUAL_HEX8(0x20, GATT_PROP_INDICATE);

    // Each names one distinct bit: no two overlap.
    static const embed_u8 BITS[] = {GATT_PROP_READ, GATT_PROP_WRITE_NR, GATT_PROP_WRITE, GATT_PROP_NOTIFY,
                                    GATT_PROP_INDICATE};
    embed_u8 seen = 0;
    for (embed_word i = 0; i < EMBED_SIZEOF(BITS); i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0, seen & BITS[i]);
        seen = (embed_u8)(seen | BITS[i]);
    }
    TEST_ASSERT_EQUAL_HEX8(0x3E, seen);
}

// A built PDU parses back to the fields it was built from: opcode, handle, and the value bounds.
void test_build_parse_round_trip(void)
{
    embed_u8 pdu[16];
    static const embed_u8 VAL[2] = {0x01, 0x02};
    AttPdu p;

    embed_word ble_gatt_n =
        BleGatt.att_write_req(ble_gatt_work, 0x0031, VAL, EMBED_SIZEOF(VAL), pdu, EMBED_SIZEOF(pdu));
    embed_word n = ble_gatt_n;
    embed_bool ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, pdu, n, &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_HEX8(ATT_OP_WRITE_REQ, p.opcode);
    TEST_ASSERT_EQUAL_HEX16(0x0031, p.handle);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(VAL), p.value_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(VAL, p.value, EMBED_SIZEOF(VAL));

    ble_gatt_n = BleGatt.att_notify(ble_gatt_work, 0xABCD, VAL, EMBED_SIZEOF(VAL), pdu, EMBED_SIZEOF(pdu));
    n = ble_gatt_n;
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, pdu, n, &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_HEX8(ATT_OP_HANDLE_VALUE_NTF, p.opcode);
    TEST_ASSERT_EQUAL_HEX16(0xABCD, p.handle);

    ble_gatt_n = BleGatt.att_read_req(ble_gatt_work, 0xFF01, pdu, EMBED_SIZEOF(pdu));
    n = ble_gatt_n;
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, pdu, n, &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_HEX16(0xFF01, p.handle);
    TEST_ASSERT_NULL(p.value);

    ble_gatt_n = BleGatt.att_error_rsp(ble_gatt_work, ATT_OP_WRITE_REQ, 0x0025, 0x03, pdu, EMBED_SIZEOF(pdu));
    n = ble_gatt_n; // 0x03 = Write Not Permitted
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, pdu, n, &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_HEX8(ATT_OP_ERROR_RSP, p.opcode);
    TEST_ASSERT_EQUAL_HEX8(ATT_OP_WRITE_REQ, p.req_op);
    TEST_ASSERT_EQUAL_HEX16(0x0025, p.handle);
    TEST_ASSERT_EQUAL_HEX8(0x03, p.error);

    ble_gatt_n = BleGatt.att_read_rsp(ble_gatt_work, VAL, EMBED_SIZEOF(VAL), pdu, EMBED_SIZEOF(pdu));
    n = ble_gatt_n;
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, pdu, n, &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_HEX8(ATT_OP_READ_RSP, p.opcode);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(VAL), p.value_len);
}

// A PDU shorter than its opcode's fixed fields is not that PDU: the handle would be read out of
// whatever follows the buffer.
void test_parse_refuses_a_truncated_pdu(void)
{
    AttPdu p;
    static const embed_u8 WRITE_NO_HANDLE[] = {ATT_OP_WRITE_REQ, 0x31};
    embed_bool ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, WRITE_NO_HANDLE, EMBED_SIZEOF(WRITE_NO_HANDLE), &p);
    TEST_ASSERT_FALSE(ble_gatt_ok);

    static const embed_u8 READ_NO_HANDLE[] = {ATT_OP_READ_REQ, 0x25};
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, READ_NO_HANDLE, EMBED_SIZEOF(READ_NO_HANDLE), &p);
    TEST_ASSERT_FALSE(ble_gatt_ok);

    static const embed_u8 NTF_NO_HANDLE[] = {ATT_OP_HANDLE_VALUE_NTF, 0x25};
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, NTF_NO_HANDLE, EMBED_SIZEOF(NTF_NO_HANDLE), &p);
    TEST_ASSERT_FALSE(ble_gatt_ok);

    static const embed_u8 ERR_SHORT[] = {ATT_OP_ERROR_RSP, ATT_OP_READ_REQ, 0x25};
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, ERR_SHORT, EMBED_SIZEOF(ERR_SHORT), &p);
    TEST_ASSERT_FALSE(ble_gatt_ok);

    static const embed_u8 NOTHING[1] = {0};
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, NOTHING, 0, &p);
    TEST_ASSERT_FALSE(ble_gatt_ok);
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, EMBED_NULL, 5, &p);
    TEST_ASSERT_FALSE(ble_gatt_ok);
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, NOTHING, 1, EMBED_NULL);
    TEST_ASSERT_FALSE(ble_gatt_ok);
}

// A PDU carrying only its fixed fields has no Attribute Value, and an opcode this codec does not
// know still reports its opcode with no fields read out of it.
void test_parse_value_absent_and_unknown_opcode(void)
{
    AttPdu p;
    static const embed_u8 WRITE_RSP[] = {ATT_OP_WRITE_RSP};
    embed_bool ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, WRITE_RSP, EMBED_SIZEOF(WRITE_RSP), &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_HEX8(ATT_OP_WRITE_RSP, p.opcode);
    TEST_ASSERT_NULL(p.value);
    TEST_ASSERT_EQUAL_size_t(0, p.value_len);

    static const embed_u8 READ_RSP_EMPTY[] = {ATT_OP_READ_RSP};
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, READ_RSP_EMPTY, EMBED_SIZEOF(READ_RSP_EMPTY), &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_NULL(p.value);

    static const embed_u8 WRITE_NO_VALUE[] = {ATT_OP_WRITE_REQ, 0x31, 0x00};
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, WRITE_NO_VALUE, EMBED_SIZEOF(WRITE_NO_VALUE), &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_HEX16(0x0031, p.handle);
    TEST_ASSERT_NULL(p.value);

    static const embed_u8 UNKNOWN[] = {0xFF, 0x01};
    ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, UNKNOWN, EMBED_SIZEOF(UNKNOWN), &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_HEX8(0xFF, p.opcode);
    TEST_ASSERT_EQUAL_HEX16(0x0000, p.handle);
    TEST_ASSERT_NULL(p.value);
}

// The parsed value points into the caller's own octets and not into a copy. Thus the codec owns
// no storage for it.
void test_parsed_value_points_into_the_input(void)
{
    AttPdu p;
    static const embed_u8 PDU[] = {ATT_OP_HANDLE_VALUE_NTF, 0x25, 0x00, 0xAA, 0xBB, 0xCC};
    embed_bool ble_gatt_ok = BleGatt.att_parse(ble_gatt_work, PDU, EMBED_SIZEOF(PDU), &p);
    TEST_ASSERT_TRUE(ble_gatt_ok);
    TEST_ASSERT_EQUAL_PTR(PDU + 3, p.value);
    TEST_ASSERT_EQUAL_size_t(3, p.value_len);
}

// Every builder writes whole PDUs only: a region shorter than the PDU, or a missing region or
// value, yields nothing and not a partial PDU the peer would misparse.
void test_builders_fail_closed(void)
{
    embed_u8 out[16];
    static const embed_u8 VAL[3] = {1, 2, 3};

    embed_word ble_gatt_n = BleGatt.att_read_req(ble_gatt_work, 0x0025, out, 2);
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);
    ble_gatt_n = BleGatt.att_read_req(ble_gatt_work, 0x0025, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);

    ble_gatt_n = BleGatt.att_read_rsp(ble_gatt_work, VAL, 3, out, 3);
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n); // needs 1 + 3
    ble_gatt_n = BleGatt.att_read_rsp(ble_gatt_work, VAL, 3, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);
    ble_gatt_n = BleGatt.att_read_rsp(ble_gatt_work, EMBED_NULL, 3, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);

    ble_gatt_n = BleGatt.att_write_req(ble_gatt_work, 0x0010, VAL, 3, out, 5);
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n); // needs 3 + 3
    ble_gatt_n = BleGatt.att_write_req(ble_gatt_work, 0x0010, VAL, 3, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);
    ble_gatt_n = BleGatt.att_write_req(ble_gatt_work, 0x0010, EMBED_NULL, 3, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);

    ble_gatt_n = BleGatt.att_notify(ble_gatt_work, 0x0010, VAL, 3, out, 5);
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);
    ble_gatt_n = BleGatt.att_error_rsp(ble_gatt_work, ATT_OP_READ_REQ, 0x0010, 0x0A, out, 4);
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);
    ble_gatt_n = BleGatt.att_error_rsp(ble_gatt_work, ATT_OP_READ_REQ, 0x0010, 0x0A, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);

    // A zero-length Attribute Value is legal: Vol 3 Part F sec 3.2.9 allows an attribute value of
    // length zero. Thus the PDU is just its fixed fields.
    ble_gatt_n = BleGatt.att_read_rsp(ble_gatt_work, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(1, ble_gatt_n);
    TEST_ASSERT_EQUAL_HEX8(ATT_OP_READ_RSP, out[0]);
    ble_gatt_n = BleGatt.att_write_req(ble_gatt_work, 0x0010, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(3, ble_gatt_n);
    TEST_ASSERT_EQUAL_HEX8(ATT_OP_WRITE_REQ, out[0]);
}

// The northbound view of a characteristic table: one JSON object per characteristic
// (RFC 8259 sec 4), the handle as a number, the 16-bit UUID as a lowercase 0x-prefixed string and
// the property bits as a number. 0x2A37 with Read|Notify is 0x02|0x10 = 0x12 = 18 decimal;
// 0x2A6E with Read alone is 2.
void test_characteristic_table_json(void)
{
    static const GattChar CHARS[2] = {{0x0025, 0x2A37, GATT_PROP_READ | GATT_PROP_NOTIFY},
                                      {0x0031, 0x2A6E, GATT_PROP_READ}};
    char out[160];
    embed_word ble_gatt_n = BleGatt.char_json(ble_gatt_work, CHARS, 2, out, EMBED_SIZEOF(out));
    const embed_word n = ble_gatt_n;
    TEST_ASSERT_EQUAL_STRING(
        "[{\"handle\":37,\"uuid\":\"0x2a37\",\"props\":18},{\"handle\":49,\"uuid\":\"0x2a6e\",\"props\":2}]", out);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), n);

    // An empty table gives the empty array, and not an empty string.
    ble_gatt_n = BleGatt.char_json(ble_gatt_work, EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(2, ble_gatt_n);
    TEST_ASSERT_EQUAL_STRING("[]", out);

    // The UUID field is always four hex digits. Thus a low assigned number keeps its leading zeros.
    static const GattChar ONE = {0x0001, 0x002A, GATT_PROP_WRITE};
    ble_gatt_n = BleGatt.char_json(ble_gatt_work, &ONE, 1, out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(ble_gatt_n > 0);
    TEST_ASSERT_EQUAL_STRING("[{\"handle\":1,\"uuid\":\"0x002a\",\"props\":8}]", out);
}

// The serializer writes the whole array or nothing: a truncated JSON array is not shorter data,
// it is unparseable.
void test_characteristic_table_json_fails_closed(void)
{
    static const GattChar CHARS[2] = {{0x0025, 0x2A37, GATT_PROP_READ | GATT_PROP_NOTIFY},
                                      {0x0031, 0x2A6E, GATT_PROP_READ}};
    char tiny[8];
    embed_word ble_gatt_n = BleGatt.char_json(ble_gatt_work, CHARS, 2, tiny, EMBED_SIZEOF(tiny));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);

    char out[64];
    ble_gatt_n = BleGatt.char_json(ble_gatt_work, CHARS, 1, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);
    ble_gatt_n = BleGatt.char_json(ble_gatt_work, CHARS, 1, out, 0);
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);
    ble_gatt_n = BleGatt.char_json(ble_gatt_work, EMBED_NULL, 1, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, ble_gatt_n);
}
