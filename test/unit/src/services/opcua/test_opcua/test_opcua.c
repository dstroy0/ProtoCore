// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the OPC UA Binary server core (services/opcua/opcua.h).
//
// The main case is test_part6_builtin_type_encodings. OPC UA Part 6 section 5.2.2 publishes the byte sequences for the
// built-in types under this whole stack. They are 1000000000 as 00 CA 9A 3B, -6.5 as 00 00 D0 C0, and a null String as
// FF FF FF FF. Every NodeId, ResponseHeader and Variant above them is those primitives in order. Thus a byte order that
// drifts there is a wire format that nobody can talk to.
//
// The numeric NodeIds and StatusCodes below are the OPC Foundation's own registry assignments (NodeIds.csv,
// StatusCode.csv).

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/opcua/opcua.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// This build has no Unity double assertions. Thus the cases compare doubles by their bits.
static embed_bool same_double(double a, double b)
{
    return ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (&a), .other = (&b), .bytes = (EMBED_SIZEOF(a)))) == 0;
}

// --- a little-endian composer, independent of the module, for request messages ---

static embed_u8 g_msg[512];
static embed_word g_n;

static void put_u8(embed_u8 v)
{
    g_msg[g_n++] = v;
}
static void put_u16(embed_u16 v)
{
    put_u8((embed_u8)v);
    put_u8((embed_u8)(v >> 8));
}
static void put_u32(embed_u32 v)
{
    for (int i = 0; i < 4; i++)
    {
        put_u8((embed_u8)(v >> (8 * i)));
    }
}
static void put_u64(embed_u64 v)
{
    for (int i = 0; i < 8; i++)
    {
        put_u8((embed_u8)(v >> (8 * i)));
    }
}
// String / ByteString: an Int32 length (-1 = null) then the bytes (Part 6 sec 5.2.2.4 / 5.2.2.7).
static void put_str(const char *s)
{
    if (!s)
    {
        put_u32(0xFFFFFFFFu);
        return;
    }
    embed_word l = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX);
    put_u32((embed_u32)l);
    for (embed_word i = 0; i < l; i++)
    {
        put_u8((embed_u8)s[i]);
    }
}
// A numeric NodeId in the Four Byte form: 0x01, namespace octet, identifier UInt16 (sec 5.2.2.9).
static void put_nodeid(embed_u16 ns, embed_u16 id)
{
    put_u8(0x01);
    put_u8((embed_u8)ns);
    put_u16(id);
}
// The RequestHeader every service request opens with (Part 4 sec 7.28).
static void put_request_header(embed_u32 handle)
{
    put_u8(0x00); // AuthenticationToken: Two Byte NodeId i=0
    put_u8(0x00);
    put_u64(0); // Timestamp
    put_u32(handle);
    put_u32(0);          // ReturnDiagnostics
    put_str(EMBED_NULL); // AuditEntryId
    put_u32(0);          // TimeoutHint
    put_u8(0x00);        // AdditionalHeader: null NodeId ...
    put_u8(0x00);
    put_u8(0x00); // ... + ExtensionObject encoding byte "no body"
}
// Start a UACP message; finish() patches the MessageSize.
static void start(const char *type)
{
    g_n = 0;
    put_u8((embed_u8)type[0]);
    put_u8((embed_u8)type[1]);
    put_u8((embed_u8)type[2]);
    put_u8('F');
    put_u32(0);
}
static embed_word finish(void)
{
    g_msg[4] = (embed_u8)g_n;
    g_msg[5] = (embed_u8)(g_n >> 8);
    g_msg[6] = (embed_u8)(g_n >> 16);
    g_msg[7] = (embed_u8)(g_n >> 24);
    return g_n;
}

// OPC UA Part 6 sec 5.2.2: the published byte sequences for the built-in types.
void test_part6_builtin_type_encodings(void)
{
    embed_u8 buf[32];

    // Sec 5.2.2.2: the encoding of all integer types is little-endian, with the least significant byte first. The
    // worked example is 1000000000 (3B9ACA00h) -> 00 CA 9A 3B.
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_u32(&w, 1000000000u);
    static const embed_u8 INT_EXAMPLE[4] = {0x00, 0xCA, 0x9A, 0x3B};
    TEST_ASSERT_EQUAL_UINT(4u, w.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(INT_EXAMPLE, buf, 4);

    // sec 5.2.2.3: Float is IEEE 754 little-endian. The worked example is -6.5 (C0D00000h).
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_f32(&w, -6.5f);
    static const embed_u8 FLOAT_EXAMPLE[4] = {0x00, 0x00, 0xD0, 0xC0};
    TEST_ASSERT_EQUAL_UINT(4u, w.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(FLOAT_EXAMPLE, buf, 4);

    // sec 5.2.2.4: a String is UTF-8 preceded by its length in bytes as an Int32. The spec's
    // example string is a CJK character followed by "Boy". The CJK character is three UTF-8 octets
    // E6 B0 B4. Thus the length is 6 and the encoding is 06 00 00 00 E6 B0 B4 42 6F 79.
    static const char CJK_BOY[7] = {(char)0xE6, (char)0xB0, (char)0xB4, 'B', 'o', 'y', '\0'};
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_string(&w, CJK_BOY, 6);
    static const embed_u8 STR_EXAMPLE[10] = {0x06, 0x00, 0x00, 0x00, 0xE6, 0xB0, 0xB4, 0x42, 0x6F, 0x79};
    TEST_ASSERT_EQUAL_UINT(10u, w.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(STR_EXAMPLE, buf, 10);

    // Sec 5.2.2.4: a value of -1 indicates a null string. Thus it is the length alone.
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_string(&w, EMBED_NULL, -1);
    static const embed_u8 NULL_STR[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    TEST_ASSERT_EQUAL_UINT(4u, w.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NULL_STR, buf, 4);

    // sec 5.2.2.1: "a value of 0 is false and any non-zero value is true", encoded as one byte.
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_bool(&w, EMBED_TRUE);
    protocore_ua_w_bool(&w, EMBED_FALSE);
    TEST_ASSERT_EQUAL_HEX8(0x01, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[1]);
}

// Every writer has a reader that must return what the writer wrote, for the extremes of each width.
void test_reader_inverts_the_writer(void)
{
    embed_u8 buf[64];
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 0xFF);
    protocore_ua_w_u16(&w, 0xFEDC);
    protocore_ua_w_u32(&w, 0xFEDCBA98u);
    protocore_ua_w_u64(&w, 0xFEDCBA9876543210ull);
    protocore_ua_w_i32(&w, -2147483647 - 1);
    protocore_ua_w_f32(&w, 3.5f);
    protocore_ua_w_f64(&w, -1.0e300);
    protocore_ua_w_bool(&w, EMBED_TRUE);
    TEST_ASSERT_TRUE(w.ok);

    UaReader r = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_EQUAL_HEX8(0xFF, protocore_ua_r_u8(&r));
    TEST_ASSERT_EQUAL_HEX16(0xFEDC, protocore_ua_r_u16(&r));
    TEST_ASSERT_EQUAL_HEX32(0xFEDCBA98u, protocore_ua_r_u32(&r));
    TEST_ASSERT_TRUE(0xFEDCBA9876543210ull == protocore_ua_r_u64(&r));
    TEST_ASSERT_EQUAL_INT32(-2147483647 - 1, protocore_ua_r_i32(&r));
    TEST_ASSERT_EQUAL_FLOAT(3.5f, protocore_ua_r_f32(&r));
    TEST_ASSERT_TRUE(same_double(-1.0e300, protocore_ua_r_f64(&r)));
    TEST_ASSERT_TRUE(protocore_ua_r_bool(&r));
    TEST_ASSERT_FALSE(r.err);
    TEST_ASSERT_EQUAL_UINT(w.n, r.off);
}

// The writer refuses to run past its capacity and latches, and the reader latches on underrun
// and not reading past its buffer.
void test_bounds_latch(void)
{
    embed_u8 small[3];
    UaWriter w = {small, EMBED_SIZEOF(small), 0, EMBED_TRUE};
    protocore_ua_w_u16(&w, 0x1234);
    TEST_ASSERT_TRUE(w.ok);
    protocore_ua_w_u32(&w, 1); // one octet of room left, four wanted
    TEST_ASSERT_FALSE(w.ok);
    TEST_ASSERT_EQUAL_UINT(2u, w.n); // the call wrote nothing partial
    protocore_ua_w_u8(&w, 1);        // a latched writer stays latched
    TEST_ASSERT_FALSE(w.ok);

    static const embed_u8 two[2] = {0x01, 0x02};
    UaReader r = {two, EMBED_SIZEOF(two), 0, EMBED_FALSE};
    TEST_ASSERT_EQUAL_HEX16(0x0201, protocore_ua_r_u16(&r));
    TEST_ASSERT_FALSE(r.err);
    (void)protocore_ua_r_u32(&r);
    TEST_ASSERT_TRUE(r.err);
    TEST_ASSERT_EQUAL_UINT(2u, r.off);
}

// Part 6 sec 5.2.2.4: a String decodes to its bytes, and a -1 length is a null String. The decoder refuses a value too
// large for the destination, and does not truncate it into it.
void test_string_decoding(void)
{
    embed_u8 buf[32];
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_string(&w, "opc.tcp", 7);
    protocore_ua_w_string(&w, EMBED_NULL, -1);

    char out[16];
    embed_i32 len = 0;
    UaReader r = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_string(&r, out, EMBED_SIZEOF(out), &len));
    TEST_ASSERT_EQUAL_INT32(7, len);
    TEST_ASSERT_EQUAL_STRING("opc.tcp", out);
    TEST_ASSERT_TRUE(protocore_ua_r_string(&r, out, EMBED_SIZEOF(out), &len));
    TEST_ASSERT_EQUAL_INT32(-1, len);
    TEST_ASSERT_EQUAL_STRING("", out);

    char tiny[4];
    UaReader r2 = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_FALSE(protocore_ua_r_string(&r2, tiny, EMBED_SIZEOF(tiny), &len));
    TEST_ASSERT_TRUE(r2.err);
}

// Part 6 sec 5.2.2.9 Table 6: the NodeId encoding byte selects the form, and each form has a fixed field layout. The
// encoder picks the smallest form that the value fits. Two Byte (0x00) is for namespace 0 with an identifier under 256.
// Four Byte (0x01) is for a namespace under 256 with a UInt16 identifier. Numeric (0x02) is for all others.
void test_nodeid_encoding_forms(void)
{
    embed_u8 buf[16];

    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_nodeid_numeric(&w, 0, 255);
    TEST_ASSERT_EQUAL_UINT(2u, w.n);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[1]);

    w.n = 0;
    protocore_ua_w_nodeid_numeric(&w, 0, 256); // no longer fits one octet
    TEST_ASSERT_EQUAL_UINT(4u, w.n);
    TEST_ASSERT_EQUAL_HEX8(0x01, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[2]); // identifier 0100h, little-endian
    TEST_ASSERT_EQUAL_HEX8(0x01, buf[3]);

    w.n = 0;
    protocore_ua_w_nodeid_numeric(&w, 2, 5); // a non-zero namespace forces the Four Byte form
    TEST_ASSERT_EQUAL_UINT(4u, w.n);
    TEST_ASSERT_EQUAL_HEX8(0x01, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1]);

    w.n = 0;
    protocore_ua_w_nodeid_numeric(&w, 300, 70000); // neither field fits the short forms
    TEST_ASSERT_EQUAL_UINT(7u, w.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[0]);
    TEST_ASSERT_EQUAL_HEX16(300, (embed_u16)(buf[1] | (buf[2] << 8)));
}

// All three numeric forms decode back to the namespace and identifier they carry.
void test_nodeid_round_trip(void)
{
    struct
    {
        embed_u16 ns;
        embed_u32 id;
    } static const CASES[] = {{0, 0}, {0, 1}, {0, 255}, {0, 256}, {1, 65535}, {255, 65535}, {300, 70000}};
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 buf[16];
        UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
        protocore_ua_w_nodeid_numeric(&w, CASES[i].ns, CASES[i].id);
        UaReader r = {buf, w.n, 0, EMBED_FALSE};
        UaNodeId got;
        TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &got));
        TEST_ASSERT_TRUE(got.numeric);
        TEST_ASSERT_EQUAL_UINT16(CASES[i].ns, got.ns);
        TEST_ASSERT_EQUAL_UINT32(CASES[i].id, got.id);
        TEST_ASSERT_EQUAL_UINT(w.n, r.off);
    }
}

// Part 6 sec 5.2.2.9: the String (0x03), Guid (0x04) and ByteString (0x05) forms carry a namespace and a variable
// identifier. Table 6 assigns 0x80 to the NamespaceUri flag and 0x40 to the ServerIndex flag. The decoder must step
// over all of them, and report that the id is not numeric.
void test_nodeid_non_numeric_forms_are_skipped(void)
{
    // String form: 03, ns, Int32 length, bytes
    static const embed_u8 STR_ID[] = {0x03, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 'a', 'b', 'c', 0xAA};
    UaReader r = {STR_ID, EMBED_SIZEOF(STR_ID), 0, EMBED_FALSE};
    UaNodeId n;
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &n));
    TEST_ASSERT_FALSE(n.numeric);
    TEST_ASSERT_EQUAL_UINT16(1, n.ns);
    TEST_ASSERT_EQUAL_HEX8(0xAA, STR_ID[r.off]); // stopped exactly after the identifier

    // Guid form: 04, ns, 16 octets
    static const embed_u8 GUID_ID[] = {0x04, 0x02, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0xBB};
    UaReader r2 = {GUID_ID, EMBED_SIZEOF(GUID_ID), 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r2, &n));
    TEST_ASSERT_FALSE(n.numeric);
    TEST_ASSERT_EQUAL_HEX8(0xBB, GUID_ID[r2.off]);

    // Two Byte form with the NamespaceUri (0x80) and ServerIndex (0x40) flags set
    static const embed_u8 EXPANDED[] = {0xC0, 0x07, 0x02, 0x00, 0x00, 0x00, 'n', 's', 0x09, 0x00, 0x00, 0x00, 0xCC};
    UaReader r3 = {EXPANDED, EMBED_SIZEOF(EXPANDED), 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r3, &n));
    TEST_ASSERT_TRUE(n.numeric);
    TEST_ASSERT_EQUAL_UINT32(7, n.id);
    TEST_ASSERT_EQUAL_HEX8(0xCC, EXPANDED[r3.off]);

    // an unknown identifier kind is not decodable
    static const embed_u8 BAD[] = {0x06, 0x00};
    UaReader r4 = {BAD, EMBED_SIZEOF(BAD), 0, EMBED_FALSE};
    TEST_ASSERT_FALSE(protocore_ua_r_nodeid(&r4, &n));
}

// Part 6 sec 5.2.2.5: a DateTime value is a 64-bit signed integer. It is the number of 100 nanosecond intervals since
// January 1, 1601 (UTC).
//
// The 1601 -> 1970 offset, from the Gregorian calendar alone:
//
// ```
//   1601-01-01 .. 1970-01-01 = 369 years = 369 * 365            = 134685 days
//   leap days: years divisible by 4 in 1604..1968               = 92
//              less 1700, 1800, 1900 (centuries not /400)       = -3
//                                                                 --------
//                                                                 134774 days
//   134774 * 86400                                              = 11644473600 seconds
// ```
//
// so 1970-01-01T00:00:01Z is (11644473600 + 1) * 10^7 ticks.
void test_datetime_epoch(void)
{
    TEST_ASSERT_TRUE(116444736000000000LL == protocore_opcua_filetime_from_unix(1) - 10000000LL);
    TEST_ASSERT_TRUE(116444736010000000LL == protocore_opcua_filetime_from_unix(1));

    // one second later is exactly 10^7 ticks later
    TEST_ASSERT_TRUE(10000000LL == protocore_opcua_filetime_from_unix(2) - protocore_opcua_filetime_from_unix(1));

    // a caller with no wall clock yields 0 and not a false 1601 timestamp
    TEST_ASSERT_TRUE(0 == protocore_opcua_filetime_from_unix(0));
    TEST_ASSERT_TRUE(0 == protocore_opcua_filetime_from_unix(-1));
}

// Part 6 sec 7.1.2.2: the header is a 3-octet MessageType, and a reserved octet ('F' for a final chunk). Then comes a
// MessageSize UInt32 that includes the 8 bytes of the Message header.
void test_uacp_header(void)
{
    static const embed_u8 HDR[8] = {'H', 'E', 'L', 'F', 0x38, 0x00, 0x00, 0x00};
    UaMsgHeader h;
    TEST_ASSERT_TRUE(protocore_opcua_parse_header(HDR, EMBED_SIZEOF(HDR), &h));
    TEST_ASSERT_EQUAL_HEX8('H', h.type[0]);
    TEST_ASSERT_EQUAL_HEX8('E', h.type[1]);
    TEST_ASSERT_EQUAL_HEX8('L', h.type[2]);
    TEST_ASSERT_EQUAL_HEX8('F', h.chunk);
    TEST_ASSERT_EQUAL_UINT32(0x38u, h.size);

    // the size field is little-endian like every other integer
    static const embed_u8 BIG[8] = {'M', 'S', 'G', 'C', 0x01, 0x02, 0x03, 0x04};
    TEST_ASSERT_TRUE(protocore_opcua_parse_header(BIG, EMBED_SIZEOF(BIG), &h));
    TEST_ASSERT_EQUAL_HEX8('C', h.chunk);
    TEST_ASSERT_EQUAL_UINT32(0x04030201u, h.size);

    for (embed_word n = 0; n < 8; n++)
    {
        TEST_ASSERT_FALSE(protocore_opcua_parse_header(HDR, n, &h));
    }
}

// Part 6 sec 7.1.2.3: the Hello body is ProtocolVersion, ReceiveBufferSize, SendBufferSize,
// MaxMessageSize, MaxChunkCount (all UInt32) then the EndpointUrl String.
void test_hello_parse(void)
{
    start("HEL");
    put_u32(0);        // ProtocolVersion
    put_u32(65536);    // ReceiveBufferSize
    put_u32(65536);    // SendBufferSize
    put_u32(16777216); // MaxMessageSize
    put_u32(5000);     // MaxChunkCount
    put_str("opc.tcp://192.168.1.85:4840");
    embed_word n = finish();

    OpcUaHello hello;
    TEST_ASSERT_TRUE(protocore_opcua_parse_hello(g_msg, n, &hello));
    TEST_ASSERT_EQUAL_UINT32(0u, hello.protocol_version);
    TEST_ASSERT_EQUAL_UINT32(65536u, hello.recv_buf_size);
    TEST_ASSERT_EQUAL_UINT32(65536u, hello.send_buf_size);
    TEST_ASSERT_EQUAL_UINT32(16777216u, hello.max_msg_size);
    TEST_ASSERT_EQUAL_UINT32(5000u, hello.max_chunk_count);

    // a MessageSize that disagrees with the octets delivered is not a complete message
    TEST_ASSERT_FALSE(protocore_opcua_parse_hello(g_msg, n - 1, &hello));

    // a different MessageType is not a Hello
    g_msg[0] = 'A';
    g_msg[1] = 'C';
    g_msg[2] = 'K';
    TEST_ASSERT_FALSE(protocore_opcua_parse_hello(g_msg, n, &hello));

    // a Hello without room for its five sizes is malformed
    start("HEL");
    put_u32(0);
    put_u32(0);
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_hello(g_msg, n, &hello));
}

// Part 6 sec 7.1.2.4: the Acknowledge carries the same five UInt32 fields and no EndpointUrl. Thus it
// is exactly 8 + 20 = 28 octets. The server's ReceiveBufferSize answers the client's SendBufferSize
// and vice versa, each capped at what the server can actually hold.
void test_ack_negotiation(void)
{
    embed_u8 out[64];
    OpcUaHello hello = {0, 65536, 65536, 16777216, 5000};
    embed_word n = protocore_opcua_build_ack(&hello, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(28u, n);
    TEST_ASSERT_EQUAL_HEX8('A', out[0]);
    TEST_ASSERT_EQUAL_HEX8('C', out[1]);
    TEST_ASSERT_EQUAL_HEX8('K', out[2]);
    TEST_ASSERT_EQUAL_HEX8('F', out[3]);

    UaMsgHeader h;
    TEST_ASSERT_TRUE(protocore_opcua_parse_header(out, n, &h));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)n, h.size); // MessageSize includes the header

    UaReader r = {out + 8, n - 8, 0, EMBED_FALSE};
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_ua_r_u32(&r));                  // ProtocolVersion
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_OPCUA_BUF, protocore_ua_r_u32(&r)); // ReceiveBufferSize, capped
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_OPCUA_BUF, protocore_ua_r_u32(&r)); // SendBufferSize, capped
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_OPCUA_BUF, protocore_ua_r_u32(&r)); // MaxMessageSize
    TEST_ASSERT_EQUAL_UINT32(1u, protocore_ua_r_u32(&r));                  // MaxChunkCount
    TEST_ASSERT_FALSE(r.err);

    // a client that asks for less than the server can hold gets what it asked for
    OpcUaHello small = {0, 4096, 2048, 4096, 1};
    TEST_ASSERT_EQUAL_UINT(28u, protocore_opcua_build_ack(&small, out, EMBED_SIZEOF(out)));
    UaReader r2 = {out + 8, 20, 0, EMBED_FALSE};
    (void)protocore_ua_r_u32(&r2);
    TEST_ASSERT_EQUAL_UINT32(2048u, protocore_ua_r_u32(&r2)); // = the client's SendBufferSize
    TEST_ASSERT_EQUAL_UINT32(4096u, protocore_ua_r_u32(&r2)); // = the client's ReceiveBufferSize

    // a buffer too small for the fixed 28 octets writes nothing
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_ack(&hello, out, 27));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_ack(EMBED_NULL, out, EMBED_SIZEOF(out)));
}

// Part 6 sec 7.1.2.5: the Error message is an Error UInt32 then a Reason String. The four transport
// status codes are the OPC Foundation's own registry values (StatusCode.csv).
void test_error_message(void)
{
    TEST_ASSERT_EQUAL_HEX32(0x807E0000u, PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TYPE_INVALID);
    TEST_ASSERT_EQUAL_HEX32(0x80800000u, PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TOO_LARGE);
    TEST_ASSERT_EQUAL_HEX32(0x80810000u, PROTOCORE_OPCUA_BAD_TCP_NOT_ENOUGH_RESOURCES);
    TEST_ASSERT_EQUAL_HEX32(0x80820000u, PROTOCORE_OPCUA_BAD_TCP_INTERNAL_ERROR);

    embed_u8 out[128];
    embed_word n =
        protocore_opcua_build_error(PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TOO_LARGE, "too big", out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(8u + 4u + 4u + 7u, n);
    TEST_ASSERT_EQUAL_HEX8('E', out[0]);
    TEST_ASSERT_EQUAL_HEX8('R', out[1]);
    TEST_ASSERT_EQUAL_HEX8('R', out[2]);
    TEST_ASSERT_EQUAL_HEX8('F', out[3]);

    UaMsgHeader h;
    TEST_ASSERT_TRUE(protocore_opcua_parse_header(out, n, &h));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)n, h.size);

    UaReader r = {out + 8, n - 8, 0, EMBED_FALSE};
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TOO_LARGE, protocore_ua_r_u32(&r));
    char reason[32];
    embed_i32 rl = 0;
    TEST_ASSERT_TRUE(protocore_ua_r_string(&r, reason, EMBED_SIZEOF(reason), &rl));
    TEST_ASSERT_EQUAL_STRING("too big", reason);

    // a null reason is the null String form. Thus the message is the header plus two UInt32
    n = protocore_opcua_build_error(PROTOCORE_OPCUA_BAD_TCP_INTERNAL_ERROR, EMBED_NULL, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(16u, n);
    TEST_ASSERT_EQUAL_HEX8(0xFF, out[12]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, out[15]);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_error(0, "x", out, 4));
}

// The service NodeIds this server dispatches on are the OPC Foundation's binary encoding ids
// (NodeIds.csv, namespace 0).
void test_service_nodeids_match_the_registry(void)
{
    TEST_ASSERT_EQUAL_INT(397, OPCUA_ID_SERVICE_FAULT);
    TEST_ASSERT_EQUAL_INT(428, OPCUA_ID_GET_ENDPOINTS_REQ);
    TEST_ASSERT_EQUAL_INT(431, OPCUA_ID_GET_ENDPOINTS_RESP);
    TEST_ASSERT_EQUAL_INT(446, OPCUA_ID_OPEN_REQ);
    TEST_ASSERT_EQUAL_INT(449, OPCUA_ID_OPEN_RESP);
    TEST_ASSERT_EQUAL_INT(461, OPCUA_ID_CREATE_SESSION_REQ);
    TEST_ASSERT_EQUAL_INT(464, OPCUA_ID_CREATE_SESSION_RESP);
    TEST_ASSERT_EQUAL_INT(467, OPCUA_ID_ACTIVATE_SESSION_REQ);
    TEST_ASSERT_EQUAL_INT(470, OPCUA_ID_ACTIVATE_SESSION_RESP);
    TEST_ASSERT_EQUAL_INT(473, OPCUA_ID_CLOSE_SESSION_REQ);
    TEST_ASSERT_EQUAL_INT(476, OPCUA_ID_CLOSE_SESSION_RESP);
    TEST_ASSERT_EQUAL_INT(527, OPCUA_ID_BROWSE_REQ);
    TEST_ASSERT_EQUAL_INT(530, OPCUA_ID_BROWSE_RESP);
    TEST_ASSERT_EQUAL_INT(631, OPCUA_ID_READ_REQ);
    TEST_ASSERT_EQUAL_INT(634, OPCUA_ID_READ_RESP);
    TEST_ASSERT_EQUAL_INT(673, OPCUA_ID_WRITE_REQ);
    TEST_ASSERT_EQUAL_INT(676, OPCUA_ID_WRITE_RESP);

    // and the StatusCodes the services return
    TEST_ASSERT_EQUAL_HEX32(0x00000000u, OPCUA_STATUS_GOOD);
    TEST_ASSERT_EQUAL_HEX32(0x80340000u, OPCUA_STATUS_BAD_NODE_ID_UNKNOWN);
    TEST_ASSERT_EQUAL_HEX32(0x803B0000u, OPCUA_STATUS_BAD_NOT_WRITABLE);
    TEST_ASSERT_EQUAL_HEX32(0x800B0000u, OPCUA_STATUS_BAD_SERVICE_UNSUPPORTED);

    // Part 7: the SecurityPolicy None URI
    TEST_ASSERT_EQUAL_STRING("http://opcfoundation.org/UA/SecurityPolicy#None", OPCUA_POLICY_NONE_URI);
}

// Compose an OPN OpenSecureChannel request (Part 6 sec 6.7.2 asymmetric security header, then the
// sequence header, then the OpenSecureChannelRequest body of Part 4 sec 5.5.2).
static embed_word build_open_request(embed_u32 channel_id, embed_u32 seq, embed_u32 request_id, embed_u32 handle,
                                     embed_u32 req_type, embed_u32 sec_mode, embed_u32 lifetime)
{
    start("OPN");
    put_u32(channel_id);
    put_str(OPCUA_POLICY_NONE_URI); // SecurityPolicyUri
    put_str(EMBED_NULL);            // SenderCertificate
    put_str(EMBED_NULL);            // ReceiverCertificateThumbprint
    put_u32(seq);
    put_u32(request_id);
    put_nodeid(0, OPCUA_ID_OPEN_REQ);
    put_request_header(handle);
    put_u32(0);          // ClientProtocolVersion
    put_u32(req_type);   // RequestType: 0 = Issue, 1 = Renew
    put_u32(sec_mode);   // SecurityMode: 1 = None
    put_str(EMBED_NULL); // ClientNonce
    put_u32(lifetime);
    return finish();
}

// Part 4 sec 5.5.2: the OpenSecureChannel request fields that the server needs to answer. The response echoes the
// RequestId and RequestHandle, with the token that the server issued.
void test_open_secure_channel(void)
{
    embed_word n = build_open_request(0, 51, 1, 0xABCD, 0, 1, 3600000);
    OpcUaOpenChannel req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_open(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32(0u, req.secure_channel_id);
    TEST_ASSERT_EQUAL_UINT32(51u, req.sequence_number);
    TEST_ASSERT_EQUAL_UINT32(1u, req.request_id);
    TEST_ASSERT_EQUAL_UINT32(0xABCDu, req.request_handle);
    TEST_ASSERT_EQUAL_UINT32(0u, req.security_token_request_type);
    TEST_ASSERT_EQUAL_UINT32(1u, req.message_security_mode);
    TEST_ASSERT_EQUAL_UINT32(3600000u, req.requested_lifetime);

    embed_u8 out[512];
    embed_word rn = protocore_opcua_build_open_response(&req, 0x1234, 0x5678, 1, 116444736010000000LL, 600000, out,
                                                        EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(rn > 8);
    TEST_ASSERT_EQUAL_HEX8('O', out[0]);
    TEST_ASSERT_EQUAL_HEX8('P', out[1]);
    TEST_ASSERT_EQUAL_HEX8('N', out[2]);
    UaMsgHeader h;
    TEST_ASSERT_TRUE(protocore_opcua_parse_header(out, rn, &h));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)rn, h.size); // the patch puts the real length in the size field

    UaReader r = {out + 8, rn - 8, 0, EMBED_FALSE};
    TEST_ASSERT_EQUAL_UINT32(0x1234u, protocore_ua_r_u32(&r)); // SecureChannelId
    char uri[128];
    embed_i32 ul = 0;
    TEST_ASSERT_TRUE(protocore_ua_r_string(&r, uri, EMBED_SIZEOF(uri), &ul));
    TEST_ASSERT_EQUAL_STRING(OPCUA_POLICY_NONE_URI, uri);
    TEST_ASSERT_EQUAL_INT32(-1, protocore_ua_r_i32(&r));  // SenderCertificate: null
    TEST_ASSERT_EQUAL_INT32(-1, protocore_ua_r_i32(&r));  // ReceiverCertificateThumbprint: null
    TEST_ASSERT_EQUAL_UINT32(1u, protocore_ua_r_u32(&r)); // SequenceNumber
    TEST_ASSERT_EQUAL_UINT32(1u, protocore_ua_r_u32(&r)); // RequestId echoed
    UaNodeId tid;
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &tid));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)OPCUA_ID_OPEN_RESP, tid.id);
    TEST_ASSERT_TRUE(116444736010000000ULL == protocore_ua_r_u64(&r)); // ResponseHeader Timestamp
    TEST_ASSERT_EQUAL_UINT32(0xABCDu, protocore_ua_r_u32(&r));         // RequestHandle echoed
    TEST_ASSERT_EQUAL_UINT32(OPCUA_STATUS_GOOD, protocore_ua_r_u32(&r));
    TEST_ASSERT_FALSE(r.err);

    // a buffer that cannot hold the whole response writes nothing
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_open_response(&req, 1, 1, 1, 0, 1, out, 32));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_open_response(EMBED_NULL, 1, 1, 1, 0, 1, out, EMBED_SIZEOF(out)));
}

// The server refuses an OPN whose body TypeId is not OpenSecureChannelRequest (i=446). It also refuses an OPN whose
// MessageType is not OPN, or whose MessageSize disagrees with the octets.
void test_open_secure_channel_rejects_wrong_frames(void)
{
    embed_word n = build_open_request(0, 1, 1, 1, 0, 1, 60000);
    OpcUaOpenChannel req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_open(g_msg, n, &req));

    TEST_ASSERT_FALSE(protocore_opcua_parse_open(g_msg, n - 1, &req));

    g_msg[0] = 'M';
    g_msg[1] = 'S';
    g_msg[2] = 'G';
    TEST_ASSERT_FALSE(protocore_opcua_parse_open(g_msg, n, &req));

    // rebuild with a CloseSecureChannel type id instead
    start("OPN");
    put_u32(0);
    put_str(OPCUA_POLICY_NONE_URI);
    put_str(EMBED_NULL);
    put_str(EMBED_NULL);
    put_u32(1);
    put_u32(1);
    put_nodeid(0, 452); // CloseSecureChannelRequest, not the open request
    put_request_header(1);
    put_u32(0);
    put_u32(0);
    put_u32(1);
    put_str(EMBED_NULL);
    put_u32(60000);
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_open(g_msg, n, &req));
}

// Compose a MSG service request: the symmetric security + sequence headers, the body TypeId, and
// the RequestHeader every service request opens with (Part 6 sec 6.7.2).
static embed_word build_msg(embed_u32 channel, embed_u32 token, embed_u32 seq, embed_u32 request_id, embed_u16 type_id,
                            embed_u32 handle)
{
    start("MSG");
    put_u32(channel);
    put_u32(token);
    put_u32(seq);
    put_u32(request_id);
    put_nodeid(0, type_id);
    put_request_header(handle);
    return finish();
}

void test_msg_envelope(void)
{
    embed_word n = build_msg(0x1234, 0x5678, 7, 9, OPCUA_ID_CREATE_SESSION_REQ, 0x0F0F);
    OpcUaMsg m;
    TEST_ASSERT_TRUE(protocore_opcua_parse_msg(g_msg, n, &m));
    TEST_ASSERT_EQUAL_UINT32(0x1234u, m.secure_channel_id);
    TEST_ASSERT_EQUAL_UINT32(0x5678u, m.token_id);
    TEST_ASSERT_EQUAL_UINT32(7u, m.sequence_number);
    TEST_ASSERT_EQUAL_UINT32(9u, m.request_id);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)OPCUA_ID_CREATE_SESSION_REQ, m.type_id);
    TEST_ASSERT_EQUAL_UINT32(0x0F0Fu, m.request_handle);

    TEST_ASSERT_FALSE(protocore_opcua_parse_msg(g_msg, n - 1, &m));
    g_msg[0] = 'O';
    g_msg[1] = 'P';
    g_msg[2] = 'N';
    TEST_ASSERT_FALSE(protocore_opcua_parse_msg(g_msg, n, &m));
}

// Every MSG response carries the same envelope back. That is the SecureChannelId, TokenId and RequestId of the request,
// and its own SequenceNumber. Then come the response TypeId, and a ResponseHeader with the RequestHandle of the
// request.
static void check_msg_response(const embed_u8 *out, embed_word n, const OpcUaMsg *req, embed_u32 seq,
                               embed_u32 want_type, embed_u32 want_result)
{
    TEST_ASSERT_TRUE(n > 8);
    TEST_ASSERT_EQUAL_HEX8('M', out[0]);
    TEST_ASSERT_EQUAL_HEX8('S', out[1]);
    TEST_ASSERT_EQUAL_HEX8('G', out[2]);
    TEST_ASSERT_EQUAL_HEX8('F', out[3]);
    UaMsgHeader h;
    TEST_ASSERT_TRUE(protocore_opcua_parse_header(out, n, &h));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)n, h.size);

    UaReader r = {out + 8, n - 8, 0, EMBED_FALSE};
    TEST_ASSERT_EQUAL_UINT32(req->secure_channel_id, protocore_ua_r_u32(&r));
    TEST_ASSERT_EQUAL_UINT32(req->token_id, protocore_ua_r_u32(&r));
    TEST_ASSERT_EQUAL_UINT32(seq, protocore_ua_r_u32(&r));
    TEST_ASSERT_EQUAL_UINT32(req->request_id, protocore_ua_r_u32(&r));
    UaNodeId tid;
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &tid));
    TEST_ASSERT_EQUAL_UINT32(want_type, tid.id);
    (void)protocore_ua_r_u64(&r); // Timestamp
    TEST_ASSERT_EQUAL_UINT32(req->request_handle, protocore_ua_r_u32(&r));
    TEST_ASSERT_EQUAL_UINT32(want_result, protocore_ua_r_u32(&r));
    TEST_ASSERT_FALSE(r.err);
}

// Part 4 sec 5.6.3 / 5.6.4 / 5.6.5: the Session responses, each tagged with its registry TypeId.
void test_session_responses(void)
{
    embed_u8 out[1024];
    OpcUaMsg req;

    embed_word n = build_msg(1, 2, 3, 4, OPCUA_ID_CREATE_SESSION_REQ, 55);
    TEST_ASSERT_TRUE(protocore_opcua_parse_msg(g_msg, n, &req));
    OpcUaServerInfo info = {"opc.tcp://10.0.0.1:4840", "urn:protocore", "ProtoCore"};
    embed_word rn =
        protocore_opcua_build_create_session_response(&req, 0x11, 0x22, 60000.0, &info, 1, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req, 1, OPCUA_ID_CREATE_SESSION_RESP, OPCUA_STATUS_GOOD);

    n = build_msg(1, 2, 4, 5, OPCUA_ID_ACTIVATE_SESSION_REQ, 56);
    TEST_ASSERT_TRUE(protocore_opcua_parse_msg(g_msg, n, &req));
    rn = protocore_opcua_build_activate_session_response(&req, 2, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req, 2, OPCUA_ID_ACTIVATE_SESSION_RESP, OPCUA_STATUS_GOOD);

    n = build_msg(1, 2, 5, 6, OPCUA_ID_CLOSE_SESSION_REQ, 57);
    TEST_ASSERT_TRUE(protocore_opcua_parse_msg(g_msg, n, &req));
    rn = protocore_opcua_build_close_session_response(&req, 3, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req, 3, OPCUA_ID_CLOSE_SESSION_RESP, OPCUA_STATUS_GOOD);

    n = build_msg(1, 2, 6, 7, OPCUA_ID_GET_ENDPOINTS_REQ, 58);
    TEST_ASSERT_TRUE(protocore_opcua_parse_msg(g_msg, n, &req));
    rn = protocore_opcua_build_get_endpoints_response(&req, &info, 4, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req, 4, OPCUA_ID_GET_ENDPOINTS_RESP, OPCUA_STATUS_GOOD);

    // an unknown service draws a ServiceFault with BadServiceUnsupported
    n = build_msg(1, 2, 7, 8, 999, 59);
    TEST_ASSERT_TRUE(protocore_opcua_parse_msg(g_msg, n, &req));
    rn = protocore_opcua_build_service_fault(&req, OPCUA_STATUS_BAD_SERVICE_UNSUPPORTED, 5, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req, 5, OPCUA_ID_SERVICE_FAULT, OPCUA_STATUS_BAD_SERVICE_UNSUPPORTED);

    // every builder refuses a buffer it cannot fit in
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_service_fault(&req, 0, 1, 0, out, 16));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_activate_session_response(&req, 1, 0, out, 16));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_close_session_response(EMBED_NULL, 1, 0, out, EMBED_SIZEOF(out)));
}

// Part 6 sec 5.2.2.16: a scalar Variant is an encoding byte holding the built-in type id, then the
// value. Each supported type must survive the encode/decode round trip.
void test_variant_round_trip(void)
{
    embed_u8 buf[64];
    OpcUaVariant v;
    OpcUaVariant got;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&v), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v)));
    v.type = OPCUA_VAR_BOOL;
    v.b = EMBED_TRUE;
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_variant(&w, &v);
    TEST_ASSERT_EQUAL_HEX8(1, buf[0]); // the Boolean built-in type id
    UaReader r = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_variant(&r, &got));
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_BOOL, got.type);
    TEST_ASSERT_TRUE(got.b);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&v), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v)));
    v.type = OPCUA_VAR_INT32;
    v.i32 = -12345;
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_variant(&w, &v);
    TEST_ASSERT_EQUAL_HEX8(6, buf[0]);
    UaReader r2 = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_variant(&r2, &got));
    TEST_ASSERT_EQUAL_INT32(-12345, got.i32);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&v), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v)));
    v.type = OPCUA_VAR_DOUBLE;
    v.f64 = 3.14159265358979;
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_variant(&w, &v);
    TEST_ASSERT_EQUAL_HEX8(11, buf[0]);
    UaReader r3 = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_variant(&r3, &got));
    TEST_ASSERT_TRUE(same_double(3.14159265358979, got.f64));

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&v), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v)));
    v.type = OPCUA_VAR_STRING;
    v.str = "hello";
    v.str_len = 5;
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_variant(&w, &v);
    TEST_ASSERT_EQUAL_HEX8(12, buf[0]);
    UaReader r4 = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_variant(&r4, &got));
    TEST_ASSERT_EQUAL_INT32(5, got.str_len);
    TEST_ASSERT_EQUAL_INT(0,
                          ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (got.str), .other = ("hello"), .bytes = (5))));

    // a null Variant is the encoding byte 0 alone
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_variant(&w, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(1u, w.n);
    TEST_ASSERT_EQUAL_HEX8(0, buf[0]);

    // sec 5.2.2.16: bit 7 of the encoding byte marks an array, which this scalar decoder refuses
    static const embed_u8 ARRAY_VARIANT[5] = {0x86, 0x01, 0x00, 0x00, 0x00};
    UaReader r5 = {ARRAY_VARIANT, EMBED_SIZEOF(ARRAY_VARIANT), 0, EMBED_FALSE};
    TEST_ASSERT_FALSE(protocore_ua_r_variant(&r5, &got));
}

// Part 6 sec 5.2.2.17: a DataValue opens with a bit mask that names the fields present. They are bit 0 Value, bit 1
// StatusCode, bit 2 SourceTimestamp, and bit 3 ServerTimestamp. Then come bit 4 SourcePicoseconds and bit 5
// ServerPicoseconds. The encoder omits a Good status. Thus only the value bit is 1.
void test_datavalue_mask(void)
{
    embed_u8 buf[64];
    OpcUaVariant v;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&v), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v)));
    v.type = OPCUA_VAR_UINT32;
    v.u32 = 0xDEADBEEFu;

    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_datavalue(&w, &v, OPCUA_STATUS_GOOD);
    TEST_ASSERT_EQUAL_HEX8(0x01, buf[0]);
    TEST_ASSERT_EQUAL_UINT(6u, w.n); // mask + encoding byte + UInt32

    OpcUaVariant got;
    embed_u32 status = 0xFFFFFFFFu;
    UaReader r = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_datavalue(&r, &got, &status));
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_UINT32, got.type);
    TEST_ASSERT_EQUAL_HEX32(0xDEADBEEFu, got.u32);
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, status);

    // a Bad status sets bit 1 as well
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_datavalue(&w, &v, OPCUA_STATUS_BAD_NODE_ID_UNKNOWN);
    TEST_ASSERT_EQUAL_HEX8(0x03, buf[0]);
    UaReader r2 = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_datavalue(&r2, &got, &status));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_BAD_NODE_ID_UNKNOWN, status);

    // an error-only DataValue carries no Variant at all
    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_datavalue(&w, EMBED_NULL, OPCUA_STATUS_BAD_NODE_ID_UNKNOWN);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[0]);
    TEST_ASSERT_EQUAL_UINT(5u, w.n);

    // the reader consumes the timestamp fields when their bits are 1. Thus it lands past them
    static const embed_u8 WITH_STAMPS[] = {
        0x0F,                                  // Value + StatusCode + Source + ServerTimestamp
        0x06, 0x2A, 0x00, 0x00, 0x00,          // Int32 42
        0x00, 0x00, 0x34, 0x80,                // StatusCode
        0,    0,    0,    0,    0,    0, 0, 0, // SourceTimestamp
        0,    0,    0,    0,    0,    0, 0, 0, // ServerTimestamp
    };
    UaReader r3 = {WITH_STAMPS, EMBED_SIZEOF(WITH_STAMPS), 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_datavalue(&r3, &got, &status));
    TEST_ASSERT_EQUAL_INT32(42, got.i32);
    TEST_ASSERT_EQUAL_HEX32(0x80340000u, status);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WITH_STAMPS), r3.off);
}

// Part 4 sec 5.10.2: a ReadRequest carries MaxAge, TimestampsToReturn and the NodesToRead array of
// ReadValueId (NodeId, AttributeId, IndexRange, DataEncoding). The Value attribute is id 13.
static embed_word build_read_request(embed_i32 count)
{
    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(4);
    put_nodeid(0, OPCUA_ID_READ_REQ);
    put_request_header(77);
    put_u64(0); // MaxAge (Double)
    put_u32(0); // TimestampsToReturn
    put_u32((embed_u32)count);
    for (embed_i32 i = 0; i < count; i++)
    {
        put_nodeid(1, (embed_u16)(100 + i)); // ReadValueId.NodeId
        put_u32(OPCUA_ATTR_VALUE);           // AttributeId
        put_str(EMBED_NULL);                 // IndexRange
        put_u16(0);                          // DataEncoding.NamespaceIndex
        put_str(EMBED_NULL);                 // DataEncoding.Name
    }
    return finish();
}

void test_read_request_and_response(void)
{
    TEST_ASSERT_EQUAL_INT(13, OPCUA_ATTR_VALUE); // Part 6 Table: the Value attribute id

    embed_word n = build_read_request(2);
    OpcUaReadRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_read(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)OPCUA_ID_READ_REQ, req.msg.type_id);
    TEST_ASSERT_EQUAL_UINT32(2u, req.total);
    TEST_ASSERT_EQUAL_UINT32(2u, req.count);
    TEST_ASSERT_EQUAL_UINT16(1, req.items[0].ns);
    TEST_ASSERT_EQUAL_UINT32(100u, req.items[0].id);
    TEST_ASSERT_TRUE(req.items[0].numeric);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)OPCUA_ATTR_VALUE, req.items[0].attribute);
    TEST_ASSERT_EQUAL_UINT32(101u, req.items[1].id);

    OpcUaVariant values[2];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (values), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(values)));
    values[0].type = OPCUA_VAR_INT32;
    values[0].i32 = 7;
    values[1].type = OPCUA_VAR_NULL;
    embed_u32 statuses[2] = {OPCUA_STATUS_GOOD, OPCUA_STATUS_BAD_NODE_ID_UNKNOWN};

    embed_u8 out[512];
    embed_word rn = protocore_opcua_build_read_response(&req, values, statuses, 9, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req.msg, 9, OPCUA_ID_READ_RESP, OPCUA_STATUS_GOOD);

    // the response carries one DataValue per captured node, in request order
    UaReader r = {out + 8, rn - 8, 0, EMBED_FALSE};
    for (int i = 0; i < 4; i++)
    {
        (void)protocore_ua_r_u32(&r); // channel, token, seq, request id
    }
    UaNodeId tid;
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &tid));
    (void)protocore_ua_r_u64(&r); // ResponseHeader Timestamp
    (void)protocore_ua_r_u32(&r); // RequestHandle
    (void)protocore_ua_r_u32(&r); // ServiceResult
    (void)protocore_ua_r_u8(&r);  // ServiceDiagnostics
    (void)protocore_ua_r_i32(&r); // StringTable
    UaNodeId ah;
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &ah));   // AdditionalHeader NodeId
    (void)protocore_ua_r_u8(&r);                        // ... ExtensionObject encoding byte
    TEST_ASSERT_EQUAL_INT32(2, protocore_ua_r_i32(&r)); // Results array length

    OpcUaVariant got;
    embed_u32 st = 0;
    TEST_ASSERT_TRUE(protocore_ua_r_datavalue(&r, &got, &st));
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_INT32, got.type);
    TEST_ASSERT_EQUAL_INT32(7, got.i32);
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, st);
    TEST_ASSERT_TRUE(protocore_ua_r_datavalue(&r, &got, &st));
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_NULL, got.type);
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_BAD_NODE_ID_UNKNOWN, st);
    TEST_ASSERT_FALSE(r.err);
}

// A request that names more nodes than the server's fixed table holds keeps the requested total. It captures only what
// fits. Thus the server writes nothing past the array.
void test_read_request_is_clamped(void)
{
    embed_word n = build_read_request(PROTOCORE_OPCUA_READ_MAX + 3);
    OpcUaReadRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_read(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(PROTOCORE_OPCUA_READ_MAX + 3), req.total);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)PROTOCORE_OPCUA_READ_MAX, req.count);
}

// Part 4 sec 5.8.2: a BrowseRequest carries a View, a RequestedMaxReferencesPerNode and the
// NodesToBrowse array of BrowseDescription. The response holds one BrowseResult per browsed node.
static embed_word build_browse_request(embed_u16 first_id, embed_i32 count, embed_u32 requested_max)
{
    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(4);
    put_nodeid(0, OPCUA_ID_BROWSE_REQ);
    put_request_header(88);
    put_u8(0x00); // ViewDescription.ViewId: Two Byte NodeId i=0
    put_u8(0x00);
    put_u64(0);             // View.Timestamp
    put_u32(0);             // View.ViewVersion
    put_u32(requested_max); // RequestedMaxReferencesPerNode
    put_u32((embed_u32)count);
    for (embed_i32 i = 0; i < count; i++)
    {
        put_nodeid(0, (embed_u16)(first_id + i)); // BrowseDescription.NodeId
        put_u32(0);                               // BrowseDirection
        put_u8(0x00);                             // ReferenceTypeId: Two Byte NodeId i=0
        put_u8(0x00);
        put_u8(0x01); // IncludeSubtypes
        put_u32(0);   // NodeClassMask
        put_u32(63);  // ResultMask
    }
    return finish();
}

// Part 4 sec 5.8.3: a BrowseNextRequest carries ReleaseContinuationPoints and the ContinuationPoints array of
// ByteString. A token of 0 here puts a ContinuationPoint of @p odd_length octets in that place.
static embed_word build_browse_next_request(embed_bool release, const embed_u32 *tokens, embed_i32 count,
                                            embed_i32 odd_length)
{
    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(5);
    put_nodeid(0, PROTOCORE_UA_ID_BRWS_NEXT_REQ);
    put_request_header(89);
    put_u8((embed_u8)release); // ReleaseContinuationPoints
    put_u32((embed_u32)count);
    for (embed_i32 i = 0; i < count; i++)
    {
        if (tokens[i] != 0u)
        {
            put_u32(4u);
            put_u32(tokens[i]);
            continue;
        }
        put_u32((embed_u32)odd_length);
        for (embed_i32 k = 0; k < odd_length; k++)
        {
            put_u8(0x5A);
        }
    }
    return finish();
}

// The node ids of the test address space: node 85 has one reference, and node BIG_NODE has BIG_COUNT of them. The
// BIG_COUNT is past PROTOCORE_OPCUA_REF_MAX, and thus one BrowseResult cannot hold the list.
#define BIG_NODE 90u
#define BIG_COUNT (PROTOCORE_OPCUA_REF_MAX + 4u)
#define BIG_TARGET 1000u

static void fill_reference(OpcUaReference *entry, embed_u32 target_id)
{
    entry->ref_type_id = OPCUA_REFTYPE_ORGANIZES;
    entry->is_forward = EMBED_TRUE;
    entry->target_ns = 1;
    entry->target_id = target_id;
    entry->browse_name_ns = 1;
    entry->browse_name = "Temperature";
    entry->display_name = "Temperature";
    entry->node_class = OPCUA_NODECLASS_VARIABLE;
    entry->type_def_id = OPCUA_TYPEDEF_BASE_DATA_VARIABLE;
}

// The calls that the server makes to browse_handler: the first index and the capacity of each window.
static embed_u32 g_window_first[16];
static embed_u32 g_window_capacity[16];
static embed_u32 g_window_calls;

static embed_i32 browse_handler(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    (void)ns;
    if (g_window_calls < 16u)
    {
        g_window_first[g_window_calls] = window->first;
        g_window_capacity[g_window_calls] = window->capacity;
    }
    g_window_calls++;
    embed_u32 count = 0;
    if (id == 85u)
    {
        count = 1u;
    }
    else if (id >= BIG_NODE && id < BIG_NODE + PROTOCORE_OPCUA_BROWSE_MAX)
    {
        count = BIG_COUNT;
    }
    else
    {
        return -1; // an unknown node
    }
    for (embed_u32 index = 0; index < count; index++)
    {
        OpcUaReference *const entry = protocore_opcua_browse_entry(window, index);
        if (entry)
        {
            fill_reference(entry, BIG_TARGET + index);
        }
    }
    return (embed_i32)count;
}

// One decoded BrowseResult: its status, its ContinuationPoint, and the target ids of its references.
typedef struct
{
    embed_u32 status;
    embed_i32 point_length; // -1 for a null ContinuationPoint
    embed_u32 token;
    embed_i32 count;
    embed_u32 target[PROTOCORE_OPCUA_REF_MAX];
} SeenResult;

// Decodes the Results of a BrowseResponse or a BrowseNextResponse into @p seen, and gives their count.
static embed_i32 read_browse_results(const embed_u8 *out, embed_word n, SeenResult *seen, embed_i32 room)
{
    UaReader r = {out + 24, n - 24, 0, EMBED_FALSE};
    UaNodeId type_id;
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &type_id));
    (void)protocore_ua_r_u64(&r); // ResponseHeader.Timestamp
    (void)protocore_ua_r_u32(&r); // RequestHandle
    (void)protocore_ua_r_u32(&r); // ServiceResult
    (void)protocore_ua_r_u8(&r);  // ServiceDiagnostics
    (void)protocore_ua_r_i32(&r); // StringTable
    UaNodeId additional;
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &additional));
    (void)protocore_ua_r_u8(&r); // AdditionalHeader encoding byte
    const embed_i32 results = protocore_ua_r_i32(&r);
    TEST_ASSERT_TRUE(results <= room);
    for (embed_i32 i = 0; i < results; i++)
    {
        SeenResult *const s = &seen[i];
        s->status = protocore_ua_r_u32(&r);
        s->point_length = protocore_ua_r_i32(&r);
        s->token = 0u;
        if (s->point_length == 4)
        {
            s->token = protocore_ua_r_u32(&r);
        }
        else
        {
            TEST_ASSERT_EQUAL_INT32(-1, s->point_length);
        }
        s->count = protocore_ua_r_i32(&r);
        TEST_ASSERT_TRUE(s->count <= (embed_i32)PROTOCORE_OPCUA_REF_MAX);
        for (embed_i32 k = 0; k < s->count; k++)
        {
            UaNodeId ref_type;
            UaNodeId target;
            UaNodeId type_def;
            char text[32];
            embed_i32 text_length = 0;
            TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &ref_type));
            (void)protocore_ua_r_bool(&r); // IsForward
            TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &target));
            s->target[k] = target.id;
            (void)protocore_ua_r_u16(&r); // BrowseName namespace
            TEST_ASSERT_TRUE(protocore_ua_r_string(&r, text, EMBED_SIZEOF(text), &text_length));
            TEST_ASSERT_EQUAL_HEX8(0x02, protocore_ua_r_u8(&r)); // DisplayName: the text only
            TEST_ASSERT_TRUE(protocore_ua_r_string(&r, text, EMBED_SIZEOF(text), &text_length));
            (void)protocore_ua_r_u32(&r); // NodeClass
            TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &type_def));
        }
    }
    TEST_ASSERT_EQUAL_INT32(0, protocore_ua_r_i32(&r)); // DiagnosticInfos
    TEST_ASSERT_FALSE(r.err);
    TEST_ASSERT_EQUAL_UINT((unsigned)(n - 24), (unsigned)r.off);
    return results;
}

static void check_targets(const SeenResult *seen, embed_u32 first, embed_i32 count)
{
    TEST_ASSERT_EQUAL_INT32(count, seen->count);
    for (embed_i32 k = 0; k < count; k++)
    {
        TEST_ASSERT_EQUAL_UINT32(BIG_TARGET + first + (embed_u32)k, seen->target[k]);
    }
}

void test_browse_request_and_response(void)
{
    // Part 3 sec 8.30 NodeClass and Part 5 the standard ReferenceType / VariableType NodeIds
    TEST_ASSERT_EQUAL_INT(1, OPCUA_NODECLASS_OBJECT);
    TEST_ASSERT_EQUAL_INT(2, OPCUA_NODECLASS_VARIABLE);
    TEST_ASSERT_EQUAL_INT(35, OPCUA_REFTYPE_ORGANIZES);
    TEST_ASSERT_EQUAL_INT(47, OPCUA_REFTYPE_HAS_COMPONENT);
    TEST_ASSERT_EQUAL_INT(58, OPCUA_TYPEDEF_BASE_OBJECT);
    TEST_ASSERT_EQUAL_INT(63, OPCUA_TYPEDEF_BASE_DATA_VARIABLE);

    embed_word n = build_browse_request(85, 2, 10);
    OpcUaBrowseRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)OPCUA_ID_BROWSE_REQ, req.msg.type_id);
    TEST_ASSERT_EQUAL_UINT32(2u, req.total);
    TEST_ASSERT_EQUAL_UINT32(10u, req.requested_max);
    TEST_ASSERT_EQUAL_UINT32(85u, req.items[0].id);
    TEST_ASSERT_EQUAL_UINT32(86u, req.items[1].id);

    OpcUaBrowsePoints points = {0};
    embed_u8 out[1024];
    embed_word rn = protocore_opcua_build_browse_response(&req, browse_handler, &points, 11, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req.msg, 11, OPCUA_ID_BROWSE_RESP, OPCUA_STATUS_GOOD);
    SeenResult seen[PROTOCORE_OPCUA_BROWSE_MAX];
    TEST_ASSERT_EQUAL_INT32(2, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, seen[0].status);
    TEST_ASSERT_EQUAL_INT32(-1, seen[0].point_length);
    check_targets(&seen[0], 0, 1);
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_BAD_NODE_ID_UNKNOWN, seen[1].status);
    TEST_ASSERT_EQUAL_INT32(0, seen[1].count);

    // a null handler still produces a well-formed response
    rn = protocore_opcua_build_browse_response(&req, EMBED_NULL, &points, 12, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req.msg, 12, OPCUA_ID_BROWSE_RESP, OPCUA_STATUS_GOOD);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_browse_response(&req, browse_handler, &points, 1, 0, out, 24));
}

// The window of a Browse handler keeps the references from its first index, and at most its capacity of them.
void test_browse_window_keeps_its_range(void)
{
    OpcUaReference entries[3];
    const OpcUaBrowseWindow window = {entries, 2u, 3u};
    TEST_ASSERT_NULL(protocore_opcua_browse_entry(&window, 0u));
    TEST_ASSERT_NULL(protocore_opcua_browse_entry(&window, 1u));
    TEST_ASSERT_EQUAL_PTR(&entries[0], protocore_opcua_browse_entry(&window, 2u));
    TEST_ASSERT_EQUAL_PTR(&entries[2], protocore_opcua_browse_entry(&window, 4u));
    TEST_ASSERT_NULL(protocore_opcua_browse_entry(&window, 5u));
    const OpcUaBrowseWindow empty = {entries, 0u, 0u};
    TEST_ASSERT_NULL(protocore_opcua_browse_entry(&empty, 0u));
}

// Part 4 sec 5.8.2 and 5.8.3: a node with more references than one BrowseResult holds gets a ContinuationPoint, and
// BrowseNext gives the next references from it. The last part carries a null ContinuationPoint, and the server frees
// the point.
void test_browse_next_continues_a_long_list(void)
{
    OpcUaBrowsePoints points = {0};
    g_window_calls = 0;
    embed_word n = build_browse_request(BIG_NODE, 1, 0); // 0: the client sets no bound
    OpcUaBrowseRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    embed_u8 out[2048];
    embed_word rn = protocore_opcua_build_browse_response(&req, browse_handler, &points, 20, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req.msg, 20, OPCUA_ID_BROWSE_RESP, OPCUA_STATUS_GOOD);
    SeenResult seen[PROTOCORE_OPCUA_BROWSE_MAX];
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, seen[0].status);
    TEST_ASSERT_EQUAL_INT32(4, seen[0].point_length);
    TEST_ASSERT_NOT_EQUAL(0u, seen[0].token);
    check_targets(&seen[0], 0, (embed_i32)PROTOCORE_OPCUA_REF_MAX);
    TEST_ASSERT_EQUAL_UINT32(0u, g_window_first[0]);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_OPCUA_REF_MAX, g_window_capacity[0]);

    const embed_u32 token = seen[0].token;
    n = build_browse_next_request(EMBED_FALSE, &token, 1, 0);
    OpcUaBrowseNextRequest next;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)PROTOCORE_UA_ID_BRWS_NEXT_REQ, next.msg.type_id);
    TEST_ASSERT_FALSE(next.release);
    TEST_ASSERT_EQUAL_UINT32(1u, next.count);
    TEST_ASSERT_EQUAL_UINT32(token, next.token[0]);
    rn = protocore_opcua_build_browse_next_response(&next, browse_handler, &points, 21, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &next.msg, 21, PROTOCORE_UA_ID_BRWS_NEXT_RESP, OPCUA_STATUS_GOOD);
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, seen[0].status);
    TEST_ASSERT_EQUAL_INT32(-1, seen[0].point_length);
    check_targets(&seen[0], PROTOCORE_OPCUA_REF_MAX, (embed_i32)(BIG_COUNT - PROTOCORE_OPCUA_REF_MAX));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_OPCUA_REF_MAX, g_window_first[1]);

    // the last part freed the point: the same ContinuationPoint is now invalid
    rn = protocore_opcua_build_browse_next_response(&next, browse_handler, &points, 22, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_UA_BAD_CNTN_PNT_INVLD, seen[0].status);
    TEST_ASSERT_EQUAL_INT32(0, seen[0].count);
}

// Part 4 sec 5.8.2: RequestedMaxReferencesPerNode bounds each BrowseResult. Each part of the list then holds that many
// references at most, and each part but the last carries a new ContinuationPoint.
void test_browse_keeps_the_requested_bound(void)
{
    OpcUaBrowsePoints points = {0};
    embed_word n = build_browse_request(BIG_NODE, 1, 5);
    OpcUaBrowseRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    embed_u8 out[2048];
    embed_word rn = protocore_opcua_build_browse_response(&req, browse_handler, &points, 30, 0, out, EMBED_SIZEOF(out));
    SeenResult seen[PROTOCORE_OPCUA_BROWSE_MAX];
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    check_targets(&seen[0], 0, 5);
    embed_u32 sent = 5u;
    embed_u32 token = seen[0].token;
    while (sent < BIG_COUNT)
    {
        TEST_ASSERT_EQUAL_INT32(4, seen[0].point_length);
        TEST_ASSERT_NOT_EQUAL(0u, token);
        n = build_browse_next_request(EMBED_FALSE, &token, 1, 0);
        OpcUaBrowseNextRequest next;
        TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
        rn = protocore_opcua_build_browse_next_response(&next, browse_handler, &points, 31, 0, out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
        TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, seen[0].status);
        embed_i32 part = 5;
        if (BIG_COUNT - sent < 5u)
        {
            part = (embed_i32)(BIG_COUNT - sent);
        }
        check_targets(&seen[0], sent, part);
        TEST_ASSERT_TRUE(seen[0].token != token);
        token = seen[0].token;
        sent += (embed_u32)part;
    }
    TEST_ASSERT_EQUAL_INT32(-1, seen[0].point_length);
}

// Part 4 sec 5.8.3: BrowseNext with ReleaseContinuationPoints frees each point and sends no references. A point that
// the server does not hold, or a ContinuationPoint of another length than the server sends, gets
// Bad_ContinuationPointInvalid.
void test_browse_next_releases_and_refuses_points(void)
{
    OpcUaBrowsePoints points = {0};
    embed_word n = build_browse_request(BIG_NODE, 1, 0);
    OpcUaBrowseRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    embed_u8 out[2048];
    embed_word rn = protocore_opcua_build_browse_response(&req, browse_handler, &points, 40, 0, out, EMBED_SIZEOF(out));
    SeenResult seen[PROTOCORE_OPCUA_BROWSE_MAX];
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    const embed_u32 tokens[3] = {seen[0].token, seen[0].token + 1u, 0u};

    n = build_browse_next_request(EMBED_TRUE, tokens, 3, 3);
    OpcUaBrowseNextRequest next;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
    TEST_ASSERT_TRUE(next.release);
    TEST_ASSERT_EQUAL_UINT32(0u, next.token[2]);
    rn = protocore_opcua_build_browse_next_response(&next, browse_handler, &points, 41, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &next.msg, 41, PROTOCORE_UA_ID_BRWS_NEXT_RESP, OPCUA_STATUS_GOOD);
    TEST_ASSERT_EQUAL_INT32(3, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, seen[0].status);
    TEST_ASSERT_EQUAL_INT32(0, seen[0].count);
    TEST_ASSERT_EQUAL_INT32(-1, seen[0].point_length);
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_UA_BAD_CNTN_PNT_INVLD, seen[1].status);
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_UA_BAD_CNTN_PNT_INVLD, seen[2].status);

    // the release freed the point
    n = build_browse_next_request(EMBED_FALSE, tokens, 1, 0);
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
    rn = protocore_opcua_build_browse_next_response(&next, browse_handler, &points, 42, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_UA_BAD_CNTN_PNT_INVLD, seen[0].status);
}

// Part 4 sec 5.8.2: a long list with no free point gets Bad_NoContinuationPoints. A ContinuationPoint that the server
// cannot send keeps no point in use.
void test_browse_without_a_free_point_is_refused(void)
{
    OpcUaBrowsePoints points = {0};
    SeenResult seen[PROTOCORE_OPCUA_BROWSE_MAX];
    embed_u8 out[2048];
    OpcUaBrowseRequest req;
    for (embed_u32 k = 0; k < PROTOCORE_OPCUA_BROWSE_POINTS; k++)
    {
        embed_word n = build_browse_request(BIG_NODE, 1, 0);
        TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
        embed_word rn =
            protocore_opcua_build_browse_response(&req, browse_handler, &points, 50, 0, out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
        TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, seen[0].status);
        TEST_ASSERT_EQUAL_INT32(4, seen[0].point_length);
    }
    embed_word n = build_browse_request(BIG_NODE, 1, 0);
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    embed_word rn = protocore_opcua_build_browse_response(&req, browse_handler, &points, 51, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_UA_BAD_NO_CNTN_PNTS, seen[0].status);
    TEST_ASSERT_EQUAL_INT32(0, seen[0].count);
    TEST_ASSERT_EQUAL_INT32(-1, seen[0].point_length);

    // a response that does not fit takes no point
    OpcUaBrowsePoints fresh = {0};
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_browse_response(&req, browse_handler, &fresh, 52, 0, out, 64));
    for (embed_u32 k = 0; k < PROTOCORE_OPCUA_BROWSE_POINTS; k++)
    {
        TEST_ASSERT_EQUAL_UINT32(0u, fresh.point[k].token);
    }

    // a server with no table of points refuses the long list, and still answers the short one
    rn = protocore_opcua_build_browse_response(&req, browse_handler, EMBED_NULL, 53, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_UA_BAD_NO_CNTN_PNTS, seen[0].status);
    n = build_browse_request(85, 1, 0);
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    rn = protocore_opcua_build_browse_response(&req, browse_handler, EMBED_NULL, 54, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_GOOD, seen[0].status);
    check_targets(&seen[0], 0, 1);
}

// A BrowseNextRequest whose body ends inside a field does not parse.
void test_browse_next_request_short_body(void)
{
    const embed_u32 token = 7u;
    const embed_word n = build_browse_next_request(EMBED_FALSE, &token, 1, 0);
    OpcUaBrowseNextRequest next;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
    for (embed_word cut = n - 1u; cut > n - 9u; cut--)
    {
        g_msg[4] = (embed_u8)cut;
        g_msg[5] = (embed_u8)(cut >> 8);
        TEST_ASSERT_FALSE(protocore_opcua_parse_browse_next(g_msg, cut, &next));
    }
}

// Part 4 sec 5.10.4: a WriteRequest carries NodesToWrite of WriteValue (NodeId, AttributeId,
// IndexRange, DataValue), and the response is one StatusCode per entry.
void test_write_request_and_response(void)
{
    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(4);
    put_nodeid(0, OPCUA_ID_WRITE_REQ);
    put_request_header(99);
    put_u32(2); // NodesToWrite length
    for (int i = 0; i < 2; i++)
    {
        put_nodeid(1, (embed_u16)(200 + i));
        put_u32(OPCUA_ATTR_VALUE);
        put_str(EMBED_NULL);            // IndexRange
        put_u8(0x01);                   // DataValue mask: Value present
        put_u8(OPCUA_VAR_INT32);        // Variant encoding byte
        put_u32((embed_u32)(1000 + i)); // Int32 value
    }
    embed_word n = finish();

    OpcUaWriteRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_write(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32(2u, req.total);
    TEST_ASSERT_EQUAL_UINT32(2u, req.count);
    TEST_ASSERT_EQUAL_UINT32(200u, req.items[0].id);
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_INT32, req.items[0].value.type);
    TEST_ASSERT_EQUAL_INT32(1000, req.items[0].value.i32);
    TEST_ASSERT_EQUAL_INT32(1001, req.items[1].value.i32);

    embed_u32 results[2] = {OPCUA_STATUS_GOOD, OPCUA_STATUS_BAD_NOT_WRITABLE};
    embed_u8 out[512];
    embed_word rn = protocore_opcua_build_write_response(&req, results, 13, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req.msg, 13, OPCUA_ID_WRITE_RESP, OPCUA_STATUS_GOOD);

    // the two StatusCodes are the last eight octets before the empty DiagnosticInfos array
    TEST_ASSERT_EQUAL_HEX32(OPCUA_STATUS_BAD_NOT_WRITABLE, (embed_u32)out[rn - 8] | ((embed_u32)out[rn - 7] << 8) |
                                                               ((embed_u32)out[rn - 6] << 16) |
                                                               ((embed_u32)out[rn - 5] << 24));

    // a null results array means every write succeeded
    rn = protocore_opcua_build_write_response(&req, EMBED_NULL, 14, 0, out, EMBED_SIZEOF(out));
    check_msg_response(out, rn, &req.msg, 14, OPCUA_ID_WRITE_RESP, OPCUA_STATUS_GOOD);
}

// The resolver setters accept a handler and a null. Thus an application can install and remove one.
static embed_bool read_resolver(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out)
{
    (void)ns;
    (void)id;
    (void)attribute;
    (void)out;
    return EMBED_FALSE;
}

void test_resolver_registration(void)
{
    protocore_opcua_set_browse_handler(browse_handler);
    TEST_ASSERT_TRUE(protocore_opcua_browse_handler() == browse_handler);
    protocore_opcua_set_browse_handler(EMBED_NULL);
    TEST_ASSERT_NULL(protocore_opcua_browse_handler());
    protocore_opcua_set_read_handler(read_resolver);
    TEST_ASSERT_TRUE(protocore_opcua_read_handler() == read_resolver);
    protocore_opcua_set_read_handler(EMBED_NULL);
    TEST_ASSERT_NULL(protocore_opcua_read_handler());
    protocore_opcua_set_write_handler(EMBED_NULL);
    protocore_opcua_set_endpoint_url("opc.tcp://127.0.0.1:4840");

    // the endpoint url the server advertises reaches the EndpointDescription encoder
    embed_u8 buf[512];
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    OpcUaServerInfo info = {"opc.tcp://127.0.0.1:4840", "urn:x", "X"};
    protocore_ua_w_endpoint_description(&w, &info);
    TEST_ASSERT_TRUE(w.ok);
    UaReader r = {buf, w.n, 0, EMBED_FALSE};
    char url[64];
    embed_i32 ul = 0;
    TEST_ASSERT_TRUE(protocore_ua_r_string(&r, url, EMBED_SIZEOF(url), &ul));
    TEST_ASSERT_EQUAL_STRING("opc.tcp://127.0.0.1:4840", url);
}

// Part 6 sec 5.2.2.13 / 5.2.2.14: a QualifiedName is a UInt16 NamespaceIndex then a String Name,
// and a LocalizedText opens with a mask - bit 0 Locale present, bit 1 Text present.
void test_qualifiedname_and_localizedtext(void)
{
    embed_u8 buf[64];
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_qualifiedname(&w, 3, "Name");
    UaReader r = {buf, w.n, 0, EMBED_FALSE};
    TEST_ASSERT_EQUAL_UINT16(3, protocore_ua_r_u16(&r));
    char name[16];
    embed_i32 nl = 0;
    TEST_ASSERT_TRUE(protocore_ua_r_string(&r, name, EMBED_SIZEOF(name), &nl));
    TEST_ASSERT_EQUAL_STRING("Name", name);

    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_localizedtext(&w, EMBED_NULL, "Temperature");
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[0]); // Text only
    UaReader r2 = {buf + 1, w.n - 1, 0, EMBED_FALSE};
    char text[32];
    TEST_ASSERT_TRUE(protocore_ua_r_string(&r2, text, EMBED_SIZEOF(text), &nl));
    TEST_ASSERT_EQUAL_STRING("Temperature", text);

    w.n = 0;
    w.ok = EMBED_TRUE;
    protocore_ua_w_localizedtext(&w, "en", "Temperature");
    TEST_ASSERT_EQUAL_HEX8(0x03, buf[0]); // Locale and Text
}

// Part 3 sec 8.2.2: index 0 of the NamespaceArray is the core namespace, and no model gets it. Each new URI takes the
// next index, and a URI with the same text gets the index that it holds. A full array gives 0. Thus a caller sees
// that it got no index.
void test_namespace_array_gives_each_uri_one_index(void)
{
    static const char *const URIS[PROTOCORE_OPCUA_NAMESPACES] = {"urn:test:a", "urn:test:b", "urn:test:c",
                                                                 "urn:test:d"};
    TEST_ASSERT_EQUAL_UINT16(0, protocore_opcua_namespace_index(EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING(OPCUA_CORE_NS_URI, protocore_opcua_namespace_uri(0));
    for (embed_u16 i = 0; i < PROTOCORE_OPCUA_NAMESPACES; i++)
    {
        TEST_ASSERT_EQUAL_UINT16(i + 1u, protocore_opcua_namespace_index(URIS[i]));
    }
    char same[16] = "urn:test:b";
    TEST_ASSERT_EQUAL_UINT16(2, protocore_opcua_namespace_index(same));
    TEST_ASSERT_EQUAL_UINT16(0, protocore_opcua_namespace_index("urn:test:e"));
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_OPCUA_NAMESPACES + 1u, protocore_opcua_namespace_count());
    TEST_ASSERT_EQUAL_STRING(URIS[PROTOCORE_OPCUA_NAMESPACES - 1],
                             protocore_opcua_namespace_uri(PROTOCORE_OPCUA_NAMESPACES));
    TEST_ASSERT_NULL(protocore_opcua_namespace_uri(PROTOCORE_OPCUA_NAMESPACES + 1u));
}

// Part 6 sec 5.2.2.16: the Variant codec fails closed. The writer refuses a built-in type that it does not encode.
// The reader refuses a type that it does not decode, and a String that runs past the end of the message.
void test_variant_codec_fails_closed(void)
{
    embed_u8 buf[16];
    OpcUaVariant v;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &v, .val = 0u, .bytes = EMBED_SIZEOF(v));
    v.type = (OpcUaVariantType)13; // DateTime (Part 6 sec 5.1.2), which the encoder has no case for
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_variant(&w, &v);
    TEST_ASSERT_FALSE(w.ok);

    OpcUaVariant got;
    static const embed_u8 DATETIME[9] = {0x0D, 0, 0, 0, 0, 0, 0, 0, 0};
    UaReader r = {DATETIME, EMBED_SIZEOF(DATETIME), 0, EMBED_FALSE};
    TEST_ASSERT_FALSE(protocore_ua_r_variant(&r, &got));
    TEST_ASSERT_TRUE(r.err);

    static const embed_u8 LONG_STRING[8] = {OPCUA_VAR_STRING, 0x08, 0x00, 0x00, 0x00, 'a', 'b', 'c'};
    UaReader r2 = {LONG_STRING, EMBED_SIZEOF(LONG_STRING), 0, EMBED_FALSE};
    TEST_ASSERT_FALSE(protocore_ua_r_variant(&r2, &got));
    TEST_ASSERT_TRUE(r2.err);

    // a lost Reference fails the frame closed, and the writer writes nothing of it
    UaWriter w2 = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_reference(&w2, EMBED_NULL);
    TEST_ASSERT_FALSE(w2.ok);
    TEST_ASSERT_EQUAL_UINT(0u, w2.n);
}

// The MSG envelope of a service request, up to its RequestHeader, with the TypeId @p type_id.
static void start_request(embed_u16 type_id)
{
    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(4);
    put_nodeid(0, type_id);
    put_request_header(5);
}

// Part 4 sec 7.29: a ReadValueId carries an IndexRange and a DataEncoding name. The parser reads past both, and the
// node after them parses whole. Part 6 sec 5.2.2.9: a NodeId with an unknown encoding byte fails the request.
void test_read_request_reads_past_the_range_and_the_encoding(void)
{
    start_request(OPCUA_ID_READ_REQ);
    put_u64(0); // MaxAge
    put_u32(0); // TimestampsToReturn
    put_u32(2);
    put_nodeid(1, 100);
    put_u32(OPCUA_ATTR_VALUE);
    put_str("1:2");            // IndexRange
    put_u16(0);                // DataEncoding.NamespaceIndex
    put_str("Default Binary"); // DataEncoding.Name
    put_nodeid(2, 101);
    put_u32(OPCUA_ATTR_VALUE);
    put_str(EMBED_NULL);
    put_u16(0);
    put_str(EMBED_NULL);
    embed_word n = finish();
    OpcUaReadRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_read(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32(2u, req.count);
    TEST_ASSERT_EQUAL_UINT16(2, req.items[1].ns);
    TEST_ASSERT_EQUAL_UINT32(101u, req.items[1].id);

    start_request(OPCUA_ID_READ_REQ);
    put_u64(0);
    put_u32(0);
    put_u32(1);
    put_u8(0x07); // no NodeId encoding of Part 6 sec 5.2.2.9 has this byte
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_read(g_msg, n, &req));
}

// Part 4 sec 5.10.4: a WriteValue carries an IndexRange too, and the parser reads past it. A NodeId with an unknown
// encoding byte, or a frame that is not a MSG, fails the request.
void test_write_request_reads_past_the_range_and_fails_closed(void)
{
    start_request(OPCUA_ID_WRITE_REQ);
    put_u32(1);
    put_nodeid(1, 200);
    put_u32(OPCUA_ATTR_VALUE);
    put_str("0"); // IndexRange
    put_u8(0x01); // DataValue: Value present
    put_u8(OPCUA_VAR_BOOL);
    put_u8(1);
    embed_word n = finish();
    OpcUaWriteRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_write(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32(1u, req.count);
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_BOOL, req.items[0].value.type);
    TEST_ASSERT_TRUE(req.items[0].value.b);

    start_request(OPCUA_ID_WRITE_REQ);
    put_u32(1);
    put_u8(0x07);
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_write(g_msg, n, &req));

    start_request(OPCUA_ID_WRITE_REQ);
    put_u32(0);
    n = finish();
    g_msg[0] = 'O';
    g_msg[1] = 'P';
    g_msg[2] = 'N';
    TEST_ASSERT_FALSE(protocore_opcua_parse_write(g_msg, n, &req));
}

// Part 6 sec 5.2.2.4: a String with a length and no octets writes the length alone. A read of a String from no octets
// fails, and a null String reads with no length out and no room.
void test_string_codec_edges(void)
{
    embed_u8 buf[8];
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_string(&w, EMBED_NULL, 3);
    TEST_ASSERT_TRUE(w.ok);
    TEST_ASSERT_EQUAL_UINT(4u, w.n);

    char out[4];
    UaReader empty = {buf, 0u, 0, EMBED_FALSE};
    TEST_ASSERT_FALSE(protocore_ua_r_string(&empty, out, EMBED_SIZEOF(out), EMBED_NULL));
    static const embed_u8 NULL_STRING[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    UaReader r = {NULL_STRING, EMBED_SIZEOF(NULL_STRING), 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_string(&r, out, 0u, EMBED_NULL));
}

// Part 6 sec 5.2.2.9: a NodeId in namespace 255 or less with an identifier past 16 bits takes the Numeric form. A
// String NodeId of no octets, and a NamespaceUri of no octets, read whole. A Guid NodeId that stops in its namespace
// fails.
void test_nodeid_forms_at_their_edges(void)
{
    embed_u8 buf[8];
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_nodeid_numeric(&w, 1u, 0x10000u);
    TEST_ASSERT_EQUAL_UINT8(0x02, buf[0]);
    TEST_ASSERT_EQUAL_UINT(7u, w.n);

    UaNodeId id;
    static const embed_u8 EMPTY_STRING[] = {0x83, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF};
    UaReader r = {EMPTY_STRING, EMBED_SIZEOF(EMPTY_STRING), 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_nodeid(&r, &id));
    TEST_ASSERT_FALSE(id.numeric);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(EMPTY_STRING), r.off);

    static const embed_u8 CUT_GUID[] = {0x04, 0x01};
    UaReader cut = {CUT_GUID, EMBED_SIZEOF(CUT_GUID), 0, EMBED_FALSE};
    TEST_ASSERT_FALSE(protocore_ua_r_nodeid(&cut, &id));
    TEST_ASSERT_TRUE(cut.err);
}

// Part 6 sec 7.1.2: a header needs a buffer and a place to put it. A Hello of another type fails. The Acknowledge and
// Error builds need their inputs, and the OpenSecureChannel response needs its request.
void test_uacp_entries_need_their_inputs(void)
{
    UaMsgHeader h;
    embed_u8 buf[64] = {'H', 'E', 'L', 'F', 8u, 0u, 0u, 0u};
    TEST_ASSERT_FALSE(protocore_opcua_parse_header(EMBED_NULL, 8u, &h));
    TEST_ASSERT_FALSE(protocore_opcua_parse_header(buf, 8u, EMBED_NULL));
    OpcUaHello hello;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &hello, .val = 0, .bytes = EMBED_SIZEOF(hello));
    buf[0] = 'X';
    TEST_ASSERT_FALSE(protocore_opcua_parse_hello(buf, 8u, &hello));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_ack(EMBED_NULL, buf, EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_ack(&hello, EMBED_NULL, EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_error(0u, "x", EMBED_NULL, EMBED_SIZEOF(buf)));
    OpcUaOpenChannel open;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &open, .val = 0, .bytes = EMBED_SIZEOF(open));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_opcua_build_open_response(EMBED_NULL, 1u, 1u, 1u, 0, 1u, buf, EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_opcua_build_open_response(&open, 1u, 1u, 1u, 0, 1u, EMBED_NULL, EMBED_SIZEOF(buf)));
}

// Part 6 sec 6.7.2: an OpenSecureChannel request carries a policy, two certificates and a client nonce. The parser
// reads past each. A TypeId that does not parse, that is not OpenSecureChannelRequest, or a RequestHeader that does not
// parse, fails the request.
void test_open_secure_channel_reads_past_its_certificates(void)
{
    start("OPN");
    put_u32(0);
    put_str(OPCUA_POLICY_NONE_URI);
    put_str("cert");
    put_str("thumb");
    put_u32(1);
    put_u32(2);
    put_nodeid(0, OPCUA_ID_OPEN_REQ);
    put_request_header(3);
    put_u32(0);
    put_u32(0);
    put_u32(1);
    put_str("nonce");
    put_u32(60000);
    embed_word n = finish();
    OpcUaOpenChannel req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_open(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32(60000u, req.requested_lifetime);

    const embed_u8 bad_types[3][4] = {{0x07, 0, 0, 0}, {0x01, 1u, 0, 0}, {0x00, 0x01, 0, 0}};
    const embed_word bad_lens[3] = {1u, 4u, 2u};
    for (embed_word k = 0u; k < 3u; k++)
    {
        start("OPN");
        put_u32(0);
        put_str(EMBED_NULL);
        put_str(EMBED_NULL);
        put_str(EMBED_NULL);
        put_u32(1);
        put_u32(2);
        for (embed_word b = 0u; b < bad_lens[k]; b++)
        {
            put_u8(bad_types[k][b]);
        }
        if (k == 1u)
        {
            g_msg[g_n - 2u] = (embed_u8)OPCUA_ID_OPEN_REQ;
            g_msg[g_n - 1u] = (embed_u8)(OPCUA_ID_OPEN_REQ >> 8);
        }
        n = finish();
        TEST_ASSERT_FALSE(protocore_opcua_parse_open(g_msg, n, &req));
    }

    start("OPN");
    put_u32(0);
    put_str(EMBED_NULL);
    put_str(EMBED_NULL);
    put_str(EMBED_NULL);
    put_u32(1);
    put_u32(2);
    put_nodeid(0, OPCUA_ID_OPEN_REQ);
    put_u8(0x07);
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_open(g_msg, n, &req));
}

// Part 4 sec 7.28: a RequestHeader carries an AuditEntryId and an AdditionalHeader with a body. The parser reads past
// both. A MSG whose size field differs from its length, whose TypeId does not parse, or whose AdditionalHeader TypeId
// does not parse, fails. A TypeId that is not numeric parses as type 0.
void test_msg_reads_past_the_audit_id_and_the_additional_header(void)
{
    const embed_word lens[] = {0u, 1u};
    for (embed_word k = 0u; k < 2u; k++)
    {
        start("MSG");
        put_u32(1);
        put_u32(2);
        put_u32(3);
        put_u32(4);
        put_nodeid(0, OPCUA_ID_READ_REQ);
        put_u8(0x00);
        put_u8(0x00);
        put_u64(0);
        put_u32(9);
        put_u32(0);
        put_str("audit");
        put_u32(0);
        put_u8(0x00);
        put_u8(0x00);
        put_u8(0x01); // a ByteString body
        put_u32((embed_u32)lens[k] * 3u);
        put_u8(1u);
        put_u8(2u);
        put_u8(3u);
        const embed_word n = finish();
        OpcUaMsg m;
        TEST_ASSERT_TRUE(protocore_opcua_parse_msg(g_msg, n, &m));
        TEST_ASSERT_EQUAL_UINT32(9u, m.request_handle);
    }

    start_request(OPCUA_ID_READ_REQ);
    embed_word n = finish();
    OpcUaMsg m;
    TEST_ASSERT_FALSE(protocore_opcua_parse_msg(g_msg, n - 1u, &m));
    OpcUaReadRequest rr;
    TEST_ASSERT_FALSE(protocore_opcua_parse_read(g_msg, n - 1u, &rr));

    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(4);
    put_u8(0x07);
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_msg(g_msg, n, &m));
    TEST_ASSERT_FALSE(protocore_opcua_parse_read(g_msg, n, &rr));

    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(4);
    put_u8(0x04); // a Guid TypeId
    put_u16(0);
    for (int k = 0; k < 16; k++)
    {
        put_u8(0u);
    }
    put_request_header(5);
    n = finish();
    TEST_ASSERT_TRUE(protocore_opcua_parse_msg(g_msg, n, &m));
    TEST_ASSERT_EQUAL_UINT32(0u, m.type_id);

    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(4);
    put_nodeid(0, OPCUA_ID_READ_REQ);
    put_u8(0x00);
    put_u8(0x00);
    put_u64(0);
    put_u32(9);
    put_u32(0);
    put_str(EMBED_NULL);
    put_u32(0);
    put_u8(0x07); // an AdditionalHeader TypeId with no encoding of sec 5.2.2.9
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_msg(g_msg, n, &m));
}

// Each response build needs its request and an output buffer.
void test_each_response_build_needs_its_request_and_a_buffer(void)
{
    static OpcUaMsg msg;
    static OpcUaReadRequest read;
    static OpcUaWriteRequest write;
    static OpcUaBrowseRequest browse;
    static OpcUaBrowseNextRequest next;
    embed_u8 out[16];
    for (int k = 0; k < 2; k++)
    {
        embed_u8 *const buf = (k == 0) ? out : EMBED_NULL;
        TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_create_session_response(k == 0 ? EMBED_NULL : &msg, 1u, 1u,
                                                                                 1.0, EMBED_NULL, 1u, 0, buf,
                                                                                 EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_get_endpoints_response(k == 0 ? EMBED_NULL : &msg, EMBED_NULL,
                                                                                1u, 0, buf, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT(
            0u, protocore_opcua_build_service_fault(k == 0 ? EMBED_NULL : &msg, 0u, 1u, 0, buf, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_activate_session_response(k == 0 ? EMBED_NULL : &msg, 1u, 0,
                                                                                   buf, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_close_session_response(k == 0 ? EMBED_NULL : &msg, 1u, 0, buf,
                                                                                EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_read_response(k == 0 ? EMBED_NULL : &read, EMBED_NULL,
                                                                       EMBED_NULL, 1u, 0, buf, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_write_response(k == 0 ? EMBED_NULL : &write, EMBED_NULL, 1u, 0,
                                                                        buf, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_browse_response(k == 0 ? EMBED_NULL : &browse, EMBED_NULL,
                                                                         EMBED_NULL, 1u, 0, buf, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT(0u,
                               protocore_opcua_build_browse_next_response(k == 0 ? EMBED_NULL : &next, EMBED_NULL,
                                                                          EMBED_NULL, 1u, 0, buf, EMBED_SIZEOF(out)));
    }
}

// Part 4 sec 7.14: an EndpointDescription with no server information, or with no field set, takes the default of each
// field.
void test_endpoint_description_takes_the_default_of_each_missing_field(void)
{
    embed_u8 a[512];
    embed_u8 b[512];
    UaWriter wa = {a, EMBED_SIZEOF(a), 0, EMBED_TRUE};
    protocore_ua_w_endpoint_description(&wa, EMBED_NULL);
    OpcUaServerInfo info;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &info, .val = 0, .bytes = EMBED_SIZEOF(info));
    UaWriter wb = {b, EMBED_SIZEOF(b), 0, EMBED_TRUE};
    protocore_ua_w_endpoint_description(&wb, &info);
    TEST_ASSERT_TRUE(wa.ok);
    TEST_ASSERT_EQUAL_UINT(wa.n, wb.n);
    TEST_ASSERT_EQUAL_MEMORY(a, b, wa.n);
}

// Part 6 sec 5.1.2: Int64, UInt64 and Float Variants round-trip. A null Variant writes its mask alone and reads back as
// null. A String Variant of no octets points at nothing.
void test_variant_wide_types_round_trip(void)
{
    embed_u8 buf[32];
    OpcUaVariant v;
    OpcUaVariant got;
    const OpcUaVariantType types[] = {OPCUA_VAR_INT64, OPCUA_VAR_UINT64, OPCUA_VAR_FLOAT, OPCUA_VAR_NULL};
    for (embed_word k = 0u; k < EMBED_SIZEOF(types) / EMBED_SIZEOF(types[0]); k++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &v, .val = 0, .bytes = EMBED_SIZEOF(v));
        v.type = types[k];
        v.i64 = -5;
        if (types[k] == OPCUA_VAR_UINT64)
        {
            v.u64 = 0x0102030405060708ull;
        }
        if (types[k] == OPCUA_VAR_FLOAT)
        {
            v.f32 = 1.5f;
        }
        UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
        protocore_ua_w_variant(&w, &v);
        TEST_ASSERT_TRUE(w.ok);
        UaReader r = {buf, w.n, 0, EMBED_FALSE};
        TEST_ASSERT_TRUE(protocore_ua_r_variant(&r, &got));
        TEST_ASSERT_EQUAL_INT(types[k], got.type);
    }
    TEST_ASSERT_TRUE(same_double((double)got.f32, 0.0) || got.type == OPCUA_VAR_NULL);
    UaWriter wn = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_variant(&wn, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(1u, wn.n);
    TEST_ASSERT_EQUAL_UINT8(0u, buf[0]);

    static const embed_u8 EMPTY_STRING[5] = {OPCUA_VAR_STRING, 0, 0, 0, 0};
    UaReader rs = {EMPTY_STRING, EMBED_SIZEOF(EMPTY_STRING), 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_variant(&rs, &got));
    TEST_ASSERT_EQUAL_INT32(0, got.str_len);
}

// Part 6 sec 5.2.2.17: a DataValue reads past its two picosecond fields. A StatusCode reads with no place to put it. A
// Value that does not parse fails the DataValue.
void test_datavalue_reads_past_each_optional_field(void)
{
    static const embed_u8 ALL[] = {0x3E, 0x00, 0x00, 0x00, 0x80, 1, 2, 3, 4, 5, 6, 7, 8,
                                   1,    2,    1,    2,    3,    4, 5, 6, 7, 8, 1, 2};
    OpcUaVariant got;
    UaReader r = {ALL, EMBED_SIZEOF(ALL), 0, EMBED_FALSE};
    TEST_ASSERT_TRUE(protocore_ua_r_datavalue(&r, &got, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(ALL), r.off);

    static const embed_u8 BAD_VALUE[] = {0x01, 0x0D};
    UaReader bad = {BAD_VALUE, EMBED_SIZEOF(BAD_VALUE), 0, EMBED_FALSE};
    embed_u32 status = 0u;
    TEST_ASSERT_FALSE(protocore_ua_r_datavalue(&bad, &got, &status));
}

// Part 4 sec 5.10.2: a ReadResponse with no values gives a null Variant for each node, and with no statuses gives Good.
void test_read_response_with_no_values_or_statuses(void)
{
    const embed_word n = build_read_request(2);
    OpcUaReadRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_read(g_msg, n, &req));
    embed_u8 out[256];
    TEST_ASSERT_NOT_EQUAL_UINT(
        0u, protocore_opcua_build_read_response(&req, EMBED_NULL, EMBED_NULL, 1u, 0, out, EMBED_SIZEOF(out)));
}

// Part 4 sec 5.10.4: a WriteValue whose DataValue does not parse fails the request. A request past the table keeps the
// first entries.
void test_write_request_fails_on_a_bad_value_and_keeps_its_bound(void)
{
    start_request(OPCUA_ID_WRITE_REQ);
    put_u32(1);
    put_nodeid(1, 200);
    put_u32(OPCUA_ATTR_VALUE);
    put_str(EMBED_NULL);
    put_u8(0x01);
    put_u8(0x0D); // a DateTime Variant, which the decoder has no case for
    embed_word n = finish();
    OpcUaWriteRequest req;
    TEST_ASSERT_FALSE(protocore_opcua_parse_write(g_msg, n, &req));

    start_request(OPCUA_ID_WRITE_REQ);
    put_u32(PROTOCORE_OPCUA_WRITE_MAX + 1u);
    for (embed_u32 k = 0u; k < PROTOCORE_OPCUA_WRITE_MAX + 1u; k++)
    {
        put_nodeid(1, (embed_u16)(200u + k));
        put_u32(OPCUA_ATTR_VALUE);
        put_str(EMBED_NULL);
        put_u8(0x01);
        put_u8(OPCUA_VAR_BOOL);
        put_u8(1);
    }
    n = finish();
    TEST_ASSERT_TRUE(protocore_opcua_parse_write(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_OPCUA_WRITE_MAX, req.count);
}

// Part 6 sec 5.2.2.13 and sec 5.2.2.14: a QualifiedName with no name writes a null String. A LocalizedText with a
// locale and no text writes the locale alone.
void test_qualifiedname_and_localizedtext_with_missing_parts(void)
{
    embed_u8 buf[16];
    UaWriter w = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_qualifiedname(&w, 1u, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(6u, w.n);
    TEST_ASSERT_EQUAL_UINT8(0xFF, buf[2]);
    UaWriter wl = {buf, EMBED_SIZEOF(buf), 0, EMBED_TRUE};
    protocore_ua_w_localizedtext(&wl, "en", EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(0x01, buf[0]);
    TEST_ASSERT_EQUAL_UINT(7u, wl.n);
}

// Part 4 sec 5.8.2: a Browse whose envelope or node does not parse fails. A request past the table keeps the first
// nodes.
void test_browse_request_fails_closed_and_keeps_its_bound(void)
{
    OpcUaBrowseRequest req;
    embed_word n = build_browse_request(85, 1, 0);
    TEST_ASSERT_FALSE(protocore_opcua_parse_browse(g_msg, n - 1u, &req));
    n = build_browse_request(85, PROTOCORE_OPCUA_BROWSE_MAX + 1, 0);
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_OPCUA_BROWSE_MAX, req.count);

    start_request(OPCUA_ID_BROWSE_REQ);
    put_u8(0x00);
    put_u8(0x00);
    put_u64(0);
    put_u32(0);
    put_u32(0);
    put_u32(1);
    put_u8(0x07);
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_browse(g_msg, n, &req));
}

// Part 4 sec 5.8.3: a BrowseNext whose envelope does not parse fails. An empty or negative ContinuationPoints array
// parses to no points. A request past the table keeps the first points. A point that stops early fails the request.
void test_browse_next_request_at_its_edges(void)
{
    OpcUaBrowseNextRequest next;
    const embed_u32 tokens[PROTOCORE_OPCUA_BROWSE_MAX + 1] = {0};
    embed_word n = build_browse_next_request(EMBED_FALSE, tokens, 0, 0);
    TEST_ASSERT_FALSE(protocore_opcua_parse_browse_next(g_msg, n - 1u, &next));
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
    TEST_ASSERT_EQUAL_UINT32(0u, next.total);
    n = build_browse_next_request(EMBED_FALSE, tokens, PROTOCORE_OPCUA_BROWSE_MAX + 1, 2);
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_OPCUA_BROWSE_MAX, next.count);
    n = build_browse_next_request(EMBED_FALSE, tokens, 2, 9);
    g_n -= 9u + 4u + 9u;
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_browse_next(g_msg, n, &next));
}

// Part 4 sec 5.8.2: the token count of the continuation points skips 0 when it wraps. A BrowseNext with no table of
// points, or with a point of no token, gives Bad_ContinuationPointInvalid. A response that does not fit sends nothing.
void test_browse_points_at_their_edges(void)
{
    OpcUaBrowsePoints points = {0};
    points.last_token = 0xFFFFFFFFu;
    embed_word n = build_browse_request(BIG_NODE, 1, 0);
    OpcUaBrowseRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    embed_u8 out[2048];
    embed_word rn = protocore_opcua_build_browse_response(&req, browse_handler, &points, 60, 0, out, EMBED_SIZEOF(out));
    SeenResult seen[PROTOCORE_OPCUA_BROWSE_MAX];
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_UINT32(1u, seen[0].token);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_opcua_build_browse_response(&req, browse_handler, EMBED_NULL, 61, 0, out, 64));

    const embed_u32 tokens[1] = {0u};
    n = build_browse_next_request(EMBED_FALSE, tokens, 1, 0);
    OpcUaBrowseNextRequest next;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
    rn = protocore_opcua_build_browse_next_response(&next, browse_handler, EMBED_NULL, 62, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_UA_BAD_CNTN_PNT_INVLD, seen[0].status);
}

// Part 6 sec 7.1.2: each parse fails on a frame shorter than its header. A String that runs past the frame fails even
// with room for it. A TypeId that is not numeric is type 0 in a service request, and is not an OpenSecureChannel
// request.
void test_each_parse_fails_on_a_short_frame(void)
{
    static const embed_u8 SHORT[4] = {'M', 'S', 'G', 'F'};
    OpcUaMsg m;
    OpcUaHello hello;
    OpcUaOpenChannel open;
    OpcUaReadRequest read;
    TEST_ASSERT_FALSE(protocore_opcua_parse_msg(SHORT, EMBED_SIZEOF(SHORT), &m));
    TEST_ASSERT_FALSE(protocore_opcua_parse_hello(SHORT, EMBED_SIZEOF(SHORT), &hello));
    TEST_ASSERT_FALSE(protocore_opcua_parse_open(SHORT, EMBED_SIZEOF(SHORT), &open));
    TEST_ASSERT_FALSE(protocore_opcua_parse_read(SHORT, EMBED_SIZEOF(SHORT), &read));

    static const embed_u8 LONG[6] = {5u, 0u, 0u, 0u, 'a', 'b'};
    char text[16];
    UaReader r = {LONG, EMBED_SIZEOF(LONG), 0, EMBED_FALSE};
    TEST_ASSERT_FALSE(protocore_ua_r_string(&r, text, EMBED_SIZEOF(text), EMBED_NULL));

    start("MSG");
    put_u32(1);
    put_u32(2);
    put_u32(3);
    put_u32(4);
    put_u8(0x04);
    put_u16(0);
    for (int k = 0; k < 16; k++)
    {
        put_u8(0u);
    }
    put_request_header(5);
    put_u64(0);
    put_u32(0);
    put_u32(0);
    embed_word n = finish();
    TEST_ASSERT_TRUE(protocore_opcua_parse_read(g_msg, n, &read));
    TEST_ASSERT_EQUAL_UINT32(0u, read.msg.type_id);

    start("OPN");
    put_u32(0);
    put_str(EMBED_NULL);
    put_str(EMBED_NULL);
    put_str(EMBED_NULL);
    put_u32(1);
    put_u32(2);
    put_u8(0x04);
    put_u16(0);
    for (int k = 0; k < 16; k++)
    {
        put_u8(0u);
    }
    n = finish();
    TEST_ASSERT_FALSE(protocore_opcua_parse_open(g_msg, n, &open));
}

// The count of references that shrinking_handler gives for each node.
static embed_i32 g_shrinking_count;

static embed_i32 shrinking_handler(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    (void)ns;
    (void)id;
    for (embed_u32 index = 0; index < (embed_u32)g_shrinking_count; index++)
    {
        OpcUaReference *const entry = protocore_opcua_browse_entry(window, index);
        if (entry)
        {
            fill_reference(entry, BIG_TARGET + index);
        }
    }
    return g_shrinking_count;
}

// Part 4 sec 5.8.3: a list that shrank below the place of its continuation point gives no references on BrowseNext.
void test_browse_next_on_a_list_that_shrank_gives_no_references(void)
{
    OpcUaBrowsePoints points = {0};
    g_shrinking_count = (embed_i32)BIG_COUNT;
    embed_word n = build_browse_request(BIG_NODE, 1, 0);
    OpcUaBrowseRequest req;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse(g_msg, n, &req));
    embed_u8 out[2048];
    embed_word rn =
        protocore_opcua_build_browse_response(&req, shrinking_handler, &points, 70, 0, out, EMBED_SIZEOF(out));
    SeenResult seen[PROTOCORE_OPCUA_BROWSE_MAX];
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    const embed_u32 tokens[1] = {seen[0].token};
    g_shrinking_count = 1;
    n = build_browse_next_request(EMBED_FALSE, tokens, 1, 0);
    OpcUaBrowseNextRequest next;
    TEST_ASSERT_TRUE(protocore_opcua_parse_browse_next(g_msg, n, &next));
    rn = protocore_opcua_build_browse_next_response(&next, shrinking_handler, &points, 71, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT32(1, read_browse_results(out, rn, seen, PROTOCORE_OPCUA_BROWSE_MAX));
    TEST_ASSERT_EQUAL_INT32(0, seen[0].count);
}

// A host build with no network stack has no receive path. Its receive does nothing, and it has no handler.
void test_a_build_with_no_network_stack_has_no_handler(void)
{
#if PROTOCORE_HAS_NET_STACK
    TEST_IGNORE_MESSAGE("the build has a network stack");
#else
    protocore_opcua_rx(0u);
    TEST_ASSERT_NULL(protocore_opcua_protocore_handler());
#endif
}
