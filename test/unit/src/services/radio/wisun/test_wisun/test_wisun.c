// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Wi-SUN FAN border-router connector (services/radio/wisun/wisun.h).
//
// A node of the mesh is a CoAP server on IPv6. RFC 7252 gives each octet: sec 3 the header of four octets and the
// payload marker 0xFF, sec 3.1 the delta and the length of an option, and sec 5.10 the Uri-Path number 11. Appendix A
// prints a GET with the Message ID 0x7d34 and gives its length, 16 octets. The case test_rfc7252_figure_16_request
// compares each of them.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/radio/wisun/wisun.h"

#include <unity.h>

static embed_u8 ip_work[16]; // the borrow an entry takes; Ip never reads it

static embed_u8 wisun_work[16]; // the borrow an entry takes; Wisun never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static protocore_ip addr(const char *text)
{
    protocore_ip ip;
    IpV.args.text = text;
    IpV.args.out = &ip;
    Ip.parse(ip_work);
    TEST_ASSERT_TRUE_MESSAGE(IpV.ok, text);
    return ip;
}

// RFC 7252 Appendix A, Figure 16: a Confirmable GET for coap://server/temperature with Message ID
// 0x7d34 and an empty Token, "a total of 16 bytes long".
//
//   octet 0 = Ver(1) << 6 | T(CON = 0) << 4 | TKL(0)        = 0x40
//   octet 1 = Code GET = 0.01                               = 0x01
//   octets 2-3 = Message ID, network byte order             = 7D 34
//   octet 4 = option Delta(0 + 11) << 4 | Length(11)        = 0xBB
//   octets 5-15 = "temperature"
void test_rfc7252_figure_16_request(void)
{
    static const embed_u8 WANT[16] = {0x40, 0x01, 0x7D, 0x34, 0xBB, 't', 'e', 'm',
                                      'p',  'e',  'r',  'a',  't',  'u', 'r', 'e'};
    embed_u8 out[64];
    embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 0x7d34, EMBED_NULL, 0,
                                          "temperature", EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    const embed_word n = wisun_n;
    TEST_ASSERT_EQUAL_size_t(16, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, 16);
}

// A leading slash is path syntax, not a segment. Thus it changes nothing on the wire.
void test_leading_slash_is_not_a_segment(void)
{
    embed_u8 with[64];
    embed_u8 without[64];
    embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 0x7d34, EMBED_NULL, 0,
                                          "/temperature", EMBED_NULL, 0, with, EMBED_SIZEOF(with));
    const embed_word a = wisun_n;
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 0x7d34, EMBED_NULL, 0, "temperature",
                               EMBED_NULL, 0, without, EMBED_SIZEOF(without));
    const embed_word b = wisun_n;
    TEST_ASSERT_EQUAL_size_t(b, a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(without, with, a);
}

// RFC 7252 sec 3: the Type field is 2 bits at B4-B5 of octet 0. Thus Non-confirmable is 0x50 where
// Confirmable is 0x40.
void test_type_field_selects_confirmable_or_not(void)
{
    embed_u8 out[32];
    embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 1, EMBED_NULL, 0, EMBED_NULL,
                                          EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(4, wisun_n);
    TEST_ASSERT_EQUAL_HEX8(0x40, out[0]);
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_NON, WISUN_COAP_GET, 1, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL, 0,
                               out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(4, wisun_n);
    TEST_ASSERT_EQUAL_HEX8(0x50, out[0]);

    // The method code is the second octet: 0.01 GET is 1, 0.03 PUT is 3.
    TEST_ASSERT_EQUAL_HEX8(0x01, WISUN_COAP_GET);
    TEST_ASSERT_EQUAL_HEX8(0x03, WISUN_COAP_PUT);
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_PUT, 0xABCD, EMBED_NULL, 0, EMBED_NULL,
                               EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(4, wisun_n);
    TEST_ASSERT_EQUAL_HEX8(0x03, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0xAB, out[2]); // Message ID is network byte order
    TEST_ASSERT_EQUAL_HEX8(0xCD, out[3]);
}

// RFC 7252 sec 3: TKL is the low nibble of octet 0 and the Token follows the 4-octet header.
void test_token_length_and_placement(void)
{
    static const embed_u8 TOKEN[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    embed_u8 out[64];
    embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 0x0001, TOKEN,
                                          EMBED_SIZEOF(TOKEN), "temp", EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    const embed_word n = wisun_n;
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 1 + 4, n); // header + token + option header + "temp"
    TEST_ASSERT_EQUAL_HEX8(0x44, out[0]);       // Ver 1, CON, TKL 4
    TEST_ASSERT_EQUAL_HEX8_ARRAY(TOKEN, out + 4, 4);
    TEST_ASSERT_EQUAL_HEX8(0xB4, out[8]); // delta 11, length 4
    TEST_ASSERT_EQUAL_MEMORY("temp", out + 9, 4);

    // TKL 9-15 are reserved and MUST NOT be sent.
    for (embed_u8 tkl = 9; tkl < 16; tkl++)
    {
        embed_u8 big[16] = {0};
        embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 1, big, tkl, "a", EMBED_NULL,
                                              0, out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_size_t(0, wisun_n);
    }
    // A non-zero length with no token is refused and not read from nothing.
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 1, EMBED_NULL, 4, "a", EMBED_NULL, 0, out,
                               EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);
}

// RFC 7252 sec 5.10.1: each path segment is its own Uri-Path option. The first carries delta 11
// from option number 0; every later one repeats option 11. Thus its delta is 0.
void test_each_path_segment_is_its_own_option(void)
{
    static const embed_u8 WANT[16] = {0x40, 0x01, 0x00, 0x2A,                     // header, MID 42
                                      0xB7, 's',  'e',  'n',  's', 'o', 'r', 's', // delta 11, len 7
                                      0x04, 't',  'e',  'm'};                     // delta 0, len 4 (cut below)
    embed_u8 out[64];
    embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 42, EMBED_NULL, 0, "sensors/temp",
                                          EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    const embed_word n = wisun_n;
    TEST_ASSERT_EQUAL_size_t(4 + 8 + 5, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, 16);
    TEST_ASSERT_EQUAL_HEX8('p', out[16]);

    // Three segments: one option each, the last two at delta 0.
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 42, EMBED_NULL, 0, "a/b/c", EMBED_NULL, 0,
                               out, EMBED_SIZEOF(out));
    const embed_word m = wisun_n;
    TEST_ASSERT_EQUAL_size_t(4 + 2 + 2 + 2, m);
    TEST_ASSERT_EQUAL_HEX8(0xB1, out[4]);
    TEST_ASSERT_EQUAL_HEX8('a', out[5]);
    TEST_ASSERT_EQUAL_HEX8(0x01, out[6]);
    TEST_ASSERT_EQUAL_HEX8('b', out[7]);
    TEST_ASSERT_EQUAL_HEX8(0x01, out[8]);
    TEST_ASSERT_EQUAL_HEX8('c', out[9]);
}

// RFC 7252 sec 3.1: a length of 13-268 sets the nibble to 13 and follows it with one extension
// octet holding (length - 13).
void test_option_length_extension(void)
{
    // A 12-octet segment is the widest that still fits the nibble.
    static const char SEG12[] = "abcdefghijkl";
    embed_u8 out[512];
    embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 1, EMBED_NULL, 0, SEG12,
                                          EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    embed_word n = wisun_n;
    TEST_ASSERT_EQUAL_size_t(4 + 1 + 12, n);
    TEST_ASSERT_EQUAL_HEX8(0xBC, out[4]); // delta 11, length 12, no extension

    // 13 is the first length that needs the extension, and its extension octet is 13 - 13 = 0.
    static const char SEG13[] = "abcdefghijklm";
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 1, EMBED_NULL, 0, SEG13, EMBED_NULL, 0, out,
                               EMBED_SIZEOF(out));
    n = wisun_n;
    TEST_ASSERT_EQUAL_size_t(4 + 2 + 13, n);
    TEST_ASSERT_EQUAL_HEX8(0xBD, out[4]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[5]);
    TEST_ASSERT_EQUAL_MEMORY(SEG13, out + 6, 13);

    // 20 octets: nibble 13, extension 20 - 13 = 7.
    static const char SEG20[] = "abcdefghijklmnopqrst";
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 1, EMBED_NULL, 0, SEG20, EMBED_NULL, 0, out,
                               EMBED_SIZEOF(out));
    n = wisun_n;
    TEST_ASSERT_EQUAL_size_t(4 + 2 + 20, n);
    TEST_ASSERT_EQUAL_HEX8(0xBD, out[4]);
    TEST_ASSERT_EQUAL_HEX8(0x07, out[5]);
}

// RFC 7252 sec 3: a non-empty payload is prefixed by the one-octet Payload Marker 0xFF, and no
// marker is emitted when there is no payload.
void test_payload_marker(void)
{
    static const embed_u8 BODY[6] = {'2', '2', '.', '3', ' ', 'C'};
    embed_u8 out[64];
    embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_PUT, 0x7d34, EMBED_NULL, 0, "temp",
                                          BODY, EMBED_SIZEOF(BODY), out, EMBED_SIZEOF(out));
    const embed_word n = wisun_n;
    TEST_ASSERT_EQUAL_size_t(4 + 5 + 1 + 6, n);
    TEST_ASSERT_EQUAL_HEX8(0xFF, out[9]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BODY, out + 10, 6);

    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_PUT, 0x7d34, EMBED_NULL, 0, "temp", EMBED_NULL, 0,
                               out, EMBED_SIZEOF(out));
    const embed_word m = wisun_n;
    TEST_ASSERT_EQUAL_size_t(9, m); // header + option, no marker
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_PUT, 1, EMBED_NULL, 0, "a", EMBED_NULL, 4, out,
                               EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);
}

// A PDU that will not fit is refused whole; the builder never emits a half-formed message.
void test_build_refuses_a_short_buffer(void)
{
    embed_u8 out[64];
    embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 0x7d34, EMBED_NULL, 0,
                                          "temperature", EMBED_NULL, 0, out, EMBED_SIZEOF(out));
    const embed_word exact = wisun_n;
    TEST_ASSERT_EQUAL_size_t(16, exact);
    for (embed_word cap = 0; cap < exact; cap++)
    {
        embed_word wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 0x7d34, EMBED_NULL, 0,
                                              "temperature", EMBED_NULL, 0, out, cap);
        TEST_ASSERT_EQUAL_size_t(0, wisun_n);
    }
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 0x7d34, EMBED_NULL, 0, "temperature",
                               EMBED_NULL, 0, out, exact);
    TEST_ASSERT_EQUAL_size_t(exact, wisun_n);
    wisun_n = Wisun.build_coap(wisun_work, WISUN_COAP_CON, WISUN_COAP_GET, 1, EMBED_NULL, 0, "a", EMBED_NULL, 0,
                               EMBED_NULL, 32);
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);
}

// Registering a node twice keeps one entry and refreshes it, and the table refuses to grow past
// the storage the caller owns.
void test_node_registry(void)
{
    WisunNode storage[3];
    WisunFan fan;
    const protocore_ip br = addr("fd00::1");
    Wisun.init(wisun_work, &fan, &br, storage, 3);
    TEST_ASSERT_EQUAL_size_t(0, fan.count);
    TEST_ASSERT_EQUAL_size_t(3, fan.cap);
    embed_word wisun_n = Wisun.joined_count(wisun_work, &fan);
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);

    const protocore_ip a = addr("fd00::a");
    const protocore_ip b = addr("fd00::b");
    const protocore_ip c = addr("fd00::c");
    const protocore_ip d = addr("fd00::d");

    int wisun_i32 = Wisun.node_register(wisun_work, &fan, &a, 100);
    TEST_ASSERT_EQUAL_INT(0, wisun_i32);
    wisun_i32 = Wisun.node_register(wisun_work, &fan, &b, 200);
    TEST_ASSERT_EQUAL_INT(1, wisun_i32);
    TEST_ASSERT_EQUAL_size_t(2, fan.count);

    // The same address again is the same entry, with a fresh last_seen.
    wisun_i32 = Wisun.node_register(wisun_work, &fan, &a, 300);
    TEST_ASSERT_EQUAL_INT(0, wisun_i32);
    TEST_ASSERT_EQUAL_size_t(2, fan.count);
    TEST_ASSERT_EQUAL_UINT32(300, storage[0].last_seen);
    TEST_ASSERT_EQUAL_UINT32(200, storage[1].last_seen);

    embed_word idx = 99;
    embed_bool wisun_ok = Wisun.node_find(wisun_work, &fan, &b, &idx);
    TEST_ASSERT_TRUE(wisun_ok);
    TEST_ASSERT_EQUAL_size_t(1, idx);
    wisun_ok = Wisun.node_find(wisun_work, &fan, &c, &idx);
    TEST_ASSERT_FALSE(wisun_ok);
    TEST_ASSERT_EQUAL_size_t(1, idx); // untouched on a miss

    wisun_i32 = Wisun.node_register(wisun_work, &fan, &c, 400);
    TEST_ASSERT_EQUAL_INT(2, wisun_i32);
    wisun_n = Wisun.joined_count(wisun_work, &fan);
    TEST_ASSERT_EQUAL_size_t(3, wisun_n);
    wisun_i32 = Wisun.node_register(wisun_work, &fan, &d, 500);
    TEST_ASSERT_EQUAL_INT(-1, wisun_i32); // full
    TEST_ASSERT_EQUAL_size_t(3, fan.count);

    // The border router is kept as given, and it is not itself a mesh node.
    IpV.args.ip = &fan.border_router;
    IpV.args.b = &br;
    Ip.equal(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);
    wisun_ok = Wisun.node_find(wisun_work, &fan, &br, EMBED_NULL);
    TEST_ASSERT_FALSE(wisun_ok);
}

// A connector with no storage holds nothing and refuses every registration.
void test_registry_without_storage(void)
{
    WisunFan fan;
    const protocore_ip br = addr("fd00::1");
    Wisun.init(wisun_work, &fan, &br, EMBED_NULL, 8);
    TEST_ASSERT_EQUAL_size_t(0, fan.cap);

    const protocore_ip a = addr("fd00::a");
    int wisun_i32 = Wisun.node_register(wisun_work, &fan, &a, 1);
    TEST_ASSERT_EQUAL_INT(-1, wisun_i32);
    embed_bool wisun_ok = Wisun.node_find(wisun_work, &fan, &a, EMBED_NULL);
    TEST_ASSERT_FALSE(wisun_ok);
    embed_word wisun_n = Wisun.joined_count(wisun_work, &fan);
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);

    // A null border router zeroes the field and not leaving whatever was on the stack.
    WisunNode storage[1];
    Wisun.init(wisun_work, &fan, EMBED_NULL, storage, 1);
    IpV.args.ip = &fan.border_router;
    Ip.is_unspecified(ip_work);
    TEST_ASSERT_TRUE(IpV.ok);

    Wisun.init(wisun_work, EMBED_NULL, &br, storage, 1); // no state to write, no crash
    wisun_i32 = Wisun.node_register(wisun_work, &fan, EMBED_NULL, 1);
    TEST_ASSERT_EQUAL_INT(-1, wisun_i32);
    wisun_i32 = Wisun.node_register(wisun_work, EMBED_NULL, &a, 1);
    TEST_ASSERT_EQUAL_INT(-1, wisun_i32);
    wisun_ok = Wisun.node_find(wisun_work, EMBED_NULL, &a, EMBED_NULL);
    TEST_ASSERT_FALSE(wisun_ok);
    wisun_n = Wisun.joined_count(wisun_work, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);
}

// The node table serializes as JSON with each address in its RFC 5952 canonical text.
void test_nodes_json(void)
{
    WisunNode storage[2];
    WisunFan fan;
    const protocore_ip br = addr("fd00::1");
    Wisun.init(wisun_work, &fan, &br, storage, 2);

    char out[128];
    embed_word wisun_n = Wisun.nodes_json(wisun_work, &fan, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(2, wisun_n);
    TEST_ASSERT_EQUAL_STRING("[]", out);

    const protocore_ip a = addr("fd00:0000:0000:0000:0000:0000:0000:000a"); // canonicalizes to fd00::a
    const protocore_ip b = addr("2001:DB8::1");                             // and to lowercase
    int wisun_i32 = Wisun.node_register(wisun_work, &fan, &a, 1);
    TEST_ASSERT_EQUAL_INT(0, wisun_i32);
    wisun_i32 = Wisun.node_register(wisun_work, &fan, &b, 2);
    TEST_ASSERT_EQUAL_INT(1, wisun_i32);

    wisun_n = Wisun.nodes_json(wisun_work, &fan, out, EMBED_SIZEOF(out));
    const embed_word n = wisun_n;
    TEST_ASSERT_EQUAL_STRING("[{\"addr\":\"fd00::a\",\"joined\":true},{\"addr\":\"2001:db8::1\",\"joined\":true}]",
                             out);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), n);

    // A buffer that cannot hold the whole document reports 0 and not truncated JSON.
    for (embed_word cap = 1; cap <= n; cap++)
    {
        char small[128];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (small), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(small)));
        embed_word wisun_n = Wisun.nodes_json(wisun_work, &fan, small, cap);
        TEST_ASSERT_EQUAL_size_t(0, wisun_n);
    }
    wisun_n = Wisun.nodes_json(wisun_work, &fan, out, 0);
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);
    wisun_n = Wisun.nodes_json(wisun_work, EMBED_NULL, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);
    wisun_n = Wisun.nodes_json(wisun_work, &fan, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, wisun_n);
}

// RFC 7252 sec 5.10: a Uri-Path has 255 octets at most. A longer segment gives no request, because a cut one names
// another resource.
void test_a_segment_past_its_limit_is_refused(void)
{
    static char path[0x10000u + 8u];
    static embed_u8 out[0x10000u + 64u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = path, .val = (embed_u8)'a', .bytes = EMBED_SIZEOF(path) - 1u);
    TEST_ASSERT_EQUAL_size_t(
        0u, Wisun.build_coap(wisun_work, 0, 1, 1, EMBED_NULL, 0, path, EMBED_NULL, 0, out, EMBED_SIZEOF(out)));
    path[256] = '\0';
    TEST_ASSERT_EQUAL_size_t(
        0u, Wisun.build_coap(wisun_work, 0, 1, 1, EMBED_NULL, 0, path, EMBED_NULL, 0, out, EMBED_SIZEOF(out)));
    path[255] = '\0';
    TEST_ASSERT_EQUAL_size_t(4u + 2u + 255u, Wisun.build_coap(wisun_work, 0, 1, 1, EMBED_NULL, 0, path, EMBED_NULL, 0,
                                                              out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8(0xBD, out[4]); // delta 11, and the length in one more octet
    TEST_ASSERT_EQUAL_UINT8(255u - 13u, out[5]);
}

// Each capacity below the whole request gives none, and a payload length near the top of embed_word does not wrap the
// test.
void test_each_short_capacity_gives_no_request(void)
{
    static const embed_u8 TOKEN[2] = {1, 2};
    static const embed_u8 PAYLOAD[3] = {7, 8, 9};
    static const char PATH[] = "//sensors/temperature-1//";
    embed_u8 out[64];
    const embed_word whole = Wisun.build_coap(wisun_work, 0, 1, 1, TOKEN, 2, PATH, PAYLOAD, 3, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(4u + 2u + 1u + 7u + 2u + 13u + 1u + 3u, whole);
    for (embed_word cap = 0u; cap < whole; cap++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, Wisun.build_coap(wisun_work, 0, 1, 1, TOKEN, 2, PATH, PAYLOAD, 3, out, cap));
    }
    TEST_ASSERT_EQUAL_size_t(0u, Wisun.build_coap(wisun_work, 0, 1, 1, EMBED_NULL, 0, "", PAYLOAD, PROTOCORE_WORD_MAX,
                                                  out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(
        0u, Wisun.build_coap(wisun_work, 0, 1, 1, EMBED_NULL, 0, "", EMBED_NULL, 1, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(
        0u, Wisun.build_coap(wisun_work, 0, 1, 1, EMBED_NULL, 1, "", EMBED_NULL, 0, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(
        0u, Wisun.build_coap(wisun_work, 0, 1, 1, TOKEN, 9, "", EMBED_NULL, 0, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(
        0u, Wisun.build_coap(wisun_work, 0, 1, 1, EMBED_NULL, 0, "", EMBED_NULL, 0, EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(
        4u, Wisun.build_coap(wisun_work, 0, 1, 1, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL, 0, out, EMBED_SIZEOF(out)));
}

// Each absent argument of the registry is refused. The index of a node that the call finds is an optional output.
void test_registry_absent_arguments(void)
{
    WisunNode nodes[2];
    WisunFan fan;
    const protocore_ip a = addr("fd00::1");
    Wisun.init(wisun_work, EMBED_NULL, &a, nodes, 2);
    Wisun.init(wisun_work, &fan, EMBED_NULL, nodes, 2);
    TEST_ASSERT_EQUAL_INT(-1, Wisun.node_register(wisun_work, EMBED_NULL, &a, 1));
    TEST_ASSERT_EQUAL_INT(-1, Wisun.node_register(wisun_work, &fan, EMBED_NULL, 1));
    TEST_ASSERT_EQUAL_INT(0, Wisun.node_register(wisun_work, &fan, &a, 1));
    TEST_ASSERT_TRUE(Wisun.node_find(wisun_work, &fan, &a, EMBED_NULL));
    TEST_ASSERT_FALSE(Wisun.node_find(wisun_work, EMBED_NULL, &a, EMBED_NULL));
    TEST_ASSERT_FALSE(Wisun.node_find(wisun_work, &fan, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(1u, Wisun.joined_count(wisun_work, &fan));
    nodes[0].joined = EMBED_FALSE;
    TEST_ASSERT_EQUAL_size_t(0u, Wisun.joined_count(wisun_work, &fan));
    TEST_ASSERT_EQUAL_size_t(0u, Wisun.joined_count(wisun_work, EMBED_NULL));
    char json[64];
    TEST_ASSERT_TRUE(Wisun.nodes_json(wisun_work, &fan, json, EMBED_SIZEOF(json)) > 0u);
    TEST_ASSERT_EQUAL_STRING("[{\"addr\":\"fd00::1\",\"joined\":false}]", json);
}
