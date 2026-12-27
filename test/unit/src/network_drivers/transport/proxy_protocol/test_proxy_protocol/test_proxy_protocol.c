// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the HAProxy PROXY protocol codec
// (network_drivers/transport/proxy_protocol/proxy_protocol.h).
//
// The document that governs this suite: "The PROXY protocol - Versions 1 & 2", HAProxy
// Technologies, at https://www.haproxy.org/download/2.8/doc/proxy-protocol.txt. Sections 2
// (common), 2.1 (human-readable v1) and 2.2 (binary v2).
//
// The main v1 case is test_v1_published_example_line. Sec 2.1 prints this line verbatim:
//
// ```
//   PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n
// ```
//
// test_v1_widest_tcp4_line_is_56_octets reproduces the own line of the spec, with the arithmetic
// that the spec publishes beside it:
//
// ```
//   PROXY TCP4 255.255.255.255 255.255.255.255 65535 65535\r\n
// ```
//
// The main v2 case is test_v2_published_layout. Sec 2.2 prints the 12-octet signature octet by
// octet. It sets \x2 as the version nibble, \x1 as the PROXY command, \x11 as TCP over IPv4, and
// 2*4 + 2*2 = 12 as its address length. Every other octet of the expected header is an address or
// a port in network byte order. The comment that carries it shows the derivation.
//
// Six cases assert the document against the codec, and FAIL:
//
// - test_v1_fields_outside_the_published_ranges_are_discarded,
//   test_v1_heading_zeroes_are_discarded and test_v1_an_unlisted_family_token_is_discarded. They
//   rest on sec 2.1: the receiver must discard each sequence that does not exactly match the
//   protocol, and abort the connection.
// - test_v2_an_unassigned_command_is_dropped and test_v2_an_unassigned_address_family_is_rejected.
//   They rest on sec 2.2: receivers must drop connections with unexpected values here, and must
//   reject them as invalid.
// - test_v1_line_is_bounded_at_107_octets. It rests on the weaker rule of sec 2.1: past 107
//   characters, the receiver should declare the line invalid.

#include "network_drivers/transport/proxy_protocol/proxy_protocol.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include <unity.h>

static embed_u8 proxy_protocol_work[16]; // the borrow an entry takes; ProxyProtocol never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// The endpoints of sec 2.1's example line, one octet per dotted field:
//
// ```
//   192.168.0.1  -> 0xC0 0xA8 0x00 0x01 -> 0xC0A80001
//   192.168.0.11 -> 0xC0 0xA8 0x00 0x0B -> 0xC0A8000B
// ```
static const embed_u32 SRC = 0xC0A80001u;
static const embed_u32 DST = 0xC0A8000Bu;

// sec 2.2: "\x0D \x0A \x0D \x0A \x00 \x0D \x0A \x51 \x55 \x49 \x54 \x0A".
static const embed_u8 SIG[12] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};

static embed_bool parse_line(const char *line, ProxyInfo *info, embed_word *consumed)
{
    *consumed = 0;
    ProxyProtocolV.parse_args.buf = (const embed_u8 *)line;
    ProxyProtocolV.parse_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX);
    ProxyProtocolV.parse_args.out = info;
    ProxyProtocolV.parse_args.consumed = consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    return ProxyProtocolV.ok;
}

static embed_bool line_is_refused(const char *line)
{
    ProxyInfo info;
    embed_word consumed = 0;
    return !parse_line(line, &info, &consumed);
}

// Lay a v2 header down: signature, ver_cmd, fam, then the address length as two octets "in network
// endian order" (sec 2.2). Returns 16 + addr_len, the total the spec fixes for the header.
static embed_word v2_head(embed_u8 *buf, embed_u8 ver_cmd, embed_u8 fam, embed_u16 addr_len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (SIG), .bytes = (EMBED_SIZEOF(SIG)));
    buf[12] = ver_cmd;
    buf[13] = fam;
    buf[14] = (embed_u8)(addr_len >> 8);
    buf[15] = (embed_u8)addr_len;
    return (embed_word)16 + (embed_word)addr_len;
}

// sec 2.1 prints one example of a v1 line:
//
// ```
//     PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n
// ```
void test_v1_published_example_line(void)
{
    char buf[64];
    ProxyProtocolV.v1_build_args.buf = buf;
    ProxyProtocolV.v1_build_args.cap = EMBED_SIZEOF(buf);
    ProxyProtocolV.v1_build_args.src_addr = SRC;
    ProxyProtocolV.v1_build_args.dst_addr = DST;
    ProxyProtocolV.v1_build_args.src_port = 56324;
    ProxyProtocolV.v1_build_args.dst_port = 443;
    ProxyProtocol.v1_build(proxy_protocol_work);
    embed_word n = ProxyProtocolV.n;
    TEST_ASSERT_EQUAL_STRING("PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n", buf);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), n);

    ProxyInfo info;
    embed_word consumed = 0;
    ProxyProtocolV.parse_args.buf = (const embed_u8 *)buf;
    ProxyProtocolV.parse_args.len = n;
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_TRUE(ProxyProtocolV.ok);
    TEST_ASSERT_EQUAL_UINT8(1, info.version);
    TEST_ASSERT_TRUE(info.has_addr);
    TEST_ASSERT_EQUAL_HEX32(SRC, info.src_addr);
    TEST_ASSERT_EQUAL_HEX32(DST, info.dst_addr);
    TEST_ASSERT_EQUAL_UINT16(56324, info.src_port);
    TEST_ASSERT_EQUAL_UINT16(443, info.dst_port);
    TEST_ASSERT_EQUAL_size_t(n, consumed);
}

// sec 2.1 publishes the widest TCP/IPv4 line and its length:
//
// ```
//   "PROXY TCP4 255.255.255.255 255.255.255.255 65535 65535\r\n"
//   => 5 + 1 + 4 + 1 + 15 + 1 + 15 + 1 + 5 + 1 + 5 + 2 = 56 chars
// ```
void test_v1_widest_tcp4_line_is_56_octets(void)
{
    char buf[64];
    ProxyProtocolV.v1_build_args.buf = buf;
    ProxyProtocolV.v1_build_args.cap = EMBED_SIZEOF(buf);
    ProxyProtocolV.v1_build_args.src_addr = 0xFFFFFFFFu;
    ProxyProtocolV.v1_build_args.dst_addr = 0xFFFFFFFFu;
    ProxyProtocolV.v1_build_args.src_port = 65535;
    ProxyProtocolV.v1_build_args.dst_port = 65535;
    ProxyProtocol.v1_build(proxy_protocol_work);
    embed_word n = ProxyProtocolV.n;
    TEST_ASSERT_EQUAL_STRING("PROXY TCP4 255.255.255.255 255.255.255.255 65535 65535\r\n", buf);
    TEST_ASSERT_EQUAL_size_t(56u, n);
}

// sec 2.1 publishes the short UNKNOWN form and its length:
//
// ```
//   "PROXY UNKNOWN\r\n" => 5 + 1 + 7 + 2 = 15 chars
// ```
void test_v1_unknown_short_form_is_15_octets(void)
{
    ProxyInfo info;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(parse_line("PROXY UNKNOWN\r\n", &info, &consumed));
    TEST_ASSERT_EQUAL_UINT8(1, info.version);
    TEST_ASSERT_FALSE(info.has_addr);
    TEST_ASSERT_EQUAL_size_t(15u, consumed);
}

// sec 2.1, on "UNKNOWN": the sender can omit the rest of the line before the CRLF. The receiver
// must ignore all bytes before the CRLF.
void test_v1_unknown_ignores_everything_before_the_crlf(void)
{
    const char *raw = "PROXY UNKNOWN ffff::ffff ffff::ffff 65535 65535\r\n";
    ProxyInfo info;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(parse_line(raw, &info, &consumed));
    TEST_ASSERT_EQUAL_UINT8(1, info.version);
    TEST_ASSERT_FALSE(info.has_addr);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (raw), .cap = MMGR_CARCER_MAX), consumed);
}

// sec 2.1: the receiver must not accept a single CR or LF character as the end of the line, when
// it expects a complete CRLF sequence.
void test_v1_requires_a_complete_crlf(void)
{
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY UNKNOWN\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY UNKNOWN\r"));
}

// sec 2.1 publishes the worst case line and its length:
//
// ```
//   "PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\n"
//   => 5 + 1 + 7 + 1 + 39 + 1 + 39 + 1 + 5 + 1 + 5 + 2 = 107 chars
// ```
//
// Then: if the first 107 characters have no CRLF sequence, the receiver should declare the line
// invalid.
//
// "PROXY UNKNOWN " is 5 + 1 + 7 + 1 = 14 octets and the CRLF is 2. Thus the filler between them runs
// 107 - 14 - 2 = 91 octets at the limit and 92 one octet past it. UNKNOWN makes the filler's own
// content irrelevant: the receiver ignores everything before the CRLF.
void test_v1_line_is_bounded_at_107_octets(void)
{
    char line[110];
    ProxyInfo info;
    embed_word consumed = 0;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (line), .src = ("PROXY UNKNOWN "), .bytes = (14));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (line + 14), .val = (embed_u8)('f'), .bytes = (91));
    line[105] = '\r';
    line[106] = '\n';
    ProxyProtocolV.parse_args.buf = (const embed_u8 *)line;
    ProxyProtocolV.parse_args.len = 107u;
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_TRUE(ProxyProtocolV.ok);
    TEST_ASSERT_EQUAL_size_t(107u, consumed);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (line + 14), .val = (embed_u8)('f'), .bytes = (92));
    line[106] = '\r';
    line[107] = '\n';
    ProxyProtocolV.parse_args.buf = (const embed_u8 *)line;
    ProxyProtocolV.parse_args.len = 108u;
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_FALSE(ProxyProtocolV.ok);
}

// sec 2.1 sets the field ranges. An IPv4 address is exactly 4 decimal integers in the range
// [0..255] inclusive, with exactly one dot between them. Each port is a decimal integer in the
// range [0..65535] inclusive. Then: the receiver must discard each sequence that does not exactly
// match the protocol, and abort the connection.
void test_v1_fields_outside_the_published_ranges_are_discarded(void)
{
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 256.0.0.1 10.0.0.1 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 10.0.0.1 256.0.0.1 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 1.2.3 10.0.0.1 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 1.2.3.4.5 10.0.0.1 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 1.2.3.4x 10.0.0.1 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 10.0.0.1 10.0.0.1 65536 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 10.0.0.1 10.0.0.1 1 65536\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 10.0.0.1 10.0.0.1 8x 2\r\n"));
}

// sec 2.1, stated for the addresses and again for each port: a number must not start with a zero,
// to prevent confusion with octal numbers. A single "0" is the number zero, and not a zero at the
// start. 0 is inside both published ranges.
void test_v1_heading_zeroes_are_discarded(void)
{
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 010.0.0.1 10.0.0.1 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 10.0.0.1 10.00.0.1 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 10.0.0.1 10.0.0.1 0443 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP4 10.0.0.1 10.0.0.1 1 080\r\n"));

    ProxyInfo info;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(parse_line("PROXY TCP4 0.0.0.0 0.0.0.0 0 0\r\n", &info, &consumed));
    TEST_ASSERT_TRUE(info.has_addr);
}

// sec 2.1: version 1 allows only "TCP4" ( \x54 \x43 \x50 \x34 ) for TCP over IPv4, and "TCP6"
// ( \x54 \x43 \x50 \x36 ) for TCP over IPv6. The sender must report all other protocols with the
// name "UNKNOWN". The spec gives the octets. Thus the token is upper case. All other forms do not
// exactly match, and the discard rule applies.
void test_v1_an_unlisted_family_token_is_discarded(void)
{
    TEST_ASSERT_TRUE(line_is_refused("PROXY TCP 1.2.3.4 5.6.7.8 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY WXYZ 1.2.3.4 5.6.7.8 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY tcp4 1.2.3.4 5.6.7.8 1 2\r\n"));
    TEST_ASSERT_TRUE(line_is_refused("PROXY unknown\r\n"));
}

// sec 2.1 lists "TCP6" among the allowed families. Thus a well-formed TCP6 line matches the
// protocol. This codec carries IPv4 only. Thus it consumes the line and yields no IPv4 endpoint.
void test_v1_tcp6_is_allowed_but_carries_no_ipv4(void)
{
    const char *raw = "PROXY TCP6 ::1 ::1 1 2\r\n";
    ProxyInfo info;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(parse_line(raw, &info, &consumed));
    TEST_ASSERT_EQUAL_UINT8(1, info.version);
    TEST_ASSERT_FALSE(info.has_addr);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (raw), .cap = MMGR_CARCER_MAX), consumed);
}

// sec 2.1's ranges are inclusive at both ends: [0..255] per address octet, [0..65535] per port.
//   0.0.0.0         -> 0x00000000
//   255.255.255.255 -> 0xFFFFFFFF
void test_v1_the_published_range_endpoints_decode(void)
{
    ProxyInfo info;
    embed_word consumed = 0;
    TEST_ASSERT_TRUE(parse_line("PROXY TCP4 0.0.0.0 255.255.255.255 0 65535\r\n", &info, &consumed));
    TEST_ASSERT_TRUE(info.has_addr);
    TEST_ASSERT_EQUAL_HEX32(0x00000000u, info.src_addr);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, info.dst_addr);
    TEST_ASSERT_EQUAL_UINT16(0, info.src_port);
    TEST_ASSERT_EQUAL_UINT16(65535, info.dst_port);
}

// sec 2.2 sets every octet of a v2 TCP/IPv4 header:
//
// ```
//   [0..11]  the signature block, printed verbatim
//   [12]     "The highest four bits contains the version ... it must always be sent as \x2"; the
//            lowest four the command, "\x1 : PROXY" -> (2 << 4) | 1 = 0x21
//   [13]     "\x11 : TCP over IPv4"
//   [14..15] "the address length in bytes in network endian order"; for \x11 "Address length is
//            2*4 + 2*2 = 12 bytes" -> 0x00 0x0C
//   [16..19] "source layer 3 address in network byte order": 192.168.0.1  -> C0 A8 00 01
//   [20..23] "destination layer 3 address in network byte order": 192.168.0.11 -> C0 A8 00 0B
//   [24..25] source port, network byte order: 56324 = 0xDC * 256 + 0x04 -> DC 04
//   [26..27] destination port: 443 = 0x01 * 256 + 0xBB -> 01 BB
// and "the length of the protocol header in bytes is always exactly 16 + this value" -> 16+12 = 28.
// ```
void test_v2_published_layout(void)
{
    embed_u8 buf[32];
    ProxyProtocolV.v2_build_args.buf = buf;
    ProxyProtocolV.v2_build_args.cap = EMBED_SIZEOF(buf);
    ProxyProtocolV.v2_build_args.src_addr = SRC;
    ProxyProtocolV.v2_build_args.dst_addr = DST;
    ProxyProtocolV.v2_build_args.src_port = 56324;
    ProxyProtocolV.v2_build_args.dst_port = 443;
    ProxyProtocol.v2_build(proxy_protocol_work);
    embed_word n = ProxyProtocolV.n;

    static const embed_u8 want[28] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49,
                                      0x54, 0x0A, 0x21, 0x11, 0x00, 0x0C, 0xC0, 0xA8, 0x00, 0x01,
                                      0xC0, 0xA8, 0x00, 0x0B, 0xDC, 0x04, 0x01, 0xBB};
    TEST_ASSERT_EQUAL_size_t(28u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, buf, EMBED_SIZEOF(want));
}

// Build then parse: the endpoints the builder wrote are the endpoints the parse reports, and the
// header runs the 16 + 12 = 28 octets sec 2.2 fixes.
void test_v2_round_trip(void)
{
    embed_u8 buf[32];
    ProxyProtocolV.v2_build_args.buf = buf;
    ProxyProtocolV.v2_build_args.cap = EMBED_SIZEOF(buf);
    ProxyProtocolV.v2_build_args.src_addr = SRC;
    ProxyProtocolV.v2_build_args.dst_addr = DST;
    ProxyProtocolV.v2_build_args.src_port = 56324;
    ProxyProtocolV.v2_build_args.dst_port = 443;
    ProxyProtocol.v2_build(proxy_protocol_work);
    embed_word n = ProxyProtocolV.n;
    ProxyInfo info;
    embed_word consumed = 0;
    ProxyProtocolV.parse_args.buf = buf;
    ProxyProtocolV.parse_args.len = n;
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_TRUE(ProxyProtocolV.ok);
    TEST_ASSERT_EQUAL_UINT8(2, info.version);
    TEST_ASSERT_TRUE(info.has_addr);
    TEST_ASSERT_EQUAL_HEX32(SRC, info.src_addr);
    TEST_ASSERT_EQUAL_HEX32(DST, info.dst_addr);
    TEST_ASSERT_EQUAL_UINT16(56324, info.src_port);
    TEST_ASSERT_EQUAL_UINT16(443, info.dst_port);
    TEST_ASSERT_EQUAL_size_t(28u, consumed);
}

// sec 2.2, command "\x0 : LOCAL". The receiver must accept this connection as valid, and use the
// real connection endpoints. It must discard the protocol block, also the family. Receivers MUST
// always read this field to skip the right count of bytes. They must not assume zero for LOCAL
// connections. Thus a LOCAL header with a 12-octet block still runs 16 + 12 = 28 octets, and
// still gives no endpoint.
void test_v2_local_command_yields_no_address(void)
{
    embed_u8 hdr[28];
    ProxyInfo info;
    embed_word consumed = 0;

    embed_word n = v2_head(hdr, 0x20, 0x11, 0);
    TEST_ASSERT_EQUAL_size_t(16u, n);
    ProxyProtocolV.parse_args.buf = hdr;
    ProxyProtocolV.parse_args.len = n;
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_TRUE(ProxyProtocolV.ok);
    TEST_ASSERT_EQUAL_UINT8(2, info.version);
    TEST_ASSERT_FALSE(info.has_addr);
    TEST_ASSERT_EQUAL_size_t(16u, consumed);

    n = v2_head(hdr, 0x20, 0x11, 12);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (hdr + 16), .val = (embed_u8)(0x5A), .bytes = (12));
    TEST_ASSERT_EQUAL_size_t(28u, n);
    ProxyProtocolV.parse_args.buf = hdr;
    ProxyProtocolV.parse_args.len = n;
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_TRUE(ProxyProtocolV.ok);
    TEST_ASSERT_FALSE(info.has_addr);
    TEST_ASSERT_EQUAL_size_t(28u, consumed);
}

// sec 2.2: for "\x21 : TCP over IPv6", the address length is 2*16 + 2*2 = 36 bytes. A receiver
// need not implement the other combinations. For a valid combination that it does not support,
// it falls back automatically to the UNSPEC mode. The length field carries the skip: 16 + 36 = 52.
void test_v2_a_valid_combination_it_does_not_implement_is_skipped(void)
{
    embed_u8 hdr[52];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (hdr), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(hdr)));
    embed_word n = v2_head(hdr, 0x21, 0x21, 36);
    TEST_ASSERT_EQUAL_size_t(52u, n);

    ProxyInfo info;
    embed_word consumed = 0;
    ProxyProtocolV.parse_args.buf = hdr;
    ProxyProtocolV.parse_args.len = n;
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_TRUE(ProxyProtocolV.ok);
    TEST_ASSERT_EQUAL_UINT8(2, info.version);
    TEST_ASSERT_FALSE(info.has_addr);
    TEST_ASSERT_EQUAL_size_t(52u, consumed);
}

// sec 2.2, the 13th byte: the highest four bits hold the version. In this specification, the sender
// must always send \x2, and the receiver must accept only this value. The rest of the header stays
// at the LOCAL / AF_UNSPEC / zero-length form. Thus only the version nibble moves.
void test_v2_only_version_2_is_accepted(void)
{
    embed_u8 hdr[16];
    ProxyInfo info;
    embed_word consumed = 0;
    for (unsigned v = 0; v < 16u; v++)
    {
        embed_word n = v2_head(hdr, (embed_u8)(v << 4), 0x00, 0);
        if (v == 2u)
        {
            ProxyProtocolV.parse_args.buf = hdr;
            ProxyProtocolV.parse_args.len = n;
            ProxyProtocolV.parse_args.out = &info;
            ProxyProtocolV.parse_args.consumed = &consumed;
            ProxyProtocol.parse(proxy_protocol_work);
            TEST_ASSERT_TRUE(ProxyProtocolV.ok);
        }
        else
        {
            ProxyProtocolV.parse_args.buf = hdr;
            ProxyProtocolV.parse_args.len = n;
            ProxyProtocolV.parse_args.out = &info;
            ProxyProtocolV.parse_args.consumed = &consumed;
            ProxyProtocol.parse(proxy_protocol_work);
            TEST_ASSERT_FALSE(ProxyProtocolV.ok);
        }
    }
}

// sec 2.2, the low four bits of the 13th byte: "\x0 : LOCAL", "\x1 : PROXY". Other values have no
// assignment, and senders must not send them. Receivers must drop connections with unexpected
// values here.
void test_v2_an_unassigned_command_is_dropped(void)
{
    embed_u8 hdr[16];
    ProxyInfo info;
    embed_word consumed = 0;
    for (unsigned c = 2u; c < 16u; c++)
    {
        embed_word n = v2_head(hdr, (embed_u8)(0x20u | c), 0x00, 0);
        ProxyProtocolV.parse_args.buf = hdr;
        ProxyProtocolV.parse_args.len = n;
        ProxyProtocolV.parse_args.out = &info;
        ProxyProtocolV.parse_args.consumed = &consumed;
        ProxyProtocol.parse(proxy_protocol_work);
        TEST_ASSERT_FALSE(ProxyProtocolV.ok);
    }
}

// sec 2.2, the 14th byte. The address family is one of "0x0 : AF_UNSPEC", "0x1 : AF_INET",
// "0x2 : AF_INET6", "0x3 : AF_UNIX". The transport is one of "0x0 : UNSPEC", "0x1 : STREAM",
// "0x2 : DGRAM". For both lists, other values have no specification. Version 2 senders must not
// send them, and receivers must reject them as invalid.
void test_v2_an_unassigned_address_family_is_rejected(void)
{
    embed_u8 hdr[16];
    ProxyInfo info;
    embed_word consumed = 0;
    for (unsigned f = 4u; f < 16u; f++)
    {
        embed_word n = v2_head(hdr, 0x21, (embed_u8)((f << 4) | 0x1u), 0);
        ProxyProtocolV.parse_args.buf = hdr;
        ProxyProtocolV.parse_args.len = n;
        ProxyProtocolV.parse_args.out = &info;
        ProxyProtocolV.parse_args.consumed = &consumed;
        ProxyProtocol.parse(proxy_protocol_work);
        TEST_ASSERT_FALSE(ProxyProtocolV.ok);
    }
    for (unsigned p = 3u; p < 16u; p++)
    {
        embed_word n = v2_head(hdr, 0x21, (embed_u8)(0x10u | p), 0);
        ProxyProtocolV.parse_args.buf = hdr;
        ProxyProtocolV.parse_args.len = n;
        ProxyProtocolV.parse_args.out = &info;
        ProxyProtocolV.parse_args.consumed = &consumed;
        ProxyProtocol.parse(proxy_protocol_work);
        TEST_ASSERT_FALSE(ProxyProtocolV.ok);
    }
}

// sec 2: the receiver MUST NOT start work on the connection before it gets a complete and valid
// PROXY protocol header. Three forms are incomplete. A v1 line with no CRLF. A v2 signature with no
// ver_cmd / fam / length. A v2 header whose announced 12-octet block is absent.
void test_partial_headers_are_refused(void)
{
    ProxyInfo info;
    embed_word consumed = 0;

    const char *v1 = "PROXY TCP4 192.168.0.1 192.168.0.11 56324 443";
    ProxyProtocolV.parse_args.buf = (const embed_u8 *)v1;
    ProxyProtocolV.parse_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (v1), .cap = MMGR_CARCER_MAX);
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_FALSE(ProxyProtocolV.ok);

    embed_u8 hdr[28];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (hdr), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(hdr)));
    (void)v2_head(hdr, 0x21, 0x11, 12);
    for (embed_word len = 12; len < 28; len++)
    {
        ProxyProtocolV.parse_args.buf = hdr;
        ProxyProtocolV.parse_args.len = len;
        ProxyProtocolV.parse_args.out = &info;
        ProxyProtocolV.parse_args.consumed = &consumed;
        ProxyProtocol.parse(proxy_protocol_work);
        TEST_ASSERT_FALSE(ProxyProtocolV.ok);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (hdr + 16), .val = (embed_u8)(0), .bytes = (12));
    ProxyProtocolV.parse_args.buf = hdr;
    ProxyProtocolV.parse_args.len = 28u;
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_TRUE(ProxyProtocolV.ok);
}

// sec 2: the design of both formats makes sure that a reader cannot confuse the header with common
// higher level protocols, such as HTTP. Thus a stream that carries neither prefix is not a header.
void test_a_stream_without_a_proxy_header_is_refused(void)
{
    ProxyInfo info;
    embed_word consumed = 0;

    const char *http = "GET / HTTP/1.1\r\n";
    ProxyProtocolV.parse_args.buf = (const embed_u8 *)http;
    ProxyProtocolV.parse_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (http), .cap = MMGR_CARCER_MAX);
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_FALSE(ProxyProtocolV.ok);

    const embed_u8 tiny[2] = {0x00, 0x01};
    ProxyProtocolV.parse_args.buf = tiny;
    ProxyProtocolV.parse_args.len = EMBED_SIZEOF(tiny);
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_FALSE(ProxyProtocolV.ok);
}

// A builder with less room than the form needs writes nothing, and reports nothing. No partial
// header can get to the wire, because a reader takes a truncated one as a different header.
void test_builders_fail_closed_on_a_short_buffer(void)
{
    char small[16];
    ProxyProtocolV.v1_build_args.buf = small;
    ProxyProtocolV.v1_build_args.cap = EMBED_SIZEOF(small);
    ProxyProtocolV.v1_build_args.src_addr = SRC;
    ProxyProtocolV.v1_build_args.dst_addr = DST;
    ProxyProtocolV.v1_build_args.src_port = 56324;
    ProxyProtocolV.v1_build_args.dst_port = 443;
    ProxyProtocol.v1_build(proxy_protocol_work);
    TEST_ASSERT_EQUAL_size_t(0u, ProxyProtocolV.n);
    embed_u8 v2small[27];
    ProxyProtocolV.v2_build_args.buf = v2small;
    ProxyProtocolV.v2_build_args.cap = EMBED_SIZEOF(v2small);
    ProxyProtocolV.v2_build_args.src_addr = SRC;
    ProxyProtocolV.v2_build_args.dst_addr = DST;
    ProxyProtocolV.v2_build_args.src_port = 56324;
    ProxyProtocolV.v2_build_args.dst_port = 443;
    ProxyProtocol.v2_build(proxy_protocol_work);
    TEST_ASSERT_EQUAL_size_t(0u, ProxyProtocolV.n);
}

// The builder reports a null pointer, and never writes through it.
void test_null_arguments_are_refused(void)
{
    ProxyInfo info;
    embed_word consumed = 0;
    embed_u8 any[16] = {0};
    ProxyProtocolV.parse_args.buf = EMBED_NULL;
    ProxyProtocolV.parse_args.len = EMBED_SIZEOF(any);
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_FALSE(ProxyProtocolV.ok);
    ProxyProtocolV.parse_args.buf = any;
    ProxyProtocolV.parse_args.len = EMBED_SIZEOF(any);
    ProxyProtocolV.parse_args.out = EMBED_NULL;
    ProxyProtocolV.parse_args.consumed = &consumed;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_FALSE(ProxyProtocolV.ok);
    ProxyProtocolV.parse_args.buf = any;
    ProxyProtocolV.parse_args.len = EMBED_SIZEOF(any);
    ProxyProtocolV.parse_args.out = &info;
    ProxyProtocolV.parse_args.consumed = EMBED_NULL;
    ProxyProtocol.parse(proxy_protocol_work);
    TEST_ASSERT_FALSE(ProxyProtocolV.ok);
    ProxyProtocolV.v1_build_args.buf = EMBED_NULL;
    ProxyProtocolV.v1_build_args.cap = 64;
    ProxyProtocolV.v1_build_args.src_addr = SRC;
    ProxyProtocolV.v1_build_args.dst_addr = DST;
    ProxyProtocolV.v1_build_args.src_port = 1;
    ProxyProtocolV.v1_build_args.dst_port = 2;
    ProxyProtocol.v1_build(proxy_protocol_work);
    TEST_ASSERT_EQUAL_size_t(0u, ProxyProtocolV.n);
    ProxyProtocolV.v2_build_args.buf = EMBED_NULL;
    ProxyProtocolV.v2_build_args.cap = 64;
    ProxyProtocolV.v2_build_args.src_addr = SRC;
    ProxyProtocolV.v2_build_args.dst_addr = DST;
    ProxyProtocolV.v2_build_args.src_port = 1;
    ProxyProtocolV.v2_build_args.dst_port = 2;
    ProxyProtocol.v2_build(proxy_protocol_work);
    TEST_ASSERT_EQUAL_size_t(0u, ProxyProtocolV.n);
}
