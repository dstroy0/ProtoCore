// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DDSI-RTPS Message framing codec (services/iot/dds/dds.h).
//
// The document that governs these tests: OMG "The Real-time Publish-Subscribe Protocol DDS Interoperability Wire
// Protocol (DDSI-RTPS) Specification" version 2.5. It is OMG document formal/2022-04-01, from
// https://www.omg.org/spec/DDSI-RTPS/2.5/PDF. The sections are 8.3.4.1 (receiver rules), 8.3.6.3 (Header validity),
// 9.3.1.1 / 9.3.2.1 (type mappings), and 9.4.4 (Header wire form). They also include 9.4.5.1: the SubmessageHeader wire
// form, the SubmessageKind enum, the EndiannessFlag, and octetsToNextHeader.
//
// There are two main cases. The 20 octets of test_header_matches_the_published_layout come from the field diagram of
// 9.4.4, plus the four typedefs that give each field its width. The case test_submessage_kinds_match_the_published_enum
// makes the SubmessageKind @value list of 9.4.5.1 again, verbatim.
//
// Two cases assert the document against the codec, and FAIL by design.
//
// The case test_any_minor_protocol_version_is_valid uses 8.3.6.3. That section makes a Header invalid on exactly three
// conditions. They are too few octets, a protocol other than PROTOCOL_RTPS, and a MAJOR version above that of the
// implementation. It says nothing about the minor version.
//
// The case test_a_partial_submessage_header_invalidates_the_rest uses 8.3.4.1 rule 1. If the receiver cannot read the
// full Submessage header, the rest of the Message is invalid. Rule 2 gives the same verdict in the same words. This
// suite asserts it for rule 2 in test_contents_past_the_end_are_refused.
//
// 8.3.6.3 says nothing about a major version SMALLER than the version of the implementation. Thus no case asserts one.
// No case asserts a value for RTPS_VERSION[1] either. The cases only check that octet 5 carries it, which fixes the
// offset of the field, and not its content.
//
// The published document contradicts itself about the minor version that an RTPS 2.5 implementation writes. Sec
// 8.3.3.1.2 says that implementations of this version of the document implement protocol version 2.5 (major = 2, minor
// = 5). But sec 8.2.1.2 Table 8.2 still reserves only up to PROTOCOLVERSION_2_4, and calls it "the most recent
// version".

#include "services/iot/dds/dds.h"

#include "memoria_operor/memoria_operor.h"
#include <unity.h>

static embed_u8 dds_work[16]; // the borrow an entry takes; Rtps never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static const embed_u8 GUID[RTPS_GUIDPREFIX_LEN] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                                   0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};

static const embed_u8 VENDOR[2] = {0x01, 0x0f};

typedef struct
{
    embed_u8 id;
    embed_u8 flags;
    const embed_u8 *contents;
    embed_word contents_len;
} Seen;

static Seen g_seen[8];
static embed_word g_seen_n;
static void *g_seen_arg;

static void on_submessage(embed_u8 id, embed_u8 flags, const embed_u8 *contents, embed_word len, void *arg)
{
    g_seen_arg = arg;
    if (g_seen_n < EMBED_SIZEOF(g_seen) / EMBED_SIZEOF(g_seen[0]))
    {
        g_seen[g_seen_n].id = id;
        g_seen[g_seen_n].flags = flags;
        g_seen[g_seen_n].contents = contents;
        g_seen[g_seen_n].contents_len = len;
        g_seen_n++;
    }
}

static embed_word build_header(embed_u8 *buf, embed_word cap)
{
    RtpsV.hdr.guid_prefix = GUID;
    RtpsV.hdr.vendor_id = VENDOR;
    RtpsV.out.buf = buf;
    RtpsV.out.cap = cap;
    Rtps.header(dds_work);
    return RtpsV.n;
}

static embed_word build_submessage(embed_u8 *buf, embed_word cap, embed_u8 id, embed_u8 flags, const embed_u8 *contents,
                                   embed_u16 len)
{
    RtpsV.sub.submessage_id = id;
    RtpsV.sub.flags = flags;
    RtpsV.sub.contents = contents;
    RtpsV.sub.contents_len = len;
    RtpsV.out.buf = buf;
    RtpsV.out.cap = cap;
    Rtps.submessage(dds_work);
    return RtpsV.n;
}

static embed_bool walk(const embed_u8 *msg, embed_word len)
{
    g_seen_n = 0;
    g_seen_arg = EMBED_NULL;
    RtpsV.msg.msg = msg;
    RtpsV.msg.len = len;
    RtpsV.sink.on_submessage = on_submessage;
    RtpsV.sink.arg = g_seen;
    Rtps.parse(dds_work);
    return RtpsV.ok;
}

// Sec 9.4.4 gives the layout of the Header, and four typedefs fix the widths:
//
// ```
//     | 'R' | 'T' | 'P' | 'S' |
//     | ProtocolVersion version | VendorId vendorId |
//     | GuidPrefix guidPrefix (three rows of 4) |
//
//   sec 9.3.2.1  typedef octet ProtocolId_t[4]   with ProtocolId_t[0..3] = 'R','T','P','S'
//                struct ProtocolVersion_t { octet major; octet minor; }
//                typedef octet VendorId_t[2]
//   sec 9.3.1.1  typedef octet GuidPrefix_t[12]
//
//   4 + 2 + 2 + 12 = 20 octets.
// ```
//
// sec 9.4.4: "The structure of the Header cannot change in this major version (2) of the
// protocol", and sec 8.3.3.1.2 gives that major as 2.
void test_header_matches_the_published_layout(void)
{
    embed_u8 buf[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_UINT(20u, build_header(buf, EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_UINT(20u, (unsigned)RTPS_HEADER_LEN);
    TEST_ASSERT_EQUAL_UINT(12u, (unsigned)RTPS_GUIDPREFIX_LEN);

    TEST_ASSERT_EQUAL_HEX8('R', buf[0]);
    TEST_ASSERT_EQUAL_HEX8('T', buf[1]);
    TEST_ASSERT_EQUAL_HEX8('P', buf[2]);
    TEST_ASSERT_EQUAL_HEX8('S', buf[3]);

    TEST_ASSERT_EQUAL_UINT8(2, RTPS_VERSION[0]);
    TEST_ASSERT_EQUAL_HEX8(RTPS_VERSION[0], buf[4]);
    TEST_ASSERT_EQUAL_HEX8(RTPS_VERSION[1], buf[5]);

    TEST_ASSERT_EQUAL_HEX8(VENDOR[0], buf[6]);
    TEST_ASSERT_EQUAL_HEX8(VENDOR[1], buf[7]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(GUID, buf + 8, RTPS_GUIDPREFIX_LEN);

    TEST_ASSERT_EQUAL_HEX8(0xAA, buf[20]);
}

// A build with less room than the 20 octets of sec 9.4.4 writes nothing. A Header short of its published width is a
// Message that sec 8.3.6.3 makes invalid at the far end.
void test_header_refuses_a_short_buffer(void)
{
    embed_u8 buf[RTPS_HEADER_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_UINT(0u, build_header(buf, RTPS_HEADER_LEN - 1));
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[0]);
    TEST_ASSERT_EQUAL_UINT(20u, build_header(buf, RTPS_HEADER_LEN));

    TEST_ASSERT_EQUAL_UINT(0u, build_header(EMBED_NULL, RTPS_HEADER_LEN));

    // The header needs the GUID prefix and the vendor id.
    RtpsV.hdr.guid_prefix = EMBED_NULL;
    RtpsV.hdr.vendor_id = VENDOR;
    RtpsV.out.buf = buf;
    RtpsV.out.cap = EMBED_SIZEOF(buf);
    Rtps.header(dds_work);
    TEST_ASSERT_EQUAL_UINT(0u, RtpsV.n);
    RtpsV.hdr.guid_prefix = GUID;
    RtpsV.hdr.vendor_id = EMBED_NULL;
    Rtps.header(dds_work);
    TEST_ASSERT_EQUAL_UINT(0u, RtpsV.n);
}

// Sec 9.4.5.1 maps the SubmessageHeader to this struct, and the contents of the Submessage follow:
//
// ```
//     struct SubmessageHeader { octet submessageId; octet flags; unsigned short submessageLength; }
//   1 + 1 + 2 = 4 octets
// ```
//
// Sec 9.4.5.1 gives DATA the value 0x15, and E = flags & 0x01, with E=1 little-endian. Thus a
// 6-octet body writes octetsToNextHeader as 0x06 0x00.
void test_submessage_header_is_four_octets_then_contents(void)
{
    static const embed_u8 BODY[6] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x11};
    embed_u8 buf[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(buf)));

    TEST_ASSERT_EQUAL_UINT(4u + 6u, build_submessage(buf, EMBED_SIZEOF(buf), RTPS_SM_DATA, RTPS_FLAG_ENDIAN, BODY, 6));
    TEST_ASSERT_EQUAL_HEX8(0x15, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x01, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x06, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[3]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(BODY, buf + 4, 6);
    TEST_ASSERT_EQUAL_HEX8(0xAA, buf[10]);
}

// Sec 9.4.5.1: the PSM maps the EndiannessFlag flag into the least-significant bit (LSB) of the flags. E=0 means
// big-endian, and E=1 means little-endian: E = SubmessageHeader.flags & 0x01. The representation of this field is a CDR
// unsigned short (ushort).
//   0x0102 big-endian    -> 0x01 0x02
//   0x0102 little-endian -> 0x02 0x01
// Both forms name the same 258 octets of contents to the walk.
void test_octets_to_next_header_follows_the_endianness_flag(void)
{
    static const embed_u8 BODY[0x0102] = {0};
    embed_u8 big[4 + 0x0102];
    embed_u8 little[4 + 0x0102];
    TEST_ASSERT_EQUAL_HEX8(0x01, RTPS_FLAG_ENDIAN);

    TEST_ASSERT_EQUAL_UINT(4u + 0x0102u,
                           build_submessage(big, EMBED_SIZEOF(big), RTPS_SM_HEARTBEAT, 0x00, BODY, 0x0102));
    TEST_ASSERT_EQUAL_HEX8(0x01, big[2]);
    TEST_ASSERT_EQUAL_HEX8(0x02, big[3]);

    TEST_ASSERT_EQUAL_UINT(4u + 0x0102u, build_submessage(little, EMBED_SIZEOF(little), RTPS_SM_HEARTBEAT,
                                                          RTPS_FLAG_ENDIAN, BODY, 0x0102));
    TEST_ASSERT_EQUAL_HEX8(0x02, little[2]);
    TEST_ASSERT_EQUAL_HEX8(0x01, little[3]);

    embed_u8 msg[4 + 0x0102 + RTPS_HEADER_LEN];
    embed_word n = build_header(msg, EMBED_SIZEOF(msg));
    n += build_submessage(msg + n, EMBED_SIZEOF(msg) - n, RTPS_SM_HEARTBEAT, 0x00, BODY, 0x0102);
    TEST_ASSERT_TRUE(walk(msg, n));
    TEST_ASSERT_EQUAL_UINT(0x0102u, g_seen[0].contents_len);
    n = build_header(msg, EMBED_SIZEOF(msg));
    n += build_submessage(msg + n, EMBED_SIZEOF(msg) - n, RTPS_SM_HEARTBEAT, RTPS_FLAG_ENDIAN, BODY, 0x0102);
    TEST_ASSERT_TRUE(walk(msg, n));
    TEST_ASSERT_EQUAL_UINT(0x0102u, g_seen[0].contents_len);
}

// Sec 8.3.3: a Message is a Header, then a variable number of Submessages. Sec 8.3.4.1 rule 5 says that the receiver
// must always use a valid submessageLength field to find the next Submessage.
//   20 (Header) + (4 + 8) + (4 + 4) = 40 octets, two Submessages.
void test_parse_walks_every_submessage(void)
{
    static const embed_u8 HB[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const embed_u8 DATA[4] = {0xa0, 0xa1, 0xa2, 0xa3};
    embed_u8 msg[64];
    embed_word n = build_header(msg, EMBED_SIZEOF(msg));
    n += build_submessage(msg + n, EMBED_SIZEOF(msg) - n, RTPS_SM_HEARTBEAT, RTPS_FLAG_ENDIAN, HB, 8);
    n += build_submessage(msg + n, EMBED_SIZEOF(msg) - n, RTPS_SM_DATA, 0x00, DATA, 4);
    TEST_ASSERT_EQUAL_UINT(20u + 12u + 8u, n);

    TEST_ASSERT_TRUE(walk(msg, n));
    TEST_ASSERT_EQUAL_UINT(2u, g_seen_n);
    TEST_ASSERT_EQUAL_HEX8(RTPS_SM_HEARTBEAT, g_seen[0].id);
    TEST_ASSERT_EQUAL_HEX8(RTPS_FLAG_ENDIAN, g_seen[0].flags);
    TEST_ASSERT_EQUAL_UINT(8u, g_seen[0].contents_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(HB, g_seen[0].contents, 8);
    TEST_ASSERT_EQUAL_HEX8(RTPS_SM_DATA, g_seen[1].id);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_seen[1].flags);
    TEST_ASSERT_EQUAL_UINT(4u, g_seen[1].contents_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(DATA, g_seen[1].contents, 4);
    TEST_ASSERT_EQUAL_PTR(g_seen, g_seen_arg);
}

// Sec 9.4.5.1: when octetsToNextHeader==0 and the kind of Submessage is NOT PAD or INFO_TS, the
// Submessage is the last in the Message. It extends up to the end of the Message. Thus with 20
// (Header) + 4 (SubmessageHeader) + 2 more octets, the contents are those 2.
void test_zero_octets_to_next_header_runs_to_the_end(void)
{
    embed_u8 msg[32];
    embed_word n = build_header(msg, EMBED_SIZEOF(msg));
    msg[n + 0] = RTPS_SM_DATA;
    msg[n + 1] = 0x00;
    msg[n + 2] = 0x00;
    msg[n + 3] = 0x00;
    msg[n + 4] = 0x77;
    msg[n + 5] = 0x88;
    n += 6;

    TEST_ASSERT_TRUE(walk(msg, n));
    TEST_ASSERT_EQUAL_UINT(1u, g_seen_n);
    TEST_ASSERT_EQUAL_HEX8(RTPS_SM_DATA, g_seen[0].id);
    TEST_ASSERT_EQUAL_UINT(2u, g_seen[0].contents_len);
    TEST_ASSERT_EQUAL_HEX8(0x77, g_seen[0].contents[0]);
    TEST_ASSERT_EQUAL_HEX8(0x88, g_seen[0].contents[1]);
}

// Sec 9.4.5.1: when octetsToNextHeader==0 and the kind of Submessage is PAD or INFO_TS, one of two cases applies. The
// next Submessage header starts immediately after the current Submessage header. Or the PAD or INFO_TS is the last
// Submessage in the Message.
//   PAD/INFO_TS header (4, zero contents) then GAP with octetsToNextHeader 2, big-endian 0x00 0x02.
void test_pad_and_info_ts_do_not_swallow_the_rest(void)
{
    static const embed_u8 KIND[2] = {RTPS_SM_PAD, RTPS_SM_INFO_TS};
    for (embed_word k = 0; k < 2; k++)
    {
        embed_u8 msg[32];
        embed_word n = build_header(msg, EMBED_SIZEOF(msg));
        msg[n + 0] = KIND[k];
        msg[n + 1] = 0x00;
        msg[n + 2] = 0x00;
        msg[n + 3] = 0x00;
        msg[n + 4] = RTPS_SM_GAP;
        msg[n + 5] = 0x00;
        msg[n + 6] = 0x00;
        msg[n + 7] = 0x02;
        msg[n + 8] = 0xc0;
        msg[n + 9] = 0xde;
        n += 10;

        TEST_ASSERT_TRUE(walk(msg, n));
        TEST_ASSERT_EQUAL_UINT(2u, g_seen_n);
        TEST_ASSERT_EQUAL_HEX8(KIND[k], g_seen[0].id);
        TEST_ASSERT_EQUAL_UINT(0u, g_seen[0].contents_len);
        TEST_ASSERT_NULL(g_seen[0].contents);
        TEST_ASSERT_EQUAL_HEX8(RTPS_SM_GAP, g_seen[1].id);
        TEST_ASSERT_EQUAL_UINT(2u, g_seen[1].contents_len);
    }
}

// Sec 8.3.6.3, second bullet: a Header is invalid when its protocol value does not match the value of PROTOCOL_RTPS.
// Sec 9.3.2.1 gives its four octets as 'R','T','P','S'. A change of one of them breaks the match.
void test_parse_refuses_a_foreign_protocol(void)
{
    embed_u8 msg[RTPS_HEADER_LEN];
    for (embed_word i = 0; i < 4; i++)
    {
        (void)build_header(msg, EMBED_SIZEOF(msg));
        msg[i] = (embed_u8)(msg[i] ^ 0xFFu);
        TEST_ASSERT_FALSE(walk(msg, EMBED_SIZEOF(msg)));
    }
    (void)build_header(msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_TRUE(walk(msg, EMBED_SIZEOF(msg)));
}

// Sec 8.3.6.3, first bullet: a Header is invalid when the Message has fewer octets than a full Header needs. The PSM
// defines that number, and sec 9.4.4 makes it 20. At exactly 20, the Message is a Header with no Submessage after it.
void test_parse_refuses_a_message_short_of_the_header(void)
{
    embed_u8 msg[RTPS_HEADER_LEN];
    (void)build_header(msg, EMBED_SIZEOF(msg));
    for (embed_word len = 0; len < RTPS_HEADER_LEN; len++)
    {
        TEST_ASSERT_FALSE(walk(msg, len));
    }
    TEST_ASSERT_TRUE(walk(msg, RTPS_HEADER_LEN));
    TEST_ASSERT_EQUAL_UINT(0u, g_seen_n);
    TEST_ASSERT_FALSE(walk(EMBED_NULL, RTPS_HEADER_LEN));
}

// sec 8.3.6.3, third bullet: a Header is invalid when "The major protocol version is larger than
// the major protocol version supported by the implementation."
void test_parse_refuses_a_larger_major_version(void)
{
    embed_u8 msg[RTPS_HEADER_LEN];
    for (unsigned major = (unsigned)RTPS_VERSION[0] + 1u; major < 256u; major++)
    {
        (void)build_header(msg, EMBED_SIZEOF(msg));
        msg[4] = (embed_u8)major;
        TEST_ASSERT_FALSE(walk(msg, EMBED_SIZEOF(msg)));
    }
}

// Sec 8.3.6.3 lists every condition that makes a Header invalid. They are too few octets, a protocol other than
// PROTOCOL_RTPS, and a major version larger than the version of the implementation. The minor version is not among
// them. Sec 9.4.5.1 says the same from the other side: higher minor versions can add Submessages. That works only if a
// higher minor version parses.
void test_any_minor_protocol_version_is_valid(void)
{
    embed_u8 msg[RTPS_HEADER_LEN];
    for (unsigned minor = 0; minor < 256u; minor++)
    {
        (void)build_header(msg, EMBED_SIZEOF(msg));
        msg[5] = (embed_u8)minor;
        TEST_ASSERT_TRUE(walk(msg, EMBED_SIZEOF(msg)));
    }
}

// sec 8.3.4.1 rule 2: "The submessageLength field defines where the next Submessage starts or
// indicates that the Submessage extends to the end of the Message ... If this field is invalid,
// the rest of the Message is invalid."
//   20 (Header) + 4 (SubmessageHeader) + 2 present, against octetsToNextHeader 0x0010 = 16.
void test_contents_past_the_end_are_refused(void)
{
    embed_u8 msg[32];
    embed_word n = build_header(msg, EMBED_SIZEOF(msg));
    msg[n + 0] = RTPS_SM_GAP;
    msg[n + 1] = 0x00;
    msg[n + 2] = 0x00;
    msg[n + 3] = 0x10;
    msg[n + 4] = 0x00;
    msg[n + 5] = 0x00;
    n += 6;
    TEST_ASSERT_FALSE(walk(msg, n));
}

// Sec 8.3.4.1 rule 1: if the receiver cannot read the full Submessage header, the rest of the Message is invalid. A
// SubmessageHeader is the 4 octets of sec 9.4.5.1. Thus a Message that ends 1, 2 or 3 octets into one cannot read it.
// Rule 2 has the same words, and test_contents_past_the_end_are_refused asserts that verdict.
void test_a_partial_submessage_header_invalidates_the_rest(void)
{
    static const embed_u8 BODY[2] = {0x5a, 0xa5};
    for (embed_word stub = 0; stub < 4u; stub++)
    {
        embed_u8 msg[32];
        embed_word n = build_header(msg, EMBED_SIZEOF(msg));
        n += build_submessage(msg + n, EMBED_SIZEOF(msg) - n, RTPS_SM_ACKNACK, 0x00, BODY, 2);
        for (embed_word i = 0; i < stub; i++)
        {
            msg[n + i] = 0x00;
        }
        n += stub;

        if (stub == 0)
        {
            TEST_ASSERT_TRUE(walk(msg, n));
            TEST_ASSERT_EQUAL_UINT(1u, g_seen_n);
            TEST_ASSERT_EQUAL_HEX8(RTPS_SM_ACKNACK, g_seen[0].id);
        }
        else
        {
            TEST_ASSERT_FALSE(walk(msg, n));
        }
    }
}

// Sec 9.4.5.1: version 2.5 defines these Submessages:
//
// ```
//     @value(0x01) PAD              @value(0x0d) INFO_REPLY_IP4
//     @value(0x06) ACKNACK          @value(0x0e) INFO_DST
//     @value(0x07) HEARTBEAT        @value(0x0f) INFO_REPLY
//     @value(0x08) GAP              @value(0x15) DATA
//     @value(0x09) INFO_TS          @value(0x16) DATA_FRAG
//     @value(0x0c) INFO_SRC
// ```
//
// Each goes through a build, and back out of a walk, unchanged.
void test_submessage_kinds_match_the_published_enum(void)
{
    static const embed_u8 KIND[] = {RTPS_SM_PAD,        RTPS_SM_ACKNACK,  RTPS_SM_HEARTBEAT,      RTPS_SM_GAP,
                                    RTPS_SM_INFO_TS,    RTPS_SM_INFO_SRC, RTPS_SM_INFO_REPLY_IP4, RTPS_SM_INFO_DST,
                                    RTPS_SM_INFO_REPLY, RTPS_SM_DATA,     RTPS_SM_DATA_FRAG};
    static const embed_u8 BODY[3] = {0x11, 0x22, 0x33};

    TEST_ASSERT_EQUAL_HEX8(0x01, RTPS_SM_PAD);
    TEST_ASSERT_EQUAL_HEX8(0x06, RTPS_SM_ACKNACK);
    TEST_ASSERT_EQUAL_HEX8(0x07, RTPS_SM_HEARTBEAT);
    TEST_ASSERT_EQUAL_HEX8(0x08, RTPS_SM_GAP);
    TEST_ASSERT_EQUAL_HEX8(0x09, RTPS_SM_INFO_TS);
    TEST_ASSERT_EQUAL_HEX8(0x0c, RTPS_SM_INFO_SRC);
    TEST_ASSERT_EQUAL_HEX8(0x0d, RTPS_SM_INFO_REPLY_IP4);
    TEST_ASSERT_EQUAL_HEX8(0x0e, RTPS_SM_INFO_DST);
    TEST_ASSERT_EQUAL_HEX8(0x0f, RTPS_SM_INFO_REPLY);
    TEST_ASSERT_EQUAL_HEX8(0x15, RTPS_SM_DATA);
    TEST_ASSERT_EQUAL_HEX8(0x16, RTPS_SM_DATA_FRAG);

    for (embed_word i = 0; i < EMBED_SIZEOF(KIND); i++)
    {
        embed_u8 msg[32];
        embed_word n = build_header(msg, EMBED_SIZEOF(msg));
        n += build_submessage(msg + n, EMBED_SIZEOF(msg) - n, KIND[i], RTPS_FLAG_ENDIAN, BODY, 3);
        TEST_ASSERT_TRUE(walk(msg, n));
        TEST_ASSERT_EQUAL_UINT(1u, g_seen_n);
        TEST_ASSERT_EQUAL_HEX8(KIND[i], g_seen[0].id);
        TEST_ASSERT_EQUAL_UINT(3u, g_seen[0].contents_len);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(BODY, g_seen[0].contents, 3);
    }
}

// A build handed one octet less than the 4 + contents_len of sec 9.4.5.1 writes nothing, and a
// declared contents length with no contents behind it writes nothing.
void test_submessage_refuses_a_short_buffer(void)
{
    static const embed_u8 BODY[4] = {1, 2, 3, 4};
    embed_u8 buf[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_UINT(0u, build_submessage(buf, 7, RTPS_SM_DATA, 0x00, BODY, 4));
    TEST_ASSERT_EQUAL_HEX8(0xAA, buf[0]);
    TEST_ASSERT_EQUAL_UINT(8u, build_submessage(buf, 8, RTPS_SM_DATA, 0x00, BODY, 4));

    TEST_ASSERT_EQUAL_UINT(0u, build_submessage(buf, EMBED_SIZEOF(buf), RTPS_SM_DATA, 0x00, EMBED_NULL, 4));

    TEST_ASSERT_EQUAL_UINT(0u, build_submessage(EMBED_NULL, 64, RTPS_SM_DATA, 0x00, BODY, 4));

    // A submessage with no contents is its four-octet header alone, and needs no contents pointer.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_UINT(4u, build_submessage(buf, EMBED_SIZEOF(buf), RTPS_SM_DATA, 0x00, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0xAA, buf[4]);
}

// The verdict does not depend on the sink. The same Message reads valid with no callback. One octet short of its
// Submessage contents, it reads invalid, also with no callback.
void test_parse_without_a_sink_still_validates(void)
{
    static const embed_u8 BODY[2] = {0x01, 0x02};
    embed_u8 msg[32];
    embed_word n = build_header(msg, EMBED_SIZEOF(msg));
    n += build_submessage(msg + n, EMBED_SIZEOF(msg) - n, RTPS_SM_DATA, 0x00, BODY, 2);

    RtpsV.msg.msg = msg;
    RtpsV.msg.len = n;
    RtpsV.sink.on_submessage = EMBED_NULL;
    RtpsV.sink.arg = EMBED_NULL;
    Rtps.parse(dds_work);
    TEST_ASSERT_TRUE(RtpsV.ok);

    RtpsV.msg.msg = msg;
    RtpsV.msg.len = n - 1;
    Rtps.parse(dds_work);
    TEST_ASSERT_FALSE(RtpsV.ok);
}
