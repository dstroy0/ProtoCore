// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IEC 61850 GOOSE publisher / subscriber codec (services/energy/goose/goose.h).
//
// GOOSE carries the trips of protection relays. ITU-T X.690 gives each octet that test_pdu_is_ber_encoded_in_tag_order
// compares: sec 8.1.3.4 has the short length, sec 8.3.2 the minimal INTEGER, and sec 11.1 the BOOLEAN TRUE as 0xFF. IEC
// 61850-8-1 gives the tags 0x61, 0x80 to 0x8A and 0xAB. Sec 8.1.3.5 of X.690 starts the long length at 128 octets, and
// test_long_form_length_boundary has both sides of it.
//
// The Ethernet framing is IEC 61850-8-1's: ethertype 0x88B8 and the 01-0C-CD-01-xx-xx multicast
// destination range reserved for GOOSE.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/energy/goose/goose.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static const embed_u8 ZERO_TIME[8] = {0, 0, 0, 0, 0, 0, 0, 0};
static const embed_u8 ALL_DATA[2] = {0x83, 0x00}; // one Data element: a zero-length boolean

static protocore_goose sample(void)
{
    protocore_goose g;
    g.gocb_ref = "A";
    g.time_allowed_to_live = 1000u;
    g.dat_set = "B";
    g.go_id = "C";
    g.t = ZERO_TIME;
    g.st_num = 1u;
    g.sq_num = 2u;
    g.simulation = EMBED_FALSE;
    g.conf_rev = 1u;
    g.nds_com = EMBED_FALSE;
    g.num_entries = 0u;
    g.all_data = ALL_DATA;
    g.all_data_len = EMBED_SIZEOF(ALL_DATA);
    return g;
}

// The whole PDU, octet for octet. Every length here is X.690 sec 8.1.3.4 short form (one octet, the
// value itself, because each is below 128), every INTEGER is sec 8.3.2 minimal big-endian
// two's complement, and every BOOLEAN is one octet.
//
//   80 01 41            gocbRef "A"
//   81 02 03 E8         timeAllowedToLive 1000 = 0x03E8 (0x03 has no sign bit. Thus no 0x00 pad)
//   82 01 42            datSet "B"
//   83 01 43            goID "C"
//   84 08 00 x8         t, the 8-octet UtcTime
//   85 01 01            stNum 1
//   86 01 02            sqNum 2
//   87 01 00            simulation FALSE
//   88 01 01            confRev 1
//   89 01 00            ndsCom FALSE
//   8A 01 00            numDatSetEntries 0
//   AB 02 83 00         allData
//   ------------------- 3+4+3+3+10+3+3+3+3+3+3+4 = 45 content octets. Thus the wrapper is 61 2D
void test_pdu_is_ber_encoded_in_tag_order(void)
{
    static const embed_u8 WANT[] = {
        0x61, 0x2D,                               //
        0x80, 0x01, 0x41,                         //
        0x81, 0x02, 0x03, 0xE8,                   //
        0x82, 0x01, 0x42,                         //
        0x83, 0x01, 0x43,                         //
        0x84, 0x08, 0,    0,    0, 0, 0, 0, 0, 0, //
        0x85, 0x01, 0x01,                         //
        0x86, 0x01, 0x02,                         //
        0x87, 0x01, 0x00,                         //
        0x88, 0x01, 0x01,                         //
        0x89, 0x01, 0x00,                         //
        0x8A, 0x01, 0x00,                         //
        0xAB, 0x02, 0x83, 0x00,                   //
    };
    embed_u8 out[128];
    protocore_goose g = sample();
    embed_word n = protocore_goose_pdu(&g, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
}

// X.690 sec 11.1: "If the boolean value is TRUE the octet shall have any non-zero value" and DER
// fixes that as 1111 1111. The two flags flip together and independently of everything else.
void test_boolean_true_is_all_ones(void)
{
    embed_u8 out[128];
    protocore_goose g = sample();
    g.simulation = EMBED_TRUE;
    g.nds_com = EMBED_TRUE;
    embed_word n = protocore_goose_pdu(&g, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(47u, n);
    TEST_ASSERT_EQUAL_HEX8(0x87u, out[31]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, out[32]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, out[33]);
    TEST_ASSERT_EQUAL_HEX8(0x89u, out[37]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, out[38]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, out[39]);
}

// X.690 sec 8.3.2: an INTEGER's contents are the minimal number of two's-complement octets. Thus a
// value whose top octet has the sign bit set takes a leading 0x00 to stay positive.
void test_integer_contents_are_minimal_and_positive(void)
{
    embed_u8 out[128];
    protocore_goose g = sample();

    g.st_num = 0u;
    g.sq_num = 0x80u;
    g.conf_rev = 0x0100u;
    embed_word n = protocore_goose_pdu(&g, out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(n > 0u);

    // stNum 0 is one 0x00 octet, and not an empty content.
    TEST_ASSERT_EQUAL_HEX8(0x85u, out[25]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, out[26]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[27]);
    // sqNum 0x80 needs the 0x00 sign pad: two content octets.
    TEST_ASSERT_EQUAL_HEX8(0x86u, out[28]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, out[29]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[30]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, out[31]);

    // Read the same values back, since a pad octet that leaked into the value would show here.
    embed_u8 frame[256];
    protocore_goose_rx rx;
    static const embed_u8 MAC[6] = {0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01};
    embed_word f = protocore_goose_frame(MAC, MAC, 0x3000u, &g, frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, f, &rx));
    TEST_ASSERT_EQUAL_UINT32(0u, rx.st_num);
    TEST_ASSERT_EQUAL_UINT32(0x80u, rx.sq_num);
    TEST_ASSERT_EQUAL_UINT32(0x0100u, rx.conf_rev);
}

// X.690 sec 8.1.3.5: a content length of 128 or more takes the long form - an initial octet of
// 0x80 | (number of subsequent length octets), then the length itself, big-endian.
void test_long_form_length_boundary(void)
{
    embed_u8 big[200];
    embed_u8 out[512];
    protocore_goose g = sample();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(big)));
    g.all_data = big;
    g.all_data_len = EMBED_SIZEOF(big);

    // The allData TLV is 1 tag + 2 length octets + 200 = 203; the other eleven fields are 41 octets. Thus the content
    // is 244 and the wrapper becomes 61 81 F4.
    embed_word n = protocore_goose_pdu(&g, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(247u, n);
    TEST_ASSERT_EQUAL_HEX8(0x61u, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x81u, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0xF4u, out[2]);
    // The allData field itself carries the same long form: AB 81 C8.
    TEST_ASSERT_EQUAL_HEX8(0xABu, out[44]);
    TEST_ASSERT_EQUAL_HEX8(0x81u, out[45]);
    TEST_ASSERT_EQUAL_HEX8(0xC8u, out[46]);
    TEST_ASSERT_EQUAL_HEX8(0x5Au, out[47]);

    // And it survives the round trip at that size.
    embed_u8 frame[512];
    protocore_goose_rx rx;
    static const embed_u8 MAC[6] = {0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01};
    embed_word f = protocore_goose_frame(MAC, MAC, 0x3000u, &g, frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_EQUAL_UINT(22u + n, f);
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, f, &rx));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(big), rx.all_data_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(big, rx.all_data, EMBED_SIZEOF(big));
}

// The Ethernet + GOOSE header: destination, source, ethertype 0x88B8, then APPID, the length field
// (the 8-octet GOOSE header plus the APDU), and two reserved words that publish as zero.
void test_ethernet_and_goose_header_layout(void)
{
    static const embed_u8 DST[6] = {0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01}; // the GOOSE multicast range
    static const embed_u8 SRC[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    embed_u8 frame[256];
    protocore_goose g = sample();

    embed_word n = protocore_goose_frame(DST, SRC, 0x3001u, &g, frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_EQUAL_UINT(22u + 47u, n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(DST, frame, 6);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SRC, frame + 6, 6);
    TEST_ASSERT_EQUAL_HEX8(0x88u, frame[12]);
    TEST_ASSERT_EQUAL_HEX8(0xB8u, frame[13]);
    TEST_ASSERT_EQUAL_HEX8(0x30u, frame[14]); // APPID 0x3001, big-endian
    TEST_ASSERT_EQUAL_HEX8(0x01u, frame[15]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, frame[16]); // length = 8 + 47 = 55
    TEST_ASSERT_EQUAL_HEX8(55u, frame[17]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, frame[18]); // reserved1
    TEST_ASSERT_EQUAL_HEX8(0x00u, frame[19]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, frame[20]); // reserved2
    TEST_ASSERT_EQUAL_HEX8(0x00u, frame[21]);
    TEST_ASSERT_EQUAL_HEX8(0x61u, frame[22]); // the IECGoosePdu starts here
}

// Publish then subscribe: every control field comes back with the value it went in with.
void test_publish_subscribe_round_trip(void)
{
    static const embed_u8 DST[6] = {0x01, 0x0C, 0xCD, 0x01, 0x00, 0x02};
    static const embed_u8 SRC[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    static const embed_u8 UTC[8] = {0x2E, 0xBC, 0x5C, 0x61, 0x80, 0x00, 0x00, 0x0A};
    embed_u8 frame[256];
    protocore_goose_rx rx;

    protocore_goose g = sample();
    g.gocb_ref = "SUBST/LLN0$GO$gcb01";
    g.dat_set = "SUBST/LLN0$DS01";
    g.go_id = "TRIP1";
    g.t = UTC;
    g.time_allowed_to_live = 4000u;
    g.st_num = 0x00010203u;
    g.sq_num = 0x00FFFFFFu;
    g.simulation = EMBED_TRUE;
    g.conf_rev = 7u;
    g.nds_com = EMBED_FALSE;
    g.num_entries = 3u;

    embed_word n = protocore_goose_frame(DST, SRC, 0x1234u, &g, frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_TRUE(n > 22u);
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, n, &rx));

    TEST_ASSERT_EQUAL_HEX16(0x1234u, rx.appid);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g.gocb_ref), .cap = MMGR_CARCER_MAX),
                           rx.gocb_ref_len);
    TEST_ASSERT_EQUAL_MEMORY(g.gocb_ref, rx.gocb_ref, rx.gocb_ref_len);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g.dat_set), .cap = MMGR_CARCER_MAX),
                           rx.dat_set_len);
    TEST_ASSERT_EQUAL_MEMORY(g.dat_set, rx.dat_set, rx.dat_set_len);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g.go_id), .cap = MMGR_CARCER_MAX),
                           rx.go_id_len);
    TEST_ASSERT_EQUAL_MEMORY(g.go_id, rx.go_id, rx.go_id_len);
    TEST_ASSERT_NOT_NULL(rx.t);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(UTC, rx.t, 8);
    TEST_ASSERT_EQUAL_UINT32(4000u, rx.time_allowed_to_live);
    TEST_ASSERT_EQUAL_UINT32(0x00010203u, rx.st_num);
    TEST_ASSERT_EQUAL_UINT32(0x00FFFFFFu, rx.sq_num);
    TEST_ASSERT_TRUE(rx.simulation);
    TEST_ASSERT_EQUAL_UINT32(7u, rx.conf_rev);
    TEST_ASSERT_FALSE(rx.nds_com);
    TEST_ASSERT_EQUAL_UINT32(3u, rx.num_entries);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(ALL_DATA), rx.all_data_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ALL_DATA, rx.all_data, EMBED_SIZEOF(ALL_DATA));

    // The decoded strings and blobs point into the frame of the caller, and not into a copy.
    TEST_ASSERT_TRUE(rx.gocb_ref > (const char *)frame);
    TEST_ASSERT_TRUE(rx.gocb_ref < (const char *)frame + n);
}

// An unknown or future PDU tag is stepped over. Thus a publisher that adds a field does not stop an
// existing subscriber from reading the ones it knows.
void test_unknown_pdu_tags_are_skipped(void)
{
    // 22 octets of Ethernet + GOOSE header, then 61 0A { 80 01 41, 8F 02 AA BB, 85 01 07 }.
    static const embed_u8 FRAME[34] = {
        0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01, // destination
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // source
        0x88, 0xB8,                         // ethertype
        0x40, 0x01,                         // APPID
        0x00, 0x14,                         // length: 8 header + 12 APDU
        0x00, 0x00, 0x00, 0x00,             // reserved
        0x61, 0x0A,                         // IECGoosePdu, 10 content octets
        0x80, 0x01, 0x41,                   // gocbRef "A"
        0x8F, 0x02, 0xAA, 0xBB,             // an unassigned context tag
        0x85, 0x01, 0x07,                   // stNum 7
    };
    protocore_goose_rx rx;
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(FRAME, EMBED_SIZEOF(FRAME), &rx));
    TEST_ASSERT_EQUAL_HEX16(0x4001u, rx.appid);
    TEST_ASSERT_EQUAL_UINT(1u, rx.gocb_ref_len);
    TEST_ASSERT_EQUAL_MEMORY("A", rx.gocb_ref, 1);
    TEST_ASSERT_EQUAL_UINT32(7u, rx.st_num);
    TEST_ASSERT_NULL(rx.dat_set); // absent stays absent and not picking up the unknown field
    TEST_ASSERT_NULL(rx.all_data);
}

// A frame that is not GOOSE, or whose BER is truncated, is refused and not half-decoded.
void test_parse_rejects_a_frame_that_is_not_a_valid_goose_apdu(void)
{
    static const embed_u8 DST[6] = {0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01};
    embed_u8 frame[256];
    protocore_goose_rx rx;
    protocore_goose g = sample();
    embed_word n = protocore_goose_frame(DST, DST, 0x3000u, &g, frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, n, &rx));

    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, 23u, &rx)); // below the minimum
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(EMBED_NULL, n, &rx));
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, n, EMBED_NULL));

    embed_u8 saved = frame[13];
    frame[13] = 0xB9u; // ethertype 0x88B9 is not GOOSE
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, n, &rx));
    frame[13] = saved;

    saved = frame[22];
    frame[22] = 0x60u; // not the IECGoosePdu tag
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, n, &rx));
    frame[22] = saved;

    saved = frame[23];
    frame[23] = 0x7Fu; // an outer length past the end of the buffer
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, n, &rx));
    frame[23] = saved;

    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, n, &rx)); // restored
}

// A buffer that cannot hold the encoding writes nothing and reports 0, at both layers.
void test_build_refuses_an_undersized_buffer(void)
{
    static const embed_u8 MAC[6] = {0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01};
    embed_u8 out[128];
    protocore_goose g = sample();

    embed_word pdu = protocore_goose_pdu(&g, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(47u, pdu);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_goose_pdu(&g, out, pdu - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_goose_pdu(&g, out, 3u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_goose_pdu(EMBED_NULL, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_goose_pdu(&g, EMBED_NULL, EMBED_SIZEOF(out)));

    embed_word frame = protocore_goose_frame(MAC, MAC, 1u, &g, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(22u + pdu, frame);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_goose_frame(MAC, MAC, 1u, &g, out, frame - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_goose_frame(MAC, MAC, 1u, &g, out, 21u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_goose_frame(EMBED_NULL, MAC, 1u, &g, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_goose_frame(MAC, EMBED_NULL, 1u, &g, out, EMBED_SIZEOF(out)));
}

// A null string field encodes as a zero-length one and not dereferencing, and a null UtcTime
// publishes eight zero octets so the field width never changes.
void test_absent_optional_fields_encode_as_empty(void)
{
    embed_u8 out[128];
    protocore_goose g = sample();
    g.gocb_ref = EMBED_NULL;
    g.dat_set = EMBED_NULL;
    g.go_id = EMBED_NULL;
    g.t = EMBED_NULL;
    g.all_data = EMBED_NULL;
    g.all_data_len = 0u;

    embed_word n = protocore_goose_pdu(&g, out, EMBED_SIZEOF(out));
    // Content: 2+2+2 (three empty strings) + 4 (ttl 1000) + 10 (t) + 3+3+3+3 (stNum, sqNum, confRev,
    // numDatSetEntries) + 3+3 (two booleans) + 2 (empty allData) = 40. Thus the wrapper is 61 28.
    TEST_ASSERT_EQUAL_UINT(42u, n);
    TEST_ASSERT_EQUAL_HEX8(0x61u, out[0]);
    TEST_ASSERT_EQUAL_HEX8(40u, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[3]); // zero-length gocbRef
    TEST_ASSERT_EQUAL_HEX8(0x82u, out[8]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[9]);
    TEST_ASSERT_EQUAL_HEX8(0x83u, out[10]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[11]);
    TEST_ASSERT_EQUAL_HEX8(0x84u, out[12]);
    TEST_ASSERT_EQUAL_HEX8(0x08u, out[13]); // t is still eight octets
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[14]);
    TEST_ASSERT_EQUAL_HEX8(0xABu, out[n - 2]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, out[n - 1]);
}

// A frame with one TLV in its PDU, of @p len content octets.
static embed_word frame_with(embed_u8 *frame, embed_u8 tag, const embed_u8 *value, embed_u8 len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = frame, .val = 0u, .bytes = 22u);
    frame[12] = 0x88u;
    frame[13] = 0xB8u;
    frame[22] = 0x61u;
    frame[23] = (embed_u8)(2u + len);
    frame[24] = tag;
    frame[25] = len;
    if (len > 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + 26, .src = value, .bytes = len);
    }
    return 26u + len;
}

// X.690 sec 8.3: an INTEGER has one octet at least. The fields have 32 bits. Thus a larger value is refused, and not
// cut to its low part.
void test_an_integer_that_does_not_fit_is_refused(void)
{
    static const embed_u8 TAGS[5] = {0x81, 0x85, 0x86, 0x88, 0x8A};
    static const embed_u8 LARGEST[5] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF};
    static const embed_u8 PAST[5] = {0x01, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 LONG[6] = {0};
    embed_u8 frame[64];
    protocore_goose_rx rx;
    for (embed_word i = 0u; i < EMBED_SIZEOF(TAGS); i++)
    {
        TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, frame_with(frame, TAGS[i], LARGEST, 5u), &rx));
        TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, frame_with(frame, TAGS[i], PAST, 5u), &rx));
        TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, frame_with(frame, TAGS[i], LONG, 6u), &rx));
        TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, frame_with(frame, TAGS[i], EMBED_NULL, 0u), &rx));
    }
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, frame_with(frame, 0x85, LARGEST, 5u), &rx));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, rx.st_num);
}

// X.690 sec 8.2: a BOOLEAN has one octet. The time of IEC 61850-8-1 has eight.
void test_a_boolean_and_a_time_have_their_length(void)
{
    static const embed_u8 VALUE[9] = {1};
    embed_u8 frame[64];
    protocore_goose_rx rx;
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, frame_with(frame, 0x87, VALUE, 1u), &rx));
    TEST_ASSERT_TRUE(rx.simulation);
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, frame_with(frame, 0x89, VALUE, 1u), &rx));
    TEST_ASSERT_TRUE(rx.nds_com);
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, frame_with(frame, 0x87, VALUE, 2u), &rx));
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, frame_with(frame, 0x89, EMBED_NULL, 0u), &rx));
    TEST_ASSERT_TRUE(protocore_goose_parse_frame(frame, frame_with(frame, 0x84, VALUE, 8u), &rx));
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, frame_with(frame, 0x84, VALUE, 7u), &rx));
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, frame_with(frame, 0x84, VALUE, 9u), &rx));
}

// Each length that is not definite, that has more than four octets, or that goes past the frame is refused.
void test_each_bad_length_is_refused(void)
{
    static const embed_u8 LENGTHS[][3] = {{0x80, 0, 0}, {0x85, 0, 0}, {0x83, 0, 0}, {0x81, 0x7F, 0}, {0x03, 0, 0}};
    embed_u8 frame[32];
    protocore_goose_rx rx;
    for (embed_word i = 0u; i < EMBED_SIZEOF(LENGTHS) / EMBED_SIZEOF(LENGTHS[0]); i++)
    {
        const embed_word len = frame_with(frame, 0x80, EMBED_NULL, 0u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + 23, .src = LENGTHS[i], .bytes = 3u);
        TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, len, &rx));
    }
    const embed_word len = frame_with(frame, 0x80, EMBED_NULL, 0u);
    frame[23] = 1u; // the PDU ends behind the tag of its first field
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, len, &rx));
    frame[22] = 0x60u;
    frame[23] = 2u;
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, len, &rx));
    frame[12] = 0x08u; // the first octet of another EtherType
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, len, &rx));
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(EMBED_NULL, len, &rx));
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, len, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_goose_parse_frame(frame, 23u, &rx));
}

// Each buffer that is too small gives no PDU and no frame. A long value does not wrap the test.
void test_each_short_buffer_gives_no_pdu(void)
{
    static const embed_u8 MAC[6] = {0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01};
    embed_u8 out[128];
    protocore_goose g = sample();
    const embed_word whole = protocore_goose_pdu(&g, out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(whole > 0u);
    for (embed_word cap = 0u; cap < whole; cap++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_pdu(&g, out, cap));
        TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_frame(MAC, MAC, 1u, &g, out, 22u + cap));
    }
    g.all_data_len = PROTOCORE_WORD_MAX;
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_pdu(&g, out, EMBED_SIZEOF(out)));
    g.all_data_len = PROTOCORE_WORD_MAX - 16u;
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_pdu(&g, out, EMBED_SIZEOF(out)));
    g.all_data = EMBED_NULL;
    g.all_data_len = 2u;
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_pdu(&g, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_pdu(EMBED_NULL, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_pdu(&g, EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_frame(EMBED_NULL, MAC, 1u, &g, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_frame(MAC, EMBED_NULL, 1u, &g, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_frame(MAC, MAC, 1u, EMBED_NULL, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_frame(MAC, MAC, 1u, &g, EMBED_NULL, EMBED_SIZEOF(out)));
}

// The length of the GOOSE header has 16 bits, and it counts its own eight octets. A PDU past it gives no frame, and a
// content of more than 65535 octets gives no PDU.
void test_a_pdu_past_the_length_field_is_refused(void)
{
    static const embed_u8 MAC[6] = {0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01};
    static embed_u8 data[0x10000u];
    static embed_u8 out[0x10000u + 128u];
    protocore_goose g = sample();
    g.all_data = data;
    // The other fields have 41 octets. The tag and the length of the data have four, and those of the PDU have four.
    g.all_data_len = 0xFFFFu - 8u - 4u - 41u - 4u;
    const embed_word frame = protocore_goose_frame(MAC, MAC, 1u, &g, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(22u + 0xFFFFu - 8u, frame);
    TEST_ASSERT_EQUAL_HEX8(0xFF, out[16]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, out[17]);
    g.all_data_len++;
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_frame(MAC, MAC, 1u, &g, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0xFFFFu - 7u, protocore_goose_pdu(&g, out, EMBED_SIZEOF(out)));
    g.all_data_len = 0x10000u - 45u;
    TEST_ASSERT_EQUAL_size_t(0u, protocore_goose_pdu(&g, out, EMBED_SIZEOF(out)));
}
