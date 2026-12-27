// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the DNP3 (IEEE 1815) link, transport and application codec (services/energy/dnp3/dnp3.h).
//
// IEEE 1815 protects each link block with CRC-16/DNP: poly 0x3D65, init 0x0000, reflected in and out, final XOR 0xFFFF.
// The catalogue gives 0xEA82 for the nine ASCII octets "123456789", and test_crc16_dnp_published_check_value compares
// that value. An outstation does not answer a block with a wrong CRC.
//
// The field positions are IEEE 1815's own link-frame layout (0x0564, LEN, CTRL, DEST and SRC
// little-endian, a CRC after the 8-octet header and after each <= 16-octet data block, low octet
// first), the sec 8.2 transport header (FIN bit 7, FIR bit 6, 6-bit sequence), and the sec 4.2.2
// application header (Application Control, Function Code, and two IIN octets on a response).

#include "memoria_operor/memoria_operor.h"
#include "services/energy/dnp3/dnp3.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// The catalogued check value for CRC-16/DNP, the block check IEEE 1815 specifies.
void test_crc16_dnp_published_check_value(void)
{
    static const embed_u8 CHECK[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    TEST_ASSERT_EQUAL_HEX16(0xEA82u, protocore_dnp3_crc(CHECK, EMBED_SIZEOF(CHECK)));
    // init 0x0000 with a final XOR of 0xFFFF. Thus the empty message is 0xFFFF.
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, protocore_dnp3_crc(CHECK, 0));
}

// --- link-layer framing ---------------------------------------------------------------------------

// The 10-octet header block, octet by octet: the start word, LEN (which counts CTRL + DEST + SRC +
// user data and nothing else), the control octet, the two little-endian addresses, and the header
// CRC written low octet first.
void test_header_block_field_layout(void)
{
    embed_u8 buf[64];
    embed_word n = protocore_dnp3_build_frame(buf, EMBED_SIZEOF(buf), 0xC4u, 0x0001u, 0x03E8u, EMBED_NULL, 0);

    TEST_ASSERT_EQUAL_UINT(10u, n); // header block alone: no data blocks
    TEST_ASSERT_EQUAL_HEX8(0x05u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x64u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(5u, buf[2]); // LEN = DNP3_LEN_OVERHEAD + 0 user octets
    TEST_ASSERT_EQUAL_HEX8(0xC4u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[4]); // DEST 0x0001, little-endian
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[5]);
    TEST_ASSERT_EQUAL_HEX8(0xE8u, buf[6]); // SRC 0x03E8, little-endian
    TEST_ASSERT_EQUAL_HEX8(0x03u, buf[7]);

    embed_u16 crc = protocore_dnp3_crc(buf, DNP3_HEADER_LEN);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(crc & 0xFFu), buf[8]);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(crc >> 8), buf[9]);
}

// User data is cut into 16-octet blocks, each followed by its own CRC. 17 octets therefore make a
// full block plus a one-octet block: 10 + (16 + 2) + (1 + 2) = 31.
void test_user_data_is_carried_in_crc_protected_blocks(void)
{
    embed_u8 data[17];
    embed_u8 buf[64];
    for (embed_word i = 0; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)(0x10u + i);
    }
    embed_word n = protocore_dnp3_build_frame(buf, EMBED_SIZEOF(buf), 0x44u, 4u, 3u, data, EMBED_SIZEOF(data));
    TEST_ASSERT_EQUAL_UINT(31u, n);
    TEST_ASSERT_EQUAL_HEX8(5u + 17u, buf[2]); // LEN counts the user data

    TEST_ASSERT_EQUAL_UINT8_ARRAY(data, buf + 10, 16);
    embed_u16 c0 = protocore_dnp3_crc(buf + 10, 16);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(c0 & 0xFFu), buf[26]);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(c0 >> 8), buf[27]);

    TEST_ASSERT_EQUAL_HEX8(data[16], buf[28]);
    embed_u16 c1 = protocore_dnp3_crc(buf + 28, 1);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(c1 & 0xFFu), buf[29]);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(c1 >> 8), buf[30]);
}

// Build then parse returns the header fields and the de-blocked user data unchanged, at every block
// boundary and at the 250-octet ceiling LEN's single octet imposes.
void test_frame_round_trip_across_block_boundaries(void)
{
    static const embed_word LENS[] = {0, 1, 15, 16, 17, 32, 33, DNP3_MAX_USER_DATA};
    embed_u8 data[DNP3_MAX_USER_DATA];
    for (embed_word i = 0; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)(i * 7u + 1u);
    }

    for (embed_word k = 0; k < EMBED_SIZEOF(LENS) / EMBED_SIZEOF(LENS[0]); k++)
    {
        embed_u8 buf[512];
        embed_u8 out[DNP3_MAX_USER_DATA];
        Dnp3Frame f;
        embed_word got = 0;
        embed_word len = LENS[k];
        embed_word nblocks = (len + DNP3_BLOCK_LEN - 1) / DNP3_BLOCK_LEN;

        embed_word n = protocore_dnp3_build_frame(buf, EMBED_SIZEOF(buf), 0xC4u, 0x1234u, 0xABCDu, data, len);
        TEST_ASSERT_EQUAL_UINT(DNP3_HEADER_BLOCK_LEN + len + nblocks * DNP3_CRC_LEN, n);
        TEST_ASSERT_TRUE(protocore_dnp3_parse_frame(buf, n, &f, out, EMBED_SIZEOF(out), &got));
        TEST_ASSERT_EQUAL_UINT8(DNP3_LEN_OVERHEAD + len, f.length);
        TEST_ASSERT_EQUAL_HEX8(0xC4u, f.control);
        TEST_ASSERT_EQUAL_HEX16(0x1234u, f.dest);
        TEST_ASSERT_EQUAL_HEX16(0xABCDu, f.src);
        TEST_ASSERT_EQUAL_UINT(len, got);
        if (len)
        {
            TEST_ASSERT_EQUAL_UINT8_ARRAY(data, out, len);
        }
    }
}

// A flipped bit in the header block fails the header CRC; one in a data block fails that block's CRC.
void test_parse_rejects_a_corrupted_block(void)
{
    static const embed_u8 DATA[20] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
    embed_u8 buf[64];
    embed_u8 out[32];
    Dnp3Frame f;
    embed_word got = 0;
    embed_word n = protocore_dnp3_build_frame(buf, EMBED_SIZEOF(buf), 0x44u, 4u, 3u, DATA, EMBED_SIZEOF(DATA));
    TEST_ASSERT_TRUE(protocore_dnp3_parse_frame(buf, n, &f, out, EMBED_SIZEOF(out), &got));

    for (embed_word i = 0; i < n; i++)
    {
        embed_u8 saved = buf[i];
        if (i == 2) // LEN is a length, not payload: a flip there is a truncation case, not a CRC one
        {
            continue;
        }
        buf[i] = (embed_u8)(saved ^ 0x80u);
        TEST_ASSERT_FALSE_MESSAGE(protocore_dnp3_parse_frame(buf, n, &f, out, EMBED_SIZEOF(out), &got),
                                  "flipped octet parsed as valid");
        buf[i] = saved;
    }
    TEST_ASSERT_TRUE(protocore_dnp3_parse_frame(buf, n, &f, out, EMBED_SIZEOF(out), &got));
}

// The framing itself is refused before any CRC: a wrong start word, a LEN that does not even cover
// CTRL + DEST + SRC, a frame that is not fully buffered, or user data with nowhere to land.
void test_parse_rejects_malformed_framing(void)
{
    static const embed_u8 DATA[4] = {9, 8, 7, 6};
    embed_u8 buf[64];
    embed_u8 out[32];
    Dnp3Frame f;
    embed_word got = 0;
    embed_word n = protocore_dnp3_build_frame(buf, EMBED_SIZEOF(buf), 0x44u, 4u, 3u, DATA, EMBED_SIZEOF(DATA));

    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(buf, n - 1, &f, out, EMBED_SIZEOF(out), &got));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(buf, DNP3_HEADER_BLOCK_LEN - 1, &f, out, EMBED_SIZEOF(out), &got));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(EMBED_NULL, n, &f, out, EMBED_SIZEOF(out), &got));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(buf, n, EMBED_NULL, out, EMBED_SIZEOF(out), &got));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(buf, n, &f, out, 3u, &got)); // out_cap < user data

    embed_u8 saved = buf[0];
    buf[0] = 0x06u;
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(buf, n, &f, out, EMBED_SIZEOF(out), &got));
    buf[0] = saved;
    saved = buf[1];
    buf[1] = 0x65u;
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(buf, n, &f, out, EMBED_SIZEOF(out), &got));
    buf[1] = saved;

    buf[2] = 4u; // LEN below DNP3_LEN_OVERHEAD
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(buf, n, &f, out, EMBED_SIZEOF(out), &got));
}

// LEN is one octet and counts five overhead octets. Thus 250 user octets is the hard ceiling.
void test_build_refuses_oversized_or_unbuffered_frames(void)
{
    embed_u8 data[DNP3_MAX_USER_DATA + 1];
    embed_u8 buf[512];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (data), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(data)));

    TEST_ASSERT_TRUE(protocore_dnp3_build_frame(buf, EMBED_SIZEOF(buf), 0u, 0u, 0u, data, DNP3_MAX_USER_DATA) > 0);
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_dnp3_build_frame(buf, EMBED_SIZEOF(buf), 0u, 0u, 0u, data, DNP3_MAX_USER_DATA + 1));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_frame(buf, 9u, 0u, 0u, 0u, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_frame(EMBED_NULL, EMBED_SIZEOF(buf), 0u, 0u, 0u, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_frame(buf, EMBED_SIZEOF(buf), 0u, 0u, 0u, EMBED_NULL, 4));
}

// --- transport function (IEEE 1815 sec 8.2) -------------------------------------------------------

// FIN is bit 7, FIR is bit 6, and the sequence occupies the low 6 bits.
void test_transport_header_bit_layout(void)
{
    TEST_ASSERT_EQUAL_HEX8(0xC0u, protocore_dnp3_transport_header(EMBED_TRUE, EMBED_TRUE, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x40u, protocore_dnp3_transport_header(EMBED_TRUE, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x80u, protocore_dnp3_transport_header(EMBED_FALSE, EMBED_TRUE, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x45u, protocore_dnp3_transport_header(EMBED_TRUE, EMBED_FALSE, 5u));
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, protocore_dnp3_transport_header(EMBED_FALSE, EMBED_FALSE, 63u));
    // The sequence is 6 bits wide. Thus a wider value cannot reach the FIR / FIN bits.
    TEST_ASSERT_EQUAL_HEX8(0x00u, protocore_dnp3_transport_header(EMBED_FALSE, EMBED_FALSE, 64u));
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, protocore_dnp3_transport_header(EMBED_FALSE, EMBED_FALSE, 0xFFu));
}

// A segment is the header octet followed by up to 249 application octets.
void test_transport_segment_build(void)
{
    static const embed_u8 APP[3] = {0xC0, 0x01, 0x3C};
    embed_u8 seg[8];
    TEST_ASSERT_EQUAL_UINT(4u, protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_TRUE, EMBED_TRUE,
                                                                      7u, APP, EMBED_SIZEOF(APP)));
    TEST_ASSERT_EQUAL_HEX8(0xC7u, seg[0]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(APP, seg + 1, EMBED_SIZEOF(APP));

    embed_u8 big[DNP3_TR_MAX_APP + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(big)));
    embed_u8 out[DNP3_TR_MAX_APP + 2];
    TEST_ASSERT_EQUAL_UINT(1u + DNP3_TR_MAX_APP,
                           protocore_dnp3_build_transport_segment(out, EMBED_SIZEOF(out), EMBED_TRUE, EMBED_TRUE, 0u,
                                                                  big, DNP3_TR_MAX_APP));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_transport_segment(out, EMBED_SIZEOF(out), EMBED_TRUE, EMBED_TRUE,
                                                                      0u, big, DNP3_TR_MAX_APP + 1));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_transport_segment(seg, 3u, EMBED_TRUE, EMBED_TRUE, 0u, APP, 3));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_dnp3_build_transport_segment(EMBED_NULL, EMBED_SIZEOF(seg), EMBED_TRUE, EMBED_TRUE, 0u, APP, 3));
}

// A fragment opens with FIR, continues with sequence-incrementing segments, and closes with FIN;
// the reassembled octets are the concatenation of the segment bodies in order.
void test_transport_reassembles_a_multi_segment_fragment(void)
{
    Dnp3TransportRx rx;
    embed_u8 frag[64];
    embed_u8 seg[16];
    protocore_dnp3_transport_rx_init(&rx, frag, EMBED_SIZEOF(frag));

    embed_word n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_TRUE, EMBED_FALSE, 5u,
                                                          (const embed_u8 *)"ABCD", 4);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_PROGRESS, protocore_dnp3_transport_feed(&rx, seg, n));

    n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_FALSE, EMBED_FALSE, 6u,
                                               (const embed_u8 *)"EFGH", 4);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_PROGRESS, protocore_dnp3_transport_feed(&rx, seg, n));

    n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_FALSE, EMBED_TRUE, 7u,
                                               (const embed_u8 *)"IJ", 2);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_COMPLETE, protocore_dnp3_transport_feed(&rx, seg, n));

    TEST_ASSERT_EQUAL_UINT(10u, rx.len);
    TEST_ASSERT_EQUAL_MEMORY("ABCDEFGHIJ", rx.buf, 10);
    TEST_ASSERT_TRUE(rx.done);

    // A single-frame fragment sets both FIR and FIN and completes on its own.
    protocore_dnp3_transport_rx_init(&rx, frag, EMBED_SIZEOF(frag));
    n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_TRUE, EMBED_TRUE, 0u,
                                               (const embed_u8 *)"X", 1);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_COMPLETE, protocore_dnp3_transport_feed(&rx, seg, n));
    TEST_ASSERT_EQUAL_UINT(1u, rx.len);
}

// The 6-bit sequence wraps at 64. Thus the segment after 63 carries 0 and is still in order.
void test_transport_sequence_wraps_at_sixty_four(void)
{
    Dnp3TransportRx rx;
    embed_u8 frag[32];
    embed_u8 seg[8];
    protocore_dnp3_transport_rx_init(&rx, frag, EMBED_SIZEOF(frag));

    embed_word n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_TRUE, EMBED_FALSE, 63u,
                                                          (const embed_u8 *)"AB", 2);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_PROGRESS, protocore_dnp3_transport_feed(&rx, seg, n));
    n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_FALSE, EMBED_TRUE, 0u,
                                               (const embed_u8 *)"CD", 2);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_COMPLETE, protocore_dnp3_transport_feed(&rx, seg, n));
    TEST_ASSERT_EQUAL_MEMORY("ABCD", rx.buf, 4);
}

// A continuation with no fragment in progress, and one that skips a sequence number, are discarded
// and not spliced into whatever was already accumulated.
void test_transport_discards_out_of_sequence_segments(void)
{
    Dnp3TransportRx rx;
    embed_u8 frag[32];
    embed_u8 seg[8];
    protocore_dnp3_transport_rx_init(&rx, frag, EMBED_SIZEOF(frag));

    embed_word n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_FALSE, EMBED_FALSE, 1u,
                                                          (const embed_u8 *)"AB", 2);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_IGNORED, protocore_dnp3_transport_feed(&rx, seg, n)); // no FIR yet

    n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_TRUE, EMBED_FALSE, 0u,
                                               (const embed_u8 *)"AB", 2);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_PROGRESS, protocore_dnp3_transport_feed(&rx, seg, n));
    n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_FALSE, EMBED_TRUE, 2u,
                                               (const embed_u8 *)"CD", 2);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_IGNORED, protocore_dnp3_transport_feed(&rx, seg, n)); // expected 1
    TEST_ASSERT_FALSE(rx.active);
    TEST_ASSERT_FALSE(rx.done);

    // A fresh FIR restarts the fragment from zero and not appending to the abandoned one.
    n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_TRUE, EMBED_TRUE, 9u,
                                               (const embed_u8 *)"Z", 1);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_COMPLETE, protocore_dnp3_transport_feed(&rx, seg, n));
    TEST_ASSERT_EQUAL_UINT(1u, rx.len);
    TEST_ASSERT_EQUAL_MEMORY("Z", rx.buf, 1);

    TEST_ASSERT_EQUAL_INT(DNP3_TR_IGNORED, protocore_dnp3_transport_feed(&rx, seg, 0)); // no header octet
    TEST_ASSERT_EQUAL_INT(DNP3_TR_IGNORED, protocore_dnp3_transport_feed(&rx, EMBED_NULL, 4));
}

// A fragment larger than the caller's buffer is abandoned, never truncated into it.
void test_transport_overflow_abandons_the_fragment(void)
{
    Dnp3TransportRx rx;
    embed_u8 frag[6];
    embed_u8 seg[16];
    protocore_dnp3_transport_rx_init(&rx, frag, EMBED_SIZEOF(frag));

    embed_word n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_TRUE, EMBED_FALSE, 0u,
                                                          (const embed_u8 *)"ABCD", 4);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_PROGRESS, protocore_dnp3_transport_feed(&rx, seg, n));
    n = protocore_dnp3_build_transport_segment(seg, EMBED_SIZEOF(seg), EMBED_FALSE, EMBED_TRUE, 1u,
                                               (const embed_u8 *)"EFGH", 4);
    TEST_ASSERT_EQUAL_INT(DNP3_TR_ERROR, protocore_dnp3_transport_feed(&rx, seg, n));
    TEST_ASSERT_FALSE(rx.active);
    TEST_ASSERT_FALSE(rx.done);
    TEST_ASSERT_EQUAL_UINT(4u, rx.len); // the accepted prefix, with nothing written past the buffer
}

// --- application layer (IEEE 1815 sec 4.2.2) ------------------------------------------------------

// The Application Control octet: FIR bit 7, FIN bit 6, CON bit 5, UNS bit 4, 4-bit sequence.
void test_application_control_bit_layout(void)
{
    TEST_ASSERT_EQUAL_HEX8(0xC0u, protocore_dnp3_app_control(EMBED_TRUE, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x20u, protocore_dnp3_app_control(EMBED_FALSE, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x10u, protocore_dnp3_app_control(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_TRUE, 0u));
    TEST_ASSERT_EQUAL_HEX8(0xC5u, protocore_dnp3_app_control(EMBED_TRUE, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, 5u));
    // The sequence is 4 bits. Thus it cannot bleed into UNS.
    TEST_ASSERT_EQUAL_HEX8(0x0Fu,
                           protocore_dnp3_app_control(EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, 0xFFu));
}

// A request fragment is AC + FC + object octets; the header parse hands back the objects that follow.
void test_application_request_round_trip(void)
{
    static const embed_u8 OBJECTS[3] = {60, 2, 0x06};
    embed_u8 frag[16];
    Dnp3AppHeader h;

    embed_u8 ac = protocore_dnp3_app_control(EMBED_TRUE, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, 3u);
    embed_word n =
        protocore_dnp3_build_app_request(frag, EMBED_SIZEOF(frag), ac, DNP3_FC_READ, OBJECTS, EMBED_SIZEOF(OBJECTS));
    TEST_ASSERT_EQUAL_UINT(2u + EMBED_SIZEOF(OBJECTS), n);
    TEST_ASSERT_EQUAL_HEX8(ac, frag[0]);
    TEST_ASSERT_EQUAL_HEX8(DNP3_FC_READ, frag[1]);

    TEST_ASSERT_TRUE(protocore_dnp3_parse_app_header(frag, n, &h));
    TEST_ASSERT_TRUE(h.fir);
    TEST_ASSERT_TRUE(h.fin);
    TEST_ASSERT_FALSE(h.con);
    TEST_ASSERT_FALSE(h.uns);
    TEST_ASSERT_EQUAL_UINT8(3u, h.seq);
    TEST_ASSERT_EQUAL_HEX8(DNP3_FC_READ, h.fc);
    TEST_ASSERT_FALSE(h.is_response);
    TEST_ASSERT_EQUAL_HEX16(0u, h.iin); // a request carries no internal indications
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(OBJECTS), h.obj_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(OBJECTS, h.objects, EMBED_SIZEOF(OBJECTS));

    // A bare 2-octet fragment parses with no object data at all.
    TEST_ASSERT_EQUAL_UINT(
        2u, protocore_dnp3_build_app_request(frag, EMBED_SIZEOF(frag), ac, DNP3_FC_CONFIRM, EMBED_NULL, 0));
    TEST_ASSERT_TRUE(protocore_dnp3_parse_app_header(frag, 2u, &h));
    TEST_ASSERT_EQUAL_UINT(0u, h.obj_len);
    TEST_ASSERT_NULL(h.objects);
    TEST_ASSERT_FALSE(protocore_dnp3_parse_app_header(frag, 1u, &h));
}

// A response inserts the two IIN octets between the function code and the objects, IIN1 first.
void test_application_response_carries_internal_indications(void)
{
    static const embed_u8 OBJECTS[2] = {1, 2};
    embed_u8 frag[16];
    Dnp3AppHeader h;
    embed_u16 iin = DNP3_IIN_DEVICE_RESTART | DNP3_IIN_CLASS1_EVENTS | DNP3_IIN_OBJECT_UNKNOWN;

    embed_u8 ac = protocore_dnp3_app_control(EMBED_TRUE, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, 1u);
    embed_word n = protocore_dnp3_build_app_response(frag, EMBED_SIZEOF(frag), ac, DNP3_FC_RESPONSE, iin, OBJECTS,
                                                     EMBED_SIZEOF(OBJECTS));
    TEST_ASSERT_EQUAL_UINT(4u + EMBED_SIZEOF(OBJECTS), n);
    TEST_ASSERT_EQUAL_HEX8(0x82u, frag[2]); // IIN1: bit 7 device restart | bit 1 class 1 events
    TEST_ASSERT_EQUAL_HEX8(0x02u, frag[3]); // IIN2: bit 1 object unknown

    TEST_ASSERT_TRUE(protocore_dnp3_parse_app_header(frag, n, &h));
    TEST_ASSERT_TRUE(h.is_response);
    TEST_ASSERT_EQUAL_HEX16(iin, h.iin);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(OBJECTS), h.obj_len);

    // An unsolicited response is the other form that carries IIN.
    n = protocore_dnp3_build_app_response(frag, EMBED_SIZEOF(frag), ac, DNP3_FC_UNSOLICITED_RESPONSE, 0u, EMBED_NULL,
                                          0);
    TEST_ASSERT_EQUAL_UINT(4u, n);
    TEST_ASSERT_TRUE(protocore_dnp3_parse_app_header(frag, n, &h));
    TEST_ASSERT_TRUE(h.is_response);
    // A response truncated before its IIN octets is not a header.
    TEST_ASSERT_FALSE(protocore_dnp3_parse_app_header(frag, 3u, &h));
}

// --- object headers (IEEE 1815 sec 4.3) -----------------------------------------------------------

// The range form is the narrowest that holds the stop index: 1-octet (qualifier 0x00), 2-octet
// (0x01), or 4-octet (0x02) start/stop pairs, each little-endian.
void test_object_header_range_picks_the_narrowest_form(void)
{
    embed_u8 buf[16];
    Dnp3ObjectHeader h;

    TEST_ASSERT_EQUAL_UINT(5u, protocore_dnp3_build_object_header_range(buf, EMBED_SIZEOF(buf), 1u, 2u, 0u, 9u));
    TEST_ASSERT_EQUAL_HEX8(1u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(2u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(DNP3_RANGE_START_STOP_1, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(9u, buf[4]);
    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(buf, 5u, &h));
    TEST_ASSERT_EQUAL_UINT32(0u, h.start);
    TEST_ASSERT_EQUAL_UINT32(9u, h.stop);
    TEST_ASSERT_EQUAL_UINT32(10u, h.count); // stop - start + 1
    TEST_ASSERT_FALSE(h.is_count);
    TEST_ASSERT_EQUAL_UINT8(0u, h.prefix_code);

    TEST_ASSERT_EQUAL_UINT(7u, protocore_dnp3_build_object_header_range(buf, EMBED_SIZEOF(buf), 30u, 1u, 0u, 0x0100u));
    TEST_ASSERT_EQUAL_HEX8(DNP3_RANGE_START_STOP_2, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[5]); // stop 0x0100, little-endian
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[6]);
    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(buf, 7u, &h));
    TEST_ASSERT_EQUAL_UINT32(0x0100u, h.stop);
    TEST_ASSERT_EQUAL_UINT32(0x0101u, h.count);

    TEST_ASSERT_EQUAL_UINT(11u,
                           protocore_dnp3_build_object_header_range(buf, EMBED_SIZEOF(buf), 30u, 1u, 1u, 0x00012345u));
    TEST_ASSERT_EQUAL_HEX8(DNP3_RANGE_START_STOP_4, buf[2]);
    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(buf, 11u, &h));
    TEST_ASSERT_EQUAL_UINT32(1u, h.start);
    TEST_ASSERT_EQUAL_UINT32(0x00012345u, h.stop);

    // A stop before the start names no objects, and a buffer too small writes nothing.
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_object_header_range(buf, EMBED_SIZEOF(buf), 1u, 2u, 5u, 4u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_object_header_range(buf, 4u, 1u, 2u, 0u, 9u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_object_header_range(EMBED_NULL, EMBED_SIZEOF(buf), 1u, 2u, 0u, 9u));
}

// Qualifier 0x06 addresses every object of the group and carries no range field at all - the form a
// Class-data poll of group 60 uses.
void test_object_header_all_objects(void)
{
    embed_u8 buf[8];
    Dnp3ObjectHeader h;
    TEST_ASSERT_EQUAL_UINT(3u, protocore_dnp3_build_object_header_all(buf, EMBED_SIZEOF(buf), 60u, 2u));
    TEST_ASSERT_EQUAL_HEX8(60u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(2u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(DNP3_RANGE_NO_RANGE, buf[2]);

    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(buf, 3u, &h));
    TEST_ASSERT_EQUAL_UINT8(60u, h.group);
    TEST_ASSERT_EQUAL_UINT8(2u, h.variation);
    TEST_ASSERT_EQUAL_UINT8(DNP3_RANGE_NO_RANGE, h.range_code);
    TEST_ASSERT_EQUAL_UINT32(0u, h.count);
    TEST_ASSERT_NULL(h.objects);
    TEST_ASSERT_EQUAL_UINT(0u, h.objects_len);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_object_header_all(buf, 2u, 60u, 2u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_object_header_all(EMBED_NULL, EMBED_SIZEOF(buf), 60u, 2u));
}

// The count forms (qualifiers 0x07 / 0x08 / 0x09) carry an object count instead of a range, in 1, 2,
// or 4 little-endian octets, and the prefix code lives in qualifier bits 6-4.
void test_object_header_count_forms_and_prefix_code(void)
{
    Dnp3ObjectHeader h;

    static const embed_u8 C1[4] = {12, 1, 0x17, 3}; // g12v1, prefix code 1, count 3
    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(C1, EMBED_SIZEOF(C1), &h));
    TEST_ASSERT_TRUE(h.is_count);
    TEST_ASSERT_EQUAL_UINT32(3u, h.count);
    TEST_ASSERT_EQUAL_UINT8(1u, h.prefix_code);
    TEST_ASSERT_EQUAL_UINT8(DNP3_RANGE_COUNT_1, h.range_code);
    TEST_ASSERT_NULL(h.objects);

    // The octets behind the header are the objects.
    static const embed_u8 WITH_OBJECT[6] = {1, 2, 0x07, 1, 0x81, 0x00};
    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(WITH_OBJECT, EMBED_SIZEOF(WITH_OBJECT), &h));
    TEST_ASSERT_EQUAL_PTR(WITH_OBJECT + 4, h.objects);
    TEST_ASSERT_EQUAL_UINT(2u, h.objects_len);

    static const embed_u8 C2[5] = {2, 2, 0x08, 0x34, 0x12};
    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(C2, EMBED_SIZEOF(C2), &h));
    TEST_ASSERT_EQUAL_UINT32(0x1234u, h.count);

    static const embed_u8 C4[7] = {2, 2, 0x09, 0x78, 0x56, 0x34, 0x12};
    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(C4, EMBED_SIZEOF(C4), &h));
    TEST_ASSERT_EQUAL_UINT32(0x12345678u, h.count);

    // A truncated range field, and a qualifier form this decoder does not accept, are both refused.
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(C2, 4u, &h));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(C4, 6u, &h));
    static const embed_u8 BAD[4] = {2, 2, 0x0B, 0};
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(BAD, EMBED_SIZEOF(BAD), &h));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(C1, 2u, &h));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(EMBED_NULL, 4u, &h));
}

// --- control objects ------------------------------------------------------------------------------

// A g12v1 Control Relay Output Block: control code (op type in the low nibble, clear at bit 5, the
// trip/close code at bits 6-7), count, on-time and off-time as 4-octet little-endian milliseconds,
// and a status octet the request leaves at 0.
void test_crob_field_layout(void)
{
    embed_u8 buf[16];
    TEST_ASSERT_EQUAL_UINT(DNP3_CROB_LEN, protocore_dnp3_build_crob(buf, EMBED_SIZEOF(buf), DNP3_CROB_OP_LATCH_ON,
                                                                    DNP3_CROB_TCC_CLOSE, EMBED_FALSE, 1u, 1000u, 0u));
    TEST_ASSERT_EQUAL_HEX8(0x43u, buf[0]); // (1 << 6) | 0x03
    TEST_ASSERT_EQUAL_HEX8(1u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0xE8u, buf[2]); // 1000 ms = 0x000003E8, little-endian
    TEST_ASSERT_EQUAL_HEX8(0x03u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[4]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[5]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[6]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[7]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[8]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[9]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[10]);

    // The clear bit is bit 5, and the trip code is 2 in bits 6-7.
    TEST_ASSERT_EQUAL_UINT(DNP3_CROB_LEN,
                           protocore_dnp3_build_crob(buf, EMBED_SIZEOF(buf), DNP3_CROB_OP_PULSE_ON, DNP3_CROB_TCC_TRIP,
                                                     EMBED_TRUE, 2u, 0u, 0x01020304u));
    TEST_ASSERT_EQUAL_HEX8(0xA1u, buf[0]); // (2 << 6) | 0x20 | 0x01
    TEST_ASSERT_EQUAL_HEX8(0x04u, buf[6]); // off-time 0x01020304, little-endian
    TEST_ASSERT_EQUAL_HEX8(0x03u, buf[7]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, buf[8]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[9]);

    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_dnp3_build_crob(buf, DNP3_CROB_LEN - 1, DNP3_CROB_OP_NUL, 0u, EMBED_FALSE, 0u, 0u, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_crob(buf, EMBED_SIZEOF(buf), 0x10u, 0u, EMBED_FALSE, 0u, 0u, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_crob(buf, EMBED_SIZEOF(buf), 0u, 4u, EMBED_FALSE, 0u, 0u, 0u));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_dnp3_build_crob(EMBED_NULL, EMBED_SIZEOF(buf), 0u, 0u, EMBED_FALSE, 0u, 0u, 0u));
}

// A g41v1 Analog Output Block: a signed 32-bit setpoint in two's complement, little-endian, then the
// status octet.
void test_analog_output_block_int32(void)
{
    embed_u8 buf[8];
    TEST_ASSERT_EQUAL_UINT(DNP3_AOB_LEN, protocore_dnp3_build_aob32(buf, EMBED_SIZEOF(buf), 1000));
    TEST_ASSERT_EQUAL_HEX8(0xE8u, buf[0]); // 1000 = 0x000003E8
    TEST_ASSERT_EQUAL_HEX8(0x03u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[4]);

    TEST_ASSERT_EQUAL_UINT(DNP3_AOB_LEN, protocore_dnp3_build_aob32(buf, EMBED_SIZEOF(buf), -1));
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[0]); // two's complement -1 = 0xFFFFFFFF
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, buf[3]);

    TEST_ASSERT_EQUAL_UINT(DNP3_AOB_LEN, protocore_dnp3_build_aob32(buf, EMBED_SIZEOF(buf), -2147483647 - 1));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[0]); // (-2147483647 - 1) = 0x80000000
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, buf[3]);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_aob32(buf, DNP3_AOB_LEN - 1, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_aob32(EMBED_NULL, EMBED_SIZEOF(buf), 0));
}

// A g41v3 Analog Output Block carries the IEEE 754 binary32 encoding little-endian. 1.0 is sign 0,
// biased exponent 127 (0x7F), zero significand: 0 01111111 0000... = 0x3F800000. -2.0 is sign 1,
// biased exponent 128 (0x80), zero significand: 1 10000000 0000... = 0xC0000000.
void test_analog_output_block_float(void)
{
    embed_u8 buf[8];
    TEST_ASSERT_EQUAL_UINT(DNP3_AOB_LEN, protocore_dnp3_build_aob_float(buf, EMBED_SIZEOF(buf), 1.0f));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[4]);

    TEST_ASSERT_EQUAL_UINT(DNP3_AOB_LEN, protocore_dnp3_build_aob_float(buf, EMBED_SIZEOF(buf), -2.0f));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, buf[3]);

    TEST_ASSERT_EQUAL_UINT(DNP3_AOB_LEN, protocore_dnp3_build_aob_float(buf, EMBED_SIZEOF(buf), 0.0f));
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[3]);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_aob_float(buf, DNP3_AOB_LEN - 1, 1.0f));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_aob_float(EMBED_NULL, EMBED_SIZEOF(buf), 1.0f));
}

// A length near the top of embed_word does not wrap the test of the buffer.
void test_application_length_that_does_not_fit_is_refused(void)
{
    static const embed_u8 OBJECTS[3] = {0x3C, 0x02, 0x06};
    static const embed_word LENGTHS[] = {5u, PROTOCORE_WORD_MAX, PROTOCORE_WORD_MAX - 1u, PROTOCORE_WORD_MAX - 3u};
    embed_u8 out[8] = {0};
    for (embed_word i = 0u; i < EMBED_SIZEOF(LENGTHS) / EMBED_SIZEOF(LENGTHS[0]); i++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_app_request(out, 6u, 0xC0u, 0x01u, OBJECTS, LENGTHS[i]));
        TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_app_response(out, 8u, 0xC0u, 0x81u, 0u, OBJECTS, LENGTHS[i]));
    }
    TEST_ASSERT_EACH_EQUAL_HEX8(0x00, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_app_request(out, 1u, 0xC0u, 0x01u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_app_response(out, 3u, 0xC0u, 0x81u, 0u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_dnp3_build_app_request(out, EMBED_SIZEOF(out), 0xC0u, 0x01u, EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_dnp3_build_app_response(out, EMBED_SIZEOF(out), 0xC0u, 0x81u, 0u, EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_dnp3_build_app_request(EMBED_NULL, EMBED_SIZEOF(out), 0xC0u, 0x01u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_dnp3_build_app_response(EMBED_NULL, EMBED_SIZEOF(out), 0xC0u, 0x81u, 0u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(2u, protocore_dnp3_build_app_request(out, 2u, 0xC0u, 0x01u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(4u, protocore_dnp3_build_app_response(out, 4u, 0xC0u, 0x81u, 0u, EMBED_NULL, 0u));
}

// Each range form needs all its octets. A header that ends the fragment has no objects behind it.
void test_object_header_cut_short_is_refused(void)
{
    static const struct
    {
        embed_u8 qualifier;
        embed_word whole;
    } EACH[] = {{0x00, 5u}, {0x01, 7u}, {0x02, 11u}, {0x06, 3u}, {0x07, 4u}, {0x08, 5u}, {0x09, 7u}};
    embed_u8 buf[11] = {30, 1};
    Dnp3ObjectHeader h;
    for (embed_word i = 0u; i < EMBED_SIZEOF(EACH) / EMBED_SIZEOF(EACH[0]); i++)
    {
        buf[2] = EACH[i].qualifier;
        for (embed_word len = 0u; len <= EACH[i].whole; len++)
        {
            TEST_ASSERT_EQUAL(len == EACH[i].whole, protocore_dnp3_parse_object_header(buf, len, &h));
        }
        TEST_ASSERT_NULL(h.objects);
        TEST_ASSERT_EQUAL_UINT(0u, h.objects_len);
    }
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(EMBED_NULL, EMBED_SIZEOF(buf), &h));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(buf, EMBED_SIZEOF(buf), EMBED_NULL));
}

// A range that stops before its start has no object, in each of the three widths. The full range of 32 bits has 2^32
// objects, and the count cannot give that number.
void test_object_header_range_with_no_count_is_refused(void)
{
    static const embed_u8 ONE[] = {30, 1, 0x00, 5, 4};
    static const embed_u8 TWO[] = {30, 1, 0x01, 0x00, 0x01, 0xFF, 0x00};
    static const embed_u8 FOUR[] = {30, 1, 0x02, 1, 0, 0, 0, 0, 0, 0, 0};
    static const embed_u8 FULL[] = {30, 1, 0x02, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF};
    static const embed_u8 LARGEST[] = {30, 1, 0x02, 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF};
    Dnp3ObjectHeader h;
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(ONE, EMBED_SIZEOF(ONE), &h));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(TWO, EMBED_SIZEOF(TWO), &h));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(FOUR, EMBED_SIZEOF(FOUR), &h));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_object_header(FULL, EMBED_SIZEOF(FULL), &h));
    TEST_ASSERT_TRUE(protocore_dnp3_parse_object_header(LARGEST, EMBED_SIZEOF(LARGEST), &h));
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, h.count);
}

// A transport segment can have no application octets, and a call with an absent argument changes nothing.
void test_transport_empty_segment_and_absent_arguments(void)
{
    static const embed_u8 DATA[2] = {0xC0, 0x01};
    embed_u8 out[4];
    embed_u8 fragment[8];
    Dnp3TransportRx rx;
    TEST_ASSERT_EQUAL_UINT(1u,
                           protocore_dnp3_build_transport_segment(out, 1u, EMBED_TRUE, EMBED_TRUE, 0u, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_dnp3_build_transport_segment(out, 4u, EMBED_TRUE, EMBED_TRUE, 0u, EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_dnp3_build_transport_segment(EMBED_NULL, 4u, EMBED_TRUE, EMBED_TRUE, 0u, DATA, 2u));

    protocore_dnp3_transport_rx_init(EMBED_NULL, fragment, EMBED_SIZEOF(fragment));
    protocore_dnp3_transport_rx_init(&rx, fragment, EMBED_SIZEOF(fragment));
    TEST_ASSERT_EQUAL_INT(DNP3_TR_IGNORED, protocore_dnp3_transport_feed(EMBED_NULL, out, 1u));
    TEST_ASSERT_EQUAL_INT(DNP3_TR_IGNORED, protocore_dnp3_transport_feed(&rx, EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_INT(DNP3_TR_IGNORED, protocore_dnp3_transport_feed(&rx, out, 0u));
    TEST_ASSERT_EQUAL_INT(DNP3_TR_COMPLETE, protocore_dnp3_transport_feed(&rx, out, 1u));
    TEST_ASSERT_EQUAL_UINT(0u, rx.len);
    protocore_dnp3_transport_rx_init(&rx, EMBED_NULL, EMBED_SIZEOF(fragment));
    TEST_ASSERT_EQUAL_INT(DNP3_TR_IGNORED, protocore_dnp3_transport_feed(&rx, out, 1u));
}

// The length of the user data is an optional output of the frame parser. User data needs a buffer.
void test_frame_and_application_header_absent_arguments(void)
{
    static const embed_u8 DATA[3] = {0xC0, 0xC0, 0x01};
    embed_u8 frame[32];
    embed_u8 user[8];
    Dnp3Frame f;
    Dnp3AppHeader app;
    const embed_word n =
        protocore_dnp3_build_frame(frame, EMBED_SIZEOF(frame), 0xC4u, 1u, 2u, DATA, EMBED_SIZEOF(DATA));
    TEST_ASSERT_EQUAL_UINT(DNP3_HEADER_BLOCK_LEN + EMBED_SIZEOF(DATA) + DNP3_CRC_LEN, n);
    TEST_ASSERT_TRUE(protocore_dnp3_parse_frame(frame, n, &f, user, EMBED_SIZEOF(user), EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, user, EMBED_SIZEOF(DATA));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(frame, n, &f, EMBED_NULL, EMBED_SIZEOF(user), EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_frame(frame, n, &f, user, EMBED_SIZEOF(DATA) - 1u, EMBED_NULL));

    TEST_ASSERT_FALSE(protocore_dnp3_parse_app_header(EMBED_NULL, 2u, &app));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_app_header(DATA, 2u, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_dnp3_parse_app_header(DATA, 1u, &app));
}
