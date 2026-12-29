// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the listen-only CAN capture framer (server/signaling/bus_capture.h).
//
// The frame this builds is not ours: it is the record body libpcap's LINKTYPE_CAN_SOCKETCAN (227)
// defines. Thus a capture opens in Wireshark or not at all. That layout publishes every field - a
// 4-octet BIG-ENDIAN identifier word whose bottom 29 bits are the CAN ID and whose top bits are
// CAN_EFF_FLAG 0x80000000, CAN_RTR_FLAG 0x40000000 and CAN_ERR_FLAG 0x20000000, then the payload
// length octet, an FD-flags octet, a reserved octet, a len8_dlc octet, and eight data octets.
// test_the_socketcan_layout_is_the_published_one is the load-bearing case: it spells one frame out
// octet by octet against that layout. Thus a little-endian identifier or a flag in the wrong bit
// produces a file no capture tool can read, and this is what catches it.
//
// ISO 11898-1 fixes the identifier widths the flags select between: 11 bits standard, 29 extended.

#include "memoria_operor/memoria_operor.h"
#include "server/signaling/bus_capture/bus_capture.h"
#include "shared/octets/octets.h"
#include "shared/pcap/pcap.h"
#include "test/core_setup/hal/host/host_platform.h"

#include <unity.h>

void setUp(void)
{
    protocore_host_platform_reset();
}
void tearDown(void)
{
}

// A frame with @p n data octets counting up from 1.
static CanFrame frame_of(embed_u32 id, embed_bool extended, embed_bool rtr, embed_u8 n)
{
    CanFrame f;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&f), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(f)));
    f.id = id;
    f.extended = extended;
    f.rtr = rtr;
    f.dlc = n;
    for (embed_u8 i = 0; i < PROTOCORE_CAN_MAX_DLC; i++)
    {
        f.data[i] = (embed_u8)(i + 1);
    }
    return f;
}

// One standard 11-bit data frame, id 0x123, carrying "\x11\x22\x33", written out field by field.
//
//   octets 0..3  the identifier word, big-endian: 0x00000123 with no flags set
//   octet  4     the payload length, 3
//   octets 5..7  the FD-flags, reserved and len8_dlc octets, all zero for a classic frame
//   octets 8..15 the eight data octets, the payload followed by zero padding
void test_the_socketcan_layout_is_the_published_one(void)
{
    CanFrame f;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&f), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(f)));
    f.id = 0x123;
    f.dlc = 3;
    f.data[0] = 0x11;
    f.data[1] = 0x22;
    f.data[2] = 0x33;

    embed_u8 out[PROTOCORE_SOCKETCAN_FRAME_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(out)));
    BusCaptureV.can_to_socketcan_args.f = &f;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);

    static const embed_u8 WANT[PROTOCORE_SOCKETCAN_FRAME_LEN] = {
        0x00, 0x00, 0x01, 0x23,                        // can_id, big-endian, no flags
        0x03,                                          // length
        0x00, 0x00, 0x00,                              // fd flags, reserved, len8_dlc
        0x11, 0x22, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00 // data, zero padded to eight
    };
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
}

// The record is exactly 16 octets for a classic CAN frame: 4 + 1 + 1 + 1 + 1 + 8.
void test_the_record_is_sixteen_octets(void)
{
    TEST_ASSERT_EQUAL_UINT(16u, (unsigned)PROTOCORE_SOCKETCAN_FRAME_LEN);
    TEST_ASSERT_EQUAL_UINT(227u, (unsigned)PROTOCORE_DLT_CAN_SOCKETCAN);
}

// The flag values, at the bit positions the link type publishes.
void test_the_published_flag_bits(void)
{
    TEST_ASSERT_EQUAL_HEX32(0x80000000u, PROTOCORE_CAN_EFF_FLAG);
    TEST_ASSERT_EQUAL_HEX32(0x40000000u, PROTOCORE_CAN_RTR_FLAG);
    TEST_ASSERT_EQUAL_HEX32(0x20000000u, PROTOCORE_CAN_ERR_FLAG);
}

// Reads the identifier word back out of a record.
static embed_u32 id_word(const embed_u8 *rec)
{
    return ((embed_u32)rec[0] << 24) | ((embed_u32)rec[1] << 16) | ((embed_u32)rec[2] << 8) | (embed_u32)rec[3];
}

// An extended frame sets CAN_EFF_FLAG and keeps all 29 identifier bits; a standard frame sets no
// flag and keeps 11. The identifier is masked to its width. Thus a caller's stray high bits do not
// land on the flags.
void test_the_identifier_width_and_the_extended_flag(void)
{
    embed_u8 out[PROTOCORE_SOCKETCAN_FRAME_LEN];

    CanFrame std = frame_of(0x7FF, EMBED_FALSE, EMBED_FALSE, 0);
    BusCaptureV.can_to_socketcan_args.f = &std;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    TEST_ASSERT_EQUAL_HEX32(0x000007FFu, id_word(out));

    CanFrame ext = frame_of(0x1FFFFFFFu, EMBED_TRUE, EMBED_FALSE, 0);
    BusCaptureV.can_to_socketcan_args.f = &ext;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_CAN_EFF_FLAG | 0x1FFFFFFFu, id_word(out));

    // an 11-bit frame carrying a wider id keeps only the 11 bits, and sets no flag
    CanFrame wide_std = frame_of(0x1FFFFFFFu, EMBED_FALSE, EMBED_FALSE, 0);
    BusCaptureV.can_to_socketcan_args.f = &wide_std;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    TEST_ASSERT_EQUAL_HEX32(0x000007FFu, id_word(out));

    // a 29-bit frame carrying a wider id keeps only the 29 bits under the flag
    CanFrame wide_ext = frame_of(0xFFFFFFFFu, EMBED_TRUE, EMBED_FALSE, 0);
    BusCaptureV.can_to_socketcan_args.f = &wide_ext;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_CAN_EFF_FLAG | 0x1FFFFFFFu, id_word(out));
}

// A remote-transmission-request frame sets CAN_RTR_FLAG and carries no data: the length still names
// how many octets were requested, but every data octet is zero.
void test_a_remote_frame_sets_its_flag_and_carries_no_data(void)
{
    embed_u8 out[PROTOCORE_SOCKETCAN_FRAME_LEN];
    CanFrame rtr = frame_of(0x100, EMBED_FALSE, EMBED_TRUE, 8);
    BusCaptureV.can_to_socketcan_args.f = &rtr;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);

    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_CAN_RTR_FLAG | 0x100u, id_word(out));
    TEST_ASSERT_EQUAL_UINT8(8u, out[4]);
    for (int i = 0; i < PROTOCORE_CAN_MAX_DLC; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, out[8 + i]);
    }

    // both flags together, on an extended remote frame
    CanFrame both = frame_of(0x1ABCDEFu, EMBED_TRUE, EMBED_TRUE, 4);
    BusCaptureV.can_to_socketcan_args.f = &both;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_CAN_EFF_FLAG | PROTOCORE_CAN_RTR_FLAG | 0x1ABCDEFu, id_word(out));
}

// ISO 11898-1: a classic CAN frame carries at most eight data octets. Thus a longer length is clamped
// and the record never grows past its sixteen octets.
void test_the_length_is_clamped_to_eight(void)
{
    embed_u8 out[PROTOCORE_SOCKETCAN_FRAME_LEN];
    for (embed_u8 n = 0; n <= 20u; n++)
    {
        CanFrame f = frame_of(0x200, EMBED_FALSE, EMBED_FALSE, n);
        BusCaptureV.can_to_socketcan_args.f = &f;
        BusCaptureV.can_to_socketcan_args.out = out;
        BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
        BusCapture.can_to_socketcan(protocore_bus_capture_span());
        TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
        const embed_u8 want = n > PROTOCORE_CAN_MAX_DLC ? (embed_u8)PROTOCORE_CAN_MAX_DLC : n;
        TEST_ASSERT_EQUAL_UINT8(want, out[4]);
        // exactly want octets of payload, the rest zero
        for (embed_u8 i = 0; i < PROTOCORE_CAN_MAX_DLC; i++)
        {
            TEST_ASSERT_EQUAL_HEX8(i < want ? (embed_u8)(i + 1) : 0x00, out[8 + i]);
        }
    }
}

// The three octets between the length and the data are reserved and written as zero. Thus a reader
// that interprets them (FD flags, len8_dlc) sees a classic frame and not a random one.
void test_the_reserved_octets_are_zeroed(void)
{
    embed_u8 out[PROTOCORE_SOCKETCAN_FRAME_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xFF), .bytes = (EMBED_SIZEOF(out)));
    CanFrame f = frame_of(0x321, EMBED_TRUE, EMBED_FALSE, 8);
    BusCaptureV.can_to_socketcan_args.f = &f;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[5]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[6]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[7]);
}

// The identifier word is written most significant octet first, which is what makes the record
// readable on a little-endian host: the same id in the other order would name a different frame.
void test_the_identifier_is_big_endian(void)
{
    embed_u8 out[PROTOCORE_SOCKETCAN_FRAME_LEN];
    CanFrame f = frame_of(0x0A0B0C0Du & PROTOCORE_CAN_EXT_ID_MASK, EMBED_TRUE, EMBED_FALSE, 0);
    BusCaptureV.can_to_socketcan_args.f = &f;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    // 0x0A0B0C0D & 0x1FFFFFFF = 0x0A0B0C0D, with the EFF flag on top
    TEST_ASSERT_EQUAL_HEX8(0x8A, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x0B, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x0C, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x0D, out[3]);
}

// A buffer that cannot hold a whole record produces nothing, and writes nothing: a short record in
// a PCAP file corrupts every record after it.
void test_a_short_buffer_writes_nothing(void)
{
    CanFrame f = frame_of(0x123, EMBED_FALSE, EMBED_FALSE, 3);
    embed_u8 out[PROTOCORE_SOCKETCAN_FRAME_LEN];

    for (embed_word cap = 0; cap < PROTOCORE_SOCKETCAN_FRAME_LEN; cap++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(out)));
        BusCaptureV.can_to_socketcan_args.f = &f;
        BusCaptureV.can_to_socketcan_args.out = out;
        BusCaptureV.can_to_socketcan_args.cap = cap;
        BusCapture.can_to_socketcan(protocore_bus_capture_span());
        TEST_ASSERT_EQUAL_UINT(0u, BusCaptureV.n);
        for (embed_word i = 0; i < EMBED_SIZEOF(out); i++)
        {
            TEST_ASSERT_EQUAL_HEX8(0xEE, out[i]);
        }
    }
    BusCaptureV.can_to_socketcan_args.f = &f;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = PROTOCORE_SOCKETCAN_FRAME_LEN;
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
}

// A null frame or a null destination produces nothing and not a dereference.
void test_null_arguments_are_refused(void)
{
    embed_u8 out[PROTOCORE_SOCKETCAN_FRAME_LEN];
    CanFrame f = frame_of(0x123, EMBED_FALSE, EMBED_FALSE, 3);
    BusCaptureV.can_to_socketcan_args.f = EMBED_NULL;
    BusCaptureV.can_to_socketcan_args.out = out;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(0u, BusCaptureV.n);
    BusCaptureV.can_to_socketcan_args.f = &f;
    BusCaptureV.can_to_socketcan_args.out = EMBED_NULL;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(out);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(0u, BusCaptureV.n);
}

// The framer holds nothing: the same frame produces the same record every time, and a frame
// formatted after a different one is unaffected by it.
void test_the_framer_holds_nothing(void)
{
    embed_u8 a[PROTOCORE_SOCKETCAN_FRAME_LEN];
    embed_u8 b[PROTOCORE_SOCKETCAN_FRAME_LEN];
    embed_u8 other[PROTOCORE_SOCKETCAN_FRAME_LEN];

    CanFrame f = frame_of(0x123, EMBED_FALSE, EMBED_FALSE, 3);
    CanFrame g = frame_of(0x1FFFFFFFu, EMBED_TRUE, EMBED_TRUE, 8);

    BusCaptureV.can_to_socketcan_args.f = &f;
    BusCaptureV.can_to_socketcan_args.out = a;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(a);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    (void)BusCaptureV.n;
    BusCaptureV.can_to_socketcan_args.f = &g;
    BusCaptureV.can_to_socketcan_args.out = other;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(other);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    (void)BusCaptureV.n;
    BusCaptureV.can_to_socketcan_args.f = &f;
    BusCaptureV.can_to_socketcan_args.out = b;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(b);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    (void)BusCaptureV.n;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, EMBED_SIZEOF(a));
}

// Distinct frames produce distinct records: the id, the flags, the length and the data all reach
// the wire. Thus none of them can be silently dropped.
static void records_differ(const CanFrame *x, const CanFrame *y)
{
    embed_u8 a[PROTOCORE_SOCKETCAN_FRAME_LEN];
    embed_u8 b[PROTOCORE_SOCKETCAN_FRAME_LEN];
    BusCaptureV.can_to_socketcan_args.f = x;
    BusCaptureV.can_to_socketcan_args.out = a;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(a);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    BusCaptureV.can_to_socketcan_args.f = y;
    BusCaptureV.can_to_socketcan_args.out = b;
    BusCaptureV.can_to_socketcan_args.cap = EMBED_SIZEOF(b);
    BusCapture.can_to_socketcan(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SOCKETCAN_FRAME_LEN, BusCaptureV.n);
    TEST_ASSERT_NOT_EQUAL(0, ((int)(protocore_octets_eq(a, b, EMBED_SIZEOF(a)) ? 0 : 1)));
}

void test_every_frame_field_reaches_the_record(void)
{
    const CanFrame base = frame_of(0x123, EMBED_FALSE, EMBED_FALSE, 4);

    CanFrame other_id = base;
    other_id.id = 0x124;
    records_differ(&base, &other_id);

    CanFrame extended = base;
    extended.extended = EMBED_TRUE;
    records_differ(&base, &extended);

    CanFrame remote = base;
    remote.rtr = EMBED_TRUE;
    records_differ(&base, &remote);

    CanFrame shorter = base;
    shorter.dlc = 3;
    records_differ(&base, &shorter);

    CanFrame other_data = base;
    other_data.data[2] ^= 0xFFu;
    records_differ(&base, &other_data);
}

// A capture with nowhere to send its frames is refused, and draining or stopping a capture that
// never started is safe and not a walk through a null sink.
void test_a_capture_with_no_sink_is_refused(void)
{
    BusCaptureV.begin_args.tx_pin = 4;
    BusCaptureV.begin_args.rx_pin = 5;
    BusCaptureV.begin_args.bitrate = 500000u;
    BusCaptureV.begin_args.sink = EMBED_NULL;
    BusCapture.begin(protocore_bus_capture_span());
    TEST_ASSERT_FALSE(BusCaptureV.ok);
    BusCapture.poll(protocore_bus_capture_span());
    BusCapture.end(protocore_bus_capture_span());
}

static CanFrame g_got[4];
static embed_word g_got_n;

static void take_frame(const CanFrame *f)
{
    TEST_ASSERT_TRUE(g_got_n < EMBED_SIZEOF(g_got) / EMBED_SIZEOF(g_got[0]));
    g_got[g_got_n] = *f;
    g_got_n++;
}

// Each frame of the controller goes to the sink one time, in its order. A length past eight is eight, and the octets
// past the length are zero.
void test_each_frame_goes_to_the_sink(void)
{
    static const protocore_can_frame SENT[2] = {
        {.id = 0x123u, .ext = 0, .rtr = 0, .len = 3u, .data = {1, 2, 3, 4, 5, 6, 7, 8}},
        {.id = 0x1ABCDEFFu, .ext = 1, .rtr = 1, .len = 12u, .data = {8, 7, 6, 5, 4, 3, 2, 1}},
    };
    static const embed_u8 FIRST[PROTOCORE_CAN_MAX_DLC] = {1, 2, 3, 0, 0, 0, 0, 0};
    g_got_n = 0u;
    BusCaptureV.begin_args.tx_pin = 4;
    BusCaptureV.begin_args.rx_pin = 5;
    BusCaptureV.begin_args.sink = take_frame;
    BusCaptureV.begin_args.bitrate = 123456u; // a rate that no controller has
    BusCapture.begin(protocore_bus_capture_span());
    TEST_ASSERT_FALSE(BusCaptureV.ok);
    BusCaptureV.begin_args.bitrate = 500000u;
    BusCapture.begin(protocore_bus_capture_span());
    TEST_ASSERT_TRUE(BusCaptureV.ok);
    TEST_ASSERT_EQUAL_UINT32(500000u, protocore_host_can_bitrate());

    protocore_host_can_push(&SENT[0]);
    protocore_host_can_push(&SENT[1]);
    BusCapture.poll(protocore_bus_capture_span());
    BusCapture.poll(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(2u, g_got_n);
    TEST_ASSERT_EQUAL_UINT32(SENT[0].id, g_got[0].id);
    TEST_ASSERT_FALSE(g_got[0].extended);
    TEST_ASSERT_FALSE(g_got[0].rtr);
    TEST_ASSERT_EQUAL_UINT8(3u, g_got[0].dlc);
    TEST_ASSERT_EQUAL_MEMORY(FIRST, g_got[0].data, EMBED_SIZEOF(FIRST));
    TEST_ASSERT_EQUAL_UINT32(SENT[1].id, g_got[1].id);
    TEST_ASSERT_TRUE(g_got[1].extended);
    TEST_ASSERT_TRUE(g_got[1].rtr);
    TEST_ASSERT_EQUAL_UINT8(8u, g_got[1].dlc);
    TEST_ASSERT_EQUAL_MEMORY(SENT[1].data, g_got[1].data, PROTOCORE_CAN_MAX_DLC);

    BusCapture.end(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_can_bitrate());
    BusCapture.poll(protocore_bus_capture_span());
    TEST_ASSERT_EQUAL_UINT(2u, g_got_n);
}
