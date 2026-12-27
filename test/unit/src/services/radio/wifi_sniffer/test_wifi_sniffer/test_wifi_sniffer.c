// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the 802.11 sniffer core (services/radio/wifi_sniffer/wifi_sniffer.h).
//
// IEEE Std 802.11 sec 9.2.4.1 gives the layout of the Frame Control field, with the least significant octet first.
// The fields are Protocol Version (B0-B1), Type (B2-B3), Subtype (B4-B7), To DS (B8) and From DS (B9). Then come
// More Fragments (B10), Retry (B11), Power Management (B12), More Data (B13), Protected Frame (B14) and +HTC (B15).
//
// test_beacon_mac_header is the most important case. The case builds the header of a beacon from that layout and
// from the Type/Subtype values of Table 9-1 (Management = 0, Beacon = 8). Thus a decoder that shifts the wrong way,
// or reads the flags out of the wrong octet, fails it. The schedule and survey cases below test properties: wrap
// safety, order and bounds. They do not test standard values, because no standard sets a dwell policy for a
// channel hop.
//
// Two envs run this suite: one without PROTOCORE_ENABLE_PROMISC and one with it. Each case of the sniff holds the
// contract of both arms. With capture, the radio of the physical layer delivers each frame to the sink. Without it,
// nothing feeds the tables and the schedule stands still.

#include "memoria_operor/memoria_operor.h"
#include "server/clock/clock.h" // Clock.millis: the stamp that begin and tick read
#include "services/radio/wifi_sniffer/wifi_sniffer.h"
#if PROTOCORE_ENABLE_PROMISC
#include "network_drivers/physical/physical/physical.h" // protocore_phy_mock_deliver: the receive path of the radio
#endif

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// A beacon MAC header, built field by field from sec 9.2.4: Frame Control(2) + Duration(2) +
// Address1(6) + Address2(6) + Address3(6) + Sequence Control(2) = 24 octets.
//
//   Frame Control octet 0 = Subtype(8) << 4 | Type(0) << 2 | Version(0) = 0x80
//   Frame Control octet 1 = every flag clear                            = 0x00
//   To DS = 0 and From DS = 0. Thus Table 9-26 makes Address1 the destination (broadcast),
//   Address2 the transmitter (the AP) and Address3 the BSSID.
static const embed_u8 BEACON[24] = {
    0x80, 0x00,                         // Frame Control: management, subtype 8 (Beacon)
    0x00, 0x00,                         // Duration/ID
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // Address1: broadcast destination
    0x02, 0x00, 0x5E, 0x10, 0x20, 0x30, // Address2: transmitter
    0x02, 0x00, 0x5E, 0x10, 0x20, 0x30, // Address3: BSSID
    0x00, 0x00,                         // Sequence Control
};

void test_beacon_mac_header(void)
{
    WifiFrame f;
    WifiSnifferV.parse_args.frame = BEACON;
    WifiSnifferV.parse_args.len = EMBED_SIZEOF(BEACON);
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    TEST_ASSERT_EQUAL_UINT8(0, f.version);
    TEST_ASSERT_EQUAL_UINT8(WIFI_TYPE_MGMT, f.type);
    TEST_ASSERT_EQUAL_UINT8(8, f.subtype);
    TEST_ASSERT_FALSE(f.to_ds);
    TEST_ASSERT_FALSE(f.from_ds);
    TEST_ASSERT_FALSE(f.retry);
    TEST_ASSERT_FALSE(f.protected_frame);
    TEST_ASSERT_EQUAL_UINT8(3, f.naddr);
    TEST_ASSERT_EQUAL_MEMORY(BEACON + 4, f.addr1, 6);
    TEST_ASSERT_EQUAL_MEMORY(BEACON + 10, f.addr2, 6);
    TEST_ASSERT_EQUAL_MEMORY(BEACON + 16, f.addr3, 6);
}

// Table 9-1 assigns Type 0 to Management, 1 to Control, 2 to Data and 3 to Extension, in B2-B3.
void test_frame_control_type_field(void)
{
    static const embed_u8 WANT[4] = {WIFI_TYPE_MGMT, WIFI_TYPE_CTRL, WIFI_TYPE_DATA, WIFI_TYPE_EXT};
    for (embed_u8 t = 0; t < 4; t++)
    {
        embed_u8 frame[24];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (frame), .src = (BEACON), .bytes = (EMBED_SIZEOF(frame)));
        frame[0] = (embed_u8)(t << 2);
        WifiFrame f;
        WifiSnifferV.parse_args.frame = frame;
        WifiSnifferV.parse_args.len = EMBED_SIZEOF(frame);
        WifiSnifferV.parse_args.out = &f;
        WifiSniffer.parse(protocore_wifi_sniffer_span());
        TEST_ASSERT_TRUE(WifiSnifferV.ok);
        TEST_ASSERT_EQUAL_UINT8(WANT[t], f.type);
        TEST_ASSERT_EQUAL_UINT8(0, f.subtype);
        TEST_ASSERT_EQUAL_UINT8(0, f.version);
    }
}

// Protocol Version is B0-B1 and Subtype is B4-B7. Thus the two never bleed into each other.
void test_frame_control_version_and_subtype(void)
{
    for (embed_u8 v = 0; v < 4; v++)
    {
        for (embed_u8 sub = 0; sub < 16; sub++)
        {
            embed_u8 frame[24];
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (frame), .src = (BEACON), .bytes = (EMBED_SIZEOF(frame)));
            frame[0] = (embed_u8)((sub << 4) | (WIFI_TYPE_DATA << 2) | v);
            WifiFrame f;
            WifiSnifferV.parse_args.frame = frame;
            WifiSnifferV.parse_args.len = EMBED_SIZEOF(frame);
            WifiSnifferV.parse_args.out = &f;
            WifiSniffer.parse(protocore_wifi_sniffer_span());
            TEST_ASSERT_TRUE(WifiSnifferV.ok);
            TEST_ASSERT_EQUAL_UINT8(v, f.version);
            TEST_ASSERT_EQUAL_UINT8(WIFI_TYPE_DATA, f.type);
            TEST_ASSERT_EQUAL_UINT8(sub, f.subtype);
        }
    }
}

// The four flags this decoder exposes sit at B8 (To DS), B9 (From DS), B11 (Retry) and B14
// (Protected Frame), which is octet 1 bits 0, 1, 3 and 6.
void test_frame_control_flag_bit_positions(void)
{
    struct
    {
        embed_u8 octet1;
        embed_bool to_ds;
        embed_bool from_ds;
        embed_bool retry;
        embed_bool prot;
    } static const CASES[] = {
        {0x00, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE},
        {0x01, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE},  // To DS
        {0x02, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE},  // From DS
        {0x04, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE}, // More Fragments, not exposed
        {0x08, EMBED_FALSE, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE},  // Retry
        {0x10, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE}, // Power Management
        {0x20, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE}, // More Data
        {0x40, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_TRUE},  // Protected Frame
        {0x80, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE}, // +HTC
        {0x03, EMBED_TRUE, EMBED_TRUE, EMBED_FALSE, EMBED_FALSE},   // a WDS frame
        {0x4B, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE},     // all four at once
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 frame[24];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (frame), .src = (BEACON), .bytes = (EMBED_SIZEOF(frame)));
        frame[1] = CASES[i].octet1;
        WifiFrame f;
        WifiSnifferV.parse_args.frame = frame;
        WifiSnifferV.parse_args.len = EMBED_SIZEOF(frame);
        WifiSnifferV.parse_args.out = &f;
        WifiSniffer.parse(protocore_wifi_sniffer_span());
        TEST_ASSERT_TRUE(WifiSnifferV.ok);
        TEST_ASSERT_EQUAL_INT(CASES[i].to_ds, f.to_ds);
        TEST_ASSERT_EQUAL_INT(CASES[i].from_ds, f.from_ds);
        TEST_ASSERT_EQUAL_INT(CASES[i].retry, f.retry);
        TEST_ASSERT_EQUAL_INT(CASES[i].prot, f.protected_frame);
    }
}

// A capture can be short. Address1 starts at octet 4, Address2 at 10 and Address3 at 16. The count of decoded
// addresses is the count of whole addresses in the capture. An address that is not in the capture stays zero, and
// does not hold the octets of another frame.
void test_truncated_capture_reports_how_many_addresses_it_held(void)
{
    static const embed_u8 ZERO6[6] = {0, 0, 0, 0, 0, 0};
    WifiFrame f;

    for (embed_word len = 0; len < 10; len++)
    {
        WifiSnifferV.parse_args.frame = BEACON;
        WifiSnifferV.parse_args.len = len;
        WifiSnifferV.parse_args.out = &f;
        WifiSniffer.parse(protocore_wifi_sniffer_span());
        TEST_ASSERT_FALSE(WifiSnifferV.ok);
    }

    WifiSnifferV.parse_args.frame = BEACON;
    WifiSnifferV.parse_args.len = 10;
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    TEST_ASSERT_EQUAL_UINT8(1, f.naddr);
    TEST_ASSERT_EQUAL_MEMORY(BEACON + 4, f.addr1, 6);
    TEST_ASSERT_EQUAL_MEMORY(ZERO6, f.addr2, 6);
    TEST_ASSERT_EQUAL_MEMORY(ZERO6, f.addr3, 6);

    WifiSnifferV.parse_args.frame = BEACON;
    WifiSnifferV.parse_args.len = 15;
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    TEST_ASSERT_EQUAL_UINT8(1, f.naddr);

    WifiSnifferV.parse_args.frame = BEACON;
    WifiSnifferV.parse_args.len = 16;
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    TEST_ASSERT_EQUAL_UINT8(2, f.naddr);
    TEST_ASSERT_EQUAL_MEMORY(BEACON + 10, f.addr2, 6);
    TEST_ASSERT_EQUAL_MEMORY(ZERO6, f.addr3, 6);

    WifiSnifferV.parse_args.frame = BEACON;
    WifiSnifferV.parse_args.len = 23;
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    TEST_ASSERT_EQUAL_UINT8(2, f.naddr);

    WifiSnifferV.parse_args.frame = BEACON;
    WifiSnifferV.parse_args.len = 24;
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    TEST_ASSERT_EQUAL_UINT8(3, f.naddr);
}

// The call reports a null argument, and does not write through it.
void test_parse_null_arguments(void)
{
    WifiFrame f;
    WifiSnifferV.parse_args.frame = EMBED_NULL;
    WifiSnifferV.parse_args.len = 24;
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
    WifiSnifferV.parse_args.frame = BEACON;
    WifiSnifferV.parse_args.len = 24;
    WifiSnifferV.parse_args.out = EMBED_NULL;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
}

// The tally counts one frame per type and keeps the total equal to their sum.
void test_stats_tally(void)
{
    WifiStats s;
    WifiSnifferV.stats_reset_args.s = &s;
    WifiSniffer.stats_reset(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT32(0, s.total);

    static const embed_u8 TYPES[6] = {WIFI_TYPE_MGMT, WIFI_TYPE_MGMT, WIFI_TYPE_CTRL,
                                      WIFI_TYPE_DATA, WIFI_TYPE_DATA, WIFI_TYPE_EXT};
    for (embed_word i = 0; i < EMBED_SIZEOF(TYPES); i++)
    {
        embed_u8 frame[24];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (frame), .src = (BEACON), .bytes = (EMBED_SIZEOF(frame)));
        frame[0] = (embed_u8)(TYPES[i] << 2);
        WifiFrame f;
        WifiSnifferV.parse_args.frame = frame;
        WifiSnifferV.parse_args.len = EMBED_SIZEOF(frame);
        WifiSnifferV.parse_args.out = &f;
        WifiSniffer.parse(protocore_wifi_sniffer_span());
        TEST_ASSERT_TRUE(WifiSnifferV.ok);
        WifiSnifferV.stats_add_args.s = &s;
        WifiSnifferV.stats_add_args.f = &f;
        WifiSniffer.stats_add(protocore_wifi_sniffer_span());
    }
    TEST_ASSERT_EQUAL_UINT32(2, s.mgmt);
    TEST_ASSERT_EQUAL_UINT32(1, s.ctrl);
    TEST_ASSERT_EQUAL_UINT32(2, s.data);
    TEST_ASSERT_EQUAL_UINT32(1, s.other); // Extension falls outside the three named buckets
    TEST_ASSERT_EQUAL_UINT32(6, s.total);
    TEST_ASSERT_EQUAL_UINT32(s.mgmt + s.ctrl + s.data + s.other, s.total);

    WifiSnifferV.stats_reset_args.s = &s;
    WifiSniffer.stats_reset(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT32(0, s.total);
    WifiSnifferV.stats_add_args.s = EMBED_NULL;
    WifiSnifferV.stats_add_args.f = EMBED_NULL;
    WifiSniffer.stats_add(protocore_wifi_sniffer_span()); // the call reads through neither argument
    WifiSnifferV.stats_add_args.s = &s;
    WifiSnifferV.stats_add_args.f = EMBED_NULL;
    WifiSniffer.stats_add(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT32(0, s.total);
}

// RSSI is negative dBm. Thus a stronger signal is closer to zero. The candidate must be better than the current
// channel by MORE than the hysteresis. A difference equal to the hysteresis keeps the position. Thus there is no
// roam loop between two APs at the same distance.
void test_roam_needs_to_clear_the_hysteresis(void)
{
    WifiSnifferV.should_roam_args.cur_rssi = -70;
    WifiSnifferV.should_roam_args.cand_rssi = -75;
    WifiSnifferV.should_roam_args.hysteresis_db = 5;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok); // candidate weaker
    WifiSnifferV.should_roam_args.cur_rssi = -70;
    WifiSnifferV.should_roam_args.cand_rssi = -70;
    WifiSnifferV.should_roam_args.hysteresis_db = 5;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok); // equal
    WifiSnifferV.should_roam_args.cur_rssi = -70;
    WifiSnifferV.should_roam_args.cand_rssi = -66;
    WifiSnifferV.should_roam_args.hysteresis_db = 5;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok); // 4 dB, under
    WifiSnifferV.should_roam_args.cur_rssi = -70;
    WifiSnifferV.should_roam_args.cand_rssi = -65;
    WifiSnifferV.should_roam_args.hysteresis_db = 5;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok); // 5 dB, exactly the hysteresis
    WifiSnifferV.should_roam_args.cur_rssi = -70;
    WifiSnifferV.should_roam_args.cand_rssi = -64;
    WifiSnifferV.should_roam_args.hysteresis_db = 5;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok); // 6 dB, over

    // Zero hysteresis roams on any improvement at all.
    WifiSnifferV.should_roam_args.cur_rssi = -70;
    WifiSnifferV.should_roam_args.cand_rssi = -69;
    WifiSnifferV.should_roam_args.hysteresis_db = 0;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    WifiSnifferV.should_roam_args.cur_rssi = -70;
    WifiSnifferV.should_roam_args.cand_rssi = -70;
    WifiSnifferV.should_roam_args.hysteresis_db = 0;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);

    // The widest span an int8 pair can produce must not wrap: -128 to 127 is 255 dB.
    WifiSnifferV.should_roam_args.cur_rssi = -128;
    WifiSnifferV.should_roam_args.cand_rssi = 127;
    WifiSnifferV.should_roam_args.hysteresis_db = 254;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    WifiSnifferV.should_roam_args.cur_rssi = -128;
    WifiSnifferV.should_roam_args.cand_rssi = 127;
    WifiSnifferV.should_roam_args.hysteresis_db = 255;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
    WifiSnifferV.should_roam_args.cur_rssi = 127;
    WifiSnifferV.should_roam_args.cand_rssi = -128;
    WifiSnifferV.should_roam_args.hysteresis_db = 0;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
}

// A sweep starts on its first channel, hops one channel per dwell, and wraps back to the first
// while counting the completed sweep.
void test_scan_walks_the_range_and_wraps(void)
{
    WifiScan s;
    WifiSnifferV.scan_init_args.s = &s;
    WifiSnifferV.scan_init_args.first = 1;
    WifiSnifferV.scan_init_args.last = 3;
    WifiSnifferV.scan_init_args.dwell_ms = 100;
    WifiSnifferV.scan_init_args.now_ms = 1000;
    WifiSniffer.scan_init(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(1, s.chan_first);
    TEST_ASSERT_EQUAL_UINT8(3, s.chan_last);
    TEST_ASSERT_EQUAL_UINT8(1, s.channel);
    TEST_ASSERT_EQUAL_UINT32(0, s.sweeps);

    WifiSnifferV.scan_next_args.s = &s;
    WifiSnifferV.scan_next_args.now_ms = 1100;
    WifiSniffer.scan_next(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(2, WifiSnifferV.value);
    TEST_ASSERT_EQUAL_UINT32(0, s.sweeps);
    WifiSnifferV.scan_next_args.s = &s;
    WifiSnifferV.scan_next_args.now_ms = 1200;
    WifiSniffer.scan_next(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(3, WifiSnifferV.value);
    TEST_ASSERT_EQUAL_UINT32(0, s.sweeps);
    WifiSnifferV.scan_next_args.s = &s;
    WifiSnifferV.scan_next_args.now_ms = 1300;
    WifiSniffer.scan_next(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(1, WifiSnifferV.value); // wrap
    TEST_ASSERT_EQUAL_UINT32(1, s.sweeps);
    TEST_ASSERT_EQUAL_UINT32(1300, s.last_hop_ms);

    // A single-channel sweep re-selects the same channel and counts a sweep every hop.
    WifiScan one;
    WifiSnifferV.scan_init_args.s = &one;
    WifiSnifferV.scan_init_args.first = 6;
    WifiSnifferV.scan_init_args.last = 6;
    WifiSnifferV.scan_init_args.dwell_ms = 50;
    WifiSnifferV.scan_init_args.now_ms = 0;
    WifiSniffer.scan_init(protocore_wifi_sniffer_span());
    WifiSnifferV.scan_next_args.s = &one;
    WifiSnifferV.scan_next_args.now_ms = 50;
    WifiSniffer.scan_next(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(6, WifiSnifferV.value);
    TEST_ASSERT_EQUAL_UINT32(1, one.sweeps);

    WifiSnifferV.scan_next_args.s = EMBED_NULL;
    WifiSnifferV.scan_next_args.now_ms = 0;
    WifiSniffer.scan_next(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(0, WifiSnifferV.value);
}

// 2.4 GHz channels run 1..14, and the range cannot end before it starts.
void test_scan_init_clamps_the_range(void)
{
    WifiScan s;
    WifiSnifferV.scan_init_args.s = &s;
    WifiSnifferV.scan_init_args.first = 0;
    WifiSnifferV.scan_init_args.last = 200;
    WifiSnifferV.scan_init_args.dwell_ms = 100;
    WifiSnifferV.scan_init_args.now_ms = 0;
    WifiSniffer.scan_init(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(1, s.chan_first);
    TEST_ASSERT_EQUAL_UINT8(14, s.chan_last);

    WifiSnifferV.scan_init_args.s = &s;
    WifiSnifferV.scan_init_args.first = 11;
    WifiSnifferV.scan_init_args.last = 3;
    WifiSnifferV.scan_init_args.dwell_ms = 100;
    WifiSnifferV.scan_init_args.now_ms = 0;
    WifiSniffer.scan_init(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(11, s.chan_first);
    TEST_ASSERT_EQUAL_UINT8(11, s.chan_last); // the call moves last up to first, never below it
    TEST_ASSERT_EQUAL_UINT8(11, s.channel);
}

// The dwell is due when its full time elapses. The comparison has no sign. Thus it stays correct across the rollover
// of the 32-bit millisecond counter.
void test_scan_due_is_rollover_safe(void)
{
    WifiScan s;
    WifiSnifferV.scan_init_args.s = &s;
    WifiSnifferV.scan_init_args.first = 1;
    WifiSnifferV.scan_init_args.last = 11;
    WifiSnifferV.scan_init_args.dwell_ms = 120;
    WifiSnifferV.scan_init_args.now_ms = 1000;
    WifiSniffer.scan_init(protocore_wifi_sniffer_span());
    WifiSnifferV.scan_due_args.s = &s;
    WifiSnifferV.scan_due_args.now_ms = 1000;
    WifiSniffer.scan_due(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
    WifiSnifferV.scan_due_args.s = &s;
    WifiSnifferV.scan_due_args.now_ms = 1119;
    WifiSniffer.scan_due(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
    WifiSnifferV.scan_due_args.s = &s;
    WifiSnifferV.scan_due_args.now_ms = 1120;
    WifiSniffer.scan_due(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    WifiSnifferV.scan_due_args.s = &s;
    WifiSnifferV.scan_due_args.now_ms = 5000;
    WifiSniffer.scan_due(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);

    // The dwell starts 100 ms before the counter wraps and ends 20 ms after it.
    WifiSnifferV.scan_init_args.s = &s;
    WifiSnifferV.scan_init_args.first = 1;
    WifiSnifferV.scan_init_args.last = 11;
    WifiSnifferV.scan_init_args.dwell_ms = 120;
    WifiSnifferV.scan_init_args.now_ms = 0xFFFFFF9Cu;
    WifiSniffer.scan_init(protocore_wifi_sniffer_span());
    WifiSnifferV.scan_due_args.s = &s;
    WifiSnifferV.scan_due_args.now_ms = 0xFFFFFFFFu;
    WifiSniffer.scan_due(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok); // 99 ms in
    WifiSnifferV.scan_due_args.s = &s;
    WifiSnifferV.scan_due_args.now_ms = 0x00000013u;
    WifiSniffer.scan_due(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok); // 119 ms in, past the wrap
    WifiSnifferV.scan_due_args.s = &s;
    WifiSnifferV.scan_due_args.now_ms = 0x00000014u;
    WifiSniffer.scan_due(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok); // 120 ms in

    WifiSnifferV.scan_due_args.s = EMBED_NULL;
    WifiSnifferV.scan_due_args.now_ms = 0;
    WifiSniffer.scan_due(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
}

// Build a frame whose transmitter address is the given octet, six times. Thus the case can compare a survey entry
// with the AP that it heard.
static void frame_from(embed_u8 tag, embed_u8 *out24)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out24), .src = (BEACON), .bytes = (24));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out24 + 10), .val = (embed_u8)(tag), .bytes = (6));
}

// The survey keeps the strongest RSSI per channel with the transmitter that produced it, counts
// every frame, and ignores channels outside the swept range.
void test_survey_keeps_the_strongest_per_channel(void)
{
    WifiSurvey s;
    WifiSnifferV.survey_reset_args.s = &s;
    WifiSnifferV.survey_reset_args.first = 1;
    WifiSnifferV.survey_reset_args.count = 3;
    WifiSniffer.survey_reset(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(1, s.first);
    TEST_ASSERT_EQUAL_UINT8(3, s.count);

    WifiSnifferV.survey_get_args.s = &s;
    WifiSnifferV.survey_get_args.channel = 1;
    WifiSniffer.survey_get(protocore_wifi_sniffer_span());
    const WifiChannelSurvey *e = WifiSnifferV.ptr;
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_INT8(PROTOCORE_WIFI_RSSI_NONE, e->best_rssi);
    TEST_ASSERT_EQUAL_UINT32(0, e->frames);

    embed_u8 weak[24];
    embed_u8 strong[24];
    WifiFrame fw;
    WifiFrame fs;
    frame_from(0x11, weak);
    frame_from(0x22, strong);
    WifiSnifferV.parse_args.frame = weak;
    WifiSnifferV.parse_args.len = 24;
    WifiSnifferV.parse_args.out = &fw;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    WifiSnifferV.parse_args.frame = strong;
    WifiSnifferV.parse_args.len = 24;
    WifiSnifferV.parse_args.out = &fs;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);

    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 1;
    WifiSnifferV.survey_add_args.rssi = -80;
    WifiSnifferV.survey_add_args.f = &fw;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 1;
    WifiSnifferV.survey_add_args.rssi = -60;
    WifiSnifferV.survey_add_args.f = &fs;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span()); // stronger. Thus it takes the entry
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 1;
    WifiSnifferV.survey_add_args.rssi = -70;
    WifiSnifferV.survey_add_args.f = &fw;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span()); // weaker again, counted but not recorded

    WifiSnifferV.survey_get_args.s = &s;
    WifiSnifferV.survey_get_args.channel = 1;
    WifiSniffer.survey_get(protocore_wifi_sniffer_span());
    e = WifiSnifferV.ptr;
    TEST_ASSERT_EQUAL_UINT32(3, e->frames);
    TEST_ASSERT_EQUAL_INT8(-60, e->best_rssi);
    static const embed_u8 WANT_BSSID[6] = {0x22, 0x22, 0x22, 0x22, 0x22, 0x22};
    TEST_ASSERT_EQUAL_MEMORY(WANT_BSSID, e->best_bssid, 6);

    // The survey drops channels outside [first, first + count), and does not fold them into a neighbor.
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 4;
    WifiSnifferV.survey_add_args.rssi = -10;
    WifiSnifferV.survey_add_args.f = &fs;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 0;
    WifiSnifferV.survey_add_args.rssi = -10;
    WifiSnifferV.survey_add_args.f = &fs;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_get_args.s = &s;
    WifiSnifferV.survey_get_args.channel = 4;
    WifiSniffer.survey_get(protocore_wifi_sniffer_span());
    TEST_ASSERT_NULL(WifiSnifferV.ptr);
    WifiSnifferV.survey_get_args.s = &s;
    WifiSnifferV.survey_get_args.channel = 0;
    WifiSniffer.survey_get(protocore_wifi_sniffer_span());
    TEST_ASSERT_NULL(WifiSnifferV.ptr);
    WifiSnifferV.survey_get_args.s = &s;
    WifiSnifferV.survey_get_args.channel = 1;
    WifiSniffer.survey_get(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT32(3, WifiSnifferV.ptr->frames);
    WifiSnifferV.survey_get_args.s = &s;
    WifiSnifferV.survey_get_args.channel = 3;
    WifiSniffer.survey_get(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT32(0, WifiSnifferV.ptr->frames);

    // A stronger frame with no decoded transmitter keeps the BSSID of the entry. A frame of one address and no frame
    // at all both have no transmitter.
    WifiFrame one = fw;
    one.naddr = 1u;
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 1;
    WifiSnifferV.survey_add_args.rssi = -50;
    WifiSnifferV.survey_add_args.f = &one;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_add_args.rssi = -40;
    WifiSnifferV.survey_add_args.f = EMBED_NULL;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_INT8(-40, e->best_rssi);
    TEST_ASSERT_EQUAL_MEMORY(WANT_BSSID, e->best_bssid, 6);

    WifiSnifferV.survey_reset_args.s = &s;
    WifiSnifferV.survey_reset_args.first = 1;
    WifiSnifferV.survey_reset_args.count = PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS + 1;
    WifiSniffer.survey_reset(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS, s.count);
}

// The roam candidate is the strongest channel other than the current dwell channel. A survey that
// heard nothing has no candidate.
void test_survey_best_excludes_the_current_channel(void)
{
    WifiSurvey s;
    WifiSnifferV.survey_reset_args.s = &s;
    WifiSnifferV.survey_reset_args.first = 1;
    WifiSnifferV.survey_reset_args.count = 6;
    WifiSniffer.survey_reset(protocore_wifi_sniffer_span());

    embed_u8 channel = 0xFF;
    embed_i8 rssi = 0;
    WifiSnifferV.survey_best_args.s = &s;
    WifiSnifferV.survey_best_args.exclude_channel = 0;
    WifiSnifferV.survey_best_args.out_channel = &channel;
    WifiSnifferV.survey_best_args.out_rssi = &rssi;
    WifiSniffer.survey_best(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
    TEST_ASSERT_EQUAL_UINT8(0xFF, channel); // untouched when nothing was heard

    embed_u8 frame[24];
    WifiFrame f;
    frame_from(0xAB, frame);
    WifiSnifferV.parse_args.frame = frame;
    WifiSnifferV.parse_args.len = EMBED_SIZEOF(frame);
    WifiSnifferV.parse_args.out = &f;
    WifiSniffer.parse(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 1;
    WifiSnifferV.survey_add_args.rssi = -75;
    WifiSnifferV.survey_add_args.f = &f;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 6;
    WifiSnifferV.survey_add_args.rssi = -55;
    WifiSnifferV.survey_add_args.f = &f;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 3;
    WifiSnifferV.survey_add_args.rssi = -65;
    WifiSnifferV.survey_add_args.f = &f;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    // A weaker channel after a stronger one is not the candidate.
    WifiSnifferV.survey_add_args.s = &s;
    WifiSnifferV.survey_add_args.channel = 4;
    WifiSnifferV.survey_add_args.rssi = -90;
    WifiSnifferV.survey_add_args.f = &f;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());

    WifiSnifferV.survey_best_args.s = &s;
    WifiSnifferV.survey_best_args.exclude_channel = 0;
    WifiSnifferV.survey_best_args.out_channel = &channel;
    WifiSnifferV.survey_best_args.out_rssi = &rssi;
    WifiSniffer.survey_best(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
    TEST_ASSERT_EQUAL_UINT8(6, channel);
    TEST_ASSERT_EQUAL_INT8(-55, rssi);

    WifiSnifferV.survey_best_args.s = &s;
    WifiSnifferV.survey_best_args.exclude_channel = 6;
    WifiSnifferV.survey_best_args.out_channel = &channel;
    WifiSnifferV.survey_best_args.out_rssi = &rssi;
    WifiSniffer.survey_best(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok); // exclude the strongest
    TEST_ASSERT_EQUAL_UINT8(3, channel);
    TEST_ASSERT_EQUAL_INT8(-65, rssi);

    // The candidate feeds the roam decision: 6 clears 3 by 10 dB. Thus a 5 dB hysteresis roams.
    WifiSnifferV.should_roam_args.cur_rssi = -65;
    WifiSnifferV.should_roam_args.cand_rssi = -55;
    WifiSnifferV.should_roam_args.hysteresis_db = 5;
    WifiSniffer.should_roam(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok);

    WifiSnifferV.survey_best_args.s = EMBED_NULL;
    WifiSnifferV.survey_best_args.exclude_channel = 0;
    WifiSnifferV.survey_best_args.out_channel = &channel;
    WifiSnifferV.survey_best_args.out_rssi = &rssi;
    WifiSniffer.survey_best(protocore_wifi_sniffer_span());
    TEST_ASSERT_FALSE(WifiSnifferV.ok);
    WifiSnifferV.survey_best_args.s = &s;
    WifiSnifferV.survey_best_args.exclude_channel = 0;
    WifiSnifferV.survey_best_args.out_channel = EMBED_NULL;
    WifiSnifferV.survey_best_args.out_rssi = EMBED_NULL;
    WifiSniffer.survey_best(protocore_wifi_sniffer_span());
    TEST_ASSERT_TRUE(WifiSnifferV.ok); // both outputs are optional
}

// Every entry-point tolerates a null state and not writing through it.
void test_null_state_is_refused(void)
{
    WifiSnifferV.stats_reset_args.s = EMBED_NULL;
    WifiSniffer.stats_reset(protocore_wifi_sniffer_span());
    WifiSnifferV.scan_init_args.s = EMBED_NULL;
    WifiSnifferV.scan_init_args.first = 1;
    WifiSnifferV.scan_init_args.last = 11;
    WifiSnifferV.scan_init_args.dwell_ms = 100;
    WifiSnifferV.scan_init_args.now_ms = 0;
    WifiSniffer.scan_init(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_reset_args.s = EMBED_NULL;
    WifiSnifferV.survey_reset_args.first = 1;
    WifiSnifferV.survey_reset_args.count = 3;
    WifiSniffer.survey_reset(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_add_args.s = EMBED_NULL;
    WifiSnifferV.survey_add_args.channel = 1;
    WifiSnifferV.survey_add_args.rssi = -50;
    WifiSnifferV.survey_add_args.f = EMBED_NULL;
    WifiSniffer.survey_add(protocore_wifi_sniffer_span());
    WifiSnifferV.survey_get_args.s = EMBED_NULL;
    WifiSnifferV.survey_get_args.channel = 1;
    WifiSniffer.survey_get(protocore_wifi_sniffer_span());
    TEST_ASSERT_NULL(WifiSnifferV.ptr);
}

// ---- the sniff itself: begin, tick, end, and the three readers --------------------------------------------------
//
// With PROTOCORE_ENABLE_PROMISC the radio of the physical layer delivers each frame to the sink of the sniffer. Without
// it, begin sets up the same tables and reports that the sniff did not start.

static void clock_at(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

static const WifiStats *sniff_stats(void)
{
    WifiSniffer.stats(protocore_wifi_sniffer_span());
    return WifiSnifferV.stats_out;
}

static const WifiSurvey *sniff_survey(void)
{
    WifiSniffer.survey(protocore_wifi_sniffer_span());
    return WifiSnifferV.survey_out;
}

static const WifiScan *sniff_scan(void)
{
    WifiSniffer.scan(protocore_wifi_sniffer_span());
    return WifiSnifferV.scan_out;
}

static void sniff_begin(embed_u8 first, embed_u8 last, embed_u16 dwell_ms)
{
    WifiSnifferV.begin_args.first_chan = first;
    WifiSnifferV.begin_args.last_chan = last;
    WifiSnifferV.begin_args.dwell_ms = dwell_ms;
    WifiSniffer.begin(protocore_wifi_sniffer_span());
}

// Begin clears the tally, starts the schedule on the first channel, and sizes the survey to the range.
void test_begin_sets_up_the_tables_of_the_sniff(void)
{
    clock_at(1000u);
    sniff_begin(1u, 3u, 100u);
#if PROTOCORE_ENABLE_PROMISC
    TEST_ASSERT_TRUE(WifiSnifferV.ok);
#else
    TEST_ASSERT_FALSE(WifiSnifferV.ok); // no source to put in promiscuous mode
#endif
    TEST_ASSERT_NOT_NULL(sniff_stats());
    TEST_ASSERT_EQUAL_UINT32(0u, sniff_stats()->total);
    TEST_ASSERT_NOT_NULL(sniff_scan());
    TEST_ASSERT_EQUAL_UINT8(1u, sniff_scan()->channel);
    TEST_ASSERT_EQUAL_UINT16(100u, sniff_scan()->dwell_ms);
    TEST_ASSERT_NOT_NULL(sniff_survey());
    TEST_ASSERT_EQUAL_UINT8(1u, sniff_survey()->first);
    TEST_ASSERT_EQUAL_UINT8(3u, sniff_survey()->count);
    WifiSniffer.end(protocore_wifi_sniffer_span());
}

// With capture, a frame of the radio goes to the tally and to the survey of its channel. A frame too short to
// decode goes to neither. With no capture, nothing feeds the tables.
void test_a_frame_of_the_radio_reaches_the_tally_and_the_survey(void)
{
    clock_at(1000u);
    sniff_begin(1u, 3u, 100u);
#if PROTOCORE_ENABLE_PROMISC
    TEST_ASSERT_TRUE(protocore_phy_mock_deliver(BEACON, (embed_u16)EMBED_SIZEOF(BEACON), -40, 1));
    TEST_ASSERT_EQUAL_UINT32(1u, sniff_stats()->total);
    TEST_ASSERT_EQUAL_UINT32(1u, sniff_stats()->mgmt);
    TEST_ASSERT_EQUAL_UINT32(1u, sniff_survey()->ch[0].frames);
    TEST_ASSERT_EQUAL_INT8(-40, sniff_survey()->ch[0].best_rssi);
    TEST_ASSERT_EQUAL_MEMORY(BEACON + 10, sniff_survey()->ch[0].best_bssid, 6);

    TEST_ASSERT_TRUE(protocore_phy_mock_deliver(BEACON, 1u, -30, 1));
    TEST_ASSERT_EQUAL_UINT32(1u, sniff_stats()->total);
    TEST_ASSERT_EQUAL_UINT32(1u, sniff_survey()->ch[0].frames);
#else
    TEST_ASSERT_EQUAL_UINT32(0u, sniff_stats()->total);
    TEST_ASSERT_EQUAL_UINT32(0u, sniff_survey()->ch[0].frames);
    TEST_ASSERT_EQUAL_INT8(PROTOCORE_WIFI_RSSI_NONE, sniff_survey()->ch[0].best_rssi);
#endif
    WifiSniffer.end(protocore_wifi_sniffer_span());
}

// With capture, a tick before the dwell ends stays on the channel. A tick at the end of the dwell moves the radio
// to the next channel. The next frame is on that channel. With no capture, the schedule stands still.
void test_a_tick_hops_the_radio_at_the_end_of_the_dwell(void)
{
    clock_at(1000u);
    sniff_begin(1u, 3u, 100u);

    clock_at(1099u);
    WifiSniffer.tick(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(1u, sniff_scan()->channel);

    clock_at(1100u);
    WifiSniffer.tick(protocore_wifi_sniffer_span());
#if PROTOCORE_ENABLE_PROMISC
    TEST_ASSERT_EQUAL_UINT8(2u, sniff_scan()->channel);
    TEST_ASSERT_TRUE(
        protocore_phy_mock_deliver(BEACON, (embed_u16)EMBED_SIZEOF(BEACON), -50, 0)); // 0: the tuned channel
    TEST_ASSERT_EQUAL_UINT32(0u, sniff_survey()->ch[0].frames);
    TEST_ASSERT_EQUAL_UINT32(1u, sniff_survey()->ch[1].frames);
#else
    TEST_ASSERT_EQUAL_UINT8(1u, sniff_scan()->channel);
#endif
    WifiSniffer.end(protocore_wifi_sniffer_span());
}

// End stops the sniff. A tick then does not hop, and a second end does nothing. With capture, the radio delivers no
// frame after the end.
void test_end_stops_the_radio(void)
{
    clock_at(1000u);
    sniff_begin(1u, 3u, 100u);
    WifiSniffer.end(protocore_wifi_sniffer_span());
#if PROTOCORE_ENABLE_PROMISC
    TEST_ASSERT_FALSE(protocore_phy_mock_deliver(BEACON, (embed_u16)EMBED_SIZEOF(BEACON), -40, 1));
#endif
    TEST_ASSERT_EQUAL_UINT32(0u, sniff_stats()->total);

    clock_at(5000u);
    WifiSniffer.tick(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(1u, sniff_scan()->channel);
    WifiSniffer.end(protocore_wifi_sniffer_span());
    TEST_ASSERT_EQUAL_UINT8(1u, sniff_scan()->channel);
}
