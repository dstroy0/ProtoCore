// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for layer 1 driven through a real backend (network_drivers/physical/physical.h).
//
// The env declares PROTOCORE_PHYSICAL_HAS_BACKEND=1. Thus test/core_setup/hal/host/physical stands in for silicon
// and the link can actually be up. That is what makes the readouts checkable: the no-op stubs
// answer every one of them with an empty value. Thus a caller that mishandles a live link reads
// exactly like one that works.
//
// test_i_egress_mac_tracks_the_route is the load-bearing case. RFC 826 sizes a hardware address at
// ar$hln = 6 octets and RFC 1122 sec 3.3.1.2 makes the default route the interface traffic leaves
// by. Thus the address a peer will see is the address of THAT interface - not of whichever radio the
// device also has. Only a build with a link up can tell the two readouts apart.
//
// The backend holds one static link state with no reset. Thus bring-up is monotonic and the cases run
// in the order the file lists them.

#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/physical/radio_power/radio_power.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

// The dotted quad as protocore_net_*_ip() returns it: network byte order in a u32 (RFC 791 app. B),
// first octet in the low byte. Assembled here so the expected value is the test's own.
#define IP4(a, b, c, d) (((embed_u32)(d) << 24) | ((embed_u32)(c) << 16) | ((embed_u32)(b) << 8) | (embed_u32)(a))

// RFC 5737 TEST-NET-1: the documentation range the backend answers from.
#define STA_IP IP4(192, 0, 2, 10)
#define AP_IP IP4(192, 0, 2, 1)
#define ETH_IP IP4(192, 0, 2, 20)

void setUp(void)
{
}

void tearDown(void)
{
}

static protocore_if_kind egress(void)
{
    Physical.egress(protocore_physical_span());
    return PhysicalV.if_kind;
}

static embed_u32 egress_ip(void)
{
    Physical.egress_ip(protocore_physical_span());
    return PhysicalV.u32;
}

static embed_u8 channel(void)
{
    Physical.wifi_channel(protocore_physical_span());
    return PhysicalV.u8;
}

static embed_bool join(const char *ssid)
{
    PhysicalV.wifi.ssid = ssid;
    PhysicalV.wifi.password = "passphrase";
    Physical.wifi_init(protocore_physical_span());
    return PhysicalV.ok;
}

static embed_word read_ssid(char *out, embed_word cap)
{
    PhysicalV.read.text = out;
    PhysicalV.read.cap = cap;
    Physical.wifi_ssid(protocore_physical_span());
    return PhysicalV.n;
}

static protocore_phy_ps ps_mode(void)
{
    Radio.ps_mode(protocore_radio_power_span());
    return Radio.mode;
}

static embed_bool ps_set(protocore_phy_ps mode)
{
    Radio.ps.mode = mode;
    Radio.ps_set(protocore_radio_power_span());
    return Radio.ok;
}

// ---- nothing up -----------------------------------------------------------

// Before any bring-up there is no default route. Thus egress names no interface and no address.
void test_a_no_link_reports_no_route(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IF_ANY, egress());
    TEST_ASSERT_EQUAL_UINT32(0, egress_ip());

    Physical.wifi_ready(protocore_physical_span());
    TEST_ASSERT_FALSE(PhysicalV.ok);

    Physical.wifi_ap_ip(protocore_physical_span());
    TEST_ASSERT_EQUAL_UINT32(0, PhysicalV.u32);

    Physical.wifi_rssi(protocore_physical_span());
    TEST_ASSERT_EQUAL_INT8(0, PhysicalV.i8);

    TEST_ASSERT_EQUAL_UINT8(0, channel());

    // No route means no egress address, even before any interface has one of its own.
    embed_u8 mac[6];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (mac), .val = (embed_u8)(0xFF), .bytes = (EMBED_SIZEOF(mac)));
    PhysicalV.read.mac = mac;
    Physical.egress_mac(protocore_physical_span());
    TEST_ASSERT_FALSE(PhysicalV.ok);
    TEST_ASSERT_EQUAL_HEX8(0xFF, mac[0]);
}

// ---- the station ----------------------------------------------------------

// Associating brings the station up, and every station readout answers from that link.
void test_b_station_bring_up_is_live(void)
{
    TEST_ASSERT_TRUE(join("protocore-net"));

    Physical.wifi_ready(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);

    TEST_ASSERT_EQUAL_INT(PROTOCORE_IF_WIFI_STA, egress());
    TEST_ASSERT_EQUAL_UINT32(STA_IP, egress_ip());

    // RSSI is a signed dBm reading, negative for any real association.
    Physical.wifi_rssi(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.i8 < 0);

    // IEEE 802.11 channel numbering: an associated station sits on a valid channel, never 0.
    embed_u8 ch = channel();
    TEST_ASSERT_TRUE(ch >= 1u && ch <= 14u);
}

// The SSID reads back exactly what was joined, terminated.
void test_c_ssid_reads_back(void)
{
    char out[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0x7F), .bytes = (EMBED_SIZEOF(out)));

    embed_word n = read_ssid(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("protocore-net"), .cap = MMGR_CARCER_MAX),
                             n);
    TEST_ASSERT_EQUAL_STRING("protocore-net", out);
    TEST_ASSERT_EQUAL_CHAR('\0', out[n]);
}

// The caller's capacity bounds the copy, and the result is still terminated.
void test_d_ssid_truncates_to_the_callers_cap(void)
{
    char small[6];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (small), .val = (embed_u8)(0x7F), .bytes = (EMBED_SIZEOF(small)));

    embed_word n = read_ssid(small, EMBED_SIZEOF(small));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(small) - 1u, n);
    TEST_ASSERT_EQUAL_CHAR('\0', small[n]);
    TEST_ASSERT_EQUAL_MEMORY("proto", small, 5);

    TEST_ASSERT_EQUAL_size_t(0, read_ssid(EMBED_NULL, EMBED_SIZEOF(small)));

    char untouched[4];
    untouched[0] = 'y';
    untouched[1] = '\0';
    TEST_ASSERT_EQUAL_size_t(0, read_ssid(untouched, 0));
    TEST_ASSERT_EQUAL_STRING("y", untouched);
}

// IEEE 802.11-2020 9.4.2.2: an SSID element carries at most 32 octets. Thus a longer one is cut to
// the standard's limit and never reported past it.
void test_e_ssid_is_capped_at_the_802_11_limit(void)
{
    static const char LONG_SSID[] = "0123456789012345678901234567890123456789"; // 40 octets
    TEST_ASSERT_TRUE(join(LONG_SSID));

    char out[64];
    embed_word n = read_ssid(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(32, n);
    TEST_ASSERT_EQUAL_MEMORY(LONG_SSID, out, 32);
    TEST_ASSERT_EQUAL_CHAR('\0', out[32]);

    TEST_ASSERT_TRUE(join("protocore-net")); // back to the short one
}

// RFC 7042 sec 2.1: bit 0 of the first octet is the I/G bit and bit 1 is the U/L bit. A station
// address that no IEEE OUI backs is locally administered unicast: U/L set, I/G clear.
void test_f_station_mac_is_locally_administered_unicast(void)
{
    embed_u8 mac[6];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (mac), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(mac)));

    PhysicalV.read.mac = mac;
    Physical.wifi_mac(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x02, mac[0] & 0x02u);
    TEST_ASSERT_EQUAL_HEX8(0x00, mac[0] & 0x01u);

    PhysicalV.read.mac = EMBED_NULL;
    Physical.wifi_mac(protocore_physical_span());
    TEST_ASSERT_FALSE(PhysicalV.ok);
}

// ---- the softAP -----------------------------------------------------------

// The softAP comes up alongside the station and holds its own address without taking the route.
void test_g_softap_has_its_own_address(void)
{
    PhysicalV.wifi.ssid = "protocore-ap";
    PhysicalV.wifi.password = "ap-passphrase";
    Physical.wifi_ap_init(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);

    Physical.wifi_ap_ip(protocore_physical_span());
    TEST_ASSERT_EQUAL_UINT32(AP_IP, PhysicalV.u32);

    TEST_ASSERT_EQUAL_INT(PROTOCORE_IF_WIFI_STA, egress());
    TEST_ASSERT_EQUAL_UINT32(STA_IP, egress_ip());
}

// ---- the wired link -------------------------------------------------------

// Bringing Ethernet up takes the default route from the station, the order a stack picks a route in
// when both are up (RFC 894 framing on the wired one).
void test_h_wired_wins_the_route(void)
{
    Physical.eth_ready(protocore_physical_span());
    TEST_ASSERT_FALSE(PhysicalV.ok); // ready() is not init()

    Physical.eth_init(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);
    Physical.eth_ready(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);

    TEST_ASSERT_EQUAL_INT(PROTOCORE_IF_ETH, egress());
    TEST_ASSERT_EQUAL_UINT32(ETH_IP, egress_ip());

    Physical.wifi_ready(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok); // the station is still associated underneath
}

// Once the wire carries the traffic the two readouts answer differently: wifi_mac is the 802.11
// station address, egress_mac is the address of whichever interface the route uses. Both are still
// locally administered unicast (RFC 7042 sec 2.1).
void test_i_egress_mac_tracks_the_route(void)
{
    embed_u8 sta[6];
    embed_u8 out[6];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (sta), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sta)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(out)));

    PhysicalV.read.mac = sta;
    Physical.wifi_mac(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);

    PhysicalV.read.mac = out;
    Physical.egress_mac(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);

    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (sta), .other = (out), .bytes = (6))) != 0);
    TEST_ASSERT_EQUAL_HEX8(0x02, out[0] & 0x02u);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[0] & 0x01u);
}

// ---- IPv6 -----------------------------------------------------------------

// Dual IP layer operation (RFC 4213 sec 2) yields a global unicast address (RFC 4291 sec 2.5.4),
// and ready() tracks it.
void test_j_ipv6_global_address(void)
{
    protocore_ip addr;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&addr), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(addr)));

    Physical.ip6_ready(protocore_physical_span());
    TEST_ASSERT_FALSE(PhysicalV.ok); // ready() is not init()

    Physical.ip6_init(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);
    Physical.ip6_ready(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);

    PhysicalV.read.ip6 = &addr;
    Physical.ip6_global(protocore_physical_span());
    TEST_ASSERT_TRUE(PhysicalV.ok);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_IP_V6, addr.family);

    // RFC 3849 reserves 2001:db8::/32 for documentation, and the backend answers with an address from it.
    TEST_ASSERT_EQUAL_HEX8(0x20, addr.bytes[0]);
    TEST_ASSERT_EQUAL_HEX8(0x01, addr.bytes[1]);
    TEST_ASSERT_EQUAL_HEX8(0x0D, addr.bytes[2]);
    TEST_ASSERT_EQUAL_HEX8(0xB8, addr.bytes[3]);

    // RFC 4291 sec 2.5.6 puts link-local in fe80::/10, which a global address must not be.
    TEST_ASSERT_FALSE(addr.bytes[0] == 0xFEu && (addr.bytes[1] & 0xC0u) == 0x80u);

    PhysicalV.read.ip6 = EMBED_NULL;
    Physical.ip6_global(protocore_physical_span());
    TEST_ASSERT_FALSE(PhysicalV.ok);
}

// ---- radio control --------------------------------------------------------

// IEEE 802.11-2020 6.3.2.2 MLME-POWERMGT.request selects active mode or PS mode; with a radio under
// it, a mode that is set is a mode that reads back.
void test_k_power_save_mode_round_trips(void)
{
    TEST_ASSERT_TRUE(ps_set(PROTOCORE_PHY_PS_MAX_MODEM));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PHY_PS_MAX_MODEM, ps_mode());

    TEST_ASSERT_TRUE(ps_set(PROTOCORE_PHY_PS_MIN_MODEM));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PHY_PS_MIN_MODEM, ps_mode());

    TEST_ASSERT_TRUE(ps_set(PROTOCORE_PHY_PS_NONE));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PHY_PS_NONE, ps_mode());

    // 802.11-2020 11.7.6 selects a transmit power in dBm; a cap may be negative.
    Radio.tx.dbm = 11;
    Radio.tx_power_set(protocore_radio_power_span());
    TEST_ASSERT_TRUE(Radio.ok);
    Radio.tx.dbm = -4;
    Radio.tx_power_set(protocore_radio_power_span());
    TEST_ASSERT_TRUE(Radio.ok);
}

// The keep-awake refcount: the first hold puts the radio in active mode so a bulk transfer crosses
// no doze interval, and the balancing release restores PROTOCORE_RADIO_WIFI_PS once it reaches zero.
void test_l_busy_hold_refcount_gates_doze(void)
{
    TEST_ASSERT_TRUE(ps_set(PROTOCORE_PHY_PS_MAX_MODEM));

    Radio.busy_hold(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PHY_PS_NONE, ps_mode());

    Radio.busy_hold(protocore_radio_power_span()); // nested: still held
    Radio.busy_release(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PHY_PS_NONE, ps_mode());

    Radio.busy_release(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_UINT8((embed_u8)PROTOCORE_RADIO_WIFI_PS, ps_mode());

    // An unbalanced release cannot drive the count negative or change the mode again.
    protocore_phy_ps before = ps_mode();
    Radio.busy_release(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_UINT8((embed_u8)before, ps_mode());
}

// power() applies the configured mode directly.
void test_m_power_applies_the_configured_mode(void)
{
    TEST_ASSERT_TRUE(ps_set(PROTOCORE_PHY_PS_MIN_MODEM));
    Radio.power(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_UINT8((embed_u8)PROTOCORE_RADIO_WIFI_PS, ps_mode());
}

static void on_frame(const embed_u8 *frame, embed_u16 len, embed_i8 rssi, embed_u8 ch)
{
    (void)frame;
    (void)len;
    (void)rssi;
    (void)ch;
}

// Monitor capture tunes the radio to the named channel and refuses a capture with nowhere to
// deliver its frames.
void test_n_monitor_mode_tunes_and_refuses_a_null_sink(void)
{
    TEST_ASSERT_FALSE(protocore_phy_monitor_begin(6, EMBED_NULL));

    TEST_ASSERT_TRUE(protocore_phy_monitor_begin(6, on_frame));
    TEST_ASSERT_EQUAL_UINT8(6, channel());

    protocore_phy_monitor_set_channel(11);
    TEST_ASSERT_EQUAL_UINT8(11, channel());

    protocore_phy_monitor_set_channel(0); // 0 leaves the channel to whoever captures
    TEST_ASSERT_EQUAL_UINT8(11, channel());

    protocore_phy_monitor_end();
    TEST_ASSERT_EQUAL_UINT8(11, channel()); // ending does not retune
}

// The mode names are the layer's own vocabulary, not a vendor's, and an unknown value renders as
// the active mode of 802.11-2020 11.2.3.2 and not as a made-up name.
void test_o_power_save_names(void)
{
    Radio.ps.mode = PROTOCORE_PHY_PS_NONE;
    Radio.ps_name(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_STRING("none", Radio.text);

    Radio.ps.mode = PROTOCORE_PHY_PS_MIN_MODEM;
    Radio.ps_name(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_STRING("min_modem", Radio.text);

    Radio.ps.mode = PROTOCORE_PHY_PS_MAX_MODEM;
    Radio.ps_name(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_STRING("max_modem", Radio.text);

    Radio.ps.mode = (protocore_phy_ps)99;
    Radio.ps_name(protocore_radio_power_span());
    TEST_ASSERT_EQUAL_STRING("none", Radio.text);
}
