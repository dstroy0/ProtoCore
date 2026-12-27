// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file physical_mock.c
 * @brief Layer 1 (Physical) - mock backend: the hot path with no silicon under it.
 *
 * PROTOCORE_PHYSICAL_HAS_BACKEND is 1 here. Thus a test build reaches the same code a target does instead of
 * the no-op stubs in physical.c. That is the point: the stubs answer every readout with an empty
 * value. Thus a caller that mishandles a live link is indistinguishable from one that works. This
 * backend holds a link state that can actually be up, and answers from it.
 *
 * Semantics are copied from the ESP backend and not invented. Thus a behavior that passes here
 * means the same thing on silicon. Where ESP asks the driver, this asks its own context. The
 * decisions (which interface is egress, how an SSID is truncated, when a MAC readout fails) are the
 * same. The link comes up instantly because there is no radio to wait on.
 */

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/physical/physical/physical.h"

#if PROTOCORE_PHYSICAL_HAS_BACKEND && !PROTOCORE_VENDOR_ESP

// memcpy / strnlen

// IEEE 802.11-2020 9.4.2.2: an SSID element carries at most 32 octets. Thus this is the standard's
// number and not a tuning choice. The +1 is the terminator protocore_net_ssid() always writes.
#define PROTOCORE_PHY_MOCK_SSID_MAX 32

// Compose a dotted quad into the network-byte-order u32 the protocore_net_*_ip() contract returns. Every
// target in the list is little-endian, where the first octet of a network-order word is the low byte. Thus this
// reproduces the layout a real interface hands back.
#define PROTOCORE_PHY_MOCK_IP4(a, b, c, d)                                                                             \
    (((embed_u32)(d) << 24) | ((embed_u32)(c) << 16) | ((embed_u32)(b) << 8) | (embed_u32)(a))

// RFC 5737 TEST-NET-1 and RFC 3849 2001:db8::/32 are reserved for documentation. Thus a mock address
// that escapes into a log or a test expectation can never be mistaken for a real one.
#define PROTOCORE_PHY_MOCK_STA_IP PROTOCORE_PHY_MOCK_IP4(192, 0, 2, 10)
#define PROTOCORE_PHY_MOCK_AP_IP PROTOCORE_PHY_MOCK_IP4(192, 0, 2, 1)
#define PROTOCORE_PHY_MOCK_ETH_IP PROTOCORE_PHY_MOCK_IP4(192, 0, 2, 20)

/** @brief Every mutable the mock owns: one link state, read back by the protocore_net_* / protocore_phy_* calls. */
typedef struct
{
    embed_bool sta_up;               ///< station associated and holding an IP.
    embed_bool ap_up;                ///< softAP started.
    embed_bool eth_up;               ///< wired link up and holding an IP.
    embed_bool v6_up;                ///< IPv6 enabled and a global address configured.
    embed_bool radio_up;             ///< PHY started, with or without an association.
    embed_bool monitor_on;           ///< monitor mode active.
    embed_u8 channel;                ///< current radio channel, 0 when the radio is down.
    embed_i8 rssi;                   ///< station RSSI in dBm, reported only while associated.
    embed_i8 tx_dbm;                 ///< transmit power cap last applied.
    protocore_phy_ps ps;             ///< power-save mode last applied.
    protocore_phy_frame_fn on_frame; ///< monitor-mode sink, EMBED_NULL when not capturing.
    embed_word ssid_len;             ///< bytes of ssid in use, excluding the terminator.
    char ssid[PROTOCORE_PHY_MOCK_SSID_MAX + 1];
    embed_u8 sta_mac[6]; ///< 802.11 station address.
    embed_u8 eth_mac[6]; ///< wired PHY address, distinct so egress_mac is checkable.
    embed_u8 v6[16];     ///< global IPv6 address, valid while v6_up.
} PhysicalMockCtx;

// Locally administered MACs (bit 1 of the first octet), which is what an address that was never
// assigned by the IEEE is required to set.
static PhysicalMockCtx s_mock = {
    .sta_up = EMBED_FALSE,
    .ap_up = EMBED_FALSE,
    .eth_up = EMBED_FALSE,
    .v6_up = EMBED_FALSE,
    .radio_up = EMBED_FALSE,
    .monitor_on = EMBED_FALSE,
    .channel = 0,
    .rssi = 0,
    .tx_dbm = 0,
    .ps = PROTOCORE_PHY_PS_NONE,
    .on_frame = EMBED_NULL,
    .ssid_len = 0,
    .ssid = {0},
    .sta_mac = {0x02, 0x00, 0x5E, 0x10, 0x00, 0x01},
    .eth_mac = {0x02, 0x00, 0x5E, 0x10, 0x00, 0x02},
    .v6 = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01},
};

// Copy an SSID in under the 802.11 cap, the same truncation protocore_net_ssid() applies on the way out.
static void mock_set_ssid(const char *ssid)
{
    if (ssid == EMBED_NULL)
    {
        s_mock.ssid[0] = '\0';
        s_mock.ssid_len = 0;
        return;
    }
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (ssid), .cap = (PROTOCORE_PHY_MOCK_SSID_MAX));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s_mock.ssid), .src = (ssid), .bytes = (n));
    s_mock.ssid[n] = '\0';
    s_mock.ssid_len = n;
}

embed_bool init_wifi_physical(const char *ssid, const char *password)
{
    (void)password; // nothing authenticates here. Thus the passphrase is accepted and dropped
    mock_set_ssid(ssid);
    s_mock.radio_up = EMBED_TRUE;
    s_mock.sta_up = EMBED_TRUE;
    if (s_mock.channel == 0)
    {
        s_mock.channel = 1;
    }
    s_mock.rssi = -55; // a plausible mid-strength association
    return EMBED_TRUE;
}

embed_bool wifi_ready(void)
{
    return s_mock.sta_up;
}

embed_bool init_wifi_radio_physical(embed_u8 channel)
{
    s_mock.radio_up = EMBED_TRUE;
    if (channel != 0)
    {
        s_mock.channel = channel; // 0 leaves the channel to whoever captures, per the header
    }
    return EMBED_TRUE;
}

embed_bool init_wifi_ap_physical(const char *ssid, const char *password)
{
    (void)ssid;
    (void)password;
    s_mock.radio_up = EMBED_TRUE;
    s_mock.ap_up = EMBED_TRUE;
    return EMBED_TRUE;
}

#if PROTOCORE_ENABLE_ETHERNET
embed_bool init_eth_physical(void)
{
    s_mock.eth_up = EMBED_TRUE;
    return EMBED_TRUE;
}

embed_bool eth_ready(void)
{
    return s_mock.eth_up;
}
#else
embed_bool init_eth_physical(void)
{
    return EMBED_FALSE; // Ethernet compiled out
}

embed_bool eth_ready(void)
{
    return EMBED_FALSE;
}
#endif // PROTOCORE_ENABLE_ETHERNET

#if PROTOCORE_ENABLE_IPV6
embed_bool init_ipv6_physical(void)
{
    s_mock.v6_up = EMBED_TRUE;
    return EMBED_TRUE;
}

embed_bool net_global_ipv6(protocore_ip *out)
{
    if (out == EMBED_NULL || !s_mock.v6_up)
    {
        return EMBED_FALSE;
    }
    out->family = PROTOCORE_IP_V6;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out->bytes), .src = (s_mock.v6), .bytes = (EMBED_SIZEOF(s_mock.v6)));
    return EMBED_TRUE;
}

embed_bool protocore_ipv6_ready(void)
{
    return s_mock.v6_up;
}
#else
embed_bool init_ipv6_physical(void)
{
    return EMBED_FALSE; // IPv6 compiled out
}

embed_bool net_global_ipv6(protocore_ip *out)
{
    (void)out;
    return EMBED_FALSE;
}

embed_bool protocore_ipv6_ready(void)
{
    return EMBED_FALSE;
}
#endif // PROTOCORE_ENABLE_IPV6

embed_u32 protocore_net_egress_ip(void)
{
    // Wired wins over wireless, which is the order a stack picks a default route in when both are up.
    if (s_mock.eth_up)
    {
        return PROTOCORE_PHY_MOCK_ETH_IP;
    }
    if (s_mock.sta_up)
    {
        return PROTOCORE_PHY_MOCK_STA_IP;
    }
    if (s_mock.ap_up)
    {
        return PROTOCORE_PHY_MOCK_AP_IP;
    }
    return 0;
}

protocore_if_kind protocore_net_egress(void)
{
    embed_u32 egress = protocore_net_egress_ip();
    if (egress == 0)
    {
        return PROTOCORE_IF_ANY;
    }
    embed_u32 sta = s_mock.sta_up ? PROTOCORE_PHY_MOCK_STA_IP : 0;
    embed_u32 ap = protocore_net_ap_ip();
    return protocore_net_classify_ip(egress, sta, ap); // the shared classifier, same as the ESP backend
}

embed_u32 protocore_net_ap_ip(void)
{
    return s_mock.ap_up ? PROTOCORE_PHY_MOCK_AP_IP : 0;
}

embed_i8 protocore_net_rssi(void)
{
    return s_mock.sta_up ? s_mock.rssi : 0;
}

embed_bool protocore_net_mac(embed_u8 out[6])
{
    if (out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (s_mock.sta_mac), .bytes = (EMBED_SIZEOF(s_mock.sta_mac)));
    return EMBED_TRUE;
}

embed_bool protocore_net_egress_mac(embed_u8 out[6])
{
    // The address of whichever interface carries traffic. Thus it tracks protocore_net_egress_ip()'s choice.
    if (out == EMBED_NULL || protocore_net_egress_ip() == 0)
    {
        return EMBED_FALSE;
    }
    if (s_mock.eth_up)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (s_mock.eth_mac),
                   .bytes = (EMBED_SIZEOF(s_mock.eth_mac)));
        return EMBED_TRUE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (s_mock.sta_mac), .bytes = (EMBED_SIZEOF(s_mock.sta_mac)));
    return EMBED_TRUE;
}

embed_word protocore_net_ssid(char *out, embed_word cap)
{
    if (out == EMBED_NULL || cap == 0)
    {
        return 0;
    }
    if (!s_mock.sta_up)
    {
        out[0] = '\0';
        return 0;
    }
    embed_word n = s_mock.ssid_len;
    if (n >= cap)
    {
        n = cap - 1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (s_mock.ssid), .bytes = (n));
    out[n] = '\0';
    return n;
}

embed_u8 protocore_net_channel(void)
{
    return s_mock.channel;
}

/* ------------------------------------------------------------------ radio control (L1 contract)
 * A radio that reports what it was told. The vendor half of protocore_phy_* on silicon is unit conversion
 * and a driver call; with neither, the state is the whole implementation.
 */

embed_bool protocore_phy_ps_set(protocore_phy_ps mode)
{
    s_mock.ps = mode;
    return EMBED_TRUE;
}

protocore_phy_ps protocore_phy_ps_get(void)
{
    return s_mock.ps;
}

embed_bool protocore_phy_tx_power_set(embed_i8 dbm)
{
    s_mock.tx_dbm = dbm;
    return EMBED_TRUE;
}

embed_bool protocore_phy_monitor_begin(embed_u8 channel, protocore_phy_frame_fn cb)
{
    if (cb == EMBED_NULL)
    {
        return EMBED_FALSE; // capture with nowhere to deliver is a caller bug, not a mode
    }
    s_mock.radio_up = EMBED_TRUE;
    s_mock.monitor_on = EMBED_TRUE;
    s_mock.on_frame = cb;
    if (channel != 0)
    {
        s_mock.channel = channel;
    }
    return EMBED_TRUE;
}

void protocore_phy_monitor_set_channel(embed_u8 channel)
{
    if (channel != 0)
    {
        s_mock.channel = channel;
    }
}

void protocore_phy_monitor_end(void)
{
    s_mock.monitor_on = EMBED_FALSE;
    s_mock.on_frame = EMBED_NULL;
}

embed_bool protocore_phy_mock_deliver(const embed_u8 *frame, embed_u16 len, embed_i8 rssi, embed_u8 channel)
{
    if (!s_mock.monitor_on || s_mock.on_frame == EMBED_NULL || frame == EMBED_NULL || len == 0)
    {
        return EMBED_FALSE;
    }
    s_mock.on_frame(frame, len, rssi, channel ? channel : s_mock.channel);
    return EMBED_TRUE;
}

void protocore_phy_mock_radio_down(void)
{
    s_mock.radio_up = EMBED_FALSE;
    s_mock.sta_up = EMBED_FALSE;
    s_mock.channel = 0;
}

#endif // PROTOCORE_PHYSICAL_HAS_BACKEND && !PROTOCORE_VENDOR_ESP
