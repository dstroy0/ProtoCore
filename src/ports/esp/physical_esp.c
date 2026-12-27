// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file physical_esp.c
 * @brief Layer 1 (Physical) - ESP backend: the 802.11 radio through the driver of Espressif, and the addresses of
 *        interface 0 of idemIP.
 *
 * The vendor-specific half of the physical layer. The common API is in network_drivers/physical/physical.h, and the
 * PROTOCORE_VENDOR_* selector (platform.h) chooses the vendor. This file compiles to nothing on each other
 * vendor, where the fallback stubs of physical.c stand in (PROTOCORE_PHYSICAL_HAS_BACKEND == 0).
 *
 * The station is the link of interface 0 (esp_wifi_link.c). The bring-up of the station is asynchronous: poll
 * wifi_ready(). Each address comes from idemIP. idemIP runs one interface. Thus a soft AP and a wired interface have
 * no interface to carry them, and their bring-up refuses.
 */

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/physical/physical/physical.h"

#if PROTOCORE_VENDOR_ESP

#include "ports/esp/esp_wifi_link.h" // the station as the link of idemIP, and the radio alone
#include "ports/idemip/idemip_net.h" // the addresses of interface 0

#include "esp_wifi.h" // esp_wifi_sta_get_ap_info, esp_wifi_get_mac, esp_wifi_get_channel, the radio controls

embed_bool init_wifi_physical(const char *ssid, const char *password)
{
    // The station runs with no interface of another stack. Its frames go to idemIP, and the DHCP client gets the
    // address.
    return protocore_esp_wifi_link_start(ssid, password);
}

embed_bool wifi_ready(void)
{
    embed_u32 address = 0u;
    return protocore_esp_wifi_link_up() && protocore_net_get_addr4(&address, EMBED_NULL, EMBED_NULL) && address != 0u;
}

embed_bool init_wifi_radio_physical(embed_u8 channel)
{
    // The radio runs and joins no network: ESP-NOW and capture need the PHY with no IP link.
    return protocore_esp_wifi_radio_start(channel);
}

embed_bool init_wifi_ap_physical(const char *ssid, const char *password)
{
    // idemIP runs interface 0 alone, and the station holds it. A soft AP has no interface to carry its frames.
    (void)ssid;
    (void)password;
    return EMBED_FALSE;
}

embed_bool init_eth_physical(void)
{
    // idemIP runs interface 0 alone, and the station holds it. A wired MAC has no interface to carry its frames.
    return EMBED_FALSE;
}

embed_bool eth_ready(void)
{
    return EMBED_FALSE;
}

#if PROTOCORE_ENABLE_IPV6

embed_bool init_ipv6_physical(void)
{
    // idemIP runs IPv6 on interface 0 from its start: the link-local address (RFC 4862 sec 5.3) and SLAAC.
    return EMBED_TRUE;
}

embed_bool net_global_ipv6(protocore_ip *out)
{
    if (out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        protocore_net_ip address;
        embed_u8 state = 0u;
        if (!protocore_net_get_addr6(slot, &address, &state))
        {
            continue;
        }
        // A valid address is preferred or deprecated (RFC 4862 sec 2). A global unicast address is in 2000::/3
        // (RFC 4291 sec 2.4).
        const embed_bool valid = state == PROTOCORE_NET_ADDR6_PREFERRED || state == PROTOCORE_NET_ADDR6_DEPRECATED;
        if (valid && address.family == PROTOCORE_IP_V6 && (address.bytes[0] & 0xE0u) == 0x20u)
        {
            *out = address;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

embed_bool protocore_ipv6_ready(void)
{
    protocore_ip address;
    return net_global_ipv6(&address);
}

#else

embed_bool init_ipv6_physical(void)
{
    return EMBED_FALSE;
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

#endif

embed_u32 protocore_net_egress_ip(void)
{
    // Interface 0 of idemIP is the egress. The word goes back in network order in memory.
    embed_u32 address = 0u;
    if (!protocore_net_get_addr4(&address, EMBED_NULL, EMBED_NULL) || address == 0u)
    {
        return 0u;
    }
    protocore_net_ip egress;
    protocore_net_ip4_set(&egress, (embed_u8)(address >> 24), (embed_u8)(address >> 16), (embed_u8)(address >> 8),
                          (embed_u8)address);
    return protocore_net_ip4_u32(&egress);
}

protocore_if_kind protocore_net_egress(void)
{
    const embed_u32 egress = protocore_net_egress_ip();
    if (egress == 0u)
    {
        return PROTOCORE_IF_ANY;
    }
    const embed_u32 station = protocore_esp_wifi_link_up() ? egress : 0u;
    return protocore_net_classify_ip(egress, station, protocore_net_ap_ip());
}

embed_u32 protocore_net_ap_ip(void)
{
    // No soft AP runs. Thus it has no address.
    return 0u;
}

embed_i8 protocore_net_rssi(void)
{
    wifi_ap_record_t info;
    return (protocore_esp_wifi_link_up() && esp_wifi_sta_get_ap_info(&info) == ESP_OK) ? (embed_i8)info.rssi : 0;
}

embed_bool protocore_net_mac(embed_u8 out[6])
{
    return out != EMBED_NULL && esp_wifi_get_mac(WIFI_IF_STA, out) == ESP_OK;
}

embed_bool protocore_net_egress_mac(embed_u8 out[6])
{
    // The station is the one interface. Thus its address is the address of the egress.
    return out != EMBED_NULL && esp_wifi_get_mac(WIFI_IF_STA, out) == ESP_OK;
}

embed_word protocore_net_ssid(char *out, embed_word cap)
{
    if (out == EMBED_NULL || cap == 0u)
    {
        return 0u;
    }
    wifi_ap_record_t info;
    if (esp_wifi_sta_get_ap_info(&info) != ESP_OK)
    {
        out[0] = '\0';
        return 0u;
    }
    embed_word length =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (const char *)info.ssid, .cap = EMBED_SIZEOF(info.ssid));
    if (length >= cap)
    {
        length = cap - 1u;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = info.ssid, .bytes = length);
    out[length] = '\0';
    return length;
}

embed_u8 protocore_net_channel(void)
{
    embed_u8 primary = 0u;
    wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
    return esp_wifi_get_channel(&primary, &second) == ESP_OK ? primary : 0u;
}

// The radio controls of the L1 contract. The mode, the quarter-dBm unit of the transmit power and the received-packet
// struct stay on this side. The core sees whole dBm, its own power-save names, and a plain frame pointer.

static wifi_ps_type_t to_esp_ps(protocore_phy_ps mode)
{
    if (mode == PROTOCORE_PHY_PS_MIN_MODEM)
    {
        return WIFI_PS_MIN_MODEM;
    }
    if (mode == PROTOCORE_PHY_PS_MAX_MODEM)
    {
        return WIFI_PS_MAX_MODEM;
    }
    return WIFI_PS_NONE;
}

/** @brief The sink of the monitor mode. */
typedef struct
{
    protocore_phy_frame_fn sink;
} PhyMonitorCtx;
static PhyMonitorCtx s_phy_monitor = {EMBED_NULL};

// The shape of the vendor in, the neutral shape out. sig_len holds the 4-octet FCS, which no caller wants.
static void phy_monitor_trampoline(void *buf, wifi_promiscuous_pkt_type_t type)
{
    (void)type;
    if (s_phy_monitor.sink == EMBED_NULL || buf == EMBED_NULL)
    {
        return;
    }
    const wifi_promiscuous_pkt_t *const packet = (const wifi_promiscuous_pkt_t *)buf;
    // Explicit cast narrows sig_len, a 12-bit field of the driver
    const embed_u16 length = (embed_u16)packet->rx_ctrl.sig_len;
    if (length < 4u)
    {
        return;
    }
    // Explicit casts narrow the RSSI and the channel, which the driver gives in bit fields of 8 bits and 4 bits
    s_phy_monitor.sink(packet->payload, (embed_u16)(length - 4u), (embed_i8)packet->rx_ctrl.rssi,
                       (embed_u8)packet->rx_ctrl.channel);
}

embed_bool protocore_phy_ps_set(protocore_phy_ps mode)
{
    return esp_wifi_set_ps(to_esp_ps(mode)) == ESP_OK;
}

protocore_phy_ps protocore_phy_ps_get(void)
{
    wifi_ps_type_t mode = WIFI_PS_NONE;
    if (esp_wifi_get_ps(&mode) != ESP_OK)
    {
        return PROTOCORE_PHY_PS_NONE;
    }
    if (mode == WIFI_PS_MIN_MODEM)
    {
        return PROTOCORE_PHY_PS_MIN_MODEM;
    }
    if (mode == WIFI_PS_MAX_MODEM)
    {
        return PROTOCORE_PHY_PS_MAX_MODEM;
    }
    return PROTOCORE_PHY_PS_NONE;
}

embed_bool protocore_phy_tx_power_set(embed_i8 dbm)
{
    // The API of the vendor takes quarter-dBm. Thus the value converts here.
    // Explicit cast narrows the product, which the driver clamps to its own range
    return esp_wifi_set_max_tx_power((embed_i8)(dbm * 4)) == ESP_OK;
}

embed_bool protocore_phy_monitor_begin(embed_u8 channel, protocore_phy_frame_fn cb)
{
    if (cb == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    s_phy_monitor.sink = cb;
    (void)esp_wifi_set_promiscuous(EMBED_TRUE);
    (void)esp_wifi_set_promiscuous_rx_cb(&phy_monitor_trampoline);
    (void)esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
    return EMBED_TRUE;
}

void protocore_phy_monitor_set_channel(embed_u8 channel)
{
    (void)esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
}

void protocore_phy_monitor_end(void)
{
    (void)esp_wifi_set_promiscuous(EMBED_FALSE);
    s_phy_monitor.sink = EMBED_NULL;
}

#endif // PROTOCORE_VENDOR_ESP
