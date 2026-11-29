// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file physical_esp.cpp
 * @brief Layer 1 (Physical) - ESP backend: 802.11 radio + wired Ethernet (RMII / W5500 SPI) bring-up and
 *        live egress readout, straight off the Arduino-ESP32 WiFi/ETH wrappers and lwIP's default netif.
 *
 * The vendor-specific half of the physical layer. The common API is in network_drivers/physical/physical.h and the
 * vendor is chosen by the PROTOCORE_VENDOR_* selector (protocore_platform.h). This whole TU
 * compiles to nothing on any non-ESP vendor, where physical.c's fallback stubs stand in (PROTOCORE_PHYSICAL_HAS_BACKEND
 * == 0). WiFi station bring-up is asynchronous (poll wifi_ready()); protocore_net_egress() reads the live default-route
 * netif and hands it to the pure protocore_net_classify_ip() that lives in physical.c. Adding STM/RP/TI = a sibling
 * test/core_setup/physical/<vendor>/ TU guarded by that vendor's macro, no change here.
 *
 * C++, because WiFi and ETH are Arduino objects whose methods cannot be named from C
 * (docs/SYMBOLS.md section 4). physical.h declares everything this file defines between
 * EMBED_BEGIN_DECLS and EMBED_END_DECLS. Thus the names it exports are C names.
 */

#include "memoria_operor/memoria_operor.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"

#if PROTOCORE_VENDOR_ESP

extern "C" {
#include "test/core_setup/hal/esp/esp_wifi_link.h" // the station as the link of idemIP
#include "vendor/idemip/idemip_net.h"               // the address of interface 0
}
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include <WiFi.h>
#include <esp_wifi.h> // esp_wifi_set_channel / esp_wifi_sta_get_ap_info (raw-radio bring-up + SSID readout)
                      // strnlen / memcpy
#if PROTOCORE_ENABLE_ETHERNET
#include <ETH.h>
#endif
#if PROTOCORE_ENABLE_IPV6
#include "lwip/ip6_addr.h"
#endif

embed_bool init_wifi_physical(const char *ssid, const char *password)
{
    // The station runs with no lwIP interface. Its frames go to idemIP, and the DHCP client gets the address.
    return protocore_esp_wifi_link_start(ssid, password);
}

embed_bool wifi_ready()
{
    uint32_t address = 0u;
    return protocore_esp_wifi_link_up() && protocore_net_get_addr4(&address, NULL, NULL) && address != 0u;
}

embed_bool init_wifi_radio_physical(uint8_t channel)
{
    // Radio up but not associated: ESP-NOW and promiscuous capture want the PHY without an IP link.
    WiFi.mode(WIFI_STA);
    WiFi.disconnect();
    if (channel)
    {
        esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
    }
    return EMBED_TRUE;
}

embed_bool init_wifi_ap_physical(const char *ssid, const char *password)
{
    WiFi.mode(WIFI_AP_STA); // coexist so a station link can run alongside the softAP
    return WiFi.softAP(ssid, password);
}

#if PROTOCORE_ENABLE_ETHERNET
embed_bool init_eth_physical(void)
{
#if defined(PROTOCORE_ETH_W5500) && PROTOCORE_ETH_W5500 && ESP_ARDUINO_VERSION >= ESP_ARDUINO_VERSION_VAL(3, 0, 0)
    // W5500 SPI Ethernet (arduino-esp32 3.x ETH SPI API): the HSPI host (SPI3) clocks the W5500 on the
    // PROTOCORE_ETH_W5500_* pins (CS/INT/RST + SCK/MISO/MOSI). Needs CONFIG_ETH_SPI_ETHERNET_W5500 in the SDK
    // (default on for the S3). W5500 SPI is arduino-esp32 3.x only - the 2.x ETH library has no W5500.
    return ETH.begin(ETH_PHY_W5500, 1 /*phy addr*/, PROTOCORE_ETH_W5500_CS, PROTOCORE_ETH_W5500_INT,
                     PROTOCORE_ETH_W5500_RST, SPI3_HOST, PROTOCORE_ETH_W5500_SCK, PROTOCORE_ETH_W5500_MISO,
                     PROTOCORE_ETH_W5500_MOSI, PROTOCORE_ETH_W5500_SPI_MHZ);
#else
    // RMII PHY: pins / type / clock come from the ETH_PHY_* build flags (ETH.begin() defaults).
    return ETH.begin();
#endif
}
embed_bool eth_ready(void)
{
    return ETH.linkUp() && (uint32_t)ETH.localIP() != 0;
}
#else
embed_bool init_eth_physical(void)
{
    return EMBED_FALSE; // Ethernet not enabled (PROTOCORE_ENABLE_ETHERNET)
}
embed_bool eth_ready(void)
{
    return EMBED_FALSE;
}
#endif

#if PROTOCORE_ENABLE_IPV6

embed_bool init_ipv6_physical(void)
{
    // The WiFi wrapper's enable call was renamed in Arduino-ESP32 3.0; the address readout
    // below goes straight to lwIP, which is stable across both cores.
#if ESP_ARDUINO_VERSION >= ESP_ARDUINO_VERSION_VAL(3, 0, 0)
    return WiFi.enableIPv6(EMBED_TRUE);
#else
    return WiFi.enableIpV6();
#endif
}

embed_bool net_global_ipv6(protocore_ip *out)
{
    if (!out || !netif_default)
    {
        return EMBED_FALSE;
    }
    for (int8_t i = 0; i < LWIP_IPV6_NUM_ADDRESSES; i++)
    {
        if (!ip6_addr_isvalid(netif_ip6_addr_state(netif_default, i)))
        {
            continue;
        }
        const ip6_addr_t *a6 = netif_ip6_addr(netif_default, i);
        if (!ip6_addr_isglobal(a6))
        {
            continue;
        }
        out->family = PROTOCORE_IP_V6;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out->bytes), .src = (a6->addr), .bytes = (16)); // lwIP holds the 16 bytes in network order
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

embed_bool protocore_ipv6_ready(void)
{
    protocore_ip tmp;
    return net_global_ipv6(&tmp);
}
#else
embed_bool init_ipv6_physical(void)
{
    return EMBED_FALSE; // IPv6 not enabled (PROTOCORE_ENABLE_IPV6)
}
embed_bool net_global_ipv6(protocore_ip *)
{
    return EMBED_FALSE;
}
embed_bool protocore_ipv6_ready(void)
{
    return EMBED_FALSE;
}
#endif

uint32_t protocore_net_egress_ip(void)
{
    // Interface 0 of idemIP is the egress. The caller reads the word as lwIP gave it: network order in memory.
    uint32_t address = 0u;
    if (!protocore_net_get_addr4(&address, NULL, NULL) || address == 0u)
    {
        return 0u;
    }
    protocore_net_ip a;
    protocore_net_ip4_set(&a, (uint8_t)(address >> 24), (uint8_t)(address >> 16), (uint8_t)(address >> 8),
                          (uint8_t)address);
    return protocore_net_ip4_u32(&a);
}

protocore_if_kind protocore_net_egress(void)
{
    uint32_t egress = protocore_net_egress_ip();
    if (egress == 0)
    {
        return PROTOCORE_IF_ANY;
    }
    uint32_t sta = protocore_esp_wifi_link_up() ? egress : 0;
    uint32_t ap = protocore_net_ap_ip();
    return protocore_net_classify_ip(egress, sta, ap);
}

uint32_t protocore_net_ap_ip(void)
{
    return (WiFi.getMode() & WIFI_AP) ? (uint32_t)WiFi.softAPIP() : 0;
}

int8_t protocore_net_rssi(void)
{
    wifi_ap_record_t info;
    return (protocore_esp_wifi_link_up() && esp_wifi_sta_get_ap_info(&info) == ESP_OK) ? (int8_t)info.rssi : 0;
}

embed_bool protocore_net_mac(uint8_t out[6])
{
    if (!out)
    {
        return EMBED_FALSE;
    }
    return esp_wifi_get_mac(WIFI_IF_STA, out) == ESP_OK;
}

embed_bool protocore_net_egress_mac(uint8_t out[6])
{
    // The egress interface's own link-layer address, straight off the live default netif - the Ethernet PHY's
    // MAC on a wired link, the WiFi STA MAC on a wireless one. Independent of which driver started.
    return out != NULL && esp_wifi_get_mac(WIFI_IF_STA, out) == ESP_OK;
}

size_t protocore_net_ssid(char *out, size_t cap)
{
    if (!out || cap == 0)
    {
        return 0;
    }
    wifi_ap_record_t info; // heap-free SSID readout (WiFi.SSID() would allocate an Arduino String)
    if (esp_wifi_sta_get_ap_info(&info) != ESP_OK)
    {
        out[0] = '\0';
        return 0;
    }
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ((const char *)info.ssid), .cap = (sizeof(info.ssid)));
    if (n >= cap)
    {
        n = cap - 1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (info.ssid), .bytes = (n));
    out[n] = '\0';
    return n;
}

uint8_t protocore_net_channel(void)
{
    uint8_t primary = 0u;
    wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
    return esp_wifi_get_channel(&primary, &second) == ESP_OK ? primary : 0u;
}

/* ------------------------------------------------------------------ radio control (L1 contract)
 * The vendor half of protocore_phy_*: mode translation, the quarter-dBm transmit unit, and the
 * received-packet struct all stay on this side of the boundary. The core sees whole dBm, its own
 * power-save vocabulary, and a plain frame pointer.
 */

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

// One named owner for the monitor-mode sink (owner-context guard).
typedef struct
{
    protocore_phy_frame_fn sink;
} PhyMonitorCtx;
static PhyMonitorCtx s_phy_monitor = {NULL};

// Vendor shape in, neutral shape out. sig_len includes the 4-byte FCS, which no caller wants.
static void phy_monitor_trampoline(void *buf, wifi_promiscuous_pkt_type_t)
{
    if (!s_phy_monitor.sink || !buf)
    {
        return;
    }
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    uint16_t len = (uint16_t)pkt->rx_ctrl.sig_len;
    if (len < 4)
    {
        return;
    }
    s_phy_monitor.sink(pkt->payload, (uint16_t)(len - 4), (int8_t)pkt->rx_ctrl.rssi, (uint8_t)pkt->rx_ctrl.channel);
}

embed_bool protocore_phy_ps_set(protocore_phy_ps mode)
{
    return esp_wifi_set_ps(to_esp_ps(mode)) == ESP_OK;
}

protocore_phy_ps protocore_phy_ps_get(void)
{
    wifi_ps_type_t m = WIFI_PS_NONE;
    if (esp_wifi_get_ps(&m) != ESP_OK)
    {
        return PROTOCORE_PHY_PS_NONE;
    }
    if (m == WIFI_PS_MIN_MODEM)
    {
        return PROTOCORE_PHY_PS_MIN_MODEM;
    }
    if (m == WIFI_PS_MAX_MODEM)
    {
        return PROTOCORE_PHY_PS_MAX_MODEM;
    }
    return PROTOCORE_PHY_PS_NONE;
}

embed_bool protocore_phy_tx_power_set(int8_t dbm)
{
    // The vendor API takes quarter-dBm; that unit is vendor detail. Thus it converts here.
    return esp_wifi_set_max_tx_power((int8_t)(dbm * 4)) == ESP_OK;
}

embed_bool protocore_phy_monitor_begin(uint8_t channel, protocore_phy_frame_fn cb)
{
    if (!cb)
    {
        return EMBED_FALSE;
    }
    s_phy_monitor.sink = cb;
    esp_wifi_set_promiscuous(EMBED_TRUE);
    esp_wifi_set_promiscuous_rx_cb(&phy_monitor_trampoline);
    esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
    return EMBED_TRUE;
}

void protocore_phy_monitor_set_channel(uint8_t channel)
{
    esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
}

void protocore_phy_monitor_end(void)
{
    esp_wifi_set_promiscuous(EMBED_FALSE);
    s_phy_monitor.sink = NULL;
}

#endif // PROTOCORE_VENDOR_ESP
