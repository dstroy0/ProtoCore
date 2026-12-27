// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file physical.h
 * @brief Layer 1 (Physical) - link bring-up, the interface registry, and live egress reporting.
 *
 * The IETF host model's lowest layer is the link layer (RFC 1122 sec 1.1.3): it names no physical
 * layer, and the media themselves are IEEE (802.3 wired, 802.11 wireless). What the IETF defines
 * for this layer is what the calls below carry - IP over Ethernet (RFC 894), IP over IEEE 802
 * networks (RFC 1042), the outbound route an interface is chosen by (RFC 1122 sec 3.3.1), IPv6
 * stateless address autoconfiguration (RFC 4862) and the address forms it produces (RFC 4291
 * sec 2.5.4 global unicast, sec 2.5.6 link-local), dual IP layer operation (RFC 4213 sec 2), and
 * the 6-octet hardware address ARP resolves to (RFC 826 sec "Packet format", ar$hln = 6).
 *
 * Bring-up runs in the backend the PROTOCORE_VENDOR_* selector compiled
 * (`ports/<port>/`), reached through the seam declared below. Failover between
 * interfaces belongs to the stack, which reselects the default route when a link drops. Thus this
 * layer adds no manager and no tick. It reads the live default route each time it is asked which
 * interface carries outbound traffic (RFC 1122 sec 3.3.1.2 gateway selection).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PHYSICAL_H
#define PROTOCORE_PHYSICAL_H

#include "config/platform/platform.h" // PROTOCORE_VENDOR_* selector (picks the L1 backend)
#include "shared/ip/ip.h"

#include "protocore_config.h" // protocore_if_kind

// There is always a physical (L1) backend to drive. The bring-up (radio, Ethernet PHY, the stack's
// interface access) lives beside its owner - ports/<port>/ for silicon,
// test/core_setup/hal/host/physical/ everywhere else, which is a link that can actually be up and
// answers from it. Every build compiles one of the two. Thus a link is driven for real on a host as
// well as on a part.
#ifndef PROTOCORE_PHYSICAL_HAS_BACKEND
#define PROTOCORE_PHYSICAL_HAS_BACKEND 1
#endif

// A backend may be written in C++ (it drives the platform's own WiFi and Ethernet objects). Thus the
// seam below carries C linkage and links against either language unchanged.
EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The L1 backend seam. Not the caller API: every name here is defined once per build, by the
// backend the PROTOCORE_VENDOR_* selector compiled or by the software backend beside it. A caller
// reaches layer 1 through @ref Physical and never through a seam name.
// ---------------------------------------------------------------------------

/**
 * @brief Start an 802.11 station join to an access point.
 *
 * Returns immediately; association and address configuration are asynchronous. Poll wifi_ready().
 *
 * @param ssid     network SSID, null-terminated (IEEE 802.11-2020 9.4.2.2, at most 32 octets).
 * @param password WPA2 password of 8 to 63 characters, or the key as 64 hexadecimal digits (IEEE Std 802.11-2020
 *                 sec 12.7). EMBED_NULL or "" for a network with no encryption.
 */
embed_bool init_wifi_physical(const char *ssid, const char *password);

/** @brief True when the station link is associated and holds an IPv4 address. */
embed_bool wifi_ready(void);

/**
 * @brief Start the radio in station mode without associating.
 *
 * Runs the PHY with no IP link, for peer-to-peer radio messaging and promiscuous capture. Pins the
 * radio to @p channel (1..14) when non-zero; 0 leaves the channel to a capture layer that sets its
 * own (network_drivers/datalink/promisc).
 */
embed_bool init_wifi_radio_physical(embed_u8 channel);

/**
 * @brief Start a softAP, with AP and station coexistence so a station link runs alongside it.
 *
 * @param ssid     softAP SSID, null-terminated.
 * @param password softAP passphrase, null-terminated; >= 8 characters for WPA2, "" for an open AP.
 */
embed_bool init_wifi_ap_physical(const char *ssid, const char *password);

/**
 * @brief Start a wired Ethernet link (PROTOCORE_ENABLE_ETHERNET).
 *
 * The PHY pins, type and clock come from the platform's own Ethernet build flags. Returns
 * immediately; poll eth_ready(). A wired route classifies as PROTOCORE_IF_ETH (RFC 894 framing).
 */
embed_bool init_eth_physical(void);

/** @brief True when the wired link is up and holds an IPv4 address. */
embed_bool eth_ready(void);

/**
 * @brief Enable dual IP layer operation on the WiFi interface (RFC 4213 sec 2, PROTOCORE_ENABLE_IPV6).
 *
 * The interface autoconfigures a link-local address (RFC 4291 sec 2.5.6) and, when a router
 * advertises a prefix, a global unicast address (RFC 4862). Returns immediately; poll
 * protocore_ipv6_ready().
 */
embed_bool init_ipv6_physical(void);

/**
 * @brief The interface's global unicast IPv6 address (RFC 4291 sec 2.5.4).
 * @param[out] out receives the address with family PROTOCORE_IP_V6 when true is returned.
 */
embed_bool net_global_ipv6(protocore_ip *out);

/** @brief True once a global unicast IPv6 address is configured. */
embed_bool protocore_ipv6_ready(void);

/**
 * @brief Which interface carries outbound traffic (RFC 1122 sec 3.3.1.2).
 *
 * Reads the live default route. Thus it reflects the current state after any failover the stack
 * performed. PROTOCORE_IF_ETH / PROTOCORE_IF_WIFI_STA / PROTOCORE_IF_WIFI_AP, or PROTOCORE_IF_ANY
 * when no route is up.
 */
protocore_if_kind protocore_net_egress(void);

/** @brief IPv4 of the current default-route interface, network byte order (RFC 791 app. B), 0 if none. */
embed_u32 protocore_net_egress_ip(void);

/** @brief softAP IPv4, network byte order, or 0 when the softAP is down. */
embed_u32 protocore_net_ap_ip(void);

/** @brief Station link RSSI in dBm, or 0 when not associated. */
embed_i8 protocore_net_rssi(void);

/**
 * @brief Copy the 802.11 station hardware address into @p out (6 octets, RFC 826 ar$hln = 6).
 *
 * The station address, valid once the WiFi driver is up; a wired-only part reads back zeros. For
 * the address in use on the wire right now whatever the link type, use protocore_net_egress_mac().
 */
embed_bool protocore_net_mac(embed_u8 out[6]);

/**
 * @brief Copy the hardware address of the current default-route interface into @p out (6 octets).
 *
 * Link-neutral: the Ethernet PHY's address on a wired route, the station address on a wireless one,
 * whichever interface protocore_net_egress_ip() reports. False when no route is up.
 */
embed_bool protocore_net_egress_mac(embed_u8 out[6]);

/**
 * @brief Copy the associated SSID into @p out, null-terminated.
 * @return SSID length in octets, or 0 when not associated or @p cap is 0.
 */
embed_word protocore_net_ssid(char *out, embed_word cap);

/** @brief Station channel (1..14), or 0 when not associated. */
embed_u8 protocore_net_channel(void);

/**
 * @brief Map a live default-route IPv4 to the interface it belongs to.
 *
 * Defined in physical.c. Thus it answers the same on every backend: an egress IP equal to the station
 * or softAP IP is that WiFi interface, any other live IP is a wired route, 0 is no route. A backend
 * calls it from its own egress readout; a caller reaches it as PhysicalNs::classify_ip.
 *
 * @param egress_ip default-route IPv4, network byte order, 0 if none.
 * @param sta_ip    station IPv4, network byte order, 0 if not associated.
 * @param ap_ip     softAP IPv4, network byte order, 0 if the softAP is down.
 */
protocore_if_kind protocore_net_classify_ip(embed_u32 egress_ip, embed_u32 sta_ip, embed_u32 ap_ip);

/* --------------------------------------------------------------------------------------------
 * Radio control (L1 capability contract)
 *
 * Power save and monitor mode are properties of the radio. Thus they belong to the layer that owns
 * the radio. These names carry no platform vocabulary; the flavoring happens at the edge, in
 * ports/<port>/. Each one reports failure when the selected backend has no radio
 * (PROTOCORE_PHYSICAL_HAS_BACKEND == 0). Thus callers build and run headless on any target. They are
 * reached through ::Radio, which is radio_power.h's handle.
 * ------------------------------------------------------------------------------------------ */

/** @brief Radio power-save mode, in the library's own vocabulary (IEEE 802.11 power management). */
EMBED_ENUM_BYTE(protocore_phy_ps,
                PROTOCORE_PHY_PS_NONE = 0,      ///< Radio always on: lowest latency, highest average draw.
                PROTOCORE_PHY_PS_MIN_MODEM = 1, ///< Wake on every DTIM beacon.
                PROTOCORE_PHY_PS_MAX_MODEM = 2, ///< Wake on a longer listen interval: lowest draw, highest latency.
);

/**
 * @brief One received frame, delivered in neutral terms.
 *
 * Not the platform's received-packet struct. Thus no platform type reaches a service. The FCS is
 * already stripped.
 *
 * @param frame   frame octets, valid only for the duration of the call.
 * @param len     frame length in octets, FCS excluded.
 * @param rssi    received signal strength, dBm.
 * @param channel channel the frame arrived on.
 */
typedef void (*protocore_phy_frame_fn)(const embed_u8 *frame, embed_u16 len, embed_i8 rssi, embed_u8 channel);

/** @brief Apply a power-save mode. False when there is no radio backend. */
embed_bool protocore_phy_ps_set(protocore_phy_ps mode);

/** @brief The active power-save mode (PROTOCORE_PHY_PS_NONE when unsupported). */
protocore_phy_ps protocore_phy_ps_get(void);

/**
 * @brief Cap transmit power.
 * @param dbm maximum transmit power in whole dBm; the backend converts to its own unit.
 */
embed_bool protocore_phy_tx_power_set(embed_i8 dbm);

/** @brief Enter monitor mode on @p channel, delivering frames to @p cb. */
embed_bool protocore_phy_monitor_begin(embed_u8 channel, protocore_phy_frame_fn cb);

/** @brief Retune monitor mode to @p channel. */
void protocore_phy_monitor_set_channel(embed_u8 channel);

/** @brief Leave monitor mode. */
void protocore_phy_monitor_end(void);

#if PROTOCORE_PHYSICAL_HAS_BACKEND && !PROTOCORE_VENDOR_ESP
/**
 * @brief Hand one captured frame up to the armed monitor sink, the way the radio does.
 *
 * The mock backend's receive path: with no silicon to put the part in monitor mode, this is where
 * a frame enters. Thus a caller above is driven by a real delivery and not by its own input.
 *
 * @return false when monitor mode is not running or the frame is empty.
 */
embed_bool protocore_phy_mock_deliver(const embed_u8 *frame, embed_u16 len, embed_i8 rssi, embed_u8 channel);

/**
 * @brief Take the mock radio down, as a station that lost its association does. The radio then reports channel 0,
 *        and the station is not ready. A later init brings it up again.
 */
void protocore_phy_mock_radio_down(void);
#endif

// ---------------------------------------------------------------------------
// The interfaces this device has. An interface is an id, a kind, and the callback that puts octets
// on the wire - all three physical facts, which is why the registry is here and not in the
// forwarding plane that merely chooses between them. A device can carry several, of mixed kind: two
// Ethernet ports, a station and a softAP, a bus bridged to a socket.
// ---------------------------------------------------------------------------

// protocore_if_kind is protocore_config.h's: one vocabulary for the kind and the filter.

/**
 * @brief Put @p len octets on interface @p if_id.
 * @return true if the interface accepted them; false drops.
 */
typedef embed_bool (*protocore_if_send_fn)(embed_u8 if_id, const embed_u8 *data, embed_u16 len, void *ctx);

/** @brief No interface. Reported by PhysicalNs::iface_at for an empty row. */
#define PROTOCORE_IF_NONE (-1)

/** @brief What an 802.11 bring-up takes: the station join, the softAP, and the radio-only start. */
typedef struct
{
    const char *ssid;     ///< SSID a join or a softAP names (IEEE 802.11-2020 9.4.2.2, <= 32 octets)
    const char *password; ///< WPA2 password of the network, or "" for a network with no encryption
    embed_u8 channel;     ///< channel a radio-only start pins (1..14); 0 leaves it to a capture layer
} PhysicalWifiArgs;

/** @brief Where a readout copies to. */
typedef struct
{
    embed_u8 *mac;     ///< receives a 6-octet hardware address (RFC 826 ar$hln = 6)
    char *text;        ///< receives the SSID, null-terminated
    embed_word cap;    ///< how much room text has
    protocore_ip *ip6; ///< receives the global unicast IPv6 address (RFC 4291 sec 2.5.4)
} PhysicalReadArgs;

/** @brief What the egress classifier judges: the live route and the two WiFi addresses. */
typedef struct
{
    embed_u32 egress_ip; ///< default-route IPv4, network byte order (RFC 791 app. B); 0 if no route
    embed_u32 sta_ip;    ///< station IPv4, network byte order; 0 if not associated
    embed_u32 ap_ip;     ///< softAP IPv4, network byte order; 0 if the softAP is down
} PhysicalRouteArgs;

/** @brief What names an interface in the registry, and the frame a send puts on it. */
typedef struct
{
    protocore_if_send_fn send; ///< how octets reach the interface being registered
    void *ctx;                 ///< what that callback is handed back
    const embed_u8 *data;      ///< the frame a send puts on the wire
    embed_u16 len;             ///< its length in octets
    protocore_if_kind kind;    ///< what the interface being registered is
    embed_u8 id;               ///< the interface a call acts on
    embed_u8 i;                ///< the registry row a lookup names
} PhysicalIfaceArgs;

/**
 * @brief Layer 1: link bring-up, what the live link reports, and the interfaces this device has.
 *
 * A caller sets the members a call takes, invokes it through ::Physical, and reads the outcome off
 * the same handle. Bring-up and readout run in the compiled backend; the registry rows and the
 * egress classifier are this module's own.
 *
 * @var PhysicalVars::wifi
 *                                what an 802.11 bring-up takes
 * @var PhysicalVars::read
 *                                where a readout copies to
 * @var PhysicalVars::route
 *                                what the egress classifier judges (RFC 1122 sec 3.3.1)
 * @var PhysicalVars::iface
 *                                what names an interface, and the frame a send puts on it
 * @var PhysicalVars::ok
 *                                a call's true/false outcome
 * @var PhysicalVars::if_kind
 *                                the interface kind a call reports
 * @var PhysicalVars::u32
 *                                an IPv4 a call reports, network byte order
 * @var PhysicalVars::ip
 *                                the same IPv4 as octets: ip[0] is the first octet of a.b.c.d (RFC 791 app. B)
 * @var PhysicalVars::n
 *                                the SSID length a readout wrote
 * @var PhysicalVars::u8
 *                                a channel or a registry count
 * @var PhysicalVars::i8
 *                                the RSSI a readout reports, dBm
 * @var PhysicalVars::i16
 *                                the interface id a registry row holds, or PROTOCORE_IF_NONE
 * @var PhysicalNs::wifi_init
 *                                  start the station join to the named AP
 * @var PhysicalNs::wifi_ready
 *                                  whether the station link is associated with an address
 * @var PhysicalNs::wifi_radio_init
 *                                  start the radio with no IP link, pinned to a channel
 * @var PhysicalNs::wifi_ap_init
 *                                  start the softAP alongside the station
 * @var PhysicalNs::wifi_ssid
 *                                  the associated SSID
 * @var PhysicalNs::wifi_channel
 *                                  the station channel
 * @var PhysicalNs::wifi_rssi
 *                                  the station RSSI
 * @var PhysicalNs::wifi_ap_ip
 *                                  the softAP IPv4
 * @var PhysicalNs::wifi_mac
 *                                  the station hardware address (RFC 826 ar$hln = 6)
 * @var PhysicalNs::eth_init
 *                                  start the wired link (RFC 894)
 * @var PhysicalNs::eth_ready
 *                                  whether the wired link is up with an address
 * @var PhysicalNs::ip6_init
 *                                  enable dual IP layer operation (RFC 4213 sec 2)
 * @var PhysicalNs::ip6_global
 *                                  the global unicast IPv6 address (RFC 4291 sec 2.5.4)
 * @var PhysicalNs::ip6_ready
 *                                  whether a global unicast address is configured (RFC 4862)
 * @var PhysicalNs::egress
 *                                  which interface carries outbound traffic (RFC 1122 sec 3.3.1.2)
 * @var PhysicalNs::egress_ip
 *                                  that interface's IPv4
 * @var PhysicalNs::egress_mac
 *                                  that interface's hardware address
 * @var PhysicalNs::classify_ip
 *                                  map a route's IPv4 to the interface it belongs to
 * @var PhysicalNs::iface_add
 *                                  register an interface and how to send on it
 * @var PhysicalNs::iface_reset
 *                                  forget every interface
 * @var PhysicalNs::iface_present
 *                                  whether the named id is registered
 * @var PhysicalNs::iface_kind
 *                                  what the named id is
 * @var PhysicalNs::iface_at
 *                                  the id held in a registry row
 * @var PhysicalNs::iface_count
 *                                  registered interfaces
 * @var PhysicalNs::iface_send
 *                                  put the held frame on the named id
 */
typedef struct
{
    PhysicalWifiArgs wifi;
    PhysicalReadArgs read;
    PhysicalRouteArgs route;
    PhysicalIfaceArgs iface;
    embed_bool ok;
    protocore_if_kind if_kind;
    union {
        embed_u32 u32;
        embed_u8 ip[4];
    };
    embed_word n;
    embed_u8 u8;
    embed_i8 i8;
    embed_i16 i16;
} PhysicalVars;

/** @brief The operands and the outcome. */
extern PhysicalVars PhysicalV;

/** @brief The entries. */
typedef struct
{
    void (*const wifi_init)(const embed_u8 *work);
    void (*const wifi_ready)(const embed_u8 *work);
    void (*const wifi_radio_init)(const embed_u8 *work);
    void (*const wifi_ap_init)(const embed_u8 *work);
    void (*const wifi_ssid)(const embed_u8 *work);
    void (*const wifi_channel)(const embed_u8 *work);
    void (*const wifi_rssi)(const embed_u8 *work);
    void (*const wifi_ap_ip)(const embed_u8 *work);
    void (*const wifi_mac)(const embed_u8 *work);
    void (*const eth_init)(const embed_u8 *work);
    void (*const eth_ready)(const embed_u8 *work);
    void (*const ip6_init)(const embed_u8 *work);
    void (*const ip6_global)(const embed_u8 *work);
    void (*const ip6_ready)(const embed_u8 *work);
    void (*const egress)(const embed_u8 *work);
    void (*const egress_ip)(const embed_u8 *work);
    void (*const egress_mac)(const embed_u8 *work);
    void (*const classify_ip)(const embed_u8 *work);
    void (*const iface_add)(embed_u8 *work);
    void (*const iface_reset)(embed_u8 *work);
    void (*const iface_present)(embed_u8 *work);
    void (*const iface_kind)(embed_u8 *work);
    void (*const iface_at)(embed_u8 *work);
    void (*const iface_count)(embed_u8 *work);
    void (*const iface_send)(embed_u8 *work);
} PhysicalNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in PhysicalV, or a region of the borrow at a fixed offset.
void protocore_physical_wifi_init(const embed_u8 *work);
void protocore_physical_wifi_ready(const embed_u8 *work);
void protocore_physical_wifi_radio_init(const embed_u8 *work);
void protocore_physical_wifi_ap_init(const embed_u8 *work);
void protocore_physical_wifi_ssid(const embed_u8 *work);
void protocore_physical_wifi_channel(const embed_u8 *work);
void protocore_physical_wifi_rssi(const embed_u8 *work);
void protocore_physical_wifi_ap_ip(const embed_u8 *work);
void protocore_physical_wifi_mac(const embed_u8 *work);
void protocore_physical_eth_init(const embed_u8 *work);
void protocore_physical_eth_ready(const embed_u8 *work);
void protocore_physical_ip6_init(const embed_u8 *work);
void protocore_physical_ip6_global(const embed_u8 *work);
void protocore_physical_ip6_ready(const embed_u8 *work);
void protocore_physical_egress(const embed_u8 *work);
void protocore_physical_egress_ip(const embed_u8 *work);
void protocore_physical_egress_mac(const embed_u8 *work);
void protocore_physical_classify_ip(const embed_u8 *work);
void protocore_physical_iface_add(embed_u8 *work);
void protocore_physical_iface_reset(embed_u8 *work);
void protocore_physical_iface_present(embed_u8 *work);
void protocore_physical_iface_kind(embed_u8 *work);
void protocore_physical_iface_at(embed_u8 *work);
void protocore_physical_iface_count(embed_u8 *work);
void protocore_physical_iface_send(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Physical.wifi_init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const PhysicalNs Physical __attribute__((unused)) = {
    .wifi_init = protocore_physical_wifi_init,
    .wifi_ready = protocore_physical_wifi_ready,
    .wifi_radio_init = protocore_physical_wifi_radio_init,
    .wifi_ap_init = protocore_physical_wifi_ap_init,
    .wifi_ssid = protocore_physical_wifi_ssid,
    .wifi_channel = protocore_physical_wifi_channel,
    .wifi_rssi = protocore_physical_wifi_rssi,
    .wifi_ap_ip = protocore_physical_wifi_ap_ip,
    .wifi_mac = protocore_physical_wifi_mac,
    .eth_init = protocore_physical_eth_init,
    .eth_ready = protocore_physical_eth_ready,
    .ip6_init = protocore_physical_ip6_init,
    .ip6_global = protocore_physical_ip6_global,
    .ip6_ready = protocore_physical_ip6_ready,
    .egress = protocore_physical_egress,
    .egress_ip = protocore_physical_egress_ip,
    .egress_mac = protocore_physical_egress_mac,
    .classify_ip = protocore_physical_classify_ip,
    .iface_add = protocore_physical_iface_add,
    .iface_reset = protocore_physical_iface_reset,
    .iface_present = protocore_physical_iface_present,
    .iface_kind = protocore_physical_iface_kind,
    .iface_at = protocore_physical_iface_at,
    .iface_count = protocore_physical_iface_count,
    .iface_send = protocore_physical_iface_send,
};

/**
 * @brief The PROTOCORE_PHYSICAL_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_physical_span(void);

/** @brief Physical.wifi_ready as an expression, for a bring-up loop to wait on. */
EMBED_INLINE embed_bool protocore_physical_wifi_up(void)
{
    Physical.wifi_ready(protocore_physical_span());
    return PhysicalV.ok;
}

/** @brief Physical.eth_ready as an expression, for a bring-up loop to wait on. */
EMBED_INLINE embed_bool protocore_physical_eth_up(void)
{
    Physical.eth_ready(protocore_physical_span());
    return PhysicalV.ok;
}

/** @brief Physical.egress_ip as an expression: the address a sketch prints once its link is up. */
EMBED_INLINE embed_u32 protocore_physical_egress_ipv4(void)
{
    Physical.egress_ip(protocore_physical_span());
    return PhysicalV.u32;
}

/** @brief Physical.egress as an expression: the kind of interface the default route leaves on. */
EMBED_INLINE protocore_if_kind protocore_physical_egress_kind(void)
{
    Physical.egress(protocore_physical_span());
    return PhysicalV.if_kind;
}

/** @brief Physical.wifi_rssi as an expression: the station's received signal strength, in dBm. */
EMBED_INLINE embed_i8 protocore_physical_rssi(void)
{
    Physical.wifi_rssi(protocore_physical_span());
    return PhysicalV.i8;
}

/** @brief Physical.wifi_channel as an expression: the 802.11 channel the radio is on. */
EMBED_INLINE embed_u8 protocore_physical_channel(void)
{
    Physical.wifi_channel(protocore_physical_span());
    return PhysicalV.u8;
}

/** @brief Physical.wifi_ap_ip as an expression: the softAP IPv4, network byte order; 0 if it is down. */
EMBED_INLINE embed_u32 protocore_physical_ap_ipv4(void)
{
    Physical.wifi_ap_ip(protocore_physical_span());
    return PhysicalV.u32;
}

EMBED_END_DECLS

#endif
