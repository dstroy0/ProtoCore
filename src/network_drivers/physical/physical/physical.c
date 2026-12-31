// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file physical.c
 * @brief Layer 1 (Physical) - the platform-neutral core: the handle, the registry, the classifier.
 *
 * Two things live here. The interface registry, which is this module's own state, and the egress
 * classifier, which maps a live default-route IPv4 to the interface it belongs to (RFC 1122
 * sec 3.3.1.2). Neither touches hardware.
 *
 * The L1 seam is defined by the backend, always: the vendor's driver on silicon, chosen by the
 * PROTOCORE_VENDOR_* selector, and the software backend in test/core_setup/hal/host/physical/ on
 * everything else. There is no third arm - a seam that answers nothing makes a mishandled link
 * indistinguishable from a working one.
 */

#include "network_drivers/physical/physical/physical.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

// ---------------------------------------------------------------------------
// The seam this module implements itself
// ---------------------------------------------------------------------------

// Map the live egress IP to the interface it belongs to.
protocore_if_kind protocore_net_classify_ip(embed_u32 egress_ip, embed_u32 sta_ip, embed_u32 ap_ip)
{
    if (egress_ip == 0)
    {
        return PROTOCORE_IF_ANY;
    }
    if (sta_ip != 0 && egress_ip == sta_ip)
    {
        return PROTOCORE_IF_WIFI_STA;
    }
    if (ap_ip != 0 && egress_ip == ap_ip)
    {
        return PROTOCORE_IF_WIFI_AP;
    }
    return PROTOCORE_IF_ETH; // a live route that is neither WiFi IP -> wired
}

// ---------------------------------------------------------------------------
// The layer's state: one registry row per interface the application registered, each carrying how
// to put octets on it. The forwarding plane reads this to fan a frame out; nothing else needs it.
// ---------------------------------------------------------------------------

// One registered interface: what it is, and the callback that puts octets on it.
typedef struct
{
    protocore_if_send_fn send; ///< how octets reach this interface
    void *ctx;                 ///< what that callback is handed back
    embed_u8 id;               ///< the id a caller names it by
    protocore_if_kind kind;    ///< what it is (RFC 894 wired, RFC 1042 IEEE 802 wireless, a bus, a radio)
    embed_bool used;           ///< the row holds an interface
} IfaceRow;

/**
 * @brief The layer's compile-time storage: the registry rows.
 *
 * All of it BSS. Thus an interface costs no heap and nothing lands on a task stack.
 */
struct PhysicalStorage
{
    IfaceRow row[PROTOCORE_PHY_MAX_IFACES];
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define PHYSICAL_OFF_CTX 0u
EMBED_STATIC_ASSERT(PHYSICAL_OFF_CTX + EMBED_SIZEOF(struct PhysicalStorage) <= PROTOCORE_PHYSICAL_BORROW,
                    "PROTOCORE_PHYSICAL_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define PHYSICAL_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct PhysicalStorage *)(const void *)((w) + PHYSICAL_OFF_CTX),                      \
        default: (struct PhysicalStorage *)(void *)((w) + PHYSICAL_OFF_CTX))

// ---------------------------------------------------------------------------
// Link bring-up and readout: each call sets the seam's arguments from the handle and puts the
// seam's answer back on it.
// ---------------------------------------------------------------------------

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_PHYSICAL_BORROW persistent bytes
} PhysicalOwnCtx;
static PhysicalOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(physical_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_PHYSICAL_BORROW));
LocusCarcerum(physical_span_site, MMGR_MINIMUM_SECURITY(physical_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_physical_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&physical_span_site.physical_span_cells,
                                                                PROTOCORE_PHYSICAL_BORROW);
    }
    return s_own.borrow;
}

void protocore_physical_wifi_init(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = init_wifi_physical(PhysicalV.wifi.ssid, PhysicalV.wifi.password);
}

void protocore_physical_wifi_ready(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = wifi_ready();
}

void protocore_physical_wifi_radio_init(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = init_wifi_radio_physical(PhysicalV.wifi.channel);
}

void protocore_physical_wifi_ap_init(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = init_wifi_ap_physical(PhysicalV.wifi.ssid, PhysicalV.wifi.password);
}

void protocore_physical_wifi_ssid(const embed_u8 *work)
{
    (void)work;
    PhysicalV.n = protocore_net_ssid(PhysicalV.read.text, PhysicalV.read.cap);
}

void protocore_physical_wifi_channel(const embed_u8 *work)
{
    (void)work;
    PhysicalV.u8 = protocore_net_channel();
}

void protocore_physical_wifi_rssi(const embed_u8 *work)
{
    (void)work;
    PhysicalV.i8 = protocore_net_rssi();
}

void protocore_physical_wifi_ap_ip(const embed_u8 *work)
{
    (void)work;
    PhysicalV.u32 = protocore_net_ap_ip();
}

void protocore_physical_wifi_mac(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = protocore_net_mac(PhysicalV.read.mac);
}

void protocore_physical_eth_init(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = init_eth_physical();
}

void protocore_physical_eth_ready(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = eth_ready();
}

void protocore_physical_ip6_init(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = init_ipv6_physical();
}

void protocore_physical_ip6_global(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = net_global_ipv6(PhysicalV.read.ip6);
}

void protocore_physical_ip6_ready(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = protocore_ipv6_ready();
}

void protocore_physical_egress(const embed_u8 *work)
{
    (void)work;
    PhysicalV.if_kind = protocore_net_egress();
}

void protocore_physical_egress_ip(const embed_u8 *work)
{
    (void)work;
    PhysicalV.u32 = protocore_net_egress_ip();
}

void protocore_physical_egress_mac(const embed_u8 *work)
{
    (void)work;
    PhysicalV.ok = protocore_net_egress_mac(PhysicalV.read.mac);
}

void protocore_physical_classify_ip(const embed_u8 *work)
{
    (void)work;
    PhysicalV.if_kind =
        protocore_net_classify_ip(PhysicalV.route.egress_ip, PhysicalV.route.sta_ip, PhysicalV.route.ap_ip);
}

// ---------------------------------------------------------------------------
// The interface registry
// ---------------------------------------------------------------------------

// The row holding the named id, or EMBED_NULL.
static IfaceRow *row_of(embed_u8 *work)
{
    for (embed_u8 i = 0; i < PROTOCORE_PHY_MAX_IFACES; i++)
    {
        if (PHYSICAL_CTX(work)->row[i].used && PHYSICAL_CTX(work)->row[i].id == PhysicalV.iface.id)
        {
            return &PHYSICAL_CTX(work)->row[i];
        }
    }
    return EMBED_NULL;
}

void protocore_physical_iface_add(embed_u8 *work)
{
    PhysicalV.ok = EMBED_FALSE;
    if (PhysicalV.iface.send == EMBED_NULL || row_of(work) != EMBED_NULL)
    {
        return;
    }
    for (embed_u8 i = 0; i < PROTOCORE_PHY_MAX_IFACES; i++)
    {
        if (PHYSICAL_CTX(work)->row[i].used)
        {
            continue;
        }
        PHYSICAL_CTX(work)->row[i].send = PhysicalV.iface.send;
        PHYSICAL_CTX(work)->row[i].ctx = PhysicalV.iface.ctx;
        PHYSICAL_CTX(work)->row[i].id = PhysicalV.iface.id;
        PHYSICAL_CTX(work)->row[i].kind = PhysicalV.iface.kind;
        PHYSICAL_CTX(work)->row[i].used = EMBED_TRUE;
        PhysicalV.ok = EMBED_TRUE;
        return;
    }
}

void protocore_physical_iface_reset(embed_u8 *work)
{
    // The used flag is the row: add writes every other field before setting it.
    for (embed_u8 i = 0; i < PROTOCORE_PHY_MAX_IFACES; i++)
    {
        PHYSICAL_CTX(work)->row[i].used = EMBED_FALSE;
    }
}

void protocore_physical_iface_present(embed_u8 *work)
{
    PhysicalV.ok = row_of(work) != EMBED_NULL;
}

void protocore_physical_iface_kind(embed_u8 *work)
{
    const IfaceRow *r = row_of(work);

    PhysicalV.if_kind = (r == EMBED_NULL) ? PROTOCORE_IF_ANY : r->kind;
}

void protocore_physical_iface_at(embed_u8 *work)
{
    const embed_u8 i = PhysicalV.iface.i;

    PhysicalV.i16 = PROTOCORE_IF_NONE;
    if (i >= PROTOCORE_PHY_MAX_IFACES || !PHYSICAL_CTX(work)->row[i].used)
    {
        return;
    }
    PhysicalV.i16 = (embed_i16)PHYSICAL_CTX(work)->row[i].id;
}

void protocore_physical_iface_count(embed_u8 *work)
{
    embed_u8 n = 0;

    for (embed_u8 i = 0; i < PROTOCORE_PHY_MAX_IFACES; i++)
    {
        if (PHYSICAL_CTX(work)->row[i].used)
        {
            n++;
        }
    }
    PhysicalV.u8 = n;
}

void protocore_physical_iface_send(embed_u8 *work)
{
    IfaceRow *r = row_of(work);

    PhysicalV.ok = EMBED_FALSE;
    if (r == EMBED_NULL)
    {
        return;
    }
    PhysicalV.ok = r->send(r->id, PhysicalV.iface.data, PhysicalV.iface.len, r->ctx);
}

// Designated. Thus a member's position in the struct does not decide what it binds to. The calls name
// the seam. Thus the handle reaches whichever backend the PROTOCORE_VENDOR_* selector compiled: the
// no-op definitions above, a part's backend under ports/<port>/, or a suite's mock.
/** @brief The operands and the outcome. */
PhysicalVars PhysicalV;
