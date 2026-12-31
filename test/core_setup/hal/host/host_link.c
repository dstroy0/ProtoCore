// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_link.c
 * @brief The host wire as the link driver of interface 0. See host_link.h.
 *
 * Each receive buffer of the stack is one loculus of an MMgr ring. A put holds the loculus with the buffer and the
 * length of the frame as its keepout. The byte stream of the ring carries the number of the buffer, in the order
 * the frames arrived. Dma gives a buffer back in any order, and the release drops its loculus. The frames that the
 * stack sends go on a second ring, each one a length and its octets, as the UDP server queues a datagram.
 */

#include "test/core_setup/hal/host/host_link.h"

#include "memoria_anularis/memoria_anularis.h" // The receive loculi and the two byte streams (anularis).
#include "memoria_operor/memoria_operor.h"     // The copy of a frame into its receive buffer (memor).
#include "ports/idemip/idemip_net.h"           // the frame buffers of the stack, and its link

// The host wire is the link of a host build, and a target has its own link driver.
#if !PROTOCORE_VENDOR_ESP

EMBED_BEGIN_DECLS

_Static_assert(IDEMIP_RX_DESCRIPTORS <= MMGR_RING_LOCULI,
               "each receive buffer is a loculus; raise MMGR_RING_LOCULI with the buffers");
_Static_assert(IDEMIP_RX_DESCRIPTORS <= 256u, "the byte stream carries the number of a receive buffer in one octet");

/** @brief The octets of one record on the send ring: its length, then the frame. */
#define HOST_LINK_SENT_HEADER ((embed_word)EMBED_SIZEOF(embed_u16))

/**
 * @brief The octets of the send ring: a power of two above PROTOCORE_HOST_LINK_FRAMES records of the longest frame.
 *
 * @note The ring keeps one octet back, and 2^15 is above 16 records of 1516 octets.
 */
#define HOST_LINK_SENT_BYTES 32768u
_Static_assert(HOST_LINK_SENT_BYTES > (PROTOCORE_HOST_LINK_FRAMES * (HOST_LINK_SENT_HEADER + IDEMIP_DMA_FRAME_MAX)),
               "the send ring holds PROTOCORE_HOST_LINK_FRAMES records of the longest frame");

// The receive ring: its loculi are the receive buffers, and its byte stream holds the number of each filled buffer.
// The stream has room for each buffer at once, and a power of two of octets.
static struct
{
    mmgr_ring ring;
    EMBED_ALIGN(MMGR_ALIGN_BYTES) embed_u8 order[2u * IDEMIP_RX_DESCRIPTORS];
} s_host_link_rx;

// The send ring and its octets: the frames that the stack sent, which the suite takes.
static mmgr_ring s_host_link_sent;
static embed_u8 s_host_link_sent_bytes[HOST_LINK_SENT_BYTES];

/** @brief The state of the wire. */
typedef struct
{
    embed_u32 tx_next;    ///< the transmit buffer that the next claim gives
    embed_u8 *tx_claimed; ///< the buffer of the last claim
    embed_bool down;      ///< a suite took the link down. The zero state and each reset leave it up.
    embed_bool rings_set; ///< both rings were laid
    embed_word rx_window; ///< the frames that the open pass can still claim
} HostLink;

// The suite resets it between cases.
static HostLink s_host_link;

static const embed_u8 HOST_LINK_MAC[6] = {0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u};

// Lays both rings once, and again at each reset. A fresh ring marks each loculus free and empties both streams.
static void host_link_rings_set(void)
{
    if (s_host_link.rings_set)
    {
        return;
    }
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &s_host_link_rx.ring, .buf = s_host_link_rx.order,
                     .capacity = EMBED_SIZEOF(s_host_link_rx.order), .segment_count = 1u);
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &s_host_link_sent, .buf = s_host_link_sent_bytes,
                     .capacity = EMBED_SIZEOF(s_host_link_sent_bytes), .segment_count = 1u);
    s_host_link.rings_set = EMBED_TRUE;
}

embed_bool protocore_host_link_put(const embed_u8 *frame, embed_word len)
{
    host_link_rings_set();
    if (frame == EMBED_NULL || len == 0u || len > IDEMIP_DMA_FRAME_MAX)
    {
        return EMBED_FALSE;
    }
    // The first free buffer, as in the allocation of the connection pool. It must be free and have no hold.
#if IDEMIP_RX_DESCRIPTORS < EMBED_WORD_BITS
    const embed_word buffers = ((embed_word)1u << IDEMIP_RX_DESCRIPTORS) - 1u;
#else
    const embed_word buffers = ~(embed_word)0u;
#endif
    const embed_word ready = EMBED_CALL(anularis.loculus_ready, AnularisCfg, .ring = &s_host_link_rx.ring);
    const embed_iword slot = EMBED_CALL(anularis.loculus_next, AnularisCfg, .mask = ready & buffers);
    if (slot < 0)
    {
        return EMBED_FALSE;
    }
    // Explicit cast widens the index, which the test above holds at 0 or above
    embed_u8 *const buffer = protocore_net_rx_frames() + ((embed_word)slot * IDEMIP_DMA_BUF_STRIDE);
    // Explicit cast widens the index, which the test above holds at 0 or above
    const embed_bool held = EMBED_CALL(anularis.loculus_hold, AnularisCfg, .ring = &s_host_link_rx.ring,
                                       .index = (embed_word)slot, .src = buffer, .bytes = len);
    if (!held)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buffer, .src = frame, .bytes = len);
    // Explicit cast narrows the index, which IDEMIP_RX_DESCRIPTORS holds below 256
    const embed_u8 number = (embed_u8)slot;
    return EMBED_CALL(anularis.put, AnularisCfg, .ring = &s_host_link_rx.ring, .src = &number, .bytes = 1u);
}

embed_word protocore_host_link_take(embed_u8 *out, embed_word cap)
{
    host_link_rings_set();
    if (out == EMBED_NULL ||
        EMBED_CALL(anularis.available, AnularisCfg, .ring = &s_host_link_sent) < HOST_LINK_SENT_HEADER)
    {
        return 0u;
    }
    embed_u16 len = 0u;
    EMBED_CALL(anularis.peek, AnularisCfg, .ring = &s_host_link_sent, .dst = (embed_u8 *)&len,
               .bytes = HOST_LINK_SENT_HEADER, .offset = 0u);
    EMBED_CALL(anularis.consume, AnularisCfg, .ring = &s_host_link_sent, .bytes = HOST_LINK_SENT_HEADER);
    const embed_word taken = len < cap ? len : cap;
    (void)EMBED_CALL(anularis.read, AnularisCfg, .ring = &s_host_link_sent, .dst = out, .bytes = taken);
    // A frame longer than the room of the caller loses its tail, and the next record starts after it.
    EMBED_CALL(anularis.consume, AnularisCfg, .ring = &s_host_link_sent, .bytes = (embed_word)len - taken);
    return taken;
}

void protocore_host_link_set_up(embed_bool up)
{
    s_host_link.down = (embed_bool)!up;
}

const embed_u8 *protocore_host_link_mac(void)
{
    return HOST_LINK_MAC;
}

void protocore_host_link_reset(void)
{
    s_host_link = (HostLink){0};
    host_link_rings_set();
}

static IdemIpPhyLink host_link_state(void)
{
    const embed_bool up = (embed_bool)!s_host_link.down;
    const IdemIpPhyLink state = {
        .speed = up ? IDEMIP_PHY_SPEED_100 : IDEMIP_PHY_SPEED_NONE, .full_duplex = up, .up = up};
    return state;
}

// The stream holds one octet for each filled buffer. Thus its count is the count of the frames that the pass can claim.
static void host_link_rx_open(void)
{
    host_link_rings_set();
    s_host_link.rx_window = EMBED_CALL(anularis.available, AnularisCfg, .ring = &s_host_link_rx.ring);
}

static embed_word host_link_rx_claim(const embed_u8 **frame)
{
    if (s_host_link.rx_window == 0u)
    {
        return 0u;
    }
    s_host_link.rx_window--;
    embed_u8 number = 0u;
    const embed_bool filled = EMBED_CALL(anularis.read_byte, AnularisCfg, .ring = &s_host_link_rx.ring, .dst = &number);
    if (!filled)
    {
        return 0u;
    }
    const mmgr_ring_span *const held =
        EMBED_CALL(anularis.loculus_keepout, AnularisCfg, .ring = &s_host_link_rx.ring, .index = number);
    *frame = held->buf;
    return held->bytes;
}

static void host_link_rx_release(const embed_u8 *frame)
{
    const embed_word slot = (embed_word)(frame - protocore_net_rx_frames()) / IDEMIP_DMA_BUF_STRIDE;
    EMBED_CALL(anularis.loculus_drop, AnularisCfg, .ring = &s_host_link_rx.ring, .index = slot);
}

static embed_u8 *host_link_tx_claim(embed_word len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE)
    {
        return EMBED_NULL;
    }
    const embed_u32 slot = s_host_link.tx_next % IDEMIP_TX_DESCRIPTORS;
    s_host_link.tx_next++;
    s_host_link.tx_claimed = protocore_net_tx_frames() + ((embed_word)slot * IDEMIP_DMA_BUF_STRIDE);
    return s_host_link.tx_claimed;
}

static embed_bool host_link_tx_commit(embed_word len)
{
    host_link_rings_set();
    // A link that is down carries no frame. The commit refuses it, and the send of the stack fails.
    if (s_host_link.tx_claimed == EMBED_NULL || s_host_link.down || len > IDEMIP_DMA_FRAME_MAX ||
        EMBED_CALL(anularis.vacant, AnularisCfg, .ring = &s_host_link_sent) < (HOST_LINK_SENT_HEADER + len))
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the length, which the test above holds at IDEMIP_DMA_FRAME_MAX
    const embed_u16 record = (embed_u16)len;
    (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &s_host_link_sent, .src = (const embed_u8 *)&record,
                     .bytes = HOST_LINK_SENT_HEADER);
    return EMBED_CALL(anularis.put, AnularisCfg, .ring = &s_host_link_sent, .src = s_host_link.tx_claimed,
                      .bytes = len);
}

static const embed_u8 *host_link_mac(void)
{
    return HOST_LINK_MAC;
}

static void host_link_cache(const void *p, embed_word len)
{
    (void)p;
    (void)len;
}

static embed_bool host_link_mdio_read(embed_u8 phy_addr, embed_u8 reg, embed_u16 *out)
{
    (void)phy_addr;
    (void)reg;
    (void)out;
    return EMBED_FALSE;
}

static embed_bool host_link_mdio_write(embed_u8 phy_addr, embed_u8 reg, embed_u16 val)
{
    (void)phy_addr;
    (void)reg;
    (void)val;
    return EMBED_FALSE;
}

static const IdemIpPhyDriver s_host_driver = {
    .link = host_link_state,
    .mac = host_link_mac,
    .rx_claim = host_link_rx_claim,
    .rx_open = host_link_rx_open,
    .rx_release = host_link_rx_release,
    .tx_claim = host_link_tx_claim,
    .tx_commit = host_link_tx_commit,
    .cache_invalidate = host_link_cache,
    .cache_clean = host_link_cache,
    .mdio_read = host_link_mdio_read,
    .mdio_write = host_link_mdio_write,
};

const IdemIpPhyDriver *protocore_net_link_driver(void)
{
    return &s_host_driver;
}

EMBED_END_DECLS

#endif // !PROTOCORE_VENDOR_ESP
