// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_net.h
 * @brief The stack task of idemIP: its start, its pass, its address, and the link that each platform supplies.
 *
 * idemip_answers.h holds the protocore_net_* calls. This header holds the calls between the stack task and the
 * platform. The platform supplies one link driver. The stack task binds interface 0 to it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_VENDOR_IDEMIP_NET_H
#define PROTOCORE_VENDOR_IDEMIP_NET_H

#include "protocore_config.h"

#include "src/ethernet/phy.h" // IdemIpPhyDriver, and the counts of idemip_config.h

EMBED_BEGIN_DECLS

/** @brief The buffers that protocore_net_pbuf_alloc gives out at one time. */
#ifndef PROTOCORE_NET_PBUFS
#define PROTOCORE_NET_PBUFS 2u
#endif

/**
 * @brief 1 where the interface identifier of each IPv6 address is the RFC 2464 sec 4 EUI-64 of the MAC. 0 forms each
 *        one by RFC 7217, which RFC 8064 sec 3 makes the default. RFC 7217 sec 5 asks for this choice.
 */
#ifndef PROTOCORE_NET_IID_EUI64
#define PROTOCORE_NET_IID_EUI64 0
#endif

/**
 * @brief The file at the root of the mounted store that keeps the RFC 7217 sec 5 secret key across reboots. Where the
 *        mount seam holds no store, the key serves until the next reboot. The stack writes it at the first pass after
 *        a mount.
 */
#ifndef PROTOCORE_NET_IID_KEY_FILE
#define PROTOCORE_NET_IID_KEY_FILE "ipv6_iid.key"
#endif

/**
 * @brief The link driver of interface 0. The platform defines it.
 *
 * The driver gives the receive frames to the stack task through rx_claim and takes them back through
 * rx_release. A driver whose frames arrive in another task calls ::protocore_net_link_notify for each one.
 */
const IdemIpPhyDriver *protocore_net_link_driver(void);

/**
 * @brief The receive frames of interface 0: IDEMIP_RX_DESCRIPTORS buffers of IDEMIP_DMA_BUF_STRIDE octets.
 *
 * The link driver writes each received frame into a free one of these and gives it out through rx_claim. Dma
 * finds the descriptor of a frame by its buffer.
 */
embed_u8 *protocore_net_rx_frames(void);

/** @brief The transmit frames of interface 0: IDEMIP_TX_DESCRIPTORS buffers of IDEMIP_DMA_BUF_STRIDE octets. */
embed_u8 *protocore_net_tx_frames(void);

/**
 * @brief Take the cells of idemIP, clear and bind each unit, and start the stack task.
 *
 * A target with a scheduler starts the task on core 0. A target with no scheduler starts no task. The caller
 * then runs ::protocore_net_pass in its own loop. A second call does nothing.
 *
 * @return EMBED_TRUE when the stack runs
 */
embed_bool protocore_net_start(void);

/**
 * @brief Drop each connection, each binding and the lease, and bind each unit again. The address of interface 0 goes
 *        too. False where the stack did not start.
 */
embed_bool protocore_net_reset(void);

/** @brief One pass of the stack: the posted calls, the tick of idemIP, and the TCP timers. */
void protocore_net_pass(void);

/**
 * @brief The wait until the next ::protocore_net_pass, 1 to PROTOCORE_NET_PASS_TICKS. A caller with a loop of its own
 *        can sleep for this time. A frame that comes in ends the sleep.
 */
embed_u32 protocore_net_pass_wait(void);

/** @brief Tell the stack task that a frame arrived. The receive path of the link calls this. */
void protocore_net_link_notify(void);

/**
 * @brief Give interface 0 its IPv4 address, in host order. A gateway of 0 is none.
 *
 * The call runs in the stack task. An address of 0 takes the address away. RFC 5227 sec 2.1 probes a new address
 * before interface 0 uses it. Thus ::protocore_net_get_addr4 reports the address after the first ARP Announcement,
 * one to seven seconds after the call. A conflict takes the address away again.
 *
 * @return EMBED_FALSE where the stack did not start, or where the interface must not hold the address
 */
embed_bool protocore_net_set_addr4(embed_u32 address, embed_u32 netmask, embed_u32 gateway);

/** @brief The IPv4 address, mask and gateway of interface 0, in host order. False when it has no address. */
embed_bool protocore_net_get_addr4(embed_u32 *address, embed_u32 *netmask, embed_u32 *gateway);

/** @brief The RFC 4862 sec 2 states of an IPv6 address, as ::protocore_net_get_addr6 reports them. */
#define PROTOCORE_NET_ADDR6_TENTATIVE 1u
#define PROTOCORE_NET_ADDR6_PREFERRED 2u
#define PROTOCORE_NET_ADDR6_DEPRECATED 3u
#define PROTOCORE_NET_ADDR6_DUPLICATE 4u

/**
 * @brief The IPv6 address in entry @p slot of interface 0, and its state, a PROTOCORE_NET_ADDR6_* value.
 *
 * @return EMBED_TRUE where the entry holds an address
 */
embed_bool protocore_net_get_addr6(embed_u8 slot, protocore_net_ip *address, embed_u8 *state);

/**
 * @brief The block of the TCP connection from @p local_port to @p remote_port. EMBED_NULL where no connection holds the
 *        pair.
 */
protocore_pcb *protocore_net_tcp_find(embed_u16 local_port, embed_u16 remote_port);

/**
 * @brief The first UDP binding of @p local_port. EMBED_NULL where no binding holds the port.
 */
protocore_udp_pcb *protocore_net_udp_find(embed_u16 local_port);

EMBED_END_DECLS

#endif // PROTOCORE_VENDOR_IDEMIP_NET_H
