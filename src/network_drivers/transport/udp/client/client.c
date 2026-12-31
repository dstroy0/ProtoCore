// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file client.c
 * @brief Layer 4 UDP send side. See client.h.
 *
 * One outbound control block, which the first send creates. `sendto()` marshals onto the stack thread,
 * and sends the bytes of the caller from where they are.
 */

#include "protocore_config.h" // the entry point: the gate below

#if PROTOCORE_ENABLE_UDP

#include "network_drivers/transport/udp/client/client.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#include "config/platform/platform.h"                    // The UDP of the stack, under the names of this library.
#include "network_drivers/transport/diffserv/diffserv.h" // The DSCP mark, when DiffServ is on.
#include "network_drivers/transport/net_addr/net_addr.h" // NetAddr: the address of the stack as a protocore_ip.
#include "proximus_operor/proximus_operor.h"             // proxim.read: the bytes of the caller into the pbuf.

EMBED_BEGIN_DECLS

/**
 * @brief The compile-time storage of the send side: the one control block of every datagram.
 *
 * The first send opens it, in the thread that owns it.
 */
struct UdpClientStorage
{
    protocore_udp_pcb *out;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define UDP_CLIENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(UDP_CLIENT_OFF_CTX + EMBED_SIZEOF(struct UdpClientStorage) <= PROTOCORE_UDP_CLIENT_BORROW,
                    "PROTOCORE_UDP_CLIENT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define UDP_CLIENT_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct UdpClientStorage *)(const void *)((w) + UDP_CLIENT_OFF_CTX),                   \
        default: (struct UdpClientStorage *)(void *)((w) + UDP_CLIENT_OFF_CTX))

// The datagram, which goes to the stack thread by pointer. The buffer of the caller is the send buffer.
// Thus no copy goes into this, and it holds no storage of its own.
typedef struct
{
    protocore_net_call base;
    const protocore_ip *dst;
    const embed_u8 *data;
    embed_word len;
    embed_u16 port;
    embed_bool ok;
} protocore_udp_send_call;

// Put the configured UDP DSCP on the control block, on each send. Thus a change through
// DiffServ.set_udp() gets to the next datagram.
static void apply_dscp(const protocore_udp_pcb *pcb)
{
#if PROTOCORE_ENABLE_DIFFSERV
    embed_u8 dscp = protocore_diffserv_udp_dscp();
    if (pcb != EMBED_NULL && dscp != 0)
    {
        pcb->tos = protocore_tos_with_dscp(pcb->tos, dscp);
    }
#else
    (void)pcb;
#endif
}

// Take a pbuf, hand the bytes over, release it. Runs in the stack's thread only.
static embed_bool wire_send(const protocore_udp_pcb *pcb, const protocore_ip *a, embed_u16 port, const embed_u8 *data,
                            embed_word len)
{
    protocore_net_ip dst;
    if (!protocore_net_addr_from_ip(a, &dst))
    {
        return EMBED_FALSE; // a family that this stack cannot send to; refuse it before the pbuf alloc
    }
    protocore_pbuf *p = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, (embed_u16)len, PROTOCORE_NET_PBUF_RAM);
    if (p == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = (embed_u8 *)p->payload, .at = data, .size = len);
    protocore_net_err e = protocore_net_udp_sendto(pcb, p, &dst, port);
    protocore_net_pbuf_free(p);
    return e == PROTOCORE_NET_OK;
}

// The send, on the stack thread. The first use creates the control block here, in the thread that
// owns it. The stack sets this signature. Thus there is no borrow to take, and the function reads
// the span of the module.
static protocore_net_err send_do(protocore_net_call *c)
{
    protocore_udp_send_call *k = (protocore_udp_send_call *)c;
    embed_u8 *work = protocore_udp_client_span();
    struct UdpClientStorage *st = UDP_CLIENT_CTX(work);
    if (st->out == EMBED_NULL)
    {
        st->out = protocore_net_udp_new();
    }
    if (st->out == EMBED_NULL)
    {
        return PROTOCORE_NET_OK; // no control block: k->ok stays false and the caller still holds its bytes
    }
    apply_dscp(st->out);
    k->ok = wire_send(st->out, k->dst, k->port, k->data, k->len);
    return PROTOCORE_NET_OK;
}

// ---------------------------------------------------------------------------
// The bodies behind the table
// ---------------------------------------------------------------------------

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_UDP_CLIENT_BORROW persistent bytes
} UdpClientOwnCtx;
static UdpClientOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(udp_client_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_UDP_CLIENT_BORROW));
LocusCarcerum(udp_client_span_site, MMGR_MINIMUM_SECURITY(udp_client_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_udp_client_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&udp_client_span_site.udp_client_span_cells,
                                                                PROTOCORE_UDP_CLIENT_BORROW);
    }
    return s_own.borrow;
}

void protocore_udp_client_sendto(const embed_u8 *work)
{
    (void)work;
    if (UdpClientV.data == EMBED_NULL || UdpClientV.len == 0 || UdpClientV.len > PROTOCORE_UDP_RX_BUF_SIZE ||
        UdpClientV.dst == EMBED_NULL || UdpClientV.dst->family == PROTOCORE_IP_NONE)
    {
        UdpClientV.ok = EMBED_FALSE;
        return;
    }
    // The marshal is synchronous. Thus this outlives the call and carries its answer back.
    protocore_udp_send_call k = {{0},        UdpClientV.dst, UdpClientV.data, UdpClientV.len, UdpClientV.dst_port,
                                 EMBED_FALSE};
    (void)protocore_net_call_marshal(send_do, &k.base);
    UdpClientV.ok = k.ok;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
UdpClientVars UdpClientV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_UDP
