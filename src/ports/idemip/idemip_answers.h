// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_answers.h
 * @brief The idemIP answer to the protocore_net_* calls: the TCP, UDP, packet buffer and address calls.
 *
 * idemIP is the TCP/IP stack of each target. One task owns each unit of idemIP. That task drains each
 * receive ring, runs the tick of idemIP and acts on each decision of idemIP. It calls the callbacks that the
 * transport sets on a control block. On a target with a
 * scheduler, the task runs on core 0, beside the radio.
 *
 * A call from another task goes to the stack task through protocore_net_call_marshal. The caller waits
 * until the stack task runs the call. A call from the stack task runs at once.
 *
 * An address is ::protocore_ip, the form of idemIP: the IP version and 16 octets in network order. A
 * packet buffer names
 * the segment text in the receive buffer of the link. protocore_net_pbuf_free gives that buffer back.
 *
 * The platform answer includes this header. The source of this module reads idemIP. This header reads
 * only the counts of idemIP, because a sketch includes it and idemIP has names that ProtoCore also has.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_VENDOR_IDEMIP_ANSWERS_H
#define PROTOCORE_VENDOR_IDEMIP_ANSWERS_H

#include "embed_atomic.h"              // embed_atomic_u32: the done word of a marshaled call
#include "embed_types.h"               // the widths of the values
#include "shared/ip/ip_form/ip_form.h" // protocore_ip: the address of the stack

#ifdef __cplusplus
extern "C"
{
#endif

    // ---------------------------------------------------------------------------
    // The address
    // ---------------------------------------------------------------------------

    /** @brief The address of the stack is ::protocore_ip, the form of idemIP. No call converts it. */
    typedef protocore_ip protocore_net_ip;

#define PROTOCORE_NET_TYPE_ANY PROTOCORE_IP_NONE
#define PROTOCORE_NET_TYPE_V4 PROTOCORE_IP_V4
#define PROTOCORE_NET_TYPE_V6 PROTOCORE_IP_V6

    /** @brief The unspecified address, of each version. It names each local address. */
    static inline const protocore_net_ip *protocore_net_any(void)
    {
        static const protocore_net_ip any = {PROTOCORE_IP_NONE, {0}};
        return &any;
    }
#define PROTOCORE_NET_ADDR_ANY protocore_net_any()
#define PROTOCORE_NET_ADDR_ANY4 protocore_net_any()
#define PROTOCORE_NET_ADDR_ANY4_P protocore_net_any()

    // Functions, and not macros. Thus the test for EMBED_NULL applies to a pointer value, and a caller can give the
    // address of a local.

    /** @brief EMBED_TRUE when @p a is an IPv4 address. A EMBED_NULL address is not one. */
    static inline embed_bool protocore_net_ip_is_v4(const protocore_net_ip *a)
    {
        return (embed_bool)(a != EMBED_NULL && a->family == PROTOCORE_IP_V4);
    }

    /** @brief EMBED_TRUE when @p a is an IPv6 address. A EMBED_NULL address is not one. */
    static inline embed_bool protocore_net_ip_is_v6(const protocore_net_ip *a)
    {
        return (embed_bool)(a != EMBED_NULL && a->family == PROTOCORE_IP_V6);
    }

#define protocore_net_ip_as_v4(a) (a)
#define protocore_net_ip_as_v6(a) (a)
#define protocore_net_ip6_bytes(a) ((const embed_u8 *)(a)->bytes)
#define protocore_net_ip6_wbytes(a) ((embed_u8 *)(a)->bytes)
#define protocore_net_ip6_mark(a) ((a)->family = PROTOCORE_IP_V6)

    /** @brief The four octets of an IPv4 address as a word whose memory holds them in network order. */
    static inline embed_u32 protocore_net_ip4_u32(const protocore_net_ip *a)
    {
        embed_u32 word = 0u;
        if (a == EMBED_NULL)
        {
            return 0u;
        }
        embed_u8 *const octet = (embed_u8 *)&word;
        octet[0] = a->bytes[0];
        octet[1] = a->bytes[1];
        octet[2] = a->bytes[2];
        octet[3] = a->bytes[3];
        return word;
    }

    /** @brief Write the IPv4 address b0.b1.b2.b3 into @p a. The twelve octets after it are zero. */
    static inline void protocore_net_ip4_set(protocore_net_ip *a, embed_u8 b0, embed_u8 b1, embed_u8 b2, embed_u8 b3)
    {
        if (a == EMBED_NULL)
        {
            return;
        }
        const protocore_net_ip v4 = {PROTOCORE_IP_V4, {b0, b1, b2, b3}};
        *a = v4;
    }

    /** @brief Read the address text @p s into @p out. False where the text is not an address. */
    int protocore_net_ip_parse(const char *s, protocore_net_ip *out);

    /** @brief Write the text of @p a into @p buf, @p cap octets with the terminator, and return @p buf. */
    char *protocore_net_ip_print(const protocore_net_ip *a, char *buf, int cap);

    // ---------------------------------------------------------------------------
    // The packet buffer and the result codes
    // ---------------------------------------------------------------------------

#define PROTOCORE_NET_PBUF_TRANSPORT 0
#define PROTOCORE_NET_PBUF_RAM 0

    /**
     * @brief One run of octets. A received run names the segment text in the receive buffer of the link.
     *
     * @var protocore_pbuf::next    the next run of the same packet, EMBED_NULL at the last one
     * @var protocore_pbuf::payload the first octet of this run
     * @var protocore_pbuf::tot_len the octets of this run and each run after it
     * @var protocore_pbuf::len     the octets of this run
     */
    typedef struct protocore_pbuf
    {
        struct protocore_pbuf *next;
        void *payload;
        embed_u16 tot_len;
        embed_u16 len;
    } protocore_pbuf;

    typedef embed_i8 protocore_net_err;

#define PROTOCORE_NET_OK 0
#define PROTOCORE_NET_ERR_MEM (-1)
#define PROTOCORE_NET_ERR_BUF (-2)
#define PROTOCORE_NET_ERR_INPROGRESS (-5)
#define PROTOCORE_NET_ERR_VAL (-6)
#define PROTOCORE_NET_ERR_USE (-8)
#define PROTOCORE_NET_ERR_CONN (-11)
#define PROTOCORE_NET_ERR_ABRT (-13)
#define PROTOCORE_NET_ERR_RST (-14)
#define PROTOCORE_NET_ERR_CLSD (-15)
#define PROTOCORE_NET_ERR_ARG (-16)

#define PROTOCORE_NET_WRITE_COPY 0x01
#define PROTOCORE_NET_OPT_REUSEADDR 0x04

    // ---------------------------------------------------------------------------
    // The control blocks
    // ---------------------------------------------------------------------------

    typedef struct protocore_pcb protocore_pcb;
    typedef struct protocore_udp_pcb protocore_udp_pcb;

    typedef protocore_net_err (*protocore_net_recv_fn)(void *, protocore_pcb *, protocore_pbuf *, protocore_net_err);
    typedef protocore_net_err (*protocore_net_sent_fn)(void *, protocore_pcb *, embed_u16);
    typedef protocore_net_err (*protocore_net_accept_fn)(void *, protocore_pcb *, protocore_net_err);
    typedef protocore_net_err (*protocore_net_connect_fn)(void *, protocore_pcb *, protocore_net_err);
    typedef void (*protocore_net_err_fn)(void *, protocore_net_err);
    typedef void (*protocore_net_udp_recv_fn)(void *, protocore_udp_pcb *, protocore_pbuf *, const protocore_net_ip *,
                                              embed_u16);

    /**
     * @brief The control block of one TCP connection or one listener. It names one TCB or one listener of
     *        idemIP, and it holds the callbacks that the transport set.
     *
     * @var protocore_pcb::tos          the DS field that the segments of the connection carry
     * @var protocore_pcb::ttl          the TTL that the segments of the connection carry (RFC 9293 MUST-49)
     * @var protocore_pcb::local_port   the local port
     * @var protocore_pcb::remote_port  the remote port, 0 for a listener
     * @var protocore_pcb::local_ip     the local address
     * @var protocore_pcb::remote_ip    the remote address
     * @var protocore_pcb::so_options   the PROTOCORE_NET_OPT_* set
     * @var protocore_pcb::snd_queuelen the segments that the peer did not acknowledge
     * @var protocore_pcb::arg          the first argument of each callback
     * @var protocore_pcb::on_recv      the text, or the FIN as a EMBED_NULL buffer
     * @var protocore_pcb::on_sent      the octets that the peer acknowledged
     * @var protocore_pcb::on_accept    a connection that a listener took
     * @var protocore_pcb::on_connect   the SYN of an active OPEN got its answer
     * @var protocore_pcb::on_err       the connection went away. The block is free when the call runs.
     * @var protocore_pcb::index        the TCB, or the IPv4 listener of idemIP
     * @var protocore_pcb::index6       the IPv6 listener of idemIP. A listener takes both IP versions, and so it holds
     * one listener of each version. The value is 0xFFFF where the block holds none.
     * @var protocore_pcb::kind         free, a connection or a listener
     */
    struct protocore_pcb
    {
        embed_u8 tos;
        embed_u8 ttl;
        embed_u16 local_port;
        embed_u16 remote_port;
        protocore_net_ip local_ip;
        protocore_net_ip remote_ip;
        embed_u32 so_options;
        embed_u16 snd_queuelen;
        void *arg;
        protocore_net_recv_fn on_recv;
        protocore_net_sent_fn on_sent;
        protocore_net_accept_fn on_accept;
        protocore_net_connect_fn on_connect;
        protocore_net_err_fn on_err;
        embed_u16 index;
        embed_u16 index6;
        embed_u8 kind;
    };

    /**
     * @brief The control block of one UDP binding. It names one entry of the UdpPcb unit of idemIP.
     *
     * @var protocore_udp_pcb::tos           the DS field that the datagrams of the binding carry
     * @var protocore_udp_pcb::multicast_ttl the TTL, or the IPv6 Hop Limit, of a datagram to a group. It is 1 when the
     *                                       block opens (RFC 1112 sec 6.1, RFC 3493 sec 5.2).
     * @var protocore_udp_pcb::local_port    the local port
     * @var protocore_udp_pcb::arg           the first argument of the callback
     * @var protocore_udp_pcb::on_recv       one datagram for the binding
     * @var protocore_udp_pcb::so_options    the PROTOCORE_NET_OPT_* set
     * @var protocore_udp_pcb::index         the IPv4 entry of idemIP
     * @var protocore_udp_pcb::index6        the IPv6 entry of idemIP. One block takes both versions, and so it holds
     * one entry of each.
     * @var protocore_udp_pcb::in_use        the block names an entry
     */
    struct protocore_udp_pcb
    {
        embed_u8 tos;
        embed_u8 multicast_ttl;
        embed_u16 local_port;
        void *arg;
        protocore_net_udp_recv_fn on_recv;
        embed_u32 so_options;
        embed_u16 index;
        embed_u16 index6;
        embed_u8 in_use;
    };

    // ---------------------------------------------------------------------------
    // The TCP calls. Each one runs in the stack task.
    // ---------------------------------------------------------------------------

    protocore_pcb *protocore_net_new(int type);
    protocore_net_err protocore_net_bind(protocore_pcb *p, const protocore_net_ip *a, embed_u16 port);
    protocore_pcb *protocore_net_listen(protocore_pcb *p, embed_u8 backlog);
    protocore_net_err protocore_net_connect(protocore_pcb *p, const protocore_net_ip *a, embed_u16 port,
                                            protocore_net_connect_fn fn);
    // The octets of each earlier write go first. Where the stack has no room for the FIN, a later pass sends it.
    void protocore_net_close(protocore_pcb *p);
    void protocore_net_abort(protocore_pcb *p);
    void protocore_net_arg(protocore_pcb *p, void *arg);
    void protocore_net_on_recv(protocore_pcb *p, protocore_net_recv_fn fn);
    void protocore_net_on_sent(protocore_pcb *p, protocore_net_sent_fn fn);
    void protocore_net_on_accept(protocore_pcb *p, protocore_net_accept_fn fn);
    void protocore_net_on_err(protocore_pcb *p, protocore_net_err_fn fn);
    protocore_net_err protocore_net_write(const protocore_pcb *p, const void *data, embed_u16 len, embed_u8 flags);
    protocore_net_err protocore_net_output(const protocore_pcb *p);
    void protocore_net_recved(const protocore_pcb *p, embed_u16 len);
    embed_u16 protocore_net_sndbuf(const protocore_pcb *p);
    void protocore_net_nagle_disable(const protocore_pcb *p);
    void protocore_net_rcv_wnd_update(const protocore_pcb *p, embed_u16 len);
    void protocore_net_opt_set(void *p, embed_u32 opt);

    // ---------------------------------------------------------------------------
    // The packet buffer calls
    // ---------------------------------------------------------------------------

    void protocore_net_pbuf_free(const protocore_pbuf *p);
    embed_u16 protocore_net_pbuf_copy(const protocore_pbuf *p, void *dst, embed_u16 len, embed_u16 off);
    protocore_pbuf *protocore_net_pbuf_alloc(int layer, embed_u16 len, int type);

    // ---------------------------------------------------------------------------
    // The UDP calls. Each one runs in the stack task.
    // ---------------------------------------------------------------------------

    protocore_udp_pcb *protocore_net_udp_new(void);
    protocore_net_err protocore_net_udp_bind(protocore_udp_pcb *p, const protocore_net_ip *a, embed_u16 port);
    void protocore_net_udp_recv(protocore_udp_pcb *p, protocore_net_udp_recv_fn fn, void *arg);
    protocore_net_err protocore_net_udp_sendto(const protocore_udp_pcb *p, const protocore_pbuf *b,
                                               const protocore_net_ip *a, embed_u16 port);
    void protocore_net_udp_remove(protocore_udp_pcb *p);

#define PROTOCORE_NET_HAS_IGMP 1
#define PROTOCORE_NET_HAS_IPV6 1

    protocore_net_err protocore_net_igmp_join(const protocore_net_ip *nif, const protocore_net_ip *grp);
    protocore_net_err protocore_net_igmp_leave(const protocore_net_ip *nif, const protocore_net_ip *grp);

    /** @brief The IPv6 group calls. Each one runs in the stack task. */
    protocore_net_err protocore_net_mld6_join(const protocore_net_ip *nif, const protocore_net_ip *grp);
    protocore_net_err protocore_net_mld6_leave(const protocore_net_ip *nif, const protocore_net_ip *grp);

    // ---------------------------------------------------------------------------
    // The name server. Each call runs in the stack task.
    // ---------------------------------------------------------------------------

    /**
     * @brief Give the stack the name server that the resolver asks. The first server of each DHCPACK takes its place
     *        again (RFC 2132 sec 3.8).
     *
     * @param server an IPv4 or an IPv6 address
     * @return       PROTOCORE_NET_OK; PROTOCORE_NET_ERR_ARG where @p server is not an address; PROTOCORE_NET_ERR_CONN
     *               where the stack cannot start
     */
    protocore_net_err protocore_net_dns_server_set(const protocore_net_ip *server);

    /**
     * @brief The name server that the resolver asks: the last one that a DHCPACK, a DHCPv6 Reply or
     *        ::protocore_net_dns_server_set gave. Where none of them gave one, it is the first one of the Router
     *        Advertisements (RFC 8106 sec 5.1). False where no server is there.
     */
    embed_bool protocore_net_dns_server_get(protocore_net_ip *server);

    /**
     * @brief The IPv4 address of the host @p name, from the cache or from the name server (RFC 1035). The first call
     *        for a name sends its question. Each later call reads how the question stands. Each name has a question of
     *        its own. The build has this call with PROTOCORE_ENABLE_DNS_RESOLVER.
     *
     * @param name    the name, which the call does not hold
     * @param address takes the address
     * @return        PROTOCORE_NET_OK with @p address. PROTOCORE_NET_ERR_INPROGRESS while the question is out, or while
     *                each question of the stack is in use. Any other value where the name has no address, or where no
     *                server answered.
     */
    protocore_net_err protocore_net_dns_lookup(const char *name, protocore_net_ip *address);

    /**
     * @brief The time server of the lease. That is the first one of option 42 of the last DHCPACK (RFC 2132 sec
     *        8.3). Or it is the first one of option 56 of the last DHCPv6 Reply (RFC 5908 sec 4). False where neither
     *        gave one.
     */
    embed_bool protocore_net_ntp_server_get(protocore_net_ip *server);

    // ---------------------------------------------------------------------------
    // The marshal into the stack task
    // ---------------------------------------------------------------------------

    /**
     * @brief The first member of the record of each marshaled call. The function casts it back to that record.
     *
     * @var protocore_net_call::fn     the function that the stack task runs
     * @var protocore_net_call::caller the task that waits for the result
     * @var protocore_net_call::result what the function returned
     * @var protocore_net_call::done   the stack task ran the function
     */
    typedef struct protocore_net_call
    {
        protocore_net_err (*fn)(struct protocore_net_call *);
        void *caller;
        protocore_net_err result;
        embed_atomic_u32 done;
    } protocore_net_call;

    /**
     * @brief Run @p fn on @p c in the stack task, and return what it returned.
     *
     * The stack task runs the call at once. Another task posts the call to the stack task and waits until it ran.
     */
    protocore_net_err protocore_net_call_marshal(protocore_net_err (*fn)(protocore_net_call *), protocore_net_call *c);

    /** @brief True when the caller is the stack task. */
    int protocore_net_in_stack_context(void);

#ifdef __cplusplus
}
#endif

#endif // PROTOCORE_VENDOR_IDEMIP_ANSWERS_H
