// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_notify.c
 * @brief The notification originator (RFC 3416 sec 4.2.6, sec 4.2.7) - implementation.
 *        See snmp_notify.h. SNMPv3 USM notifications are bound on ::SnmpV3.
 */

#include "services/net/snmp/snmp_notify/snmp_notify.h"
#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the community length, bounded
#include "server/core/worker/worker.h"           // The persistent end that holds the key material of this module.

#if PROTOCORE_ENABLE_SNMP_TRAP

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/transport/udp/client/client.h" // UdpClient: the datagram out
#include "server/clock/clock.h"                          // protocore_millis(): the library's clock seam
#include "shared/ip/ip.h"                                // Ip.parse: the receiver's address, once
#endif

// The two mandatory first bindings of every notification (RFC 3416 sec 4.2.6, RFC 3418 sec 2).
static const embed_u32 OID_SYSUPTIME_0[] = {1, 3, 6, 1, 2, 1, 1, 3, 0};
static const embed_u32 OID_SNMPTRAPOID_0[] = {1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0};

/**
 * @brief The originator's compile-time storage: the request-id counter and the send stage.
 *
 * All of it BSS. Thus a notification costs no heap and no message lands on a task stack.
 *
 * @var SnmpNotifyStorage::trap_reqid  the request-id a trap takes next (RFC 3416 sec 4.1)
 * @var SnmpNotifyStorage::tx          one built message, for the length of one send
 */
struct SnmpNotifyStorage
{
    embed_u32 trap_reqid;
    embed_u8 tx[PROTOCORE_SNMP_TRAP_BUF_SIZE];
};

// A trap gets no acknowledgement. Thus its request-id only has to differ from the last one. The counter
// starts at 1 and the rest of the storage starts at zero.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SNMP_NOTIFY_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    SNMP_NOTIFY_OFF_CTX + EMBED_SIZEOF(struct SnmpNotifyStorage) <= PROTOCORE_SNMP_NOTIFY_BORROW,
    "PROTOCORE_SNMP_NOTIFY_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SNMP_NOTIFY_CTX(w)                                                                                             \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SnmpNotifyStorage *)(const void *)((w) + SNMP_NOTIFY_OFF_CTX),                 \
        default: (struct SnmpNotifyStorage *)(void *)((w) + SNMP_NOTIFY_OFF_CTX))

// One caller binding: SEQUENCE { name, typed value }. It reads the binding of the caller, and it reads no state of the
// module.
static void put_varbind(BerEnc *e, const SnmpVarbind *vb)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(protocore_snmp_notify_span());
    const embed_word t = SnmpBerV.tlv.token;
    SnmpBerV.tlv.arcs = vb->oid;
    SnmpBerV.tlv.arc_count = vb->oid_len;
    SnmpBer.put_oid(protocore_snmp_notify_span());
    switch (vb->type)
    {
    case (embed_u8)SNMP_VB_INT:
        SnmpBerV.tlv.ival = vb->ival;
        SnmpBer.put_integer(protocore_snmp_notify_span());
        break;
    case (embed_u8)SNMP_VB_STRING:
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
        SnmpBerV.tlv.bytes = vb->bytes;
        SnmpBerV.tlv.len = vb->blen;
        SnmpBer.put_octet_string(protocore_snmp_notify_span());
        break;
    case (embed_u8)SNMP_VB_OID:
        SnmpBerV.tlv.arcs = vb->oid_val;
        SnmpBerV.tlv.arc_count = vb->oid_val_len;
        SnmpBer.put_oid(protocore_snmp_notify_span());
        break;
    case (embed_u8)SNMP_VB_COUNTER32:
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_COUNTER32;
        SnmpBerV.tlv.uval = (embed_u32)vb->ival;
        SnmpBer.put_uint(protocore_snmp_notify_span());
        break;
    case (embed_u8)SNMP_VB_GAUGE32:
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_GAUGE32;
        SnmpBerV.tlv.uval = (embed_u32)vb->ival;
        SnmpBer.put_uint(protocore_snmp_notify_span());
        break;
    case (embed_u8)SNMP_VB_TIMETICKS:
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_TIMETICKS;
        SnmpBerV.tlv.uval = (embed_u32)vb->ival;
        SnmpBer.put_uint(protocore_snmp_notify_span());
        break;
    case (embed_u8)SNMP_VB_IPADDR:
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_IPADDRESS;
        SnmpBerV.tlv.bytes = vb->bytes;
        SnmpBerV.tlv.len = vb->blen;
        SnmpBer.put_octet_string(protocore_snmp_notify_span());
        e->ok = e->ok && vb->blen == 4u; // an IpAddress has four octets (RFC 2578 sec 7.1.5)
        break;
    default:
        e->ok = EMBED_FALSE;
        break;
    }
    SnmpBerV.enc = e;
    SnmpBerV.tlv.token = t;
    SnmpBer.seq_end(protocore_snmp_notify_span());
}

// The notification PDU: request-id, error-status 0, error-index 0, then the VarBindList with
// sysUpTime.0 and snmpTrapOID.0 first (RFC 3416 sec 4.2.6). It reads the PDU members of the handle.
// Thus it takes ctx, and the encoder that it appends to.
static void append_pdu(const embed_u8 *work, BerEnc *e)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.tag = SnmpNotifyV.pdu.pdu_tag;
    SnmpBer.seq_begin(work);
    const embed_word pdu = SnmpBerV.tlv.token;
    // The request-id is an Integer32 (RFC 3416 sec 3). Thus the cast keeps its 32 bits on a host with a longer long.
    SnmpBerV.tlv.ival = (long)(embed_i32)SnmpNotifyV.pdu.request_id;
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.ival = 0; // error-status
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.ival = 0; // error-index
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word vbl = SnmpBerV.tlv.token;

    // sysUpTime.0 = TimeTicks
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word t0 = SnmpBerV.tlv.token;
    SnmpBerV.tlv.arcs = OID_SYSUPTIME_0;
    SnmpBerV.tlv.arc_count = EMBED_SIZEOF(OID_SYSUPTIME_0) / EMBED_SIZEOF(embed_u32);
    SnmpBer.put_oid(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_TIMETICKS;
    SnmpBerV.tlv.uval = SnmpNotifyV.pdu.uptime_ticks;
    SnmpBer.put_uint(work);
    SnmpBerV.tlv.token = t0;
    SnmpBer.seq_end(work);

    // snmpTrapOID.0 = OBJECT IDENTIFIER
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word t1 = SnmpBerV.tlv.token;
    SnmpBerV.tlv.arcs = OID_SNMPTRAPOID_0;
    SnmpBerV.tlv.arc_count = EMBED_SIZEOF(OID_SNMPTRAPOID_0) / EMBED_SIZEOF(embed_u32);
    SnmpBer.put_oid(work);
    SnmpBerV.tlv.arcs = SnmpNotifyV.pdu.trap_oid;
    SnmpBerV.tlv.arc_count = SnmpNotifyV.pdu.trap_oid_len;
    SnmpBer.put_oid(work);
    SnmpBerV.tlv.token = t1;
    SnmpBer.seq_end(work);

    for (embed_word i = 0; i < SnmpNotifyV.pdu.vb_count; i++)
    {
        put_varbind(e, &SnmpNotifyV.pdu.vbs[i]);
    }

    SnmpBerV.enc = e;
    SnmpBerV.tlv.token = vbl;
    SnmpBer.seq_end(work);
    SnmpBerV.tlv.token = pdu;
    SnmpBer.seq_end(work);
    SnmpNotifyV.n = e->len;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SNMP_NOTIFY_BORROW persistent bytes
} SnmpNotifyOwnCtx;
static SnmpNotifyOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(snmp_notify_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SNMP_NOTIFY_BORROW));
LocusCarcerum(snmp_notify_span_site, MMGR_MAXIMUM_SECURITY(snmp_notify_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_snmp_notify_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&snmp_notify_span_site.snmp_notify_span_cells,
                                                                 PROTOCORE_SNMP_NOTIFY_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        SNMP_NOTIFY_CTX(s_own.borrow)->trap_reqid = 1;
    }
    return s_own.borrow;
}

void protocore_snmp_notify_build_pdu(const embed_u8 *work)
{
    if (SnmpNotifyV.buf.enc == EMBED_NULL || SnmpNotifyV.pdu.trap_oid == EMBED_NULL)
    {
        SnmpNotifyV.n = 0;
        SnmpNotifyV.ok = EMBED_FALSE;
        return;
    }
    append_pdu(work, SnmpNotifyV.buf.enc);
    SnmpNotifyV.ok = SnmpNotifyV.buf.enc->ok;
}

// SEQUENCE { version 1, community, notification PDU }: the message wrapper of RFC 1157 sec 4, with
// the version field of SNMPv2c.
void protocore_snmp_notify_build_v2c(const embed_u8 *work)
{
    SnmpNotifyV.n = 0;
    SnmpNotifyV.ok = EMBED_FALSE;
    if (!SnmpNotifyV.buf.out || !SnmpNotifyV.dst.community || !SnmpNotifyV.pdu.trap_oid)
    {
        return;
    }
    const embed_word community_len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = SnmpNotifyV.dst.community, .cap = SNMP_COMMUNITY_MAX + 1);
    if (community_len > SNMP_COMMUNITY_MAX)
    {
        return; // a part of a community is another community
    }
    BerEnc e;
    SnmpBerV.enc = &e;
    SnmpBerV.buf.out = SnmpNotifyV.buf.out;
    SnmpBerV.buf.cap = SnmpNotifyV.buf.cap;
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word msg = SnmpBerV.tlv.token;
    SnmpBerV.tlv.ival = 1; // version: SNMPv2c
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = (const embed_u8 *)SnmpNotifyV.dst.community;
    SnmpBerV.tlv.len = community_len;
    SnmpBer.put_octet_string(work);

    append_pdu(work, &e);

    SnmpBerV.enc = &e;
    SnmpBerV.tlv.token = msg;
    SnmpBer.seq_end(work);
    SnmpNotifyV.n = e.ok ? e.len : 0;
    SnmpNotifyV.ok = e.ok;
}

// ---------------------------------------------------------------------------
// The send. RFC 3417 sec 3.2 gives UDP port 162 for the receivers of notifications.
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_NET_STACK
// Build the message into the send stage and hand it to the datagram service.
static void send_built(embed_u8 *work)
{
    SnmpNotifyV.buf.out = SNMP_NOTIFY_CTX(work)->tx;
    SnmpNotifyV.buf.cap = EMBED_SIZEOF(SNMP_NOTIFY_CTX(work)->tx);
    protocore_snmp_notify_build_v2c(work);
    const embed_word n = SnmpNotifyV.n;
    if (n == 0)
    {
        SnmpNotifyV.ok = EMBED_FALSE;
        return;
    }
    protocore_ip dst = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = SnmpNotifyV.dst.dst_ip;
    IpV.args.out = &dst;
    Ip.parse(work);
    if (!IpV.ok)
    {
        SnmpNotifyV.ok = EMBED_FALSE;
        return;
    }
    UdpClientV.dst = &dst;
    UdpClientV.dst_port = SnmpNotifyV.dst.port;
    UdpClientV.data = SNMP_NOTIFY_CTX(work)->tx;
    UdpClientV.len = n;
    UdpClient.sendto(protocore_udp_client_span());
    SnmpNotifyV.ok = UdpClientV.ok;
}
#endif // PROTOCORE_HAS_NET_STACK

#if PROTOCORE_HAS_NET_STACK
// The time since boot in hundredths of a second, the unit of sysUpTime.0 (RFC 3418 sec 2). A sketch with no
// server loop takes no reading of the clock. Thus this call takes one.
static embed_u32 uptime_ticks(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms / 10u;
}
#endif

// SNMPv2-Trap-PDU (RFC 3416 sec 4.2.6): unacknowledged. Thus the request-id comes from the module's
// counter and sysUpTime.0 from the clock.
void protocore_snmp_notify_trap_v2c(embed_u8 *work) // NOSONAR(c:S995): the SnmpNotifyNs table fixes it
{
    (void)work;
    SnmpNotifyV.pdu.pdu_tag = (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2;
#if PROTOCORE_HAS_NET_STACK
    SnmpNotifyV.pdu.request_id = SNMP_NOTIFY_CTX(work)->trap_reqid++;
    SnmpNotifyV.pdu.uptime_ticks = uptime_ticks();
    send_built(work);
#else
    SnmpNotifyV.n = 0;
    SnmpNotifyV.ok = EMBED_FALSE; // no transport in this build
#endif
}

// InformRequest-PDU (RFC 3416 sec 4.2.7): confirmed. Thus the caller owns the request-id its
// Response-PDU echoes and retransmits until that Response arrives.
void protocore_snmp_notify_inform_v2c(embed_u8 *work) // NOSONAR(c:S995): the SnmpNotifyNs table fixes it
{
    (void)work;
    SnmpNotifyV.pdu.pdu_tag = (embed_u8)SNMP_TAG_SNMP_PDU_INFORM;
#if PROTOCORE_HAS_NET_STACK
    SnmpNotifyV.pdu.uptime_ticks = uptime_ticks();
    send_built(work);
#else
    SnmpNotifyV.n = 0;
    SnmpNotifyV.ok = EMBED_FALSE; // no transport in this build
#endif
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SnmpNotifyVars SnmpNotifyV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP_TRAP
