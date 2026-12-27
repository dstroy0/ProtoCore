// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_notify.h
 * @brief Notifications: the SNMPv2-Trap-PDU and the InformRequest-PDU (PROTOCORE_ENABLE_SNMP_TRAP).
 *
 * The notification originator side of the agent: an event is pushed to a notification receiver
 * instead of waiting to be polled.
 *
 * RFC 3416 sec 4.2.6 defines the SNMPv2-Trap-PDU and sec 4.2.7 the InformRequest-PDU. Both carry
 * the same two mandatory first variable-bindings: sysUpTime.0 and snmpTrapOID.0 (RFC 3418 sec 2),
 * followed by whatever bindings the caller adds. The two differ in confirmation, not in shape: a
 * trap is unacknowledged, while an InformRequest-PDU is answered by a Response-PDU that echoes its
 * request-id. Thus its sender owns the retransmission.
 *
 * RFC 3417 sec 3.2 suggests notification receivers listen on UDP port 162.
 *
 * The build calls are pure: message octets in a caller buffer, no socket and no clock. Thus they are
 * unit-tested with no network stack under them. The send calls add the address parse and the
 * datagram. SNMPv3 USM notifications are the v3 layer's, reached through ::SnmpV3.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SNMP_NOTIFY_H
#define PROTOCORE_SNMP_NOTIFY_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SNMP_TRAP

EMBED_BEGIN_DECLS

#include "services/net/snmp/snmp_ber/snmp_ber.h" // BerEnc: the open encoder a PDU append writes into
/** @brief Which SMIv2 type a caller variable-binding carries (RFC 2578 sec 7.1). */
EMBED_ENUM_BYTE(SnmpVbType,
                SNMP_VB_INT = 0,       ///< INTEGER, in ival
                SNMP_VB_STRING = 1,    ///< OCTET STRING, in bytes/blen
                SNMP_VB_OID = 2,       ///< OBJECT IDENTIFIER, in oid_val/oid_val_len
                SNMP_VB_COUNTER32 = 3, ///< Counter32, in ival (RFC 2578 sec 7.1.6)
                SNMP_VB_GAUGE32 = 4,   ///< Gauge32, in ival (RFC 2578 sec 7.1.7)
                SNMP_VB_TIMETICKS = 5, ///< TimeTicks, in ival (RFC 2578 sec 7.1.8)
                SNMP_VB_IPADDR = 6,    ///< IpAddress, 4 octets in bytes (RFC 2578 sec 7.1.5)
);

/** @brief One variable-binding of the VarBindList: a name and its typed value (RFC 3416 sec 3). */
typedef struct
{
    const embed_u32 *oid;     ///< the binding's name, as subidentifiers
    embed_word oid_len;       ///< how many
    embed_u8 type;            ///< which ::SnmpVbType the value is
    long ival;                ///< INTEGER, Counter32, Gauge32 or TimeTicks value
    const embed_u8 *bytes;    ///< OCTET STRING or IpAddress octets
    embed_word blen;          ///< how many
    const embed_u32 *oid_val; ///< an OBJECT IDENTIFIER value's subidentifiers
    embed_word oid_val_len;   ///< how many
} SnmpVarbind;

/** @brief RFC 3416 sec 4.2.6 and sec 4.2.7: what a notification PDU carries. */
typedef struct
{
    embed_u8 pdu_tag;          ///< ::SNMP_TAG_SNMP_PDU_TRAPV2 or ::SNMP_TAG_SNMP_PDU_INFORM
    embed_u32 request_id;      ///< the PDU's request-id, echoed by an inform's Response-PDU
    const embed_u32 *trap_oid; ///< the snmpTrapOID.0 value (RFC 3418 sec 2)
    embed_word trap_oid_len;   ///< how many subidentifiers
    embed_u32 uptime_ticks;    ///< the sysUpTime.0 value, TimeTicks (RFC 2578 sec 7.1.8)
    const SnmpVarbind *vbs;    ///< the caller bindings that follow the mandatory two
    embed_word vb_count;       ///< how many
} SnmpNotifyPduArgs;

/** @brief RFC 3417 sec 3.2: the notification receiver a send addresses. */
typedef struct
{
    const char *dst_ip;    ///< its address, as text
    embed_u16 port;        ///< its port, 162 by convention
    const char *community; ///< the community the message carries (RFC 1157 sec 3.2.5)
} SnmpNotifyDstArgs;

/** @brief Where a notification is built: an open encoder, or a bare buffer. */
typedef struct
{
    BerEnc *enc;    ///< the open encoder a PDU append writes into
    embed_u8 *out;  ///< where a complete message is built
    embed_word cap; ///< how many octets that holds
} SnmpNotifyBufArgs;

/**
 * @brief The notification originator (RFC 3416 sec 4.2.6, sec 4.2.7).
 *
 * A caller sets the members a call takes, invokes it through ::SnmpNotify, and reads the outcome
 * off the same handle.
 *
 * @var SnmpNotifyVars::pdu
 *                                    what the notification PDU carries
 * @var SnmpNotifyVars::dst
 *                                    the notification receiver a send addresses
 * @var SnmpNotifyVars::buf
 *                                    where the message is built
 * @var SnmpNotifyVars::ok
 *                                    a send's true/false outcome: the stack took the datagram
 * @var SnmpNotifyVars::n
 *                                    octets a build wrote, 0 when the buffer could not hold them
 * @var SnmpNotifyNs::build_pdu
 *                                  append the notification PDU to @c buf.enc, mandatory bindings first
 * @var SnmpNotifyNs::build_v2c
 *                                  build a complete SNMPv2c notification message into @c buf.out
 * @var SnmpNotifyNs::trap_v2c
 *                                  build and send an SNMPv2-Trap-PDU, sysUpTime.0 from the clock
 * @var SnmpNotifyNs::inform_v2c
 *                                  build and send an InformRequest-PDU under the caller's request-id
 */
typedef struct
{
    SnmpNotifyPduArgs pdu; ///< what the notification PDU carries
    SnmpNotifyDstArgs dst; ///< where a send goes
    SnmpNotifyBufArgs buf; ///< where the message is built
    embed_bool ok;
    embed_word n;
} SnmpNotifyVars;

/** @brief The operands and the outcome. */
extern SnmpNotifyVars SnmpNotifyV;

/** @brief The entries. */
typedef struct
{
    void (*const build_pdu)(const embed_u8 *work);
    void (*const build_v2c)(const embed_u8 *work);
    void (*const trap_v2c)(embed_u8 *work);
    void (*const inform_v2c)(embed_u8 *work);
} SnmpNotifyNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SnmpNotifyV, or a region of the borrow at a fixed offset.
void protocore_snmp_notify_build_pdu(const embed_u8 *work);
void protocore_snmp_notify_build_v2c(const embed_u8 *work);
void protocore_snmp_notify_trap_v2c(embed_u8 *work);
void protocore_snmp_notify_inform_v2c(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SnmpNotify.build_pdu(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SnmpNotifyNs SnmpNotify __attribute__((unused)) = {
    .build_pdu = protocore_snmp_notify_build_pdu,
    .build_v2c = protocore_snmp_notify_build_v2c,
    .trap_v2c = protocore_snmp_notify_trap_v2c,
    .inform_v2c = protocore_snmp_notify_inform_v2c,
};

/**
 * @brief The PROTOCORE_SNMP_NOTIFY_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_snmp_notify_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP_TRAP

#endif // PROTOCORE_SNMP_NOTIFY_H
