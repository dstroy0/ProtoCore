// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_v3.h
 * @brief SNMPv3: the message framing and the User-based Security Model (PROTOCORE_ENABLE_SNMP_V3).
 *
 * Authenticated and optionally encrypted SNMP on top of the same MIB the community framings reach.
 *
 * RFC 3412 sec 6 gives the message: `SNMPv3Message ::= SEQUENCE { msgVersion, msgGlobalData
 * HeaderData, msgSecurityParameters OCTET STRING, msgData ScopedPduData }`, where HeaderData is
 * msgID, msgMaxSize, msgFlags and msgSecurityModel, and a ScopedPDU is contextEngineID,
 * contextName and the PDU. RFC 3412 sec 6.4 defines the msgFlags bits authFlag, privFlag and
 * reportableFlag.
 *
 * RFC 3414 sec 2.4 gives msgSecurityParameters for USM: msgAuthoritativeEngineID,
 * msgAuthoritativeEngineBoots, msgAuthoritativeEngineTime, msgUserName,
 * msgAuthenticationParameters and msgPrivacyParameters. This agent is the authoritative engine,
 * so it answers discovery (RFC 3414 sec 4) with a Report PDU naming usmStatsUnknownEngineIDs, and
 * enforces the 150-second time window of RFC 3414 sec 2.2.3. Every failure is reported as the
 * matching usmStats counter of RFC 3414 sec 5.
 *
 * One authPriv user is configured:
 *  - **Authentication:** usmHMAC192SHA256AuthProtocol (RFC 7860 sec 8), HMAC-SHA-256 truncated to
 *    24 octets (RFC 7860 sec 4.1). The digest is computed over the whole message with
 *    msgAuthenticationParameters replaced by zero octets (RFC 7860 sec 4.2.1 and sec 4.2.2).
 *  - **Privacy:** usmAesCfb128Protocol (RFC 3826), CFB128-AES-128 under the IV of RFC 3826
 *    sec 3.1.2.1.
 *
 * The decrypted, authenticated inner PDU is dispatched through the shared MIB core
 * (@ref SnmpAgentNs::dispatch_pdu). Thus all three framings expose the same objects. The localized
 * keys are derived once in @ref SnmpV3Ns::set_user, not per message.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SNMP_V3_H
#define PROTOCORE_SNMP_V3_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SNMP_V3

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_SNMP_TRAP
#include "services/net/snmp/snmp_notify/snmp_notify.h" // SnmpVarbind: the bindings a v3 notification carries
#endif

/** @brief msgAuthenticationParameters length: HMAC-SHA-256 truncated to 192 bits (RFC 7860 sec 4.1). */
#define SNMP_V3_AUTH_PARAM_LEN 24
/** @brief msgPrivacyParameters length: the 64-bit salt of RFC 3826 sec 3.1.2.1. */
#define SNMP_V3_PRIV_PARAM_LEN 8

/** @brief RFC 3414 sec 2.4: the authoritative engine this agent is. */
typedef struct
{
    const embed_u8 *engine_id; ///< the snmpEngineID octets; EMBED_NULL keeps the built-in default
    embed_word engine_id_len;  ///< how many, 5 through SNMP_V3_ENGINEID_MAX
    embed_u32 boots;           ///< msgAuthoritativeEngineBoots (RFC 3414 sec 2.2.2)
} SnmpV3EngineArgs;

/** @brief RFC 3414 sec 2.1: the USM user, and the passwords its localized keys come from. */
typedef struct
{
    const char *user;      ///< msgUserName
    const char *auth_pass; ///< the authentication password; EMBED_NULL or empty leaves no usable user
    const char *priv_pass; ///< the privacy password; EMBED_NULL or empty is authNoPriv
} SnmpV3UserArgs;

/** @brief RFC 3412 sec 6: the SNMPv3Message read, and the one written back. */
typedef struct
{
    const embed_u8 *req; ///< the received message octets
    embed_word req_len;  ///< how many
    embed_u8 *resp;      ///< where the response message is written
    embed_word resp_cap; ///< how many octets that holds
} SnmpV3MsgArgs;

#if PROTOCORE_ENABLE_SNMP_TRAP
/** @brief RFC 3416 sec 4.2.6 and sec 4.2.7: what a v3 notification carries, and where it goes. */
typedef struct
{
    const char *dst_ip;        ///< the notification receiver's address, as text
    embed_u16 port;            ///< its port, 162 by convention (RFC 3417 sec 3.2)
    embed_u32 request_id;      ///< the PDU's request-id, echoed by an inform's Response-PDU
    const embed_u32 *trap_oid; ///< the snmpTrapOID.0 value (RFC 3418 sec 2)
    embed_word trap_oid_len;   ///< how many subidentifiers
    const SnmpVarbind *vbs;    ///< the caller bindings that follow the mandatory two
    embed_word vb_count;       ///< how many
} SnmpV3NotifyArgs;
#endif

/**
 * @brief The SNMPv3 engine (RFC 3412 sec 6, RFC 3414).
 *
 * A caller sets the members a call takes, invokes it through ::SnmpV3, and reads the outcome off
 * the same handle.
 *
 * @var SnmpV3Vars::engine
 *                             the authoritative engine identity and its boot count
 * @var SnmpV3Vars::user
 *                             the USM user and its passwords
 * @var SnmpV3Vars::msg
 *                             the message read and the one written back
 * @var SnmpV3Vars::notify
 *                             what an outgoing notification carries and where it goes
 * @var SnmpV3Vars::ok
 *                             a call's true/false outcome
 * @var SnmpV3Vars::n
 *                             response octets written, 0 to send nothing
 * @var SnmpV3Vars::u32
 *                             msgAuthoritativeEngineBoots, as a read reports it
 * @var SnmpV3Ns::init
 *                           take the authoritative snmpEngineID and forget the configured user
 * @var SnmpV3Ns::set_user
 *                           take the USM user and derive its localized keys
 * @var SnmpV3Ns::set_boots
 *                           take the persisted msgAuthoritativeEngineBoots
 * @var SnmpV3Ns::get_boots
 *                           report msgAuthoritativeEngineBoots, for persisting it back
 * @var SnmpV3Ns::process
 *                           answer one SNMPv3Message: discovery, timeliness, auth, privacy, dispatch
 * @var SnmpV3Ns::trap
 *                           send an authenticated SNMPv2-Trap-PDU in a v3 message
 * @var SnmpV3Ns::inform
 *                           send an authenticated InformRequest-PDU in a v3 message
 */
typedef struct
{
    SnmpV3EngineArgs engine; ///< the authoritative engine (RFC 3414 sec 2.4)
    SnmpV3UserArgs user;     ///< the USM user (RFC 3414 sec 2.1)
    SnmpV3MsgArgs msg;       ///< the message pair (RFC 3412 sec 6)
#if PROTOCORE_ENABLE_SNMP_TRAP
    SnmpV3NotifyArgs notify; ///< what an outgoing notification carries
#endif
    embed_bool ok;
    embed_word n;
    embed_u32 u32;
#if PROTOCORE_ENABLE_SNMP_TRAP
#endif
} SnmpV3Vars;

/** @brief The operands and the outcome. */
extern SnmpV3Vars SnmpV3V;

/** @brief The entries. */
typedef struct
{
    void (*const init)(embed_u8 *work);
    void (*const set_user)(embed_u8 *work);
    void (*const set_boots)(embed_u8 *work);
    void (*const get_boots)(embed_u8 *work);
    void (*const process)(embed_u8 *work);
    void (*const trap)(embed_u8 *work);
    void (*const inform)(embed_u8 *work);
} SnmpV3Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SnmpV3V, or a region of the borrow at a fixed offset.
void protocore_snmp_v3_init(embed_u8 *work);
void protocore_snmp_v3_set_user(embed_u8 *work);
void protocore_snmp_v3_set_boots(embed_u8 *work);
void protocore_snmp_v3_get_boots(embed_u8 *work);
void protocore_snmp_v3_process(embed_u8 *work);
void protocore_snmp_v3_trap(embed_u8 *work);
void protocore_snmp_v3_inform(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SnmpV3.init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SnmpV3Ns SnmpV3 __attribute__((unused)) = {
    .init = protocore_snmp_v3_init,
    .set_user = protocore_snmp_v3_set_user,
    .set_boots = protocore_snmp_v3_set_boots,
    .get_boots = protocore_snmp_v3_get_boots,
    .process = protocore_snmp_v3_process,
    .trap = protocore_snmp_v3_trap,
    .inform = protocore_snmp_v3_inform,
};

/**
 * @brief The PROTOCORE_SNMP_V3_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_snmp_v3_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP_V3

#endif // PROTOCORE_SNMP_V3_H
