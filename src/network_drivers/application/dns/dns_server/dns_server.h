// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns_server.h
 * @brief Layer 7 (Application) name service - the answer side of DNS (RFC 1035), UDP port 53.
 *
 * A name server for a network with no path to a real one. Register `name -> IPv4` A records
 * (RFC 1035 sec 3.4.1) with @ref DnsServerNs::add. The device then answers a question with QTYPE A
 * and QCLASS IN from that fixed table. It answers RCODE 3 Name Error for a name that the table does
 * not hold (RFC 1035 sec 4.1.1). Devices then use `printer.lan` instead of `192.168.1.5`.
 *
 * It is a companion to the NTP server for self-hosted, offline infrastructure. Zero heap, under
 * PROTOCORE_ENABLE_DNS_SERVER.
 *
 * @ref DnsServerNs::build_response is pure. It reads a query message and writes a response message
 * (RFC 1035 sec 4.1), and asks a resolver callback for each QNAME. Thus the host tests check the wire
 * format with no network stack under it. The entry @ref DnsServerNs::begin binds UDP port 53 (RFC
 * 1035 sec 4.2.1) through the transport UDP listener. It serves the built-in table (@ref
 * DnsServerNs::lookup).
 *
 * It is a general resolver. The captive-portal DNS of the provisioning is different: it answers every
 * name with the own address of the access point. Do not enable both.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DNS_SERVER_H
#define PROTOCORE_DNS_SERVER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_DNS_SERVER

EMBED_BEGIN_DECLS

/**
 * @brief Resolve a QNAME to an IPv4 ADDRESS (RFC 1035 sec 3.4.1).
 * @param name the name of the query, in the case that the client sent. The match has no regard to case (sec 2.3.3).
 * @return the address in host byte order (0xC0A80105 == 192.168.1.5), or 0 for "not found".
 */
typedef embed_u32 (*DnsResolveFn)(const char *name);

/** @brief RFC 1035 sec 4.1: the query message that the build reads, and the response message that it writes. */
typedef struct
{
    const embed_u8 *query; ///< the received query message, header first (RFC 1035 sec 4.1.1)
    embed_word qlen;       ///< its length in octets; under 12 is shorter than the header
    embed_u8 *out;         ///< where the build writes the response message
    embed_word out_cap;    ///< how many octets that holds
} DnsMsgArgs;

/** @brief RFC 1035 sec 4.1.3: what the answer resource record carries, and where its RDATA comes from. */
typedef struct
{
    embed_u32 ttl;        ///< the TTL the answer RR advertises, in seconds (RFC 1035 sec 4.1.3)
    DnsResolveFn resolve; ///< the function that resolves a QNAME
} DnsAnswerArgs;

/** @brief One A record of the built-in table: an owner name and its ADDRESS (RFC 1035 sec 3.4.1). */
typedef struct
{
    const char *name; ///< the owner name; the match has no regard to ASCII case (RFC 1035 sec 2.3.3)
    embed_u8 a;       ///< ADDRESS octet 1 (RFC 1035 sec 3.4.1)
    embed_u8 b;       ///< ADDRESS octet 2
    embed_u8 c;       ///< ADDRESS octet 3
    embed_u8 d;       ///< ADDRESS octet 4
} DnsRecordArgs;

/** @brief The name table's own state and the calls that reach it, described only in dns_server.c. */

/**
 * @brief The answer side of DNS.
 *
 * RFC 1035 sec 4.1: a query message in, a response message out. A caller sets the members that a
 * call takes, and calls it through ::DnsServer. The caller then reads the outcome off the same
 * handle. The name table is internal.
 *
 * @var DnsServerVars::msg
 *                                     the query message read and the response written (RFC 1035 sec 4.1)
 * @var DnsServerVars::ans
 *                                     what the answer RR carries (RFC 1035 sec 4.1.3)
 * @var DnsServerVars::rec
 *                                     the record a table call names (RFC 1035 sec 3.4.1)
 * @var DnsServerVars::ok
 *                                     a call's true/false outcome
 * @var DnsServerVars::n
 *                                     octets the response builder wrote, 0 on a malformed query or
 *                                   a response buffer too small
 * @var DnsServerVars::ip
 *                                     the ADDRESS a lookup found, host order, 0 when the name is absent
 * @var DnsServerNs::build_response
 *                                   frame a response to a query, with the answer of @c ans.resolve for the QNAME
 * @var DnsServerNs::add
 *                                   record one name and its A record
 * @var DnsServerNs::clear
 *                                   forget every recorded name
 * @var DnsServerNs::begin
 *                                   start the answers on UDP port 53 (RFC 1035 sec 4.2.1)
 * @var DnsServerNs::lookup
 *                                   the ADDRESS recorded for a name, or 0
 */
typedef struct
{
    DnsMsgArgs msg;    ///< the message pair of a response build (RFC 1035 sec 4.1)
    DnsAnswerArgs ans; ///< what the answer RR carries (RFC 1035 sec 4.1.3)
    DnsRecordArgs rec; ///< the record a table call names (RFC 1035 sec 3.4.1)
    embed_bool ok;
    embed_word n;
    embed_u32 ip;
} DnsServerVars;

/** @brief The operands and the outcome. */
extern DnsServerVars DnsServerV;

/** @brief The entries. */
typedef struct
{
    void (*const build_response)(const embed_u8 *work);
    void (*const add)(embed_u8 *work);
    void (*const clear)(embed_u8 *work);
    void (*const begin)(const embed_u8 *work);
    void (*const lookup)(embed_u8 *work);
} DnsServerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in DnsServerV, or a region of the borrow at a fixed offset.
void protocore_dns_server_build_response(const embed_u8 *work);
void protocore_dns_server_add(embed_u8 *work);
void protocore_dns_server_clear(embed_u8 *work);
void protocore_dns_server_begin(const embed_u8 *work);
void protocore_dns_server_lookup(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `DnsServer.build_response(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const DnsServerNs DnsServer __attribute__((unused)) = {
    .build_response = protocore_dns_server_build_response,
    .add = protocore_dns_server_add,
    .clear = protocore_dns_server_clear,
    .begin = protocore_dns_server_begin,
    .lookup = protocore_dns_server_lookup,
};

/**
 * @brief The PROTOCORE_DNS_SERVER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_dns_server_span(void);

/**
 * @brief The built-in table as a ::DnsResolveFn, for @ref DnsServerVars::ans, its @c resolve.
 *
 * It scans the records that @ref DnsServerNs::add fills and @ref DnsServerNs::lookup reads. The match
 * has no regard to ASCII case (RFC 1035 sec 2.3.3). It changes no member of ::DnsServer. Thus a build
 * in progress keeps its members. @ref DnsServerNs::begin resolves through this.
 *
 * @return the ADDRESS in host byte order, or 0 when the name is absent.
 */
embed_u32 protocore_dns_server_resolve(const char *name);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNS_SERVER

#endif // PROTOCORE_DNS_SERVER_H
