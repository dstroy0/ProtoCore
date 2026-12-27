// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mdns_service.h
 * @brief Optional mDNS / DNS-SD advertisement (PROTOCORE_ENABLE_MDNS).
 *
 * Responds for `<hostname>.local` and advertises an `_http._tcp` service, with optional TXT records
 * and extra service types.
 *
 * Two backends, chosen by PROTOCORE_HAS_VENDOR_MDNS. Where the SDK ships a responder the wrapper drives
 * that one, because it also probes and resolves name conflicts. Where it does not, the portable
 * responder answers RFC 6762 / RFC 6763 queries on 224.0.0.251:5353 over the UDP listener: A for the
 * host, PTR for the enumeration name and each service type, and SRV + TXT per instance. It advertises
 * and not defends - no probing, no conflict resolution - so two devices given the same hostname
 * on one link both answer to it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_MDNS_SERVICE_H
#define PROTOCORE_MDNS_SERVICE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_MDNS

EMBED_BEGIN_DECLS

// PROTOCORE_MDNS_SERVICE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief What begin takes: hostname, http_port. */
typedef struct
{
    const char *hostname; ///< Host label without the `.local` suffix (e.g. "mydevice")
    embed_u16 http_port;  ///< TCP port the HTTP server listens on (default 80)
} MdnsServiceBeginArgs;

/** @brief What txt takes: key, value. */
typedef struct
{
    const char *key;
    const char *value;
} MdnsServiceTxtArgs;

/** @brief What add_service takes: service_type, proto, port. */
typedef struct
{
    const char *service_type; ///< DNS-SD service type, e.g. `"_https"`
    const char *proto;        ///< `"_tcp"` or `"_udp"`
    embed_u16 port;           ///< TCP/UDP port the service listens on
} MdnsServiceAddServiceArgs;

/**
 * @brief Optional mDNS / DNS-SD advertisement (PROTOCORE_ENABLE_MDNS).
 *
 * A caller sets the members a call takes, invokes it through ::MdnsService with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   MdnsService.begin_args.hostname = ...;
 *   MdnsService.begin_args.http_port = ...;
 *   MdnsService.begin(work);
 *   // Result: MdnsService.ok
 * @endcode
 *
 * @var MdnsServiceVars::begin_args
 *                                   what begin takes: hostname, http_port
 * @var MdnsServiceVars::txt_args
 *                                 what txt takes: key, value
 * @var MdnsServiceVars::add_service_args
 *                                         what add_service takes: service_type, proto, port
 * @var MdnsServiceVars::ok
 *                           true if the responder started; false if disabled at compile time, ...
 * @var MdnsServiceNs::begin
 *                            start mDNS responder and advertise an HTTP service. Call once after ...
 * @var MdnsServiceNs::txt
 *                          add a TXT key/value record to the advertised `_http._tcp` service. ...
 * @var MdnsServiceNs::add_service
 *                                  advertise an additional service, e.g. `("_https", "_tcp", 443)`
 *
 * @c work is PROTOCORE_MDNS_SERVICE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    MdnsServiceBeginArgs begin_args;
    MdnsServiceTxtArgs txt_args;
    MdnsServiceAddServiceArgs add_service_args;
    embed_bool ok;
} MdnsServiceVars;

/** @brief The operands and the outcome. */
extern MdnsServiceVars MdnsServiceV;

/** @brief The entries. */
typedef struct
{
    void (*const begin)(embed_u8 *work);
    void (*const txt)(embed_u8 *work);
    void (*const add_service)(embed_u8 *work);
} MdnsServiceNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in MdnsServiceV, or a region of the borrow at a fixed offset.
void protocore_mdns_service_begin(embed_u8 *work);
void protocore_mdns_service_txt(embed_u8 *work);
void protocore_mdns_service_add_service(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `MdnsService.begin(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const MdnsServiceNs MdnsService __attribute__((unused)) = {
    .begin = protocore_mdns_service_begin,
    .txt = protocore_mdns_service_txt,
    .add_service = protocore_mdns_service_add_service,
};

/**
 * @brief The PROTOCORE_MDNS_SERVICE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_mdns_service_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MDNS

#endif // PROTOCORE_MDNS_SERVICE_H
