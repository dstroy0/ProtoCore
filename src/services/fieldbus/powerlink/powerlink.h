// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file powerlink.h
 * @brief Ethernet POWERLINK (EPSG) basic frame codec (PROTOCORE_ENABLE_POWERLINK).
 *
 * Ethernet POWERLINK is the EPSG real-time managed-node bus over raw L2 (ethertype 0x88AB, on the
 * shipped services/fieldbus/rawl2). The Managing Node (MN) runs an isochronous cycle: it multicasts a **SoC**
 * (Start of Cycle), unicasts a **PReq** (Poll Request) to each Controlled Node (CN), each CN answers with
 * a **PRes** (Poll Response) carrying its process data, then an **SoA** (Start of Async) opens the async
 * phase. Every EPL basic frame is:
 *
 *     [messageType : 1][destination node : 1][source node : 1][payload...]
 *
 * This builds and parses those frames (the four cyclic message types + the node addressing). Thus the MN
 * schedules the cycle and a CN answers with its PRes process image. Pure, zero heap, no stdlib,
 * host-testable; the raw-L2 transmit + the isochronous timing (the preempting-task model) are the device
 * step.
 */

#ifndef PROTOCORE_POWERLINK_H
#define PROTOCORE_POWERLINK_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_POWERLINK

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief EPL message types (EPSG DS 301). */
// POWERLINK message types + node ids: wire bytes. Thus integer constants in a namespacing struct.
#define EPL_MSG_SOC 0x01        ///< Start of Cycle (MN -> all, multicast).
#define EPL_MSG_PREQ 0x03       ///< Poll Request (MN -> CN, unicast).
#define EPL_MSG_PRES 0x04       ///< Poll Response (CN -> all, multicast, carries process data).
#define EPL_MSG_SOA 0x05        ///< Start of Async (MN -> all).
#define EPL_MSG_ASND 0x06       ///< Async Send.
#define EPL_NODE_BROADCAST 0xFF ///< broadcast node id (SoC/SoA destination).
#define EPL_NODE_MN 0xF0        ///< the Managing Node id (240).

/** @brief A parsed EPL basic frame (payload points into the input). */
typedef struct
{
    embed_u8 msg_type;
    embed_u8 dest;
    embed_u8 source;
    const embed_u8 *payload;
    embed_word payload_len;
} EplFrame;

/** @brief What build takes: msg_type, dest, source, payload, ... */
typedef struct
{
    embed_u8 msg_type;
    embed_u8 dest;
    embed_u8 source;
    const embed_u8 *payload;
    embed_word payload_len;
    embed_u8 *out;
    embed_word cap;
} PowerlinkBuildArgs;

/** @brief What soc takes: source, out, cap. */
typedef struct
{
    embed_u8 source;
    embed_u8 *out;
    embed_word cap;
} PowerlinkSocArgs;

/** @brief What preq takes: dest_cn, source, pdo, pdo_len, out, cap. */
typedef struct
{
    embed_u8 dest_cn;
    embed_u8 source;
    const embed_u8 *pdo;
    embed_word pdo_len;
    embed_u8 *out;
    embed_word cap;
} PowerlinkPreqArgs;

/** @brief What pres takes: source_cn, pdo, pdo_len, out, cap. */
typedef struct
{
    embed_u8 source_cn;
    const embed_u8 *pdo;
    embed_word pdo_len;
    embed_u8 *out;
    embed_word cap;
} PowerlinkPresArgs;

/** @brief What soa takes: source, payload, payload_len, out, cap. */
typedef struct
{
    embed_u8 source;
    const embed_u8 *payload;
    embed_word payload_len;
    embed_u8 *out;
    embed_word cap;
} PowerlinkSoaArgs;

/** @brief What asnd takes: dest, source, payload, payload_len, out, ... */
typedef struct
{
    embed_u8 dest;
    embed_u8 source;
    const embed_u8 *payload;
    embed_word payload_len;
    embed_u8 *out;
    embed_word cap;
} PowerlinkAsndArgs;

/** @brief What parse takes: frame, len, out. */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    EplFrame *out;
} PowerlinkParseArgs;

/**
 * @brief Ethernet POWERLINK (EPSG) basic frame codec (PROTOCORE_ENABLE_POWERLINK).
 *
 * A caller sets the members a call takes, invokes it through ::Powerlink with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Powerlink.build_args.msg_type = ...;
 *   Powerlink.build_args.dest = ...;
 *   Powerlink.build_args.source = ...;
 *   Powerlink.build_args.payload = ...;
 *   Powerlink.build_args.payload_len = ...;
 *   Powerlink.build_args.out = ...;
 *   Powerlink.build_args.cap = ...;
 *   Powerlink.build(work);
 *   // Result: Powerlink.n
 * @endcode
 *
 * @var PowerlinkVars::build_args
 *                                 what build takes: msg_type, dest, source, payload,
 * @var PowerlinkVars::soc_args
 *                               what soc takes: source, out, cap
 * @var PowerlinkVars::preq_args
 *                                what preq takes: dest_cn, source, pdo, pdo_len, out, cap
 * @var PowerlinkVars::pres_args
 *                                what pres takes: source_cn, pdo, pdo_len, out, cap
 * @var PowerlinkVars::soa_args
 *                               what soa takes: source, payload, payload_len, out, cap
 * @var PowerlinkVars::asnd_args
 *                                what asnd takes: dest, source, payload, payload_len, out,
 * @var PowerlinkVars::parse_args
 *                                 what parse takes: frame, len, out
 * @var PowerlinkVars::ok
 *                         a call's true/false outcome
 * @var PowerlinkVars::n
 *                        the frame length (3 + payload_len), or 0 on overflow / bad args
 * @var PowerlinkNs::build
 *                          build an EPL basic frame: [messageType][dest][source][payload...]
 * @var PowerlinkNs::soc
 *                        convenience: build an SoC (MN -> broadcast, no payload)
 * @var PowerlinkNs::preq
 *                         convenience: build a PReq to a CN carrying its output process image
 * @var PowerlinkNs::pres
 *                         convenience: build a PRes from a CN carrying its input process ...
 * @var PowerlinkNs::soa
 *                        convenience: build an SoA (MN -> broadcast) that opens the ...
 * @var PowerlinkNs::asnd
 *                         convenience: build an ASnd (asynchronous send) from source to dest. ...
 * @var PowerlinkNs::parse
 *                          parse an EPL basic frame. true if len >= 3 and the message type is ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    PowerlinkBuildArgs build_args;
    PowerlinkSocArgs soc_args;
    PowerlinkPreqArgs preq_args;
    PowerlinkPresArgs pres_args;
    PowerlinkSoaArgs soa_args;
    PowerlinkAsndArgs asnd_args;
    PowerlinkParseArgs parse_args;
    embed_bool ok;
    embed_word n;
} PowerlinkVars;

/** @brief The operands and the outcome. */
extern PowerlinkVars PowerlinkV;

/** @brief The entries. */
typedef struct
{
    void (*const build)(const embed_u8 *work);
    void (*const soc)(const embed_u8 *work);
    void (*const preq)(const embed_u8 *work);
    void (*const pres)(const embed_u8 *work);
    void (*const soa)(const embed_u8 *work);
    void (*const asnd)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
} PowerlinkNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in PowerlinkV, or a region of the borrow at a fixed offset.
void protocore_powerlink_build(const embed_u8 *work);
void protocore_powerlink_soc(const embed_u8 *work);
void protocore_powerlink_preq(const embed_u8 *work);
void protocore_powerlink_pres(const embed_u8 *work);
void protocore_powerlink_soa(const embed_u8 *work);
void protocore_powerlink_asnd(const embed_u8 *work);
void protocore_powerlink_parse(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Powerlink.build(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const PowerlinkNs Powerlink __attribute__((unused)) = {
    .build = protocore_powerlink_build,
    .soc = protocore_powerlink_soc,
    .preq = protocore_powerlink_preq,
    .pres = protocore_powerlink_pres,
    .soa = protocore_powerlink_soa,
    .asnd = protocore_powerlink_asnd,
    .parse = protocore_powerlink_parse,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_POWERLINK

#endif // PROTOCORE_POWERLINK_H
