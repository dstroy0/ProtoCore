// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file profinet.h
 * @brief PROFINET DCP (Discovery and Configuration Protocol) frame codec (PROTOCORE_ENABLE_PROFINET).
 *
 * DCP is how PROFINET IO-Devices are discovered and named on the wire before an IO connection exists.
 * It rides raw L2 (ethertype 0x8892, PROFINET RT; see services/fieldbus/rawl2) with a fixed 10-octet frame header
 * followed by DCP blocks:
 *
 * @code{.c}
 *   Header:  frameID(2) serviceID(1) serviceType(1) xid(4) responseDelayFactor(2) dataLength(2)
 * @endcode
 *   Block:   option(1) suboption(1) blockLength(2) [blockInfo(2) for Set/Get responses] value...
 *
 * FrameIDs: 0xFEFE Identify-request (multicast), 0xFEFF Identify-response, 0xFEFD Get/Set. This builds
 * the DCP header + blocks and parses them (walking each block via a callback). Thus a device answers
 * Identify (with its NameOfStation / IP / device id) and handles Set (assign name/IP). Pure, zero heap,
 * host-testable; the raw-L2 transmit is the device step.
 */

#ifndef PROTOCORE_PROFINET_H
#define PROTOCORE_PROFINET_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_PROFINET

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

#define PN_FRAMEID_DCP_HELLO 0xFEFC
#define PN_FRAMEID_DCP_GETSET 0xFEFD
#define PN_FRAMEID_DCP_IDENT_REQ 0xFEFE
#define PN_FRAMEID_DCP_IDENT_RES 0xFEFF
#define PN_DCP_SERVICE_GET 0x03
#define PN_DCP_SERVICE_SET 0x04
#define PN_DCP_SERVICE_IDENTIFY 0x05
#define PN_DCP_TYPE_REQUEST 0x00
#define PN_DCP_TYPE_RESPONSE_SUCCESS 0x01
#define PN_DCP_OPT_IP 0x01
#define PN_DCP_SUB_IP_PARAM 0x02 ///< IP address / subnet / gateway.
#define PN_DCP_OPT_DEVICE 0x02
#define PN_DCP_SUB_DEV_NAME_OF_STATION 0x02
#define PN_DCP_SUB_DEV_ID 0x03
#define PN_DCP_OPT_ALL 0xFF
#define PN_DCP_SUB_ALL 0xFF
#define PN_DCP_HDR_LEN 12 ///< frameID(2) + the 10-octet DCP header

/** @brief A parsed DCP frame header. */
typedef struct
{
    embed_u16 frame_id;
    embed_u8 service_id;
    embed_u8 service_type;
    embed_u32 xid;
    embed_u16 response_delay;
    embed_u16 data_length;
} PnDcpHeader;

/** @brief One DCP block surfaced by protocore_pn_dcp_walk. */
typedef void (*protocore_pn_dcp_block_cb)(embed_u8 option, embed_u8 suboption, const embed_u8 *value,
                                          embed_word value_len, void *arg);

/** @brief What dcp_header takes: frame_id, service_id, service_type, ... */
typedef struct
{
    embed_u16 frame_id;
    embed_u8 service_id;
    embed_u8 service_type;
    embed_u32 xid;
    embed_u16 response_delay; ///< ResponseDelayFactor: the window a device randomizes its Identify response over, in
                              ///< units of ...
    embed_u16 data_length;    ///< the total length of the DCP blocks that follow (filled into the header)
    embed_u8 *out;
    embed_word cap;
} ProfinetDcpHeaderArgs;

/** @brief What dcp_block takes: option, suboption, value, value_len, ... */
typedef struct
{
    embed_u8 option;
    embed_u8 suboption;
    const embed_u8 *value;
    embed_word value_len;
    embed_u8 *out;
    embed_word cap;
} ProfinetDcpBlockArgs;

/** @brief What dcp_parse_header takes: frame, len, out. */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    PnDcpHeader *out;
} ProfinetDcpParseHeaderArgs;

/** @brief What dcp_walk takes: blocks, len, cb, arg. */
typedef struct
{
    const embed_u8 *blocks;
    embed_word len;
    protocore_pn_dcp_block_cb cb;
    void *arg;
} ProfinetDcpWalkArgs;

/**
 * @brief PROFINET DCP (Discovery and Configuration Protocol) frame codec (PROTOCORE_ENABLE_PROFINET).
 *
 * A caller sets the members a call takes, invokes it through ::Profinet with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Profinet.dcp_header_args.frame_id = ...;
 *   Profinet.dcp_header_args.service_id = ...;
 *   Profinet.dcp_header_args.service_type = ...;
 *   Profinet.dcp_header_args.xid = ...;
 *   Profinet.dcp_header_args.response_delay = ...;
 *   Profinet.dcp_header_args.data_length = ...;
 *   Profinet.dcp_header_args.out = ...;
 *   Profinet.dcp_header_args.cap = ...;
 *   Profinet.dcp_header(work);
 *   // Result: Profinet.n
 * @endcode
 *
 * @var ProfinetVars::dcp_header_args
 *                                     what dcp_header takes: frame_id, service_id, service_type,
 * @var ProfinetVars::dcp_block_args
 *                                    what dcp_block takes: option, suboption, value, value_len,
 * @var ProfinetVars::dcp_parse_header_args
 *                                           what dcp_parse_header takes: frame, len, out
 * @var ProfinetVars::dcp_walk_args
 *                                   what dcp_walk takes: blocks, len, cb, arg
 * @var ProfinetVars::ok
 *                        true if every block fits; invokes cb per block (value excludes the ...
 * @var ProfinetVars::n
 *                       the block length written (4 + value_len, padded to even per DCP), ...
 * @var ProfinetNs::dcp_header
 *                              build a DCP frame header into out (>= PN_DCP_HDR_LEN bytes). 12, or ...
 * @var ProfinetNs::dcp_block
 *                             append a DCP block `[option][suboption][blockLength][value...]` (no ...
 * @var ProfinetNs::dcp_parse_header
 *                                    parse the DCP header. true if len >= PN_DCP_HDR_LEN
 * @var ProfinetNs::dcp_walk
 *                            walk the DCP blocks after the header (blocks points at header+10, ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    ProfinetDcpHeaderArgs dcp_header_args;
    ProfinetDcpBlockArgs dcp_block_args;
    ProfinetDcpParseHeaderArgs dcp_parse_header_args;
    ProfinetDcpWalkArgs dcp_walk_args;
    embed_bool ok;
    embed_word n;
} ProfinetVars;

/** @brief The operands and the outcome. */
extern ProfinetVars ProfinetV;

/** @brief The entries. */
typedef struct
{
    void (*const dcp_header)(const embed_u8 *work);
    void (*const dcp_block)(const embed_u8 *work);
    void (*const dcp_parse_header)(const embed_u8 *work);
    void (*const dcp_walk)(const embed_u8 *work);
} ProfinetNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ProfinetV, or a region of the borrow at a fixed offset.
void protocore_profinet_dcp_header(const embed_u8 *work);
void protocore_profinet_dcp_block(const embed_u8 *work);
void protocore_profinet_dcp_parse_header(const embed_u8 *work);
void protocore_profinet_dcp_walk(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Profinet.dcp_header(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ProfinetNs Profinet __attribute__((unused)) = {
    .dcp_header = protocore_profinet_dcp_header,
    .dcp_block = protocore_profinet_dcp_block,
    .dcp_parse_header = protocore_profinet_dcp_parse_header,
    .dcp_walk = protocore_profinet_dcp_walk,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PROFINET

#endif // PROTOCORE_PROFINET_H
