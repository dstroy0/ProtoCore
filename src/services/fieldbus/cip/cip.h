// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cip.h
 * @brief CIP (Common Industrial Protocol) message codec (PROTOCORE_ENABLE_CIP) - zero-heap
 *        request builder + response parser for the message that rides inside an EtherNet/IP
 *        Unconnected Data item (services/fieldbus/enip). Together they form a working CIP read path.
 *
 * A CIP message request is:
 * @code
 *   Service(1)  RequestPathSize(1, in 16-bit words)  RequestPath(EPATH)  ServiceData
 * @endcode
 * The EPATH addresses an object with logical segments. A logical segment byte is
 * `0x20 | logical-type | format`, where logical-type is class (0x00), instance (0x04), or
 * attribute (0x10), and format is 8-bit (0x00, then a 1-octet id) or 16-bit (0x01, then a
 * pad octet and a little-endian 2-octet id). A response is `Service|0x80  reserved(0)
 * GeneralStatus(1)  AdditionalStatusSize(1, words)  [additional status]  ServiceData`.
 *
 * Service codes + the logical-segment encoding are verified against the Wireshark CIP
 * dissector. This codec is the CIP message; wrap it with `Enip.build_send_rr_data`.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CIP_H
#define PROTOCORE_CIP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_CIP

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

// Common service codes.
#define CIP_SC_GET_ATTR_ALL 0x01
#define CIP_SC_GET_ATTR_LIST 0x03
#define CIP_SC_SET_ATTR_LIST 0x04
#define CIP_SC_GET_ATTR_SINGLE 0x0E
#define CIP_SC_SET_ATTR_SINGLE 0x10
#define CIP_REPLY_FLAG 0x80 ///< OR'd into the service code in a reply

// Logical-segment EPATH encoding (segment byte = base | logical-type | format).
#define CIP_SEG_LOGICAL 0x20   ///< logical segment, segment-type bits
#define CIP_SEG_CLASS 0x00     ///< logical type: class id
#define CIP_SEG_INSTANCE 0x04  ///< logical type: instance id
#define CIP_SEG_ATTRIBUTE 0x10 ///< logical type: attribute id
#define CIP_SEG_8BIT 0x00      ///< format: an 8-bit id follows
#define CIP_SEG_16BIT 0x01     ///< format: a pad octet then a 16-bit (LE) id follows

#define CIP_STATUS_SUCCESS 0x00 ///< General Status: success

/** @brief A parsed CIP response. @ref data points INTO the source buffer. */
typedef struct
{
    embed_u8 service;        ///< reply service (the 0x80 reply bit is set)
    embed_u8 general_status; ///< CIP_STATUS_SUCCESS on success
    const embed_u8 *data;    ///< service data (the attribute value on a read)
    embed_word data_len;
} CipResponse;

/** @brief What build_epath takes: buf, cap, class_id, instance_id, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u16 class_id;
    embed_u16 instance_id;
    embed_u16 attribute_id;
    embed_bool with_attribute; ///< include the attribute segment
} CipBuildEpathArgs;

/** @brief What build_request takes: buf, cap, service, epath, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u8 service;
    const embed_u8 *epath;
    embed_word epath_len;
    const embed_u8 *data;
    embed_word data_len;
} CipBuildRequestArgs;

/** @brief What build_get_attr_single takes: buf, cap, class_id, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u16 class_id;
    embed_u16 instance_id;
    embed_u16 attribute_id;
} CipBuildGetAttrSingleArgs;

/** @brief What build_get_attr_all takes: buf, cap, class_id, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u16 class_id;
    embed_u16 instance_id;
} CipBuildGetAttrAllArgs;

/** @brief What build_set_attr_single takes: buf, cap, class_id, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u16 class_id;
    embed_u16 instance_id;
    embed_u16 attribute_id;
    const embed_u8 *value;
    embed_word value_len;
} CipBuildSetAttrSingleArgs;

/** @brief What parse_response takes: buf, len, out. */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    CipResponse *out;
} CipParseResponseArgs;

/**
 * @brief CIP (Common Industrial Protocol) message codec (PROTOCORE_ENABLE_CIP) - zero-heap request builder + response
 * parser for the message that rides inside an EtherNet/IP Unconnected Data item (services/fieldbus/enip).
 *
 * A caller sets the members a call takes, invokes it through ::Cip with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Cip.build_epath_args.buf = ...;
 *   Cip.build_epath_args.cap = ...;
 *   Cip.build_epath_args.class_id = ...;
 *   Cip.build_epath_args.instance_id = ...;
 *   Cip.build_epath_args.attribute_id = ...;
 *   Cip.build_epath_args.with_attribute = ...;
 *   Cip.build_epath(work);
 *   // Result: Cip.n
 * @endcode
 *
 * @var CipVars::build_epath_args
 *                                 what build_epath takes: buf, cap, class_id, instance_id,
 * @var CipVars::build_request_args
 *                                   what build_request takes: buf, cap, service, epath,
 * @var CipVars::build_get_attr_single_args
 *                                           what build_get_attr_single takes: buf, cap, class_id,
 * @var CipVars::build_get_attr_all_args
 *                                        what build_get_attr_all takes: buf, cap, class_id,
 * @var CipVars::build_set_attr_single_args
 *                                           what build_set_attr_single takes: buf, cap, class_id,
 * @var CipVars::parse_response_args
 *                                    what parse_response takes: buf, len, out
 * @var CipVars::ok
 *                   a call's true/false outcome
 * @var CipVars::n
 *                  EPATH length in octets (always even / word-aligned), or 0 on ...
 * @var CipNs::build_epath
 *                          build a class/instance[/attribute] EPATH (logical segments) into buf
 * @var CipNs::build_request
 *                            build a CIP request: service + path size (words) + EPATH + service ...
 * @var CipNs::build_get_attr_single
 *                                    build a Get_Attribute_Single request for class/instance/attribute
 * @var CipNs::build_get_attr_all
 *                                 build a Get_Attributes_All request for class/instance: service 0x01 ...
 * @var CipNs::build_set_attr_single
 *                                    build a Set_Attribute_Single request for class/instance/attribute ...
 * @var CipNs::parse_response
 *                             parse a CIP response (service + status + additional status + data)
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    CipBuildEpathArgs build_epath_args;
    CipBuildRequestArgs build_request_args;
    CipBuildGetAttrSingleArgs build_get_attr_single_args;
    CipBuildGetAttrAllArgs build_get_attr_all_args;
    CipBuildSetAttrSingleArgs build_set_attr_single_args;
    CipParseResponseArgs parse_response_args;
    embed_bool ok;
    embed_word n;
} CipVars;

/** @brief The operands and the outcome. */
extern CipVars CipV;

/** @brief The entries. */
typedef struct
{
    void (*const build_epath)(const embed_u8 *work);
    void (*const build_request)(const embed_u8 *work);
    void (*const build_get_attr_single)(const embed_u8 *work);
    void (*const build_get_attr_all)(const embed_u8 *work);
    void (*const build_set_attr_single)(const embed_u8 *work);
    void (*const parse_response)(const embed_u8 *work);
} CipNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in CipV, or a region of the borrow at a fixed offset.
void protocore_cip_build_epath(const embed_u8 *work);
void protocore_cip_build_request(const embed_u8 *work);
void protocore_cip_build_get_attr_single(const embed_u8 *work);
void protocore_cip_build_get_attr_all(const embed_u8 *work);
void protocore_cip_build_set_attr_single(const embed_u8 *work);
void protocore_cip_parse_response(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Cip.build_epath(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const CipNs Cip __attribute__((unused)) = {
    .build_epath = protocore_cip_build_epath,
    .build_request = protocore_cip_build_request,
    .build_get_attr_single = protocore_cip_build_get_attr_single,
    .build_get_attr_all = protocore_cip_build_get_attr_all,
    .build_set_attr_single = protocore_cip_build_set_attr_single,
    .parse_response = protocore_cip_parse_response,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CIP

#endif // PROTOCORE_CIP_H
