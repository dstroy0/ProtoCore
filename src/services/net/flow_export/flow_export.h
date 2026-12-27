// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file flow_export.h
 * @brief The Exporting Process (PROTOCORE_ENABLE_FLOW_EXPORT): builds IPFIX Messages (RFC 7011),
 *        NetFlow Version 9 Export Packets (RFC 3954), and vendor NetFlow Version 5 packets.
 *
 * RFC 7011 sec 3 "IPFIX Message Format": a Message is a Message Header (sec 3.1) followed by one
 * or more Sets (sec 3.3). RFC 3954 sec 5 "Export Packet Format" is the same shape one revision
 * earlier: a Header (sec 5.1) followed by FlowSets. Every field is network byte order.
 *
 * Template-then-data. A Template Record (RFC 7011 sec 3.4.1, RFC 3954 sec 5.2) lists the Field
 * Specifiers a record carries and is given a Template ID; Data Records (RFC 7011 sec 3.4.3,
 * RFC 3954 sec 5.3) then travel in a Set whose Set ID is that Template ID. RFC 7011 sec 3.3.2:
 * "A value of 2 is reserved for Template Sets... Values 256 and above are used for Data Sets."
 * RFC 3954 sec 5.2 uses FlowSet ID 0 for the Template FlowSet and reserves IDs 0-255.
 *
 * A Field Specifier (RFC 7011 sec 3.2) is an Information Element identifier plus a Field Length.
 * The identifier is the elementId of RFC 7012 sec 2.1, from the IANA "IPFIX Information Elements"
 * registry (RFC 7012 sec 7.1). The E bit stays zero here. Thus no Enterprise Number follows.
 *
 * NetFlow Version 5 has no IETF specification. It is a vendor-defined fixed export format
 * (Cisco Systems NetFlow Version 5); RFC 3954 specifies Version 9 only and does not describe
 * Version 5. The layout built here is that vendor format: a 24-octet header then N 48-octet
 * records.
 *
 * One message is under construction at a time: ipfix_begin or v9_begin, then template_set,
 * data_set_begin, data_record, data_set_end, then message_finish, which patches the IPFIX
 * Message Length (RFC 7011 sec 3.1) or the v9 Count (RFC 3954 sec 5.1) and reports the octets.
 * This is the wire codec only; the flow cache is the app's and the datagram send is
 * `Udp.client->sendto`.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_FLOW_EXPORT_H
#define PROTOCORE_FLOW_EXPORT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_FLOW_EXPORT

EMBED_BEGIN_DECLS

#define FLOW_V5_HEADER_SIZE 24 ///< octets in the vendor Version 5 packet header
#define FLOW_V5_RECORD_SIZE 48 ///< octets in one vendor Version 5 flow record

/** @brief Vendor NetFlow Version 5 packet header. The builder writes Version 5 itself. */
typedef struct
{
    embed_u16 count;             ///< number of records that follow
    embed_u32 sys_uptime;        ///< ms since the device booted
    embed_u32 unix_secs;         ///< seconds since the epoch
    embed_u32 unix_nsecs;        ///< residual nanoseconds
    embed_u32 flow_sequence;     ///< running count of exported flows
    embed_u8 engine_type;        ///< flow-switching engine type
    embed_u8 engine_id;          ///< flow-switching engine id
    embed_u16 sampling_interval; ///< sampling mode in the top 2 bits, interval in the rest
} FlowV5Header;

/** @brief One vendor NetFlow Version 5 flow record. The builder zero-fills both pad spans. */
typedef struct
{
    embed_u32 src_addr; ///< source IPv4, host order, written big-endian
    embed_u32 dst_addr; ///< destination IPv4
    embed_u32 next_hop; ///< next-hop router IPv4
    embed_u16 input;    ///< ingress interface SNMP index
    embed_u16 output;   ///< egress interface SNMP index
    embed_u32 d_pkts;   ///< packets in the flow
    embed_u32 d_octets; ///< octets in the flow
    embed_u32 first;    ///< sys_uptime at flow start
    embed_u32 last;     ///< sys_uptime at the last packet
    embed_u16 src_port; ///< source transport port
    embed_u16 dst_port; ///< destination transport port
    embed_u8 tcp_flags; ///< cumulative OR of the flow's TCP flags
    embed_u8 prot;      ///< IP protocol number
    embed_u8 tos;       ///< IP type of service
    embed_u16 src_as;   ///< source autonomous system
    embed_u16 dst_as;   ///< destination autonomous system
    embed_u8 src_mask;  ///< source prefix length
    embed_u8 dst_mask;  ///< destination prefix length
} FlowV5Record;

/**
 * @brief RFC 7011 sec 3.2 Field Specifier: one Information Element and its on-wire length.
 *        RFC 3954 sec 5.2 calls the same pair Field Type and Field Length.
 */
typedef struct
{
    embed_u16 information_element_id; ///< RFC 7012 sec 2.1 elementId, E bit zero
    embed_u16 field_length;           ///< RFC 7011 sec 3.2 Field Length, in octets
} FlowFieldSpecifier;

/** @brief Where a builder writes and how far it may go. */
typedef struct
{
    embed_u8 *buf;  ///< the octets a build fills
    embed_word cap; ///< how many octets it may use
} FlowOutArgs;

/** @brief The vendor Version 5 structures a fixed-format write reads. */
typedef struct
{
    const FlowV5Header *header; ///< the 24-octet packet header a write emits
    const FlowV5Record *record; ///< the 48-octet flow record a write emits
} FlowV5Args;

/** @brief The Message Header fields a begin writes: RFC 7011 sec 3.1, RFC 3954 sec 5.1. */
typedef struct
{
    embed_u32 sys_uptime;            ///< RFC 3954 sec 5.1 sysUpTime, ms since the device booted
    embed_u32 unix_secs;             ///< RFC 3954 sec 5.1 UNIX Secs, seconds since the epoch
    embed_u32 export_time;           ///< RFC 7011 sec 3.1 Export Time, seconds since the epoch
    embed_u32 sequence_number;       ///< RFC 3954 sec 5.1 counts Export Packets, RFC 7011 sec 3.1 counts Data Records
    embed_u32 observation_domain_id; ///< RFC 7011 sec 3.1 Observation Domain ID, RFC 3954 sec 5.1 Source ID
} FlowMessageArgs;

/** @brief RFC 7011 sec 3.4.1 / RFC 3954 sec 5.2: what one Template Record lists. */
typedef struct
{
    const FlowFieldSpecifier *fields; ///< the Field Specifiers, in wire order
    embed_word field_count;           ///< RFC 7011 sec 3.4.1 / RFC 3954 sec 5.2 Field Count
} FlowTemplateArgs;

/** @brief RFC 7011 sec 3.4.3 / RFC 3954 sec 5.3: one already-encoded Data Record. */
typedef struct
{
    const embed_u8 *record; ///< its Field Values in Template order, big-endian
    embed_word len;         ///< its octet length
} FlowDataArgs;

/**
 * @brief The flow-record Exporting Process: RFC 7011 IPFIX, RFC 3954 NetFlow v9, vendor v5.
 *
 * A caller sets the members a call takes, invokes it through ::FlowExport, and reads the outcome
 * off the same handle.
 *
 * @var FlowExportVars::template_id
 *                                   RFC 7011 sec 3.4.1 / RFC 3954 sec 5.2 Template ID a Set names
 * @var FlowExportVars::out
 *                                   where a builder writes and how far it may go
 * @var FlowExportVars::v5
 *                                   the vendor Version 5 header and record a fixed write emits
 * @var FlowExportVars::message
 *                                   the Message Header fields a begin writes
 * @var FlowExportVars::tmpl
 *                                   the Field Specifiers a Template Record lists
 * @var FlowExportVars::data
 *                                   one encoded Data Record and its length
 * @var FlowExportVars::ok
 *                                   a call's true/false outcome
 * @var FlowExportVars::n
 *                                   octets a v5 write emitted, or the finished message length
 * @var FlowExportNs::v5_header
 *                                   write the 24-octet vendor Version 5 packet header
 * @var FlowExportNs::v5_record
 *                                   write one 48-octet vendor Version 5 flow record
 * @var FlowExportNs::ipfix_begin
 *                                   write the IPFIX Message Header (RFC 7011 sec 3.1)
 * @var FlowExportNs::v9_begin
 *                                   write the NetFlow v9 packet Header (RFC 3954 sec 5.1)
 * @var FlowExportNs::template_set
 *                                   emit a Template Set (RFC 7011 sec 3.3.2 Set ID 2) or a Template
 *                                   FlowSet (RFC 3954 sec 5.2 FlowSet ID 0)
 * @var FlowExportNs::data_set_begin
 *                                   open a Data Set for template_id (RFC 7011 sec 3.3.2,
 *                                   RFC 3954 sec 5.3)
 * @var FlowExportNs::data_record
 *                                   append one Data Record to the open Set
 * @var FlowExportNs::data_set_end
 *                                   patch the Set Length and, for v9, pad to a 4-octet boundary
 * @var FlowExportNs::message_finish
 *                                   close any open Set, patch the IPFIX Length or the v9 Count
 */
typedef struct
{
    embed_u16 template_id;   ///< the Template ID a Template Set or a Data Set names
    FlowOutArgs out;         ///< where a builder writes
    FlowV5Args v5;           ///< the vendor Version 5 structures a fixed write emits
    FlowMessageArgs message; ///< the Message Header fields a begin writes
    FlowTemplateArgs tmpl;   ///< the Field Specifiers a Template Record lists
    FlowDataArgs data;       ///< one encoded Data Record
    embed_bool ok;
    embed_word n;
} FlowExportVars;

/** @brief The operands and the outcome. */
extern FlowExportVars FlowExportV;

/** @brief The entries. */
typedef struct
{
    void (*const v5_header)(const embed_u8 *work);
    void (*const v5_record)(const embed_u8 *work);
    void (*const ipfix_begin)(embed_u8 *work);
    void (*const v9_begin)(embed_u8 *work);
    void (*const template_set)(embed_u8 *work);
    void (*const data_set_begin)(embed_u8 *work);
    void (*const data_record)(embed_u8 *work);
    void (*const data_set_end)(embed_u8 *work);
    void (*const message_finish)(embed_u8 *work);
} FlowExportNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in FlowExportV, or a region of the borrow at a fixed offset.
void protocore_flow_export_v5_header(const embed_u8 *work);
void protocore_flow_export_v5_record(const embed_u8 *work);
void protocore_flow_export_ipfix_begin(embed_u8 *work);
void protocore_flow_export_v9_begin(embed_u8 *work);
void protocore_flow_export_template_set(embed_u8 *work);
void protocore_flow_export_data_set_begin(embed_u8 *work);
void protocore_flow_export_data_record(embed_u8 *work);
void protocore_flow_export_data_set_end(embed_u8 *work);
void protocore_flow_export_message_finish(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `FlowExport.v5_header(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const FlowExportNs FlowExport __attribute__((unused)) = {
    .v5_header = protocore_flow_export_v5_header,
    .v5_record = protocore_flow_export_v5_record,
    .ipfix_begin = protocore_flow_export_ipfix_begin,
    .v9_begin = protocore_flow_export_v9_begin,
    .template_set = protocore_flow_export_template_set,
    .data_set_begin = protocore_flow_export_data_set_begin,
    .data_record = protocore_flow_export_data_record,
    .data_set_end = protocore_flow_export_data_set_end,
    .message_finish = protocore_flow_export_message_finish,
};

/**
 * @brief The PROTOCORE_FLOW_EXPORT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_flow_export_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FLOW_EXPORT

#endif // PROTOCORE_FLOW_EXPORT_H
