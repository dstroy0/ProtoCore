// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mms.h
 * @brief IEC 61850 MMS (Manufacturing Message Specification) PDU codec (PROTOCORE_ENABLE_MMS).
 *
 * MMS (ISO 9506) is the client/server core of IEC 61850: an ACSI object model (logical devices/nodes,
 * data objects, datasets) carried as BER-encoded MMS PDUs over ISO-on-TCP (TPKT + COTP, already shipped
 * as services/fieldbus/cotp) on port 102. This builds the two most-used PDUs:
 *
 *  - **confirmed-request / Read**: `[A0 { 02 invokeID  A4 confirmedServiceRequest { A4 read { A1
 *    variableAccessSpecification { A0 listOfVariable { 30 { A0 objectName { 1A domain-specific { ... }}}}}}}]`
 *    - a request to read one named variable (a Data Object reference like "LD0/GGIO1$ST$Ind1$stVal").
 *  - **confirmed-response / Read data**: the response carrying the AccessResult data value.
 *
 * This is the MMS PDU framing + the Read request/response builders (the variable name passed as a MMS
 * ObjectName VisibleString; the response data as a caller-encoded BER blob). Pure, zero heap, no stdlib,
 * host-testable; TPKT/COTP wrapping + the socket are services/fieldbus/cotp + the transport.
 */

#ifndef PROTOCORE_MMS_H
#define PROTOCORE_MMS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_MMS

EMBED_BEGIN_DECLS

/** @brief MMS PDU tags (context-specific) + the service tags used here. */
// MMS PDU / service / BER tags: wire bytes. Thus integer constants in a namespacing struct.
#define MMS_PDU_CONFIRMED_REQUEST 0xA0
#define MMS_PDU_CONFIRMED_RESPONSE 0xA1
#define MMS_PDU_CONFIRMED_ERROR 0xA2
#define MMS_SERVICE_READ 0xA4  ///< confirmedServiceRequest/Response [4] read.
#define MMS_SERVICE_WRITE 0xA5 ///< [5] write.
#define MMS_TAG_INVOKE_ID 0x02 ///< Unsigned32 invokeID (INTEGER tag).

/**
 * @brief Build an MMS confirmed-request Read PDU for one named variable.
 * @param invoke_id the invoke id (echoed in the response).
 * @param item_name the MMS ObjectName (e.g. "LD0/GGIO1$ST$Ind1$stVal"), a VisibleString.
 * @param out       the destination buffer.
 * @param cap       the capacity of @p out, in bytes.
 * @return the PDU length written, or 0 on overflow / bad args.
 */
embed_word protocore_mms_read_request(embed_u32 invoke_id, const char *item_name, embed_u8 *out, embed_word cap);

/**
 * @brief Build an MMS confirmed-response Read PDU carrying one pre-encoded AccessResult data value.
 * @param invoke_id the invoke id from the request.
 * @param data      a caller-encoded BER Data value (e.g. `85 01 01` for a boolean-ish, or an integer);
 *                  wrapped in the listOfAccessResult.
 * @param data_len  its length.
 * @param out       the destination buffer.
 * @param cap       the capacity of @p out, in bytes.
 * @return the PDU length written, or 0 on overflow.
 */
embed_word protocore_mms_read_response(embed_u32 invoke_id, const embed_u8 *data, embed_word data_len, embed_u8 *out,
                                       embed_word cap);

/** @brief A parsed MMS confirmed PDU (top-level). */
typedef struct
{
    embed_u8 pdu_tag;             ///< MMS_PDU_CONFIRMED_REQUEST / _RESPONSE / _ERROR.
    embed_u32 invoke_id;          ///< the decoded invokeID.
    embed_u8 service_tag;         ///< the confirmedService tag (MMS_SERVICE_READ, ...), or 0 if none.
    const embed_u8 *service_body; ///< the service content (points into the input), or null.
    embed_word service_len;
} MmsPdu;

/** @brief Parse an MMS confirmed PDU header (pdu tag + invokeID + service tag). @return true if well-formed. */
embed_bool protocore_mms_parse(const embed_u8 *pdu, embed_word len, MmsPdu *out);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MMS

#endif // PROTOCORE_MMS_H
