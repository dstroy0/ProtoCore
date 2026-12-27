// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file goose.h
 * @brief IEC 61850 GOOSE publisher + subscriber codec (PROTOCORE_ENABLE_GOOSE).
 *
 * GOOSE (Generic Object Oriented Substation Event) is the fast raw-L2 multicast publish IEC 61850 uses
 * for protection trips. A GOOSE frame is an Ethernet frame (ethertype 0x88B8, see services/fieldbus/rawl2) with
 * an 8-octet GOOSE header (APPID, length, two reserved) followed by the BER-encoded `IECGoosePdu`:
 *
 *   61 len  { 80 gocbRef  81 timeAllowedToLive  82 datSet  83 goID  84 t(UtcTime,8)  85 stNum
 *             86 sqNum  87 simulation(BOOL)  88 confRev  89 ndsCom(BOOL)  8A numDatSetEntries  AB allData }
 *
 * This builds the control PDU (all fields above) with `allData` supplied as a caller-encoded BER blob
 * (a SEQUENCE of Data elements), then wraps it in the GOOSE header + Ethernet frame; `protocore_goose_parse_frame`
 * decodes a received frame the other way (the subscriber side), walking the BER TLVs into a protocore_goose_rx.
 * Pure, zero heap, no stdlib, host-testable; the raw-L2 transmit / receive is the
 * device step.
 */

#ifndef PROTOCORE_GOOSE_H
#define PROTOCORE_GOOSE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_GOOSE

EMBED_BEGIN_DECLS

/** @brief The GOOSE control fields (strings are borrowed, not copied). */
typedef struct
{
    const char *gocb_ref;           ///< the GOOSE control-block reference.
    embed_u32 time_allowed_to_live; ///< ms the subscriber should keep this valid.
    const char *dat_set;            ///< the dataset reference.
    const char *go_id;              ///< the GOOSE id.
    const embed_u8 *t;              ///< 8-octet UtcTime (seconds-since-epoch + fraction + quality).
    embed_u32 st_num;               ///< state number (bumped on a data change).
    embed_u32 sq_num;               ///< sequence number (bumped on each resend).
    embed_bool simulation;          ///< test/simulation flag.
    embed_u32 conf_rev;             ///< configuration revision.
    embed_bool nds_com;             ///< needs-commissioning flag.
    embed_u32 num_entries;          ///< number of dataset entries in allData.
    const embed_u8 *all_data;       ///< pre-encoded BER SEQUENCE-of-Data body (contents of the AB field).
    embed_word all_data_len;
} protocore_goose;

/**
 * @brief Build the BER IECGoosePdu (the `61 ...` structure) into @p out. @return length, or 0 on overflow.
 */
embed_word protocore_goose_pdu(const protocore_goose *g, embed_u8 *out, embed_word cap);

/**
 * @brief Build a full GOOSE Ethernet frame: [dst][src][88B8][APPID len rsvd rsvd][IECGoosePdu].
 * @param dst   the destination MAC address, 6 octets (a GOOSE multicast address).
 * @param src   the source MAC address, 6 octets.
 * @param appid the GOOSE APPID.
 * @param g     the GOOSE message fields that the IECGoosePdu holds.
 * @param out   the destination buffer.
 * @param cap   the capacity of @p out, in bytes.
 * @return the frame length, or 0 on overflow. Requires PROTOCORE_ENABLE_RAWL2 for the Ethernet framing.
 */
embed_word protocore_goose_frame(const embed_u8 *dst, const embed_u8 *src, embed_u16 appid, const protocore_goose *g,
                                 embed_u8 *out, embed_word cap);

/** @brief The decoded fields of a received GOOSE frame. String / blob members point INTO the source buffer
 *  and are NOT NUL-terminated (each has an explicit length). Thus the caller must keep the buffer alive. */
typedef struct
{
    embed_u16 appid;      ///< GOOSE APPID from the header
    const char *gocb_ref; ///< gocbRef, or nullptr if absent
    embed_word gocb_ref_len;
    embed_u32 time_allowed_to_live; ///< ms the subscriber should keep this valid
    const char *dat_set;            ///< dataset reference, or nullptr
    embed_word dat_set_len;
    const char *go_id; ///< GOOSE id, or nullptr
    embed_word go_id_len;
    const embed_u8 *t;        ///< 8-octet UtcTime, or nullptr
    embed_u32 st_num;         ///< state number
    embed_u32 sq_num;         ///< sequence number
    embed_bool simulation;    ///< test / simulation flag
    embed_u32 conf_rev;       ///< configuration revision
    embed_bool nds_com;       ///< needs-commissioning flag
    embed_u32 num_entries;    ///< number of dataset entries
    const embed_u8 *all_data; ///< the BER-encoded allData contents (inside the 0xAB tag), or nullptr
    embed_word all_data_len;
} protocore_goose_rx;

/**
 * @brief Parse (subscribe to) a received GOOSE Ethernet frame into @p out. String / blob members borrow the
 *        input buffer. Unknown / future PDU tags are skipped.
 * @return true iff the ethertype is 0x88B8 and the IECGoosePdu parses without truncation; false otherwise.
 */
embed_bool protocore_goose_parse_frame(const embed_u8 *buf, embed_word len, protocore_goose_rx *out);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GOOSE

#endif // PROTOCORE_GOOSE_H
