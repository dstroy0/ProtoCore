// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_QUIC_PACKET_H
#define PROTOCORE_QUIC_PACKET_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file quic_packet.h
 * @brief QUIC packet headers and packet-number coding (RFC 9000 sec 17).
 *
 * The structural, version-independent layer of a QUIC packet: the long-header form (Initial /
 * 0-RTT / Handshake / Retry, plus the Version Negotiation packet whose Version is 0) and the
 * short-header 1-RTT form, and the packet-number truncation coding (sec 17.1, Appendix A.2/A.3).
 *
 * This is the unprotected structure only - it parses and builds the header fields that are not
 * covered by header protection (header form, version, connection IDs) and codes packet numbers.
 * Packet protection (AEAD) and header protection are layered on top by the QUIC crypto module.
 * Pure, zero heap, host-tested against the RFC worked examples.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_QUIC_PACKET_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

#define QUIC_VERSION_1 0x00000001u ///< RFC 9000
#define QUIC_MAX_CID_LEN 20        ///< maximum connection-ID length in QUIC version 1

/** @brief Long-header packet types (RFC 9000 sec 17.2, Table 5). */
#define QUIC_LP_INITIAL 0x00
#define QUIC_LP_0RTT 0x01
#define QUIC_LP_HANDSHAKE 0x02
#define QUIC_LP_RETRY 0x03

/** @brief A parsed long header (invariant fields). A Version of 0 marks a Version Negotiation. */
typedef struct
{
    embed_u8 first;                  ///< raw first byte
    embed_u8 type;                   ///< long packet type (first & 0x30) >> 4; meaningful when version != 0
    embed_u32 version;               ///< QUIC version; 0 = Version Negotiation
    embed_u8 dcid_len;               ///< Destination Connection ID length
    embed_u8 dcid[QUIC_MAX_CID_LEN]; ///< Destination Connection ID
    embed_u8 scid_len;               ///< Source Connection ID length
    embed_u8 scid[QUIC_MAX_CID_LEN]; ///< Source Connection ID
    embed_word hdr_len;              ///< bytes consumed up to the start of the type-specific payload
} QuicLongHeader;

/** @brief A parsed short header (1-RTT). The DCID length is known locally, not on the wire. */
typedef struct
{
    embed_u8 first;                  ///< raw first byte
    embed_u8 spin;                   ///< latency spin bit (0x20)
    embed_u8 key_phase;              ///< key-phase bit (0x04)
    embed_u8 pn_len;                 ///< packet-number length in bytes (1..4)
    embed_u8 dcid_len;               ///< Destination Connection ID length (caller-supplied)
    embed_u8 dcid[QUIC_MAX_CID_LEN]; ///< Destination Connection ID
    embed_word hdr_len;              ///< bytes up to the (protected) Packet Number field
} QuicShortHeader;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*is_long_header)(const embed_u8 *, embed_u8);
    embed_bool (*parse_long_header)(const embed_u8 *, const embed_u8 *, embed_word, QuicLongHeader *);
    embed_word (*build_long_header)(const embed_u8 *, embed_u8 *, embed_word, embed_u8, embed_u32, const embed_u8 *,
                                    embed_u8, const embed_u8 *, embed_u8, embed_u8);
    embed_bool (*parse_short_header)(const embed_u8 *, const embed_u8 *, embed_word, embed_u8, QuicShortHeader *);
    embed_word (*build_version_negotiation)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *, embed_u8,
                                            const embed_u8 *, embed_u8, const embed_u32 *, embed_word);
    embed_u8 (*pn_length)(const embed_u8 *, embed_u64, embed_i64);
    embed_word (*pn_encode)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_i64);
    embed_u64 (*pn_decode)(const embed_u8 *, embed_u64, embed_u64, embed_u8);
} QuicPacketNs;
PROTOCORE_NS_LAYOUT(QuicPacketNs, is_long_header, parse_long_header, build_long_header, parse_short_header,
                    build_version_negotiation, pn_length, pn_encode, pn_decode);

/**
 * @brief True if byte 0 selects the long header form (0x80 set).
 * @param work PROTOCORE_QUIC_PACKET_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param first First
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_quic_packet_is_long_header(const embed_u8 *work, embed_u8 first);
/**
 * @brief Parse a long header. false if truncated or a connection ID exceeds .
 * @param work PROTOCORE_QUIC_PACKET_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_quic_packet_parse_long_header(const embed_u8 *work, const embed_u8 *buf, embed_word len,
                                                   QuicLongHeader *out);
/**
 * @brief Build a long header's invariant fields (first byte .. Source .
 * @param work PROTOCORE_QUIC_PACKET_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param type Type
 * @param version Version
 * @param dcid Dcid
 * @param dcid_len Dcid len
 * @param scid Scid
 * @param scid_len Scid len
 * @param pn_len Pn len
 * @return The embed_word.
 */
embed_word protocore_quic_packet_build_long_header(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u8 type,
                                                   embed_u32 version, const embed_u8 *dcid, embed_u8 dcid_len,
                                                   const embed_u8 *scid, embed_u8 scid_len, embed_u8 pn_len);
/**
 * @brief Parse a short (1-RTT) header given the locally chosen dcid_len. .
 * @param work PROTOCORE_QUIC_PACKET_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @param dcid_len Dcid len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_quic_packet_parse_short_header(const embed_u8 *work, const embed_u8 *buf, embed_word len,
                                                    embed_u8 dcid_len, QuicShortHeader *out);
/**
 * @brief Build a Version Negotiation packet (RFC 9000 sec 17.2.1): Version 0 .
 * @param work PROTOCORE_QUIC_PACKET_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param dcid Dcid
 * @param dcid_len Dcid len
 * @param scid Scid
 * @param scid_len Scid len
 * @param versions Versions
 * @param nversions Nversions
 * @return The embed_word.
 */
embed_word protocore_quic_packet_build_version_negotiation(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                           const embed_u8 *dcid, embed_u8 dcid_len,
                                                           const embed_u8 *scid, embed_u8 scid_len,
                                                           const embed_u32 *versions, embed_word nversions);
/**
 * @brief Packet-number length in bytes (1..4) for full_pn; largest_acked < 0 .
 * @param work PROTOCORE_QUIC_PACKET_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param full_pn Full pn
 * @param largest_acked Largest acked
 * @return The embed_u8.
 */
embed_u8 protocore_quic_packet_pn_length(const embed_u8 *work, embed_u64 full_pn, embed_i64 largest_acked);
/**
 * @brief Encode full_pn truncated to ::QuicPacketNs::pn_length bytes, .
 * @param work PROTOCORE_QUIC_PACKET_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param full_pn Full pn
 * @param largest_acked Largest acked
 * @return The embed_word.
 */
embed_word protocore_quic_packet_pn_encode(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 full_pn,
                                           embed_i64 largest_acked);
/**
 * @brief Recover the full packet number from a truncated_pn of pn_nbits bits .
 * @param work PROTOCORE_QUIC_PACKET_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param largest_pn Largest pn
 * @param truncated_pn Truncated pn
 * @param pn_nbits Pn nbits
 * @return The embed_u64.
 */
embed_u64 protocore_quic_packet_pn_decode(const embed_u8 *work, embed_u64 largest_pn, embed_u64 truncated_pn,
                                          embed_u8 pn_nbits);

/** @brief Module namespace. */
PROTOCORE_NS QuicPacketNs QuicPacket PROTOCORE_UNUSED = {.is_long_header = protocore_quic_packet_is_long_header,
                                                         .parse_long_header = protocore_quic_packet_parse_long_header,
                                                         .build_long_header = protocore_quic_packet_build_long_header,
                                                         .parse_short_header = protocore_quic_packet_parse_short_header,
                                                         .build_version_negotiation =
                                                             protocore_quic_packet_build_version_negotiation,
                                                         .pn_length = protocore_quic_packet_pn_length,
                                                         .pn_encode = protocore_quic_packet_pn_encode,
                                                         .pn_decode = protocore_quic_packet_pn_decode};

EMBED_END_DECLS

#endif // PROTOCORE_QUIC_PACKET_H
