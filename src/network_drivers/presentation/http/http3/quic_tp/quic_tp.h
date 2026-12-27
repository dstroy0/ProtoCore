// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_QUIC_TP_H
#define PROTOCORE_QUIC_TP_H

#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h" // the complete type a public struct below holds by value
#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file quic_tp.h
 * @brief QUIC transport parameters (RFC 9000 sec 18) carried in the TLS quic_transport_parameters
extension (RFC 9001 sec 8.2).
 *
 * Each endpoint states its transport limits (flow-control windows, stream limits, idle timeout, and
 * the connection IDs used during the handshake) as a sequence of `ID (varint) | Length (varint) |
 * Value` parameters. The server carries its parameters in the EncryptedExtensions message and reads
 * the client's from the ClientHello. This module encodes the set a minimal server advertises and
 * parses a peer's, applying the RFC 9000 sec 18.2 defaults and rejecting malformed or illegal values
 * (bad varints, oversized connection IDs, a duplicated parameter, out-of-range limits).
 *
 * Pure, zero heap, host-tested (round-trip + the spec defaults + malformed-input rejection).
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_QUIC_TP_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Transport parameter identifiers (RFC 9000 sec 18.2 / Table 7). */
#define QUIC_TP_ORIGINAL_DCID 0x00              ///< server: DCID of the client's first Initial
#define QUIC_TP_MAX_IDLE_TIMEOUT 0x01           ///< varint, milliseconds (0 = disabled)
#define QUIC_TP_STATELESS_RESET_TOKEN 0x02      ///< 16 bytes (server only)
#define QUIC_TP_MAX_UDP_PAYLOAD_SIZE 0x03       ///< varint, default 65527, min 1200
#define QUIC_TP_INITIAL_MAX_DATA 0x04           ///< varint, connection flow-control window
#define QUIC_TP_INITIAL_MAX_SD_BIDI_LOCAL 0x05  ///< varint
#define QUIC_TP_INITIAL_MAX_SD_BIDI_REMOTE 0x06 ///< varint
#define QUIC_TP_INITIAL_MAX_SD_UNI 0x07         ///< varint
#define QUIC_TP_INITIAL_MAX_STREAMS_BIDI 0x08   ///< varint
#define QUIC_TP_INITIAL_MAX_STREAMS_UNI 0x09    ///< varint
#define QUIC_TP_ACK_DELAY_EXPONENT 0x0a         ///< varint, default 3, max 20
#define QUIC_TP_MAX_ACK_DELAY 0x0b              ///< varint, default 25, < 2^14
#define QUIC_TP_DISABLE_ACTIVE_MIGRATION 0x0c   ///< zero-length flag
#define PROTOCORE_QUIC_TP_PREF_ADDRESS 0x0d     ///< an address (server only)
#define QUIC_TP_ACTIVE_CID_LIMIT 0x0e           ///< varint, default 2, min 2
#define QUIC_TP_INITIAL_SCID 0x0f               ///< SCID of this endpoint's first Initial
#define QUIC_TP_RETRY_SCID 0x10                 ///< server: SCID of a Retry it sent

/** @brief The transport parameters we encode / decode, with RFC 9000 sec 18.2 defaults applied. */
typedef struct
{
    embed_bool has_original_dcid;
    embed_u8 original_dcid[QUIC_MAX_CID_LEN];
    embed_u8 original_dcid_len;
    embed_bool has_initial_scid;
    embed_u8 initial_scid[QUIC_MAX_CID_LEN];
    embed_u8 initial_scid_len;
    embed_bool has_retry_scid;
    embed_u8 retry_scid[QUIC_MAX_CID_LEN];
    embed_u8 retry_scid_len;

    embed_u64 max_idle_timeout;           ///< default 0
    embed_u64 max_udp_payload_size;       ///< default 65527
    embed_u64 initial_max_data;           ///< default 0
    embed_u64 initial_max_sd_bidi_local;  ///< default 0
    embed_u64 initial_max_sd_bidi_remote; ///< default 0
    embed_u64 initial_max_sd_uni;         ///< default 0
    embed_u64 initial_max_streams_bidi;   ///< default 0
    embed_u64 initial_max_streams_uni;    ///< default 0
    embed_u64 ack_delay_exponent;         ///< default 3
    embed_u64 max_ack_delay;              ///< default 25 (ms)
    embed_u64 active_connection_id_limit; ///< default 2
    embed_bool disable_active_migration;  ///< default false
    embed_bool server_only;               ///< a parse found a parameter that only a server sends (sec 18.2)
} QuicTransportParams;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*defaults)(const embed_u8 *, QuicTransportParams *);
    embed_word (*encode)(const embed_u8 *, const QuicTransportParams *, embed_u8 *, embed_word);
    embed_bool (*parse)(const embed_u8 *, const embed_u8 *, embed_word, QuicTransportParams *);
} QuicTpNs;
PROTOCORE_NS_LAYOUT(QuicTpNs, defaults, encode, parse);

/**
 * @brief Fill tp with the RFC 9000 sec 18.2 default values (all connection .
 * @param work PROTOCORE_QUIC_TP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param tp Tp
 */
void protocore_quic_tp_defaults(const embed_u8 *work, QuicTransportParams *tp);
/**
 * @brief Encode the server's transport parameters into out. Emits, in .
 * @param work PROTOCORE_QUIC_TP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param tp Tp
 * @param out Out
 * @param cap Cap
 * @return The embed_word.
 */
embed_word protocore_quic_tp_encode(const embed_u8 *work, const QuicTransportParams *tp, embed_u8 *out, embed_word cap);
/**
 * @brief Parse a peer's transport parameters (starting from the spec defaults).
 * @param work PROTOCORE_QUIC_TP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @param tp Tp
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_quic_tp_parse(const embed_u8 *work, const embed_u8 *buf, embed_word len, QuicTransportParams *tp);

/** @brief Module namespace. */
PROTOCORE_NS QuicTpNs QuicTp PROTOCORE_UNUSED = {
    .defaults = protocore_quic_tp_defaults, .encode = protocore_quic_tp_encode, .parse = protocore_quic_tp_parse};

EMBED_END_DECLS

#endif // PROTOCORE_QUIC_TP_H
