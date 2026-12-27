// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_DTLS_HANDSHAKE_H
#define PROTOCORE_DTLS_HANDSHAKE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file dtls_handshake.h
 * @brief DTLS 1.3 handshake framing and reliability (RFC 9147 §5, §7).
 *
 * The datagram-reliability layer that sits between the DTLS record layer (protocore_dtls_record) and the
 * reused TLS 1.3 message builders (protocore_tls13_msg). TLS 1.3 assumes an in-order reliable byte stream;
 * DTLS carries the same handshake messages over lossy, reorderable datagrams. Thus each message gains
 * a 12-byte DTLS handshake header (RFC 9147 §5.2) that lets a fragment be placed independently of
 * the record that carried it, and lost flights are recovered with acknowledgements (§7) and not
 * TCP retransmission.
 *
 * This file is pure framing - no crypto state, no sockets. It provides:
 * - the 12-byte handshake header (@ref protocore_dtls_handshake_header_parse / @ref
 * protocore_dtls_handshake_frag_build);
 * - overlap-tolerant message reassembly (@ref DtlsHsReasm), modelled on the QUIC CRYPTO-stream
 * reassembler - a fragment may arrive split, duplicated, or overlapping (§5.4);
 * - the ACK message (@ref protocore_dtls_handshake_ack_build / @ref protocore_dtls_handshake_ack_parse, content type
 * 26, §7);
 * - the stateless HelloRetryRequest cookie (@ref protocore_dtls_handshake_cookie_make / @ref
 * protocore_dtls_handshake_cookie_verify, the §5.1 return-routability / anti-amplification defense).
 *
 * The handshake state machine that drives these (flights, epochs, PTO) is protocore_dtls_conn. The TLS 1.3
 * message bodies and key schedule are reused verbatim from the HTTP/3 stack (protocore_tls13_msg, protocore_tls13_kdf).
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_DTLS_HANDSHAKE_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief DTLS handshake header length: msg_type(1) + length(3) + message_seq(2) + fragment_offset(3)
 *         + fragment_length(3) = 12 bytes (RFC 9147 §5.2). */
#define PROTOCORE_DTLS_HS_HDR_LEN 12

/** @brief message_hash synthetic-message type used when wrapping ClientHello1 for a HelloRetryRequest
 *         transcript (RFC 8446 §4.4.1). Framing constant; the transcript itself lives in protocore_dtls_conn. */
#define PROTOCORE_DTLS_HS_TYPE_MESSAGE_HASH 254

/** @brief Max distinct byte ranges tracked while reassembling one message (bounds the work an
 *         adversary can force by sending maximally fragmented flights). */
#define PROTOCORE_DTLS_HS_REASM_MAX_RANGES 8

/** @brief Maximum cookie length this implementation emits / accepts. Overhead is 43 bytes
 *         (version + timestamp + payload_len + HMAC); the rest is available for the payload. */
#define PROTOCORE_DTLS_COOKIE_MAX 128

/** @brief Parsed view of one DTLS handshake message fragment (fields point into the caller buffer). */
typedef struct
{
    embed_u8 msg_type;        ///< HandshakeType (client_hello, server_hello, finished, ...)
    embed_u32 length;         ///< full reassembled body length (uint24 on the wire)
    embed_u16 msg_seq;        ///< handshake message sequence number
    embed_u32 frag_offset;    ///< byte offset of this fragment within the body (uint24)
    embed_u32 frag_length;    ///< length of this fragment (uint24)
    const embed_u8 *fragment; ///< fragment bytes, into the input buffer
} DtlsHsHeader;

/**
 * @brief Reassembles the fragments of a single handshake message into a contiguous body.
 *
 * Fragments may arrive out of order, duplicated, or with overlapping ranges (RFC 9147 §5.4 requires
 * an implementation to handle overlap). Received byte ranges are merged into a bounded interval list;
 * the message is complete when a single interval covers [0, length).
 */
typedef struct
{
    embed_bool active;   ///< false until the first fragment of the target message is seen
    embed_bool have_len; ///< true once a fragment established the full message length
    embed_u8 msg_type;   ///< HandshakeType of the message being reassembled
    embed_u16 msg_seq;   ///< the message sequence number this reassembler accepts
    embed_u32 length;    ///< full body length (from the first non-empty fragment)
    embed_u8 *buf;       ///< caller-provided body buffer (>= length bytes)
    embed_word buf_cap;  ///< capacity of @ref buf
    embed_u32 range_lo[PROTOCORE_DTLS_HS_REASM_MAX_RANGES]; ///< received interval starts
    embed_u32 range_hi[PROTOCORE_DTLS_HS_REASM_MAX_RANGES]; ///< received interval ends (exclusive)
    embed_u8 range_count;                                   ///< number of active intervals
} DtlsHsReasm;

/** @brief A record identified for acknowledgement: (epoch, sequence_number), 8 bytes each on the
 *         wire (RFC 9147 §7). */
typedef struct
{
    embed_u64 epoch;
    embed_u64 seq;
} DtlsRecordNumber;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*header_parse)(const embed_u8 *, const embed_u8 *, embed_word, DtlsHsHeader *);
    embed_word (*frag_build)(const embed_u8 *, embed_u8, embed_u16, embed_u32, embed_u32, const embed_u8 *, embed_u32,
                             embed_u8 *, embed_word);
    void (*reasm_init)(const embed_u8 *, DtlsHsReasm *, embed_u16, embed_u8 *, embed_word);
    int (*reasm_add)(const embed_u8 *, DtlsHsReasm *, const DtlsHsHeader *);
    embed_word (*ack_build)(const embed_u8 *, const DtlsRecordNumber *, embed_word, embed_u8 *, embed_word);
    embed_bool (*ack_parse)(const embed_u8 *, const embed_u8 *, embed_word, DtlsRecordNumber *, embed_word,
                            embed_word *);
    embed_word (*cookie_make)(const embed_u8 *, embed_u8 *, const embed_u8 *, embed_u64, const embed_u8 *, embed_word,
                              const embed_u8 *, embed_word, embed_u8 *, embed_word);
    embed_bool (*cookie_verify)(const embed_u8 *, embed_u8 *, const embed_u8 *, embed_u64, embed_u64, const embed_u8 *,
                                embed_word, const embed_u8 *, embed_word, embed_u8 *, embed_word, embed_word *);
} DtlsHandshakeNs;
PROTOCORE_NS_LAYOUT(DtlsHandshakeNs, header_parse, frag_build, reasm_init, reasm_add, ack_build, ack_parse, cookie_make,
                    cookie_verify);

/**
 * @brief The 12-byte DTLS handshake header; bytes consumed, or 0 if truncated.
 * @param work PROTOCORE_DTLS_HANDSHAKE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param p P
 * @param len Len
 * @param out Out
 * @return The embed_word.
 */
embed_word protocore_dtls_handshake_header_parse(const embed_u8 *work, const embed_u8 *p, embed_word len,
                                                 DtlsHsHeader *out);
/**
 * @brief One handshake fragment, header and body; bytes written, or 0 on .
 * @param work PROTOCORE_DTLS_HANDSHAKE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg_type Msg type
 * @param msg_seq Msg seq
 * @param full_len Full len
 * @param frag_offset Frag offset
 * @param frag Frag
 * @param frag_len Frag len
 * @param out Out
 * @param out_cap Out cap
 * @return The embed_word.
 */
embed_word protocore_dtls_handshake_frag_build(const embed_u8 *work, embed_u8 msg_type, embed_u16 msg_seq,
                                               embed_u32 full_len, embed_u32 frag_offset, const embed_u8 *frag,
                                               embed_u32 frag_len, embed_u8 *out, embed_word out_cap);
/**
 * @brief Bind a reassembler to a caller buffer for one message sequence .
 * @param work PROTOCORE_DTLS_HANDSHAKE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param r R
 * @param msg_seq Msg seq
 * @param buf Buf
 * @param buf_cap Buf cap
 */
void protocore_dtls_handshake_reasm_init(const embed_u8 *work, DtlsHsReasm *r, embed_u16 msg_seq, embed_u8 *buf,
                                         embed_word buf_cap);
/**
 * @brief Add one fragment to the reassembly in progress.
 * @param work PROTOCORE_DTLS_HANDSHAKE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param r R
 * @param frag Frag
 * @return 1 when the message is whole, 0 when it is not yet whole, and -1 when it refuses the fragment.
 */
int protocore_dtls_handshake_reasm_add(const embed_u8 *work, DtlsHsReasm *r, const DtlsHsHeader *frag);
/**
 * @brief An ACK body (RFC 9147 sec 7) over count record numbers.
 * @param work PROTOCORE_DTLS_HANDSHAKE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param nums Nums
 * @param count Count
 * @param out Out
 * @param out_cap Out cap
 * @return The embed_word.
 */
embed_word protocore_dtls_handshake_ack_build(const embed_u8 *work, const DtlsRecordNumber *nums, embed_word count,
                                              embed_u8 *out, embed_word out_cap);
/**
 * @brief The same body back into at most out_cap record numbers.
 * @param work PROTOCORE_DTLS_HANDSHAKE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param body Body
 * @param len Len
 * @param out Out
 * @param out_cap Out cap
 * @param out_count Out count
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_dtls_handshake_ack_parse(const embed_u8 *work, const embed_u8 *body, embed_word len,
                                              DtlsRecordNumber *out, embed_word out_cap, embed_word *out_count);
/**
 * @brief A stateless HelloRetryRequest cookie bound to the client address.
 * @param work PROTOCORE_DTLS_HANDSHAKE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param mac_work Mac work
 * @param protocore_hmac_key 32 bytes
 * @param timestamp Timestamp
 * @param payload Payload
 * @param payload_len Payload len
 * @param client_addr Client addr
 * @param addr_len Addr len
 * @param out Out
 * @param out_cap Out cap
 * @return The embed_word.
 */
embed_word protocore_dtls_handshake_cookie_make(const embed_u8 *work, embed_u8 *mac_work,
                                                const embed_u8 *protocore_hmac_key, embed_u64 timestamp,
                                                const embed_u8 *payload, embed_word payload_len,
                                                const embed_u8 *client_addr, embed_word addr_len, embed_u8 *out,
                                                embed_word out_cap);
/**
 * @brief The same cookie back, checking the address binding and the age .
 * @param work PROTOCORE_DTLS_HANDSHAKE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param mac_work Mac work
 * @param protocore_hmac_key 32 bytes
 * @param now Now
 * @param max_age Max age
 * @param client_addr Client addr
 * @param addr_len Addr len
 * @param cookie Cookie
 * @param cookie_len Cookie len
 * @param payload_out Payload out
 * @param payload_cap Payload cap
 * @param payload_len_out Payload len out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_dtls_handshake_cookie_verify(const embed_u8 *work, embed_u8 *mac_work,
                                                  const embed_u8 *protocore_hmac_key, embed_u64 now, embed_u64 max_age,
                                                  const embed_u8 *client_addr, embed_word addr_len,
                                                  const embed_u8 *cookie, embed_word cookie_len, embed_u8 *payload_out,
                                                  embed_word payload_cap, embed_word *payload_len_out);

/** @brief Module namespace. */
PROTOCORE_NS DtlsHandshakeNs DtlsHandshake PROTOCORE_UNUSED = {.header_parse = protocore_dtls_handshake_header_parse,
                                                               .frag_build = protocore_dtls_handshake_frag_build,
                                                               .reasm_init = protocore_dtls_handshake_reasm_init,
                                                               .reasm_add = protocore_dtls_handshake_reasm_add,
                                                               .ack_build = protocore_dtls_handshake_ack_build,
                                                               .ack_parse = protocore_dtls_handshake_ack_parse,
                                                               .cookie_make = protocore_dtls_handshake_cookie_make,
                                                               .cookie_verify = protocore_dtls_handshake_cookie_verify};

EMBED_END_DECLS

#endif // PROTOCORE_DTLS_HANDSHAKE_H
