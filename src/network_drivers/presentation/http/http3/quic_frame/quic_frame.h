// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_QUIC_FRAME_H
#define PROTOCORE_QUIC_FRAME_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file quic_frame.h
 * @brief The QUIC frames: read one, and write one (RFC 9000 sec 19).
 *
 * The payload of a QUIC packet is a sequence of frames. Each one has a type, and then the fields of that type as QUIC
 * varints. The parser reads one frame of any type into a QuicFrameHeader. The builders write the frames that a server
 * sends.
 *
 * The data of a frame stays in the packet buffer of the caller, and the header points into it. There is no copy and no
 * heap.
 *
 * No entry reads @c work, because the module has no state between calls. The parameter lets a caller call each
 * namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// protocore_config.h has PROTOCORE_QUIC_FRAME_BORROW, and adds it to the arena of this module.

#define QUIC_FT_PADDING 0x00
#define QUIC_FT_PING 0x01
#define QUIC_FT_ACK 0x02 ///< 0x02 (no ECN) .. 0x03 (with ECN counts)
#define QUIC_FT_ACK_ECN 0x03
#define QUIC_FT_CRYPTO 0x06
#define QUIC_FT_STREAM 0x08 ///< 0x08..0x0f; low 3 bits are OFF (0x04) / LEN (0x02) / FIN (0x01)
#define QUIC_FT_MAX_DATA 0x10
#define QUIC_FT_CONNECTION_CLOSE 0x1c     ///< close by the transport, with the type of the frame that caused it
#define QUIC_FT_CONNECTION_CLOSE_APP 0x1d ///< application-level close
#define QUIC_FT_HANDSHAKE_DONE 0x1e

// The parser reads each frame type of RFC 9000 sec 19, also one that the server does not act on. A client sends
// many of them, and a frame that does not parse closes the connection (sec 12.4).
#define QUIC_FT_RESET_STREAM 0x04
#define QUIC_FT_STOP_SENDING 0x05
#define QUIC_FT_NEW_TOKEN 0x07
#define QUIC_FT_MAX_STREAM_DATA 0x11
#define QUIC_FT_MAX_STREAMS_BIDI 0x12
#define QUIC_FT_MAX_STREAMS_UNI 0x13
#define QUIC_FT_DATA_BLOCKED 0x14
#define QUIC_FT_STREAM_DATA_BLOCKED 0x15
#define QUIC_FT_STREAMS_BLOCKED_BIDI 0x16
#define QUIC_FT_STREAMS_BLOCKED_UNI 0x17
#define QUIC_FT_NEW_CONNECTION_ID 0x18
#define QUIC_FT_RETIRE_CONNECTION_ID 0x19
#define QUIC_FT_PATH_CHALLENGE 0x1a
#define QUIC_FT_PATH_RESPONSE 0x1b

/** @brief The Data field of a PATH_CHALLENGE and a PATH_RESPONSE. */
#define PROTOCORE_QUIC_PATH_DATA_LEN 8u

/** @brief STREAM frame type bits. */
#define QUIC_STREAM_FIN 0x01
#define QUIC_STREAM_LEN 0x02
#define QUIC_STREAM_OFF 0x04

/** @brief Transport error codes for CONNECTION_CLOSE (RFC 9000 sec 20.1). */
#define QUIC_ERR_NO_ERROR 0x00
#define QUIC_ERR_INTERNAL 0x01
#define PROTOCORE_QUIC_ERR_REFUSED 0x02 ///< the server has no room for the connection
#define QUIC_ERR_FLOW_CONTROL 0x03
#define QUIC_ERR_STREAM_LIMIT 0x04
#define PROTOCORE_QUIC_ERR_STREAM_STATE 0x05 ///< a frame for a stream that cannot take it
#define PROTOCORE_QUIC_ERR_FINAL_SIZE 0x06   ///< the end of a stream changed
#define QUIC_ERR_FRAME_ENCODING 0x07         ///< a frame does not decode
#define PROTOCORE_QUIC_ERR_PARAMETER 0x08    ///< the peer's transport parameters are not valid
#define PROTOCORE_QUIC_ERR_ID_LIMIT 0x09     ///< the peer gave more connection IDs than the limit
#define QUIC_ERR_PROTOCOL_VIOLATION 0x0a     ///< a frame/packet violated the protocol
#define QUIC_ERR_APPLICATION 0x0c            ///< the application abandoned the connection (sec 20.1)
#define PROTOCORE_QUIC_ERR_CRYPTO_FULL 0x0d  ///< more CRYPTO data than the window has room for
#define PROTOCORE_QUIC_ERR_KEY_UPDATE 0x0e   ///< a packet with old keys came after one with new keys
#define PROTOCORE_QUIC_ERR_AEAD_LIMIT 0x0f   ///< the keys reached the limit of their AEAD
#define QUIC_ERR_CRYPTO_BASE 0x0100          ///< 0x0100 + the TLS alert code (RFC 9001 sec 4.8)

/** @brief ACK payload (RFC 9000 sec 19.3). */
typedef struct
{
    embed_u64 largest;      ///< Largest Acknowledged
    embed_u64 delay;        ///< ACK Delay (encoded units)
    embed_u64 range_count;  ///< number of additional ACK Ranges
    embed_u64 first_range;  ///< First ACK Range
    const embed_u8 *ranges; ///< the Gap and ACK Range Length pairs, in the input buffer
    embed_word ranges_len;  ///< the bytes of those pairs
} QuicAckFrame;

/** @brief CRYPTO payload (RFC 9000 sec 19.6). @c data aliases the input buffer. */
typedef struct
{
    embed_u64 offset;
    embed_u64 length;
    const embed_u8 *data;
} QuicCryptoFrame;

/** @brief STREAM payload (RFC 9000 sec 19.8). @c data aliases the input buffer. */
typedef struct
{
    embed_u64 id;
    embed_u64 offset; ///< 0 when the OFF bit is clear
    embed_u64 length;
    const embed_u8 *data;
    embed_u8 fin;
} QuicStreamFrame;

/** @brief MAX_DATA payload (RFC 9000 sec 19.9). */
typedef struct
{
    embed_u64 max;
} QuicMaxDataFrame;

/** @brief RESET_STREAM, STOP_SENDING and MAX_STREAM_DATA payloads (RFC 9000 sec 19.4, 19.5, 19.10). */
typedef struct
{
    embed_u64 id;    ///< the stream
    embed_u64 value; ///< the application error code, or the limit of MAX_STREAM_DATA
    embed_u64 size;  ///< the Final Size of a RESET_STREAM
} QuicStreamCtlFrame;

/** @brief PATH_CHALLENGE payload (RFC 9000 sec 19.17). @c data aliases the input buffer. */
typedef struct
{
    const embed_u8 *data; ///< PROTOCORE_QUIC_PATH_DATA_LEN bytes
} QuicPathFrame;

/** @brief NEW_CONNECTION_ID payload (RFC 9000 sec 19.15). @c id aliases the input buffer. */
typedef struct
{
    embed_u64 sequence; ///< the number of the connection ID
    embed_u64 retire;   ///< the peer takes back each ID below this number
    const embed_u8 *id;
    embed_u8 id_len; ///< 1 to 20
} QuicNewIdFrame;

/** @brief CONNECTION_CLOSE payload (RFC 9000 sec 19.19). @c reason aliases the input buffer. */
typedef struct
{
    embed_u64 error_code;
    embed_u64 frame_type; ///< 0 for the application-level variant (0x1d)
    embed_u64 reason_len;
    const embed_u8 *reason;
    embed_u8 app; ///< 1 if this was the application-level close (0x1d)
} QuicCloseFrame;

/** @brief One parsed frame. Pointer fields alias the input buffer (not copied). */
typedef struct
{
    embed_u64 type; ///< the frame type (STREAM reported as its exact 0x08..0x0f value)
    union {
        QuicAckFrame ack;
        QuicCryptoFrame crypto;
        QuicStreamFrame stream;
        QuicMaxDataFrame max_data;
        QuicCloseFrame close;
        QuicStreamCtlFrame stream_ctl;
        QuicPathFrame path;
        QuicNewIdFrame new_id;
    };
} QuicFrameHeader;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*parse)(const embed_u8 *, const embed_u8 *, embed_word, QuicFrameHeader *);
    embed_word (*build_padding)(const embed_u8 *, embed_u8 *, embed_word, embed_word);
    embed_word (*build_ping)(const embed_u8 *, embed_u8 *, embed_word);
    embed_word (*build_handshake_done)(const embed_u8 *, embed_u8 *, embed_word);
    embed_word (*build_ack)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, embed_u64);
    embed_word (*build_crypto)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, const embed_u8 *, embed_word);
    embed_word (*build_stream)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, const embed_u8 *,
                               embed_word, embed_bool);
    embed_word (*build_max_data)(const embed_u8 *, embed_u8 *, embed_word, embed_u64);
    embed_word (*build_ack_ranges)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64);
    embed_word (*build_max_streams)(const embed_u8 *, embed_u8 *, embed_word, embed_bool, embed_u64);
    embed_word (*build_reset_stream)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, embed_u64);
    embed_word (*build_stop_sending)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64);
    embed_word (*build_path_response)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *);
    embed_word (*build_path_challenge)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *);
    embed_word (*build_retire_id)(const embed_u8 *, embed_u8 *, embed_word, embed_u64);
    embed_word (*build_connection_close)(const embed_u8 *, embed_u8 *, embed_word, embed_bool, embed_u64, embed_u64,
                                         const char *, embed_word);
} QuicFrameNs;
PROTOCORE_NS_LAYOUT(QuicFrameNs, parse, build_padding, build_ping, build_handshake_done, build_ack, build_crypto,
                    build_stream, build_max_data, build_ack_ranges, build_max_streams, build_reset_stream,
                    build_stop_sending, build_path_response, build_path_challenge, build_retire_id,
                    build_connection_close);

/**
 * @brief Parse one frame at buf. bytes consumed, or 0 on malformed / .
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @param out Out
 * @return The embed_word.
 */
embed_word protocore_quic_frame_parse(const embed_u8 *work, const embed_u8 *buf, embed_word len, QuicFrameHeader *out);
/**
 * @brief N PADDING frames (n zero bytes). n, or 0 if it does not fit.
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param n N
 * @return The embed_word.
 */
embed_word protocore_quic_frame_build_padding(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_word n);
/**
 * @brief A PING frame.
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @return The embed_word.
 */
embed_word protocore_quic_frame_build_ping(const embed_u8 *work, embed_u8 *out, embed_word cap);
/**
 * @brief A HANDSHAKE_DONE frame.
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @return The embed_word.
 */
embed_word protocore_quic_frame_build_handshake_done(const embed_u8 *work, embed_u8 *out, embed_word cap);
/**
 * @brief A single-range ACK frame (ACK Range Count 0): Largest, ACK Delay, .
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param largest Largest
 * @param delay Delay
 * @param first_range First range
 * @return The embed_word.
 */
embed_word protocore_quic_frame_build_ack(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 largest,
                                          embed_u64 delay, embed_u64 first_range);
/**
 * @brief A CRYPTO frame with @p len bytes at the offset @p offset of the handshake stream.
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param offset Offset
 * @param data Data
 * @param len Len
 * @return The embed_word.
 */
embed_word protocore_quic_frame_build_crypto(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 offset,
                                             const embed_u8 *data, embed_word len);
/**
 * @brief A STREAM frame. It always has the LEN bit, and it has the OFF bit when @p offset is not 0.
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param id Id
 * @param offset Offset
 * @param data Data
 * @param len Len
 * @param fin Fin
 * @return The embed_word.
 */
embed_word protocore_quic_frame_build_stream(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 id,
                                             embed_u64 offset, const embed_u8 *data, embed_word len, embed_bool fin);
/**
 * @brief A MAX_DATA frame.
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param max Max
 * @return The embed_word.
 */
embed_word protocore_quic_frame_build_max_data(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 max);
/**
 * @brief An ACK frame with the exact ranges of the packets that came (RFC 9000 sec 19.3).
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Where the frame goes.
 * @param cap The bytes at @p out.
 * @param largest The largest packet number that came.
 * @param seen Bit k: the packet @p largest - k came. Bit 0 is always 1.
 * @return The bytes of the frame, or 0 when it does not fit.
 */
embed_word protocore_quic_frame_build_ack_ranges(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 largest,
                                                 embed_u64 seen);
/**
 * @brief A MAX_STREAMS frame (RFC 9000 sec 19.11).
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Where the frame goes.
 * @param cap The bytes at @p out.
 * @param uni EMBED_TRUE for unidirectional streams, EMBED_FALSE for bidirectional ones.
 * @param max The streams that the peer can open in total.
 * @return The bytes of the frame, or 0 when it does not fit.
 */
embed_word protocore_quic_frame_build_max_streams(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_bool uni,
                                                  embed_u64 max);
/**
 * @brief A RESET_STREAM frame (RFC 9000 sec 19.4).
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Where the frame goes.
 * @param cap The bytes at @p out.
 * @param id The stream.
 * @param error The application error code.
 * @param size The bytes that went out on the stream.
 * @return The bytes of the frame, or 0 when it does not fit.
 */
embed_word protocore_quic_frame_build_reset_stream(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 id,
                                                   embed_u64 error, embed_u64 size);
/**
 * @brief A STOP_SENDING frame (RFC 9000 sec 19.5).
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Where the frame goes.
 * @param cap The bytes at @p out.
 * @param id The stream.
 * @param error The application error code.
 * @return The bytes of the frame, or 0 when it does not fit.
 */
embed_word protocore_quic_frame_build_stop_sending(const embed_u8 *work, embed_u8 *out, embed_word cap, embed_u64 id,
                                                   embed_u64 error);
/**
 * @brief A PATH_RESPONSE frame (RFC 9000 sec 19.18).
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Where the frame goes.
 * @param cap The bytes at @p out.
 * @param data The PROTOCORE_QUIC_PATH_DATA_LEN bytes of the PATH_CHALLENGE.
 * @return The bytes of the frame, or 0 when it does not fit.
 */
embed_word protocore_quic_frame_build_path_response(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                    const embed_u8 *data);

/**
 * @brief A PATH_CHALLENGE frame (RFC 9000 sec 19.17).
 * @param work The borrow of the entry. This function does not read it.
 * @param out  Where the frame goes.
 * @param cap  The bytes that @p out has.
 * @param data The PROTOCORE_QUIC_PATH_DATA_LEN bytes that the peer must send back. No one can predict them.
 * @return The bytes of the frame, or 0 when it does not fit.
 */
embed_word protocore_quic_frame_build_path_challenge(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                     const embed_u8 *data);

/**
 * @brief A RETIRE_CONNECTION_ID frame (RFC 9000 sec 19.16).
 * @param work     The borrow of the entry. This function does not read it.
 * @param out      Where the frame goes.
 * @param cap      The bytes that @p out has.
 * @param sequence The number of the connection ID that has no more use.
 * @return The bytes of the frame, or 0 when it does not fit.
 */
embed_word protocore_quic_frame_build_retire_id(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                embed_u64 sequence);
/**
 * @brief A CONNECTION_CLOSE with a reason phrase. app selects the .
 * @param work PROTOCORE_QUIC_FRAME_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param app App
 * @param error_code Error code
 * @param frame_type Frame type
 * @param reason Reason
 * @param reason_len Reason len
 * @return The embed_word.
 */
embed_word protocore_quic_frame_build_connection_close(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                       embed_bool app, embed_u64 error_code, embed_u64 frame_type,
                                                       const char *reason, embed_word reason_len);

/** @brief Module namespace. */
PROTOCORE_NS QuicFrameNs QuicFrame PROTOCORE_UNUSED = {
    .parse = protocore_quic_frame_parse,
    .build_padding = protocore_quic_frame_build_padding,
    .build_ping = protocore_quic_frame_build_ping,
    .build_handshake_done = protocore_quic_frame_build_handshake_done,
    .build_ack = protocore_quic_frame_build_ack,
    .build_crypto = protocore_quic_frame_build_crypto,
    .build_stream = protocore_quic_frame_build_stream,
    .build_max_data = protocore_quic_frame_build_max_data,
    .build_ack_ranges = protocore_quic_frame_build_ack_ranges,
    .build_max_streams = protocore_quic_frame_build_max_streams,
    .build_reset_stream = protocore_quic_frame_build_reset_stream,
    .build_stop_sending = protocore_quic_frame_build_stop_sending,
    .build_path_response = protocore_quic_frame_build_path_response,
    .build_path_challenge = protocore_quic_frame_build_path_challenge,
    .build_retire_id = protocore_quic_frame_build_retire_id,
    .build_connection_close = protocore_quic_frame_build_connection_close};

EMBED_END_DECLS

#endif // PROTOCORE_QUIC_FRAME_H
