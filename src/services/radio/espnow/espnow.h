// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file espnow.h
 * @brief ESP-NOW peer messaging with a typed envelope (PROTOCORE_ENABLE_ESPNOW).
 *
 * Connectionless ESP32 peer-to-peer radio messaging (no AP, no IP) wrapped in a
 * small typed envelope so a receiver can demux by message type and reject a
 * truncated frame. Two layers:
 *
 *  - **Host-testable core (pure):** the 3-byte envelope codec
 *    (protocore_espnow_encode / decode) and a bounded peer registry
 *    (PROTOCORE_ESPNOW_MAX_PEERS, no heap). Same on host and ESP32.
 *  - **ESP32 binding (ARDUINO):** protocore_espnow_begin / add_peer / send /
 *    broadcast over the esp_now API, delivering decoded frames to a callback -
 *    which the application can bridge to WebSocket/SSE.
 *
 * ESP-NOW's raw payload is capped at 250 bytes; the 3-byte envelope leaves
 * PROTOCORE_ESPNOW_MAX_PAYLOAD for data. No stdlib, no heap.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_ESPNOW_H
#define PROTOCORE_ESPNOW_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_ESPNOW

EMBED_BEGIN_DECLS

// PROTOCORE_ESPNOW_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena. A
// caller takes them once, and passes the pointer to every call. This module alone sets their layout, and this
// file never names it.

/** @brief Envelope header size (magic + type + length). */
#define PROTOCORE_ESPNOW_HDR 3

/** @brief Magic byte marking a library envelope. */
#define PROTOCORE_ESPNOW_MAGIC 0xE5

/** @brief Max application payload per frame (250-byte radio MTU minus the header). */
#define PROTOCORE_ESPNOW_MAX_PAYLOAD 247

/** @brief Decoded-frame callback: sender MAC, message type, payload. */
typedef void (*protocore_espnow_recv_fn)(const embed_u8 mac[6], embed_u8 type, const embed_u8 *payload, embed_word len);

/** @brief What encode takes: type, payload, len, out, cap. */
typedef struct
{
    embed_u8 type;
    const embed_u8 *payload;
    embed_word len;
    embed_u8 *out;
    embed_word cap;
} EspnowEncodeArgs;

/** @brief What decode takes: buf, len, type, payload, plen. */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_u8 *type;
    const embed_u8 **payload; ///< set to point inside buf (no copy)
    embed_word *plen;
} EspnowDecodeArgs;

/** @brief What peer_add takes: mac. */
typedef struct
{
    const embed_u8 *mac; ///< 6 bytes.
} EspnowPeerAddArgs;

/** @brief What peer_has takes: mac. */
typedef struct
{
    const embed_u8 *mac; ///< 6 bytes.
} EspnowPeerHasArgs;

/** @brief What peer_remove takes: mac. */
typedef struct
{
    const embed_u8 *mac; ///< 6 bytes.
} EspnowPeerRemoveArgs;

/** @brief What begin takes: channel, cb. */
typedef struct
{
    embed_u8 channel;
    protocore_espnow_recv_fn cb;
} EspnowBeginArgs;

/** @brief What add_peer takes: mac. */
typedef struct
{
    const embed_u8 *mac; ///< 6 bytes.
} EspnowAddPeerArgs;

/** @brief What send takes: mac, type, payload, len. */
typedef struct
{
    const embed_u8 *mac; ///< 6 bytes.
    embed_u8 type;
    const embed_u8 *payload;
    embed_word len;
} EspnowSendArgs;

/** @brief What broadcast takes: type, payload, len. */
typedef struct
{
    embed_u8 type;
    const embed_u8 *payload;
    embed_word len;
} EspnowBroadcastArgs;

/**
 * @brief ESP-NOW peer messaging with a typed envelope (PROTOCORE_ENABLE_ESPNOW).
 *
 * A caller sets the members a call takes, invokes it through ::Espnow with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Espnow.encode_args.type = ...;
 *   Espnow.encode_args.payload = ...;
 *   Espnow.encode_args.len = ...;
 *   Espnow.encode_args.out = ...;
 *   Espnow.encode_args.cap = ...;
 *   Espnow.encode(work);
 *   // Result: Espnow.n
 * @endcode
 *
 * @var EspnowVars::encode_args
 *                               what encode takes: type, payload, len, out, cap
 * @var EspnowVars::decode_args
 *                               what decode takes: buf, len, type, payload, plen
 * @var EspnowVars::peer_add_args
 *                                 what peer_add takes: mac
 * @var EspnowVars::peer_has_args
 *                                 what peer_has takes: mac
 * @var EspnowVars::peer_remove_args
 *                                    what peer_remove takes: mac
 * @var EspnowVars::begin_args
 *                              what begin takes: channel, cb
 * @var EspnowVars::add_peer_args
 *                                 what add_peer takes: mac
 * @var EspnowVars::send_args
 *                             what send takes: mac, type, payload, len
 * @var EspnowVars::broadcast_args
 *                                  what broadcast takes: type, payload, len
 * @var EspnowVars::ok
 *                      true on a well-formed envelope
 * @var EspnowVars::n
 *                     total bytes written to out, or 0 if it does not fit / payload too ...
 * @var EspnowNs::encode
 *                        frame a message: [magic][type][len] + payload
 * @var EspnowNs::decode
 *                        validate and unpack a framed message. Checks the magic and that the ...
 * @var EspnowNs::peers_reset
 *                             forget all registered peers
 * @var EspnowNs::peer_add
 *                          register mac (idempotent). false if the table is full
 * @var EspnowNs::peer_has
 *                          true if mac is in the peer registry
 * @var EspnowNs::peer_remove
 *                             remove mac from the registry. true if it was present
 * @var EspnowNs::peer_count
 *                            the number of registered peers
 * @var EspnowNs::begin
 *                       initialize ESP-NOW on channel and deliver decoded frames to cb. ...
 * @var EspnowNs::add_peer
 *                          add a unicast peer to both the registry and the radio
 * @var EspnowNs::send
 *                      encode and transmit a message to mac. true if queued to the radio
 * @var EspnowNs::broadcast
 *                           send to the broadcast address (all peers in range)
 *
 * @c work is PROTOCORE_ESPNOW_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
 * nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    EspnowEncodeArgs encode_args;
    EspnowDecodeArgs decode_args;
    EspnowPeerAddArgs peer_add_args;
    EspnowPeerHasArgs peer_has_args;
    EspnowPeerRemoveArgs peer_remove_args;
    EspnowBeginArgs begin_args;
    EspnowAddPeerArgs add_peer_args;
    EspnowSendArgs send_args;
    EspnowBroadcastArgs broadcast_args;
    embed_bool ok;
    embed_word n;
} EspnowVars;

/** @brief The operands and the outcome. */
extern EspnowVars EspnowV;

/** @brief The entries. */
typedef struct
{
    void (*const encode)(const embed_u8 *work);
    void (*const decode)(const embed_u8 *work);
    void (*const peers_reset)(embed_u8 *work);
    void (*const peer_add)(embed_u8 *work);
    void (*const peer_has)(embed_u8 *work);
    void (*const peer_remove)(embed_u8 *work);
    void (*const peer_count)(embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const add_peer)(embed_u8 *work);
    void (*const send)(const embed_u8 *work);
    void (*const broadcast)(const embed_u8 *work);
} EspnowNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in EspnowV, or a region of the borrow at a fixed offset.
void protocore_espnow_encode(const embed_u8 *work);
void protocore_espnow_decode(const embed_u8 *work);
void protocore_espnow_peers_reset(embed_u8 *work);
void protocore_espnow_peer_add(embed_u8 *work);
void protocore_espnow_peer_has(embed_u8 *work);
void protocore_espnow_peer_remove(embed_u8 *work);
void protocore_espnow_peer_count(embed_u8 *work);
void protocore_espnow_begin(embed_u8 *work);
void protocore_espnow_add_peer(embed_u8 *work);
void protocore_espnow_send(const embed_u8 *work);
void protocore_espnow_broadcast(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Espnow.encode(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const EspnowNs Espnow __attribute__((unused)) = {
    .encode = protocore_espnow_encode,
    .decode = protocore_espnow_decode,
    .peers_reset = protocore_espnow_peers_reset,
    .peer_add = protocore_espnow_peer_add,
    .peer_has = protocore_espnow_peer_has,
    .peer_remove = protocore_espnow_peer_remove,
    .peer_count = protocore_espnow_peer_count,
    .begin = protocore_espnow_begin,
    .add_peer = protocore_espnow_add_peer,
    .send = protocore_espnow_send,
    .broadcast = protocore_espnow_broadcast,
};

/** @brief The 6-octet broadcast address every peer accepts, and always a peer itself. */
extern const embed_u8 PROTOCORE_ESPNOW_BROADCAST[6];

/**
 * @brief The PROTOCORE_ESPNOW_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_espnow_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ESPNOW

#endif // PROTOCORE_ESPNOW_H
