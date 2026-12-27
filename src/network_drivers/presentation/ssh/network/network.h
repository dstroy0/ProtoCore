// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file network.h
 * @brief Decoupled stream I/O: ring buffer in, framed bytes out, one SSH connection on each socket.
 */

#ifndef PROTOCORE_NETWORK_NETWORK_H
#define PROTOCORE_NETWORK_NETWORK_H

#include "network_drivers/presentation/ssh/common/common.h"

EMBED_BEGIN_DECLS

struct ProtoHandler;

/**
 * @brief The transport of the byte stream of a connection.
 *
 * RFC 4253 sec 4: "SSH works over any 8-bit clean, binary-transparent transport". Sec 4 gives the two
 * ends different transports. The stream of the server role is a socket that this end accepted. The
 * stream of the client role is a socket that this end dialed. They are separate pools with separate
 * handle spaces. Thus the handle alone does not tell which array it indexes.
 */
EMBED_ENUM_BYTE(SshStreamKind,
                SSH_STREAM_ACCEPTED = 0, ///< inbound: the handle indexes conn_pool[]
                SSH_STREAM_DIALED        ///< outbound: the handle indexes the client transport's own pool
);

/** @brief RFC 4254 sec 5: which pool a handle indexes, and the channel it carries. */
typedef struct
{
    SshStreamKind kind; ///< which pool that handle indexes
    uint32_t channel;   ///< the channel a bridge call names
} SshStreamRef;

/** @brief The message bytes an emit or a write carries. */
typedef struct
{
    const uint8_t *payload; ///< the message bytes an emit or a write carries
    embed_word len;         ///< how many
    embed_word plen;        ///< the payload length already built in the region
} SshNetMsgArgs;

/** @brief RFC 4254 sec 7.2: the client connection of a bridged channel. */
typedef struct
{
    int cid; ///< the client socket that a channel adopts, or the one that a lookup names
} SshChanDialArgs;

/** @brief Where a channel read writes. */
typedef struct
{
    uint8_t *out;   ///< where a channel read writes
    embed_word cap; ///< how much room it has; a region lookup reports its own here
} SshChanReadArgs;

/**
 * @brief The binding between an SSH connection and the byte stream under it.
 *
 * RFC 4253 sec 4: "SSH works over any 8-bit clean, binary-transparent transport." Nothing here is
 * one of the three components of RFC 4251 sec 1. This is the stream they run on, and the roles that
 * drive them (server sec 4.1, client sec 4) live above it.
 *
 * A caller sets the members a call takes, invokes it through ::SshNetwork, and reads the outcome off
 * the same handle.
 *
 * @var SshNetworkNs::claim
 *                             bind an SSH connection to a stream: the handle and the pool it indexes
 * @var SshNetworkNs::release
 *                             mark an SSH connection entry free
 * @var SshNetworkNs::slot_free
 *                               the lowest free SSH connection entry, or 0xFF when the pool is full
 * @var SshNetworkNs::owns
 *                             true when @c ssh_slot is bound to @c conn_slot
 * @var SshNetworkNs::tx_drain
 *                             put the packet the codec flagged on the wire, as the window allows
 * @var SshNetworkNs::emit
 *                             frame one SSH message and give it to the worker of the connection
 * @var SshNetworkNs::write_msg
 *                                   frame one built SSH message and write it now
 * @var SshNetworkNs::payload_region
 *                                   the span where a caller can build a message for a frame without a copy
 * @var SshNetworkNs::wire_busy
 *                                   true while a live stream has no room for an answer
 * @var SshNetworkNs::write_msg_at
 *                                   frame what is already in that span and write it
 *
 * @var SshNetworkVars::ssh_slot
 *                                  the SSH connection of a call
 * @var SshNetworkVars::conn_slot
 *                                  the socket of its stream
 * @var SshNetworkVars::handle
 *                                  the stream handle a claim binds
 * @var SshNetworkVars::stream
 *                                  which pool that handle indexes, and the channel it carries
 * @var SshNetworkVars::msg
 *                                  the message bytes an emit or a write carries
 * @var SshNetworkVars::dial
 *                                  the client connection of a bridged channel
 * @var SshNetworkVars::read_args
 *                                  where a channel read writes
 * @var SshNetworkVars::ok
 *                                  a call's true/false outcome
 * @var SshNetworkVars::i32
 *                                  a call's signed outcome
 * @var SshNetworkVars::u8
 *                                  the lowest free entry, or 0xFF when the pool is full
 * @var SshNetworkVars::n
 *                                  a byte count a call reports
 * @var SshNetworkVars::region
 *                                  the span where a caller can build a message for a frame without a copy
 */

typedef struct
{
    uint8_t ssh_slot;          ///< the SSH connection of a call
    uint8_t conn_slot;         ///< the socket of its stream
    int handle;                ///< the stream handle a claim binds
    SshStreamRef stream;       ///< which pool that handle indexes, and the channel it carries
    SshNetMsgArgs msg;         ///< the message bytes an emit or a write carries
    SshChanDialArgs dial;      ///< the client connection of a bridged channel
    SshChanReadArgs read_args; ///< where a channel read writes
    embed_bool ok;
    int i32;
    uint8_t u8;
    embed_word n;
    uint8_t *region;
#if PROTOCORE_ENABLE_TCP_CLIENT
    // A bridge from a channel to a socket of this end needs the client half of the transport. Thus
    // these exist only when TcpClient exists.
#endif // PROTOCORE_ENABLE_TCP_CLIENT
} SshNetworkVars;

/** @brief The operands and the outcome. */
extern SshNetworkVars SshNetworkV;

/** @brief The entries. */
typedef struct
{
    void (*const claim)(const uint8_t *work);
    void (*const release)(const uint8_t *work);
    void (*const slot_free)(const uint8_t *work);
    void (*const owns)(const uint8_t *work);
    void (*const tx_drain)(const uint8_t *work);
    void (*const emit)(const uint8_t *work);
    void (*const write_msg)(const uint8_t *work);
    void (*const payload_region)(const uint8_t *work);
    void (*const wire_busy)(const uint8_t *work);
    void (*const write_msg_at)(const uint8_t *work);

    void (*const chan_adopt)(uint8_t *work);
    void (*const chan_by_cid)(uint8_t *work);
    void (*const chan_connect)(uint8_t *work);
    void (*const chan_write)(uint8_t *work);
    void (*const chan_read)(uint8_t *work);
    void (*const chan_room)(uint8_t *work);
    void (*const chan_avail)(uint8_t *work);
    void (*const chan_drained)(uint8_t *work);
    void (*const chan_close)(uint8_t *work);
    void (*const chan_close_all)(uint8_t *work);
} SshNetworkNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SshNetworkV, or a region of the borrow at a fixed offset.
void protocore_ssh_network_claim(const uint8_t *work);
void protocore_ssh_network_release(const uint8_t *work);
void protocore_ssh_network_slot_free(const uint8_t *work);
void protocore_ssh_network_owns(const uint8_t *work);
void protocore_ssh_network_tx_drain(const uint8_t *work);
void protocore_ssh_network_emit(const uint8_t *work);
void protocore_ssh_network_write_msg(const uint8_t *work);
void protocore_ssh_network_payload_region(const uint8_t *work);
void protocore_ssh_network_wire_busy(const uint8_t *work);
void protocore_ssh_network_write_msg_at(const uint8_t *work);

void protocore_ssh_network_chan_adopt(uint8_t *work);
void protocore_ssh_network_chan_by_cid(uint8_t *work);
void protocore_ssh_network_chan_connect(uint8_t *work);
void protocore_ssh_network_chan_write(uint8_t *work);
void protocore_ssh_network_chan_read(uint8_t *work);
void protocore_ssh_network_chan_room(uint8_t *work);
void protocore_ssh_network_chan_avail(uint8_t *work);
void protocore_ssh_network_chan_drained(uint8_t *work);
void protocore_ssh_network_chan_close(uint8_t *work);
void protocore_ssh_network_chan_close_all(uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshNetwork.claim(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshNetworkNs SshNetwork __attribute__((unused)) = {
    .claim = protocore_ssh_network_claim,
    .release = protocore_ssh_network_release,
    .slot_free = protocore_ssh_network_slot_free,
    .owns = protocore_ssh_network_owns,
    .tx_drain = protocore_ssh_network_tx_drain,
    .emit = protocore_ssh_network_emit,
    .write_msg = protocore_ssh_network_write_msg,
    .payload_region = protocore_ssh_network_payload_region,
    .wire_busy = protocore_ssh_network_wire_busy,
    .write_msg_at = protocore_ssh_network_write_msg_at,

    .chan_adopt = protocore_ssh_network_chan_adopt,
    .chan_by_cid = protocore_ssh_network_chan_by_cid,
    .chan_connect = protocore_ssh_network_chan_connect,
    .chan_write = protocore_ssh_network_chan_write,
    .chan_read = protocore_ssh_network_chan_read,
    .chan_room = protocore_ssh_network_chan_room,
    .chan_avail = protocore_ssh_network_chan_avail,
    .chan_drained = protocore_ssh_network_chan_drained,
    .chan_close = protocore_ssh_network_chan_close,
    .chan_close_all = protocore_ssh_network_chan_close_all,
};

/**
 * @brief The PROTOCORE_SSH_NETWORK_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
uint8_t *protocore_ssh_network_span(void);

/** @brief Put the server identification string on the wire, raw, before any binary packet. */
void ssh_net_version_exchange_send(uint8_t i, uint8_t conn_slot);

EMBED_END_DECLS

#endif // PROTOCORE_NETWORK_NETWORK_H
