// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h3_server.h
 * @brief Bridge between the HTTP/3 server (protocore_quic_server) and the server's request pipeline.
 *
 * The server protocore_quic_server gives the fields of a request. This module puts them into the HttpReq of the
 * reserved dispatch entry, and runs the route table. Each handler works as it does for HTTP/1.1: its response goes
 * through the sink of this module to the QUIC stream of the request.
 *
 * The h2 side of the same seam is http2/h2_server.h.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_H3_SERVER_H
#define PROTOCORE_H3_SERVER_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

EMBED_BEGIN_DECLS

#include "network_drivers/presentation/http/http3/quic_server/quic_server.h" // QuicServerRequestFn: the seam this fills

/** @brief RFC 9114: the QUIC connection and stream one request occupies. */
typedef struct
{
    embed_u32 conn_id;   ///< the QUIC connection a response routes back on
    embed_u64 stream_id; ///< the stream of the request and of its response
} H3StreamRef;

/** @brief One field of a request, a pseudo-header or an ordinary one (RFC 9114 sec 4.2). */
typedef struct
{
    const char *name;
    embed_word name_len;
    const char *value;
    embed_word value_len;
} H3FieldArgs;

/** @brief The body of a request, which ends it. */
typedef struct
{
    const embed_u8 *body; ///< its bytes
    embed_word body_len;  ///< how many
} H3ReqArgs;

/** @brief The destination of random bytes. */
typedef struct
{
    embed_u8 *out;  ///< where rng writes
    embed_word len; ///< how many bytes it draws
} H3RngArgs;

/**
 * @brief The HTTP/3 request bridge: a QUIC stream's request, run through the route table.
 *
 * A caller sets the members a call takes and invokes it through ::H3Server.
 *
 * @var H3ServerNs::stream
 *                             the connection and stream a request arrived on
 * @var H3ServerNs::field_args
 *                             one field of the request
 * @var H3ServerNs::req
 *                             the body of the request
 * @var H3ServerNs::rng_args
 *                             the destination of random bytes
 * @var H3ServerNs::field
 *                             put one field into the request of the reserved entry
 * @var H3ServerNs::request
 *                             end that request, and run it through the route table or refuse it
 * @var H3ServerNs::poll
 *                             send the next part of a response that is larger than the buffer of its stream; the loop
 *                             calls it before ::QuicServerNs::poll
 * @var H3ServerNs::rng
 *                             fill rng_args.out with rng_args.len random bytes from the device source
 */
typedef struct
{
    H3StreamRef stream;     ///< the connection and stream a request arrived on
    H3FieldArgs field_args; ///< one field of the request
    H3ReqArgs req;          ///< the body of the request
    H3RngArgs rng_args;     ///< the destination of random bytes

    void (*const field)(const embed_u8 *work);
    void (*const request)(const embed_u8 *work);
    void (*const poll)(const embed_u8 *work);
    void (*const rng)(const embed_u8 *work);
} H3ServerNs;

/** @brief The one symbol this module exports. */
extern H3ServerNs H3Server;

// The QUIC server gives these shapes. Each one is a plain function that puts its arguments onto the handle, and then
// calls the entry that does the work.

/** @brief The ready question of ::QuicServerNs::begin: FALSE while a response has the dispatch entry. */
embed_bool protocore_h3_server_ready(void);

/**
 * @brief The field callback of ::QuicServerNs::begin.
 *
 * Puts the field into the request of the reserved dispatch entry. The route table and the pools have one owner each.
 * Thus
 * @p app has no use.
 */
void protocore_h3_server_field(void *app, embed_u32 conn_id, embed_u64 stream_id, const char *name, embed_word name_len,
                               const char *value, embed_word value_len);

/**
 * @brief The request callback of ::QuicServerNs::begin.
 *
 * Ends the request with @p body and runs the route table, or sends the refusal. The slot is free after the return. Thus
 * a handler that sends nothing leaves the stream open.
 */
void protocore_h3_server_request(void *app, embed_u32 conn_id, embed_u64 stream_id, const embed_u8 *body,
                                 embed_word body_len);

/**
 * @brief Fill @p out with @p len random bytes for QuicServerConfig::rng.
 *
 * The hardware TRNG on device, a deterministic PRNG on host. Keys the ephemeral X25519 exchange,
 * the ServerHello random, and the connection ids.
 */
void protocore_h3_server_rng(embed_u8 *out, embed_word len);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_H3_SERVER_H
