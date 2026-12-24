// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file h3_server.h
 * @brief Bridge between the HTTP/3 server (protocore_quic_server) and the server's request pipeline.
 *
 * protocore_quic_server hands out a completed request as semantic fields. This module maps those fields
 * into the reserved dispatch slot's HttpReq, installs a response sink that frames the reply back
 * onto the originating QUIC stream, and runs the route table. The handler path is the one every
 * other protocol takes: send_text() writes through the sink and not a pcb.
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
    uint32_t conn_id;   ///< the QUIC connection a response routes back on
    uint64_t stream_id; ///< the stream it is written on
} H3StreamRef;

/** @brief One field of a request, a pseudo-header or an ordinary one (RFC 9114 sec 4.2). */
typedef struct
{
    const char *name;
    size_t name_len;
    const char *value;
    size_t value_len;
} H3FieldArgs;

/** @brief The body of a request, which ends it. */
typedef struct
{
    const uint8_t *body; ///< its bytes
    size_t body_len;     ///< how many
} H3ReqArgs;

/** @brief Where random bytes are drawn. */
typedef struct
{
    uint8_t *out; ///< where rng writes
    size_t len;   ///< how many bytes it draws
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
 *                             where random bytes are drawn
 * @var H3ServerNs::field
 *                             put one field into the request of the reserved dispatch slot
 * @var H3ServerNs::request
 *                             end that request, and run it through the route table or refuse it
 * @var H3ServerNs::rng
 *                             fill rng_args.out with rng_args.len random bytes from the device source
 */
typedef struct
{
    H3StreamRef stream;     ///< the connection and stream a request arrived on
    H3FieldArgs field_args; ///< one field of the request
    H3ReqArgs req;          ///< the body of the request
    H3RngArgs rng_args;     ///< where random bytes are drawn

    void (*const field)(const uint8_t *work);
    void (*const request)(const uint8_t *work);
    void (*const rng)(const uint8_t *work);
} H3ServerNs;

/** @brief The one symbol this module exports. */
extern H3ServerNs H3Server;

// The QUIC server gives these shapes. Each one is a plain function that puts its arguments onto the handle, and then
// calls the entry that does the work.

/**
 * @brief The field callback of ::QuicServerNs::begin.
 *
 * Puts the field into the request of the reserved dispatch slot. @p app has no use: the route table and the slot pools
 * have one owner each.
 */
void protocore_h3_server_field(void *app, uint32_t conn_id, uint64_t stream_id, const char *name, size_t name_len,
                               const char *value, size_t value_len);

/**
 * @brief The request callback of ::QuicServerNs::begin.
 *
 * Ends the request with @p body and runs the route table, or sends the refusal. The slot is free after the return. Thus
 * a handler that sends nothing leaves the stream open.
 */
void protocore_h3_server_request(void *app, uint32_t conn_id, uint64_t stream_id, const uint8_t *body, size_t body_len);

/**
 * @brief Fill @p out with @p len random bytes for QuicServerConfig::rng.
 *
 * The hardware TRNG on device, a deterministic PRNG on host. Keys the ephemeral X25519 exchange,
 * the ServerHello random, and the connection ids.
 */
void protocore_h3_server_rng(uint8_t *out, size_t len);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_H3_SERVER_H
