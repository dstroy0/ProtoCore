// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http.h
 * @brief The HTTP root: the parts of the protocol that do not belong to one version.
 *
 * A status code, a method token, a route path match and an Allow list read the same on HTTP/1.1,
 * HTTP/2 and HTTP/3. Thus they sit here and each version module calls them.
 *
 * The one symbol this module exports is @ref Http.
 */

#ifndef PROTOCORE_HTTP_H
#define PROTOCORE_HTTP_H

#include "network_drivers/presentation/http/http_parser/http_parser.h"

EMBED_BEGIN_DECLS

/** @brief The request methods a route binds to. */
typedef enum
{
    HTTP_GET,           ///< Safe, idempotent read
    HTTP_POST,          ///< Non-idempotent create / action
    HTTP_PUT,           ///< Idempotent replace
    HTTP_DELETE,        ///< Idempotent delete
    HTTP_PATCH,         ///< Partial update
    HTTP_HEAD,          ///< Same as GET but no response body
    HTTP_OPTIONS,       ///< Capability query / CORS preflight
    HTTP_METHOD_UNKNOWN ///< Unrecognized method token, answered 501
} HttpMethod;

/** @brief A route's request handler. */
typedef void (*Handler)(embed_u8 slot_id, HttpReq *request);

/** @brief RFC 9110 sec 9: a method, as the enum or as its token. */
typedef struct
{
    HttpMethod method; ///< the method a name lookup names
    const char *token; ///< a method token, or the one an Allow list appends
} HttpMethodArgs;

/** @brief RFC 9110 sec 7.1 request target: the route pattern, and the path tested against it. */
typedef struct
{
    const char *route;      ///< the route path a match tests
    embed_bool is_wildcard; ///< that route ends in a star
    const char *path;       ///< the request path a match tests against
    HttpReq *req;           ///< the request a param capture writes into
} HttpRouteArgs;

/** @brief RFC 9110 sec 10.2.1 Allow: the comma-separated list an append builds. */
typedef struct
{
    char *buf;      ///< the text of the list
    embed_word cap; ///< how much room it has
} HttpAllowArgs;

/**
 * @brief The version-agnostic HTTP surface.
 *
 * A caller sets the members a call takes, invokes it through ::Http, and reads the outcome off the
 * same handle.
 *
 * @var HttpVars::slot
 *                            the connection a call acts on
 * @var HttpVars::code
 *                            the status code a lookup names
 * @var HttpVars::method_args
 *                            a method, as an enum or as a token
 * @var HttpVars::route_args
 *                            the target that a route must match
 * @var HttpVars::allow
 *                            the Allow list an append builds
 * @var HttpVars::cb
 *                            the handler a request runs when no route matched
 * @var HttpVars::ok
 *                            a call's true/false outcome
 * @var HttpVars::text
 *                            the reason phrase or method token a lookup reports
 * @var HttpVars::method_of
 *                            the enum a token parses to
 * @var HttpNs::status_text
 *                                 the reason phrase for @c code; "Unknown" for one it has none for
 * @var HttpNs::parse_method
 *                                 the enum for @c method_args.token, HTTP_METHOD_UNKNOWN for an unimplemented one
 * @var HttpNs::method_name
 *                                 the canonical token for @c method_args.method, empty for HTTP_METHOD_UNKNOWN
 * @var HttpNs::path_matches
 *                                 whether @c route_args.route matches @c route_args.path, exact or by its last star
 * @var HttpNs::match_path_params
 *                                 whether a `:name` route matches; each segment goes into @c route_args.req
 * @var HttpNs::req_is_head
 *                                 whether the request on @c slot used HEAD
 * @var HttpNs::allow_append
 *                                 add @c method_args.token to a comma-separated Allow list, one time only
 * @var HttpNs::match_and_execute
 *                                 run a completed request on @c slot through the route table
 * @var HttpNs::answer_refusal
 *                                 answer the request on @c slot that the parser refused: 400, 413 or 414
 * @var HttpNs::set_not_found
 *                                 install the handler a request runs when no route matched
 * @var HttpNs::poll_slot
 *                                 the ProtoHandler on_poll for an HTTP slot: pumps, drains, dispatches
 * @var HttpNs::reset
 *                                 drop every handler registered here, back to the built-in answers
 * @var HttpNs::set_edge_poll
 *                                 install the edge-cache origin fetch
 */

typedef struct
{
    embed_u8 slot;              ///< the connection every call names
    int code;                   ///< the status code a lookup names
    Handler cb;                 ///< the handler a request runs when no route matched
    HttpMethodArgs method_args; ///< a method, as an enum or as a token
    HttpRouteArgs route_args;   ///< the target that a route must match
    HttpAllowArgs allow;        ///< the Allow list an append builds
#if PROTOCORE_ENABLE_EDGE_CACHE
    embed_bool (*edge_poll)(embed_u8 slot); ///< the edge-cache origin fetch that owns a slot while it is in flight
#endif
    embed_bool ok;
    const char *text;
    HttpMethod method_of;
#if PROTOCORE_ENABLE_EDGE_CACHE
#endif
} HttpVars;

/** @brief The operands and the outcome. */
extern HttpVars HttpV;

/** @brief The entries. */
typedef struct
{
    void (*const status_text)(const embed_u8 *work);
    void (*const parse_method)(const embed_u8 *work);
    void (*const method_name)(const embed_u8 *work);
    void (*const path_matches)(const embed_u8 *work);
    void (*const match_path_params)(const embed_u8 *work);
    void (*const req_is_head)(const embed_u8 *work);
    void (*const allow_append)(const embed_u8 *work);
    void (*const match_and_execute)(embed_u8 *work);
    void (*const answer_refusal)(const embed_u8 *work);
    void (*const set_not_found)(embed_u8 *work);
    void (*const poll_slot)(embed_u8 *work);
    void (*const reset)(embed_u8 *work);
    void (*const set_edge_poll)(embed_u8 *work);
} HttpNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HttpV, or a region of the borrow at a fixed offset.
void protocore_http_status_text(const embed_u8 *work);
void protocore_http_parse_method(const embed_u8 *work);
void protocore_http_method_name(const embed_u8 *work);
void protocore_http_path_matches(const embed_u8 *work);
void protocore_http_match_path_params(const embed_u8 *work);
void protocore_http_req_is_head(const embed_u8 *work);
void protocore_http_allow_append(const embed_u8 *work);
void protocore_http_match_and_execute(embed_u8 *work);
void protocore_http_answer_refusal(const embed_u8 *work);

/** @brief True while a response goes out over many loops on connection @p slot: a file, a chunked or a kept body. */
embed_bool protocore_http_answer_held(embed_u8 slot);
/** @brief Send the next part of the response that protocore_http_answer_held() found. */
void protocore_http_answer_pump(embed_u8 slot);

void protocore_http_set_not_found(embed_u8 *work);
void protocore_http_poll_slot(embed_u8 *work);
void protocore_http_reset(embed_u8 *work);
void protocore_http_set_edge_poll(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Http.status_text(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const HttpNs Http __attribute__((unused)) = {
    .status_text = protocore_http_status_text,
    .parse_method = protocore_http_parse_method,
    .method_name = protocore_http_method_name,
    .path_matches = protocore_http_path_matches,
    .match_path_params = protocore_http_match_path_params,
    .req_is_head = protocore_http_req_is_head,
    .allow_append = protocore_http_allow_append,
    .match_and_execute = protocore_http_match_and_execute,
    .answer_refusal = protocore_http_answer_refusal,
    .set_not_found = protocore_http_set_not_found,
    .poll_slot = protocore_http_poll_slot,
    .reset = protocore_http_reset,
    .set_edge_poll = protocore_http_set_edge_poll,
};

/**
 * @brief The PROTOCORE_HTTP_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_http_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_H
