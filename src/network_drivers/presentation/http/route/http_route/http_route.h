// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_HTTP_ROUTE_H
#define PROTOCORE_HTTP_ROUTE_H

#include "network_drivers/presentation/http/http.h" // the complete type a public struct below holds by value
#include "protocore_config.h"                       // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file http_route.h
 * @brief The route table: where a request goes.
 *
 * A row names a path pattern, a method, a handler, and the ws / sse / mount / credential id the
 * request needs. Every one of those is HTTP. Thus the table sits under the HTTP root and not at
 * the network layer, which routes datagrams.
 *
 * The module exports one symbol, @ref HttpRoutes. Everything in http_route.c has internal linkage.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */

// PROTOCORE_HTTP_ROUTES_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Discriminates between HTTP, WebSocket, and SSE route entries. */
typedef enum
{
    ROUTE_HTTP, ///< Standard HTTP request/response.
#if PROTOCORE_ENABLE_WEBSOCKET
    ROUTE_WS, ///< WebSocket upgrade route.
#endif
#if PROTOCORE_ENABLE_SSE
    ROUTE_SSE, ///< Server-Sent Events route.
#endif
#if PROTOCORE_ENABLE_FILE_SERVING
    ROUTE_STATIC, ///< Static-file subtree mount (serve_static()).
#endif
#if PROTOCORE_ENABLE_WEBDAV
    ROUTE_DAV, ///< WebDAV subtree mount (dav()).
#endif
} HttpRouteType;

/**
 * @brief Internal route entry stored in the routing table.
 *
 * Populated by on(), on_ws(), or on_sse().
 * Application code does not interact with this struct directly.
 */
typedef struct HttpRoute
{
    char path[MAX_PATH_LEN]; ///< Null-terminated path pattern.
    HttpRouteType type;      ///< HTTP, WS, or SSE.
    HttpMethod method;       ///< HTTP method (ROUTE_HTTP only).
    Handler callback;        ///< HTTP handler (ROUTE_HTTP only).

#if PROTOCORE_ENABLE_WEBSOCKET
    /// The handler set this route serves, or PROTOCORE_WS_NONE. The handlers belong to the websocket
    /// module: a route decides where a request goes, and what runs once the socket is open is not
    /// routing's business.
    embed_u8 ws_id;
#endif

#if PROTOCORE_ENABLE_SSE
    /// The handler this route serves, or PROTOCORE_SSE_NONE. The handler belongs to the sse module: a
    /// route decides where a request goes, not what runs once a client subscribes.
    embed_u8 sse_id;
#endif

#if PROTOCORE_ENABLE_FILE_SERVING
    /// The mount point this route serves, or PROTOCORE_MNT_NONE. The backend and subtree belong to mnt:
    /// two registrars describe a mount the same way. Thus the description lives with mounting.
    embed_u8 mnt_id;
#endif

#if PROTOCORE_ENABLE_AUTH
    /// The credential set this route needs, or PROTOCORE_AUTH_NONE. The credentials themselves belong to
    /// the auth module: a route decides where a request goes, and key material in a routing entry is
    /// a copy of a secret in a place that has no reason to hold one.
    embed_u8 auth_id; ///< Required password.
#endif

    embed_bool is_active;           ///< `false` for unused table slots.
    embed_bool is_wildcard;         ///< `true` when path ends with `*`.
    embed_bool is_param;            ///< `true` when the path contains a `:name` segment.
    embed_bool is_regex;            ///< `true` when the path is a regex (see on_regex()).
    protocore_if_kind iface_filter; ///< Interface gate; PROTOCORE_IF_ANY (0) = match any interface.
} HttpRoute;

/** @brief The table's storage. Declared, never defined here: the layout stays in http_route.c. */
typedef struct HttpRouteCtx HttpRouteCtx;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    HttpRoute *(*add)(embed_u8 *);
    embed_u8 (*count)(embed_u8 *);
    HttpRoute *(*at)(embed_u8 *, embed_u8);
    void (*reset)(embed_u8 *);
} HttpRouteNs;
PROTOCORE_NS_LAYOUT(HttpRouteNs, add, count, at, reset);

/**
 * @brief Take the next free entry, zeroed and ready to fill, or EMBED_NULL when .
 * @param work PROTOCORE_HTTP_ROUTES_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return The HttpRoute *.
 */
HttpRoute *protocore_http_routes_add(embed_u8 *work);
/**
 * @brief Entries currently registered.
 * @param work PROTOCORE_HTTP_ROUTES_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return The embed_u8.
 */
embed_u8 protocore_http_routes_count(embed_u8 *work);
/**
 * @brief Entry i, or EMBED_NULL if i is past the end.
 * @param work PROTOCORE_HTTP_ROUTES_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 * @return The HttpRoute *.
 */
HttpRoute *protocore_http_routes_at(embed_u8 *work, embed_u8 i);
/**
 * @brief Empty the table. For tests: a case that does not reset matches .
 * @param work PROTOCORE_HTTP_ROUTES_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_http_routes_reset(embed_u8 *work);

/**
 * @brief The bytes every entry here runs out of: the one route table.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Every registrar and every reader drives the same table. Thus the bytes belong to this module and not to any one
 * caller. Taken once from the end of the secure pool, which no mark and no release walks. Thus the table lasts the life
 * of the program.
 *
 * @return the span.
 */
embed_u8 *protocore_http_route_span(void);

/** @brief Module namespace. */
PROTOCORE_NS HttpRouteNs HttpRoutes PROTOCORE_UNUSED = {.add = protocore_http_routes_add,
                                                        .count = protocore_http_routes_count,
                                                        .at = protocore_http_routes_at,
                                                        .reset = protocore_http_routes_reset};

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_ROUTE_H
