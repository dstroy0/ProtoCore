// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_client.h
 * @brief Layer 7 - the user agent (RFC 9110 sec 3.5): one outbound HTTP/1.1 message exchange.
 *
 * RFC 9110 sec 3.5: "the term 'user agent' refers to any of the various client programs that
 * initiate a request." This is that side of HTTP. The serving side is network_drivers/presentation/http.
 *
 * The exchange runs in three steps, each a call on ::HttpClient:
 *
 *  - @ref HttpClientNs::parse_target_uri splits the target URI (RFC 9110 sec 7.1) into the authority
 *    it dials and the origin-form request target it sends (RFC 9112 sec 3.2.1).
 *  - @ref HttpClientNs::build_request writes the request-line and field lines of an HTTP-message
 *    (RFC 9112 sec 2.1, sec 3).
 *  - @ref HttpClientNs::parse_response reads the status-line (RFC 9112 sec 4) and frames the message
 *    body by the rules of RFC 9112 sec 6.3.
 *
 * Those three touch no socket and are unit-tested on the host. @ref HttpClientNs::get and
 * @ref HttpClientNs::post run all three over the shared outbound transport (::TcpClient), with the
 * TLS record layer under them for an https target URI (RFC 9112 sec 9.7).
 *
 * The content is returned by pointer into the module's receive buffer and is valid until the next
 * call. One exchange at a time: the module holds one connection and one buffer.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HTTP_CLIENT_H
#define PROTOCORE_HTTP_CLIENT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_HTTP_CLIENT

EMBED_BEGIN_DECLS

/**
 * @brief What went wrong below the status code.
 *
 * RFC 9110 sec 15: every status code is in the range 100..599. Thus a negative value can never
 * collide with one and @ref HttpClientVars::status carries both.
 */
EMBED_ENUM_BYTE(HttpClientError,
                HTTP_CLIENT_ERR_URL = -1, ///< the target URI does not parse (RFC 9110 sec 4.2.1 / 4.2.2)
                HTTP_CLIENT_ERR_DNS = -2, ///< the uri-host did not resolve; the transport reports that as a close. Thus
                                          ///< an exchange that fails to resolve reports ::HTTP_CLIENT_ERR_CONNECT
                HTTP_CLIENT_ERR_CONNECT = -3,  ///< the connection did not come up (RFC 9112 sec 9.1)
                HTTP_CLIENT_ERR_TIMEOUT = -4,  ///< no complete message arrived before the deadline
                HTTP_CLIENT_ERR_SEND = -5,     ///< the request message did not go out
                HTTP_CLIENT_ERR_RESPONSE = -6, ///< the response does not parse (RFC 9112 sec 4)
                HTTP_CLIENT_ERR_TLS = -7, ///< an https target URI with no TLS client or no trust, or a failed handshake
);

/**
 * @brief RFC 9110 sec 7.1: the target URI, split into the parts a request sends.
 *
 * A parse writes @c host, @c path, @c port and @c https out of @c url; a build reads them back.
 * Scheme defaults are RFC 9110 sec 4.2.1 (http, TCP port 80) and sec 4.2.2 (https, TCP port 443).
 */
typedef struct
{
    const char *url;     ///< the absolute target URI, "http://..." or "https://..."
    char *host;          ///< where the uri-host goes, and what the Host field carries (RFC 9110 sec 7.2)
    embed_word host_cap; ///< how much room it has
    char *path;          ///< where the origin-form request target goes (RFC 9112 sec 3.2.1)
    embed_word path_cap; ///< how much room it has
    embed_u16 port;      ///< the authority's port; 80 for http, 443 for https when the URI omits it
    embed_bool https;    ///< the scheme is "https". Thus the exchange runs over TLS (RFC 9112 sec 9.7)
} HttpTargetArgs;

/** @brief RFC 9112 sec 3: the request-line's method, the content it encloses, and where it is built. */
typedef struct
{
    const char *method;       ///< the method token (RFC 9112 sec 3.1), "GET" or "POST" here
    const char *content_type; ///< the Content-Type field value (RFC 9110 sec 8.3); null takes application/octet-stream
    const embed_u8 *body;     ///< the content the message encloses, or null
    embed_word body_len;      ///< its octet count, sent as Content-Length (RFC 9110 sec 8.6)
    char *out;                ///< where the request message is written
    embed_word cap;           ///< how much room it has
} HttpRequestArgs;

/** @brief RFC 9112 sec 2.1: the received message a parse frames. Chunked decoding rewrites it. */
typedef struct
{
    embed_u8 *buf;   ///< the octets received, start-line first
    embed_word len;  ///< how many
    embed_bool cut;  ///< the TLS connection closed with no close_notify. Octets can be absent (RFC 9112 sec 9.8)
    embed_bool open; ///< the server did not close the connection. The end of @c buf is not the end of a body
} HttpMessageArgs;

/**
 * @brief The HTTP user agent (RFC 9110 sec 3.5).
 *
 * A caller sets the members a call takes, invokes it through ::HttpClient, and reads the outcome off
 * the same handle. There is no slot member: the module runs one exchange at a time. Thus no call names
 * a row.
 *
 * An exchange sets @c target.host, @c target.path and @c request.out to the module's own buffers
 * before it splits the target URI. Thus a caller sets only @c target.url and reads the parts back.
 *
 * @var HttpClientVars::target
 *                               the target URI a call splits, dials, or names in a request-line
 * @var HttpClientVars::request
 *                               the method, the content, and where the request message is built
 * @var HttpClientVars::message
 *                               the received message a parse frames
 * @var HttpClientVars::ok
 *                               a call's true/false outcome
 * @var HttpClientVars::status
 *                               the status-code (RFC 9112 sec 4), or a negative ::HttpClientError
 * @var HttpClientVars::incomplete
 *                               the response is not whole, and @c body has only its start (RFC 9112 sec 8). The
 *                               connection ended early, the time ran out, or the message does not fit the buffer
 * @var HttpClientVars::n
 *                               octets a build wrote; 0 when the message would not fit
 * @var HttpClientVars::body_off
 *                               where the content starts inside the parsed message
 * @var HttpClientVars::body_len
 *                               the content's octet count (RFC 9112 sec 6.3)
 * @var HttpClientVars::body
 *                               the content an exchange read, pointing into the module's receive buffer
 * @var HttpClientNs::parse_target_uri
 *                                      split the target URI into authority, port and request target
 * @var HttpClientNs::build_request
 *                                      write the request-line and field lines of one HTTP-message
 * @var HttpClientNs::parse_response
 *                                      read the status-line and frame the message body
 * @var HttpClientNs::get
 *                                      run one GET exchange (RFC 9110 sec 9.3.1)
 * @var HttpClientNs::post
 *                                      run one POST exchange (RFC 9110 sec 9.3.3)
 */
typedef struct
{
    HttpTargetArgs target;   ///< the target URI and its parts (RFC 9110 sec 7.1)
    HttpRequestArgs request; ///< what a request-line and its field lines carry (RFC 9112 sec 3)
    HttpMessageArgs message; ///< the received message a parse frames (RFC 9112 sec 2.1)
    embed_bool ok;
    embed_i32 status;
    embed_bool incomplete;
    embed_word n;
    embed_word body_off;
    embed_word body_len;
    const embed_u8 *body;
} HttpClientVars;

/** @brief The operands and the outcome. */
extern HttpClientVars HttpClientV;

/** @brief The entries. */
typedef struct
{
    void (*const parse_target_uri)(const embed_u8 *work);
    void (*const build_request)(const embed_u8 *work);
    void (*const parse_response)(const embed_u8 *work);
    void (*const get)(embed_u8 *work);
    void (*const post)(embed_u8 *work);
} HttpClientNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HttpClientV, or a region of the borrow at a fixed offset.
void protocore_http_client_parse_target_uri(const embed_u8 *work);
void protocore_http_client_build_request(const embed_u8 *work);
void protocore_http_client_parse_response(const embed_u8 *work);
void protocore_http_client_get(embed_u8 *work);
void protocore_http_client_post(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `HttpClient.parse_target_uri(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const HttpClientNs HttpClient __attribute__((unused)) = {
    .parse_target_uri = protocore_http_client_parse_target_uri,
    .build_request = protocore_http_client_build_request,
    .parse_response = protocore_http_client_parse_response,
    .get = protocore_http_client_get,
    .post = protocore_http_client_post,
};

/**
 * @brief The PROTOCORE_HTTP_CLIENT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
// Not under PROTOCORE_HAS_NET_STACK: the borrow is the MODULE's, the same size and offset stack or
// no stack, and http_client.c defines this above its own capability gate for that reason. Guarding
// the declaration while the definition is unconditional hid a symbol that exists. Thus a caller
// asking a stackless build for its borrow saw no declaration. Only the entries take the capability.
embed_u8 *protocore_http_client_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP_CLIENT

#endif // PROTOCORE_HTTP_CLIENT_H
