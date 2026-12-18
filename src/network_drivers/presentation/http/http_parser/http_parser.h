// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_HTTP_PARSER_H
#define PROTOCORE_HTTP_PARSER_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file http_parser.h
 * @brief HttpParser..
 *
 * @c work is PROTOCORE_HTTP_PARSER_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */

EMBED_ENUM_BYTE(ParseState, PARSE_METHOD, PARSE_PATH, PARSE_QUERY, PARSE_VERSION, PARSE_HEADER_KEY, PARSE_HEADER_VAL,
                PARSE_EXPECT_LF, PARSE_EXPECT_BODY_LF, PARSE_BODY, PARSE_COMPLETE, PARSE_ERROR, PARSE_ENTITY_TOO_LARGE,
                PARSE_URI_TOO_LONG);

EMBED_ENUM_BYTE(HttpVersion, HTTP_UNKNOWN = 0, HTTP_10, HTTP_11);

typedef struct
{
    char key[MAX_KEY_LEN];
    char val[MAX_VAL_LEN];
} Header;

typedef struct
{
    char key[QUERY_KEY_LEN];
    char val[QUERY_VAL_LEN];
} QueryParam;

typedef struct HttpReq
{
    uint8_t slot_id;
    ParseState parse_state;
    HttpVersion version;
    uint32_t _version_hash;

    char method[PROTOCORE_METHOD_BUF_SIZE];
    char path[MAX_PATH_LEN];
    size_t path_idx;

    char query[MAX_QUERY_LEN];
    size_t query_idx;
    QueryParam query_params[MAX_QUERY_PARAMS];
    uint8_t query_count;

    QueryParam path_params[MAX_PATH_PARAMS];
    uint8_t path_param_count;

#if PROTOCORE_CAPTURE_AUTH_HEADER
    char authorization[PROTOCORE_AUTH_HDR_CAP];
    uint16_t auth_idx;
    embed_bool cur_is_auth;
#endif

    Header headers[MAX_HEADERS];
    uint8_t header_count;
    size_t current_token_idx;

    char cur_key[MAX_KEY_LEN];
    char cur_val[MAX_VAL_LEN];

    size_t content_length;
    uint8_t content_length_count;
    uint8_t host_count;
    size_t body_bytes_read;

    uint8_t body[BODY_BUF_SIZE + 1];
    size_t body_len;

#if PROTOCORE_ENABLE_STREAM_BODY
    embed_bool body_streaming;
#endif
} HttpReq;

typedef embed_bool (*HttpStreamBeginCb)(HttpReq *req);

typedef void (*HttpStreamDataCb)(HttpReq *req, const uint8_t *data, size_t len);

typedef void (*HttpStreamAbortCb)(HttpReq *req);

/**
 * @brief The per-slot request table every HTTP layer parses into and reads back out of.
 *
 * Not an entry: it is the shared cross-TU substrate a caller indexes by slot, not something the
 * namespace hands out. Thus it is reached by name.
 */
extern HttpReq http_pool[CONN_POOL_SLOTS];

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*set_stream_hooks)(uint8_t *, HttpStreamBeginCb, HttpStreamDataCb, HttpStreamAbortCb);
    void (*reset)(const uint8_t *, HttpReq *);
    void (*feed)(const uint8_t *, HttpReq *, uint8_t);
    const char *(*get_header)(const uint8_t *, const HttpReq *, const char *);
    embed_bool (*get_cookie)(const uint8_t *, const HttpReq *, const char *, char *, size_t);
    embed_bool (*forwarded_client)(const uint8_t *, const HttpReq *, char *, size_t, embed_bool *);
    const char *(*get_query)(const uint8_t *, const HttpReq *, const char *);
    embed_bool (*get_form)(const uint8_t *, const HttpReq *, const char *, char *, size_t);
    const char *(*get_param)(const uint8_t *, const HttpReq *, const char *);
} HttpParserNs;
PROTOCORE_NS_LAYOUT(HttpParserNs, set_stream_hooks, reset, feed, get_header, get_cookie, forwarded_client, get_query,
                    get_form, get_param);

/**
 * @brief Set_stream_hooks.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param begin Begin
 * @param data Data
 * @param abort Abort
 */
void protocore_http_parser_set_stream_hooks(uint8_t *work, HttpStreamBeginCb begin, HttpStreamDataCb data,
                                            HttpStreamAbortCb abort);
/**
 * @brief Reset.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 */
void protocore_http_parser_reset(const uint8_t *work, HttpReq *req);
/**
 * @brief Feed.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param byte Byte
 */
void protocore_http_parser_feed(const uint8_t *work, HttpReq *req, uint8_t byte);
/**
 * @brief Get_header.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param key Key
 * @return The const char *.
 */
const char *protocore_http_parser_get_header(const uint8_t *work, const HttpReq *req, const char *key);
/**
 * @brief Get_cookie.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param name Name
 * @param out Out
 * @param out_size Out size
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_http_parser_get_cookie(const uint8_t *work, const HttpReq *req, const char *name, char *out,
                                            size_t out_size);
/**
 * @brief Forwarded_client.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param ip_out Ip out
 * @param ip_cap Ip cap
 * @param is_https Is https
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_http_parser_forwarded_client(const uint8_t *work, const HttpReq *req, char *ip_out, size_t ip_cap,
                                                  embed_bool *is_https);
/**
 * @brief Get_query.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param key Key
 * @return The const char *.
 */
const char *protocore_http_parser_get_query(const uint8_t *work, const HttpReq *req, const char *key);
/**
 * @brief Get_form.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param key Key
 * @param out Out
 * @param out_size Out size
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_http_parser_get_form(const uint8_t *work, const HttpReq *req, const char *key, char *out,
                                          size_t out_size);
/**
 * @brief Get_param.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param key Key
 * @return The const char *.
 */
const char *protocore_http_parser_get_param(const uint8_t *work, const HttpReq *req, const char *key);

typedef embed_bool (*HttpStreamBeginCb)(HttpReq *req);
typedef void (*HttpStreamDataCb)(HttpReq *req, const uint8_t *data, size_t len);
/**
 * @brief The PROTOCORE_HTTP_PARSER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
uint8_t *protocore_http_parser_span(void);

/** @brief Module namespace. */
PROTOCORE_NS HttpParserNs HttpParser PROTOCORE_UNUSED = {.set_stream_hooks = protocore_http_parser_set_stream_hooks,
                                                         .reset = protocore_http_parser_reset,
                                                         .feed = protocore_http_parser_feed,
                                                         .get_header = protocore_http_parser_get_header,
                                                         .get_cookie = protocore_http_parser_get_cookie,
                                                         .forwarded_client = protocore_http_parser_forwarded_client,
                                                         .get_query = protocore_http_parser_get_query,
                                                         .get_form = protocore_http_parser_get_form,
                                                         .get_param = protocore_http_parser_get_param};

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_PARSER_H
