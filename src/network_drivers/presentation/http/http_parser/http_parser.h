// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_HTTP_PARSER_H
#define PROTOCORE_HTTP_PARSER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file http_parser.h
 * @brief HttpParser..
 *
 * @c work is PROTOCORE_HTTP_PARSER_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */

EMBED_ENUM_BYTE(ParseState, PARSE_METHOD, PARSE_BLANK_LF, PARSE_PATH, PARSE_AUTHORITY, PARSE_QUERY, PARSE_VERSION,
                PARSE_HEADER_KEY, PARSE_HEADER_VAL, PARSE_EXPECT_LF, PARSE_EXPECT_BODY_LF, PARSE_BODY, PARSE_CHUNK_SIZE,
                PARSE_CHUNK_SPACE, PARSE_CHUNK_EXTENSION, PARSE_CHUNK_LF, PARSE_CHUNK_DATA, PARSE_CHUNK_DATA_CR,
                PARSE_CHUNK_DATA_LF, PARSE_TRAILER, PARSE_TRAILER_NAME, PARSE_TRAILER_VALUE, PARSE_TRAILER_LF,
                PARSE_LAST_LF, PARSE_COMPLETE, PARSE_ERROR, PARSE_ENTITY_TOO_LARGE, PARSE_URI_TOO_LONG,
                PARSE_NOT_IMPLEMENTED, PARSE_BAD_VERSION);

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
    embed_u8 slot_id;
    ParseState parse_state;
    HttpVersion version;

    char method[PROTOCORE_METHOD_BUF_SIZE];
    char path[MAX_PATH_LEN];
    embed_word path_idx;

    char query[MAX_QUERY_LEN];
    embed_word query_idx;
    QueryParam query_params[MAX_QUERY_PARAMS];
    embed_u8 query_count;

    QueryParam path_params[MAX_PATH_PARAMS];
    embed_u8 path_param_count;

#if PROTOCORE_CAPTURE_AUTH_HEADER
    char authorization[PROTOCORE_AUTH_HDR_CAP];
#endif
#if PROTOCORE_CAPTURE_DAV_HEADERS
    char destination[PROTOCORE_DAV_DESTINATION_CAP]; ///< The whole Destination value (RFC 4918 sec 10.3).
    char if_header[PROTOCORE_DAV_IF_CAP];            ///< The whole If value (RFC 4918 sec 10.4).
#endif
#if PROTOCORE_CAPTURE_LONG_HEADERS
    char *long_at;      ///< The buffer above that the current header value goes to, or EMBED_NULL.
    embed_u16 long_cap; ///< The bytes of that buffer.
    embed_u16 long_idx; ///< The bytes of the value in it.
#endif

    Header headers[MAX_HEADERS];
    embed_u8 header_count;
    embed_u8 headers_lost; ///< the PROTOCORE_HEADERS_LOST_* bits of the fields that are not in the table
    embed_word current_token_idx;

    char cur_key[MAX_KEY_LEN];
    char cur_val[MAX_VAL_LEN];

    embed_word content_length; ///< the length of the body; for a chunked body, the parser sets it at the end
    embed_u8 content_length_count;
    embed_u8 host_count;
    embed_u8 connection_options; ///< the PROTOCORE_CONNECTION_* bits of each Connection field
    embed_bool expects_continue; ///< the client waits for a 100 before it sends the body (RFC 9110 sec 10.1.1)
    embed_bool target_host;      ///< the target named the host, and header 0 has it (RFC 9112 sec 3.2.2)
    embed_u8 transfer_codings;   ///< what the Transfer-Encoding fields name (RFC 9112 sec 6.1)
    embed_word chunk_left;       ///< the octets of the current chunk that did not come
    embed_word chunk_extra;      ///< the octets of the chunk extensions and of the trailer section
    embed_word body_bytes_read;

    embed_u8 body[BODY_BUF_SIZE + 1];
    embed_word body_len;

#if PROTOCORE_ENABLE_STREAM_BODY
    embed_bool body_streaming;
#endif
} HttpReq;

typedef embed_bool (*HttpStreamBeginCb)(HttpReq *req);

typedef void (*HttpStreamDataCb)(HttpReq *req, const embed_u8 *data, embed_word len);

typedef void (*HttpStreamAbortCb)(HttpReq *req);

/** @brief A Connection field has the option close (RFC 9112 sec 9.6). */
#define PROTOCORE_CONNECTION_CLOSE 0x01u
/** @brief A Connection field has the option keep-alive, which an HTTP/1.0 client sends (RFC 9112 sec 9.3). */
#define PROTOCORE_CONNECTION_KEEP 0x02u
/** @brief A Connection field has the option upgrade (RFC 9110 sec 7.8). */
#define PROTOCORE_CONNECTION_UPGRADE 0x04u

/** @brief A field of the client software is not in the table, such as User-Agent or Sec-Fetch-Mode. */
#define PROTOCORE_HEADERS_LOST_CLIENT 0x01u
/** @brief Another field is not in the table. */
#define PROTOCORE_HEADERS_LOST_OTHER 0x02u

/**
 * @brief The requests, one for each connection. Each HTTP layer parses into this table, and reads from it.
 *
 * It is not an entry of the namespace. A caller takes it by its name, with the number of the connection as the index.
 */
extern HttpReq http_pool[CONN_POOL_SLOTS];

/**
 * @brief Make room in a full header table for the field @p name.
 *
 * A browser sends more fields than a small table holds, and the last ones include Cookie and Sec-WebSocket-Key. Some
 * fields only describe the client software, such as User-Agent, Accept and Sec-Fetch-Mode. The last of those leaves
 * the table for a field that is not one of them. headers_lost then says what is not in the table.
 *
 * @return EMBED_TRUE when headers[header_count] is free
 */
embed_bool protocore_http_header_room(HttpReq *req, const char *name);

/**
 * @brief True one time for each request whose client waits for a 100 (Continue).
 *
 * The header section is whole, a body follows, and no octet of it came. RFC 9110 sec 10.1.1: the server then "MUST NOT
 * wait for the content before sending the 100 (Continue) response".
 */
embed_bool protocore_http_continue_due(HttpReq *req);

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*set_stream_hooks)(embed_u8 *, HttpStreamBeginCb, HttpStreamDataCb, HttpStreamAbortCb);
    void (*reset)(const embed_u8 *, HttpReq *);
    void (*feed)(const embed_u8 *, HttpReq *, embed_u8);
    const char *(*get_header)(const embed_u8 *, const HttpReq *, const char *);
    embed_bool (*get_cookie)(const embed_u8 *, const HttpReq *, const char *, char *, embed_word);
    embed_bool (*forwarded_client)(const embed_u8 *, const HttpReq *, char *, embed_word, embed_bool *);
    const char *(*get_query)(const embed_u8 *, const HttpReq *, const char *);
    embed_bool (*get_form)(const embed_u8 *, const HttpReq *, const char *, char *, embed_word);
    const char *(*get_param)(const embed_u8 *, const HttpReq *, const char *);
#if PROTOCORE_CAPTURE_LONG_HEADERS
    embed_bool (*keep_header)(const embed_u8 *, HttpReq *, const char *, embed_word, const char *, embed_word);
#endif
} HttpParserNs;
#if PROTOCORE_CAPTURE_LONG_HEADERS
PROTOCORE_NS_LAYOUT(HttpParserNs, set_stream_hooks, reset, feed, get_header, get_cookie, forwarded_client, get_query,
                    get_form, get_param, keep_header);
#else
PROTOCORE_NS_LAYOUT(HttpParserNs, set_stream_hooks, reset, feed, get_header, get_cookie, forwarded_client, get_query,
                    get_form, get_param);
#endif

/**
 * @brief Set_stream_hooks.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param begin Begin
 * @param data Data
 * @param abort Abort
 */
void protocore_http_parser_set_stream_hooks(embed_u8 *work, HttpStreamBeginCb begin, HttpStreamDataCb data,
                                            HttpStreamAbortCb abort);
/**
 * @brief Makes a request ready for its first byte, and stops a streamed body that is not complete.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Request. Each byte of it is zero before its first reset, because the call reads its state.
 */
void protocore_http_parser_reset(const embed_u8 *work, HttpReq *req);
/**
 * @brief Feed.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param byte Byte
 */
void protocore_http_parser_feed(const embed_u8 *work, HttpReq *req, embed_u8 byte);
#if PROTOCORE_CAPTURE_LONG_HEADERS
/**
 * @brief Keep the whole value of a header that has a buffer of its own in the request.
 *
 * HTTP/2 gives each header whole. This entry stores it as the HTTP/1.1 parser does. It does nothing for a header with
 * no such buffer.
 *
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req The request.
 * @param name The name of the header, of @p name_len characters, in upper or lower case.
 * @param name_len The length of the name.
 * @param value The value of the header, of @p value_len characters.
 * @param value_len The length of the value.
 * @return EMBED_FALSE when the value does not fit, and the caller must refuse the request.
 */
embed_bool protocore_http_parser_keep_header(const embed_u8 *work, HttpReq *req, const char *name, embed_word name_len,
                                             const char *value, embed_word value_len);
#endif
/**
 * @brief Get_header.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param key Key
 * @return The const char *.
 */
const char *protocore_http_parser_get_header(const embed_u8 *work, const HttpReq *req, const char *key);
/**
 * @brief Get_cookie.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param name Name
 * @param out Out
 * @param out_size Out size
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_http_parser_get_cookie(const embed_u8 *work, const HttpReq *req, const char *name, char *out,
                                            embed_word out_size);
/**
 * @brief Forwarded_client.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param ip_out Ip out
 * @param ip_cap Ip cap
 * @param is_https Is https
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_http_parser_forwarded_client(const embed_u8 *work, const HttpReq *req, char *ip_out,
                                                  embed_word ip_cap, embed_bool *is_https);
/**
 * @brief Get_query.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param key Key
 * @return The const char *.
 */
const char *protocore_http_parser_get_query(const embed_u8 *work, const HttpReq *req, const char *key);
/**
 * @brief Get_form.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param key Key
 * @param out Out
 * @param out_size Out size
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_http_parser_get_form(const embed_u8 *work, const HttpReq *req, const char *key, char *out,
                                          embed_word out_size);
/**
 * @brief Get_param.
 * @param work PROTOCORE_HTTP_PARSER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req Req
 * @param key Key
 * @return The const char *.
 */
const char *protocore_http_parser_get_param(const embed_u8 *work, const HttpReq *req, const char *key);

typedef embed_bool (*HttpStreamBeginCb)(HttpReq *req);
typedef void (*HttpStreamDataCb)(HttpReq *req, const embed_u8 *data, embed_word len);
/**
 * @brief The PROTOCORE_HTTP_PARSER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_http_parser_span(void);

/** @brief Module namespace. */
PROTOCORE_NS HttpParserNs HttpParser PROTOCORE_UNUSED = {.set_stream_hooks = protocore_http_parser_set_stream_hooks,
                                                         .reset = protocore_http_parser_reset,
                                                         .feed = protocore_http_parser_feed,
                                                         .get_header = protocore_http_parser_get_header,
                                                         .get_cookie = protocore_http_parser_get_cookie,
                                                         .forwarded_client = protocore_http_parser_forwarded_client,
                                                         .get_query = protocore_http_parser_get_query,
                                                         .get_form = protocore_http_parser_get_form,
                                                         .get_param = protocore_http_parser_get_param,
#if PROTOCORE_CAPTURE_LONG_HEADERS
                                                         .keep_header = protocore_http_parser_keep_header
#endif
};

EMBED_END_DECLS

#endif // PROTOCORE_HTTP_PARSER_H
