// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_EDGE_FETCH_H
#define PROTOCORE_EDGE_FETCH_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file edge_fetch.h
 * @brief CDN edge-cache tier - async origin-fetch engine (PROTOCORE_ENABLE_EDGE_CACHE).
 *
 * A non-blocking origin fetch: open + send a request over a transport seam, accumulate the response
 * across poll loops into a bounded buffer, detect completion (Content-Length / chunked / connection
 * close), then parse it with the proven http_client codec. Pumped from the server poll loop so a miss
 * or revalidation never stalls the worker. The transport seam is protocore_client on the device and a mock in
 * host tests. Zero heap; the buffer is fixed (`PROTOCORE_EDGE_FETCH_BUF`).
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_EDGE_FETCHER_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/**
 * @brief What open answers while the name of the origin resolves. The caller calls open again on a later pump.
 *
 * Every other value below zero is a fail.
 */
#define PROTOCORE_EDGE_FETCH_OPEN_BUSY (-16)

/** @brief The origin transport, bound to protocore_client on the device and a mock in host tests. */
typedef struct EdgeFetchTransport
{
    int (*open)(void *ctx, const char *host, embed_u16 port,
                embed_u32 timeout_ms);           ///< cid >= 0, ::PROTOCORE_EDGE_FETCH_OPEN_BUSY, or < 0 on failure
    embed_bool (*connected)(void *ctx, int cid); ///< step the open along; true once it is up
    embed_bool (*send)(void *ctx, int cid, const void *data, embed_word len);
    embed_word (*read)(void *ctx, int cid, embed_u8 *buf, embed_word cap); ///< 0 = nothing available right now
    embed_bool (*closed)(void *ctx, int cid);                              ///< true once the origin closed its side
    void (*close)(void *ctx, int cid);
    void *ctx;
} EdgeFetchTransport;

/** @brief Fetch progress. */
EMBED_ENUM_BYTE(
    EdgeFetchStatus,
    EDGE_FETCH_STATUS_PENDING,  ///< still receiving
    EDGE_FETCH_STATUS_DONE,     ///< a complete response is parsed (status / body_off / body_len valid)
    EDGE_FETCH_STATUS_OVERSIZE, ///< response exceeded the buffer - not cacheable (caller passes through / fails open)
    EDGE_FETCH_STATUS_FAILED,   ///< connect / send / timeout / closed-before-complete
);

/** @brief One in-flight origin fetch (fixed-size, zero-heap). */
typedef struct
{
    EdgeFetchStatus st;
    int cid;
    embed_bool dialing; ///< the name of the origin resolves; each pump calls open again
    const char *host;   ///< the origin that open dials. It outlives the fetch
    embed_u16 port;     ///< the port of the origin
    embed_u32 start_ms;
    embed_u32 got;     ///< bytes accumulated
    embed_u32 req_len; ///< request bytes parked at the head of buf until the connection is up
    embed_bool sent;   ///< the request reached the transport. Thus buf now takes the response
    int status;        ///< HTTP status (valid when DONE)
    embed_word head_len;
    embed_word body_off;
    embed_word body_len;
    embed_u8 buf[PROTOCORE_EDGE_FETCH_BUF];
} EdgeFetch;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*begin)(const embed_u8 *, EdgeFetch *, const EdgeFetchTransport *, const char *, embed_u16, const void *,
                  embed_word, embed_u32);
    EdgeFetchStatus (*pump)(const embed_u8 *, EdgeFetch *, const EdgeFetchTransport *, embed_u32);
    void (*end)(const embed_u8 *, EdgeFetch *, const EdgeFetchTransport *);
    embed_bool (*edge_resp_complete)(const embed_u8 *, const embed_u8 *, embed_word, embed_bool, embed_word *);
} EdgeFetchNs;
PROTOCORE_NS_LAYOUT(EdgeFetchNs, begin, pump, end, edge_resp_complete);

/**
 * @brief Open the origin connection and park request; begin the fetch. Sets .
 * @param work PROTOCORE_EDGE_FETCHER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param f F
 * @param t T
 * @param host Host
 * @param port Port
 * @param request Request
 * @param req_len Req len
 * @param now_ms Now ms
 */
void protocore_edge_fetcher_begin(const embed_u8 *work, EdgeFetch *f, const EdgeFetchTransport *t, const char *host,
                                  embed_u16 port, const void *request, embed_word req_len, embed_u32 now_ms);
/**
 * @brief Drain available bytes and advance. On DONE the response is parsed .
 * @param work PROTOCORE_EDGE_FETCHER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param f F
 * @param t T
 * @param now_ms Now ms
 * @return The EdgeFetchStatus.
 */
EdgeFetchStatus protocore_edge_fetcher_pump(const embed_u8 *work, EdgeFetch *f, const EdgeFetchTransport *t,
                                            embed_u32 now_ms);
/**
 * @brief Release the transport connection (idempotent).
 * @param work PROTOCORE_EDGE_FETCHER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param f F
 * @param t T
 */
void protocore_edge_fetcher_end(const embed_u8 *work, EdgeFetch *f, const EdgeFetchTransport *t);
/**
 * @brief Is the accumulated response complete? (headers terminated + body .
 * @param work PROTOCORE_EDGE_FETCHER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @param conn_closed Conn closed
 * @param head_len Head len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_edge_fetcher_edge_resp_complete(const embed_u8 *work, const embed_u8 *buf, embed_word len,
                                                     embed_bool conn_closed, embed_word *head_len);

/** @brief Module namespace. */
PROTOCORE_NS EdgeFetchNs EdgeFetcher PROTOCORE_UNUSED = {.begin = protocore_edge_fetcher_begin,
                                                         .pump = protocore_edge_fetcher_pump,
                                                         .end = protocore_edge_fetcher_end,
                                                         .edge_resp_complete =
                                                             protocore_edge_fetcher_edge_resp_complete};

EMBED_END_DECLS

#endif // PROTOCORE_EDGE_FETCH_H
