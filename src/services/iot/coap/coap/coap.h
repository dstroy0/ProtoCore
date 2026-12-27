// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file coap.h
 * @brief The CoAP server (RFC 7252): the message codec, a fixed resource table, and the UDP binding.
 *
 * RFC 7252 sec 3 gives the message. It starts with a header of 4 bytes: Version, Type, Token Length, Code and Message
 * ID. The Token and the Options follow. The Payload stands behind the Payload Marker 0xFF.
 *
 * The server answers in the Acknowledgement of a Confirmable request (RFC 7252 sec 5.2.1). A Non-confirmable request
 * gets a Non-confirmable response with a Message ID of the server (sec 5.2.3). There is no separate response
 * (sec 5.2.2), because the handler ends before the answer. The server sends no Confirmable message, thus it repeats
 * none.
 *
 * The server processes a message once (sec 4.5). It knows a repeated one by its Message ID and its source endpoint for
 * @ref PROTOCORE_COAP_DEDUP_LIFETIME_MS. A repeated Confirmable request gets the same answer from a cache, and a
 * repeated Non-confirmable one gets none.
 *
 * The server answers "/.well-known/core" in the CoRE Link Format (RFC 6690 sec 4, sec 2). The codec reads Uri-Path
 * (11), Content-Format (12), Uri-Query (15) and Accept (17) (RFC 7252 sec 5.10). It takes each Uri-Host (3) and
 * Uri-Port (7). Proxy-Uri (35) and Proxy-Scheme (39) get a 5.05. An unknown critical option gets a 4.02, and an unknown
 * elective one has no effect (sec 5.4.1).
 *
 * PROTOCORE_ENABLE_COAP_BLOCK adds Block2 (23) and Block1 (27) (RFC 7959 sec 2.1). PROTOCORE_ENABLE_COAP_OBSERVE adds
 * Observe (6) (RFC 7641 sec 2).
 *
 * The resource table is a fixed array of PROTOCORE_COAP_MAX_RESOURCES rows. A row has a pointer to its path, and the
 * path must outlive the server.
 *
 * The module exports one symbol, @ref Coap. Everything in coap.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_COAP_H
#define PROTOCORE_COAP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_COAP

EMBED_BEGIN_DECLS

/** @brief RFC 7252 sec 3 Code: a 3-bit class and a 5-bit detail, written "c.dd". */
#define COAP_CODE(c, dd) ((embed_u8)(((c) << 5) | ((dd) & 0x1F)))

// One bit for each Method Code (RFC 7252 sec 12.1.1), at the position of the code. A resource registers the OR of them.
// Thus they stay integer constants.
#define COAP_ALLOW_GET (1u << 1)    ///< 0x02, Method Code 0.01
#define COAP_ALLOW_POST (1u << 2)   ///< 0x04, Method Code 0.02
#define COAP_ALLOW_PUT (1u << 3)    ///< 0x08, Method Code 0.03
#define COAP_ALLOW_DELETE (1u << 4) ///< 0x10, Method Code 0.04

/** @brief RFC 7252 sec 3 Type (T), the 2-bit field. */
EMBED_ENUM_BYTE(CoapType,
                COAP_TYPE_CON = 0, ///< Confirmable
                COAP_TYPE_NON = 1, ///< Non-confirmable
                COAP_TYPE_ACK = 2, ///< Acknowledgement
                COAP_TYPE_RST = 3, ///< Reset
);

/** @brief RFC 7252 sec 12.1.1 Method Codes, the detail of a class-0 Code byte. */
EMBED_ENUM_BYTE(CoapMethod,
                COAP_GET = 1,    ///< 0.01 GET (RFC 7252 sec 5.8.1)
                COAP_POST = 2,   ///< 0.02 POST (sec 5.8.2)
                COAP_PUT = 3,    ///< 0.03 PUT (sec 5.8.3)
                COAP_DELETE = 4, ///< 0.04 DELETE (sec 5.8.4)
);

/** @brief RFC 7252 sec 5.9 Response Codes, plus the three RFC 7959 sec 2.9 adds. */
EMBED_ENUM_BYTE(
    CoapResponseCode, COAP_RSP_CREATED = COAP_CODE(2, 1), ///< 2.01 Created
    COAP_RSP_DELETED = COAP_CODE(2, 2),                   ///< 2.02 Deleted
    COAP_RSP_VALID = COAP_CODE(2, 3),                     ///< 2.03 Valid
    COAP_RSP_CHANGED = COAP_CODE(2, 4),                   ///< 2.04 Changed
    COAP_RSP_CONTENT = COAP_CODE(2, 5),                   ///< 2.05 Content
    COAP_RSP_CONTINUE = COAP_CODE(2, 31),                 ///< 2.31 Continue (RFC 7959 sec 2.9.1)
    COAP_RSP_BAD_REQUEST = COAP_CODE(4, 0),               ///< 4.00 Bad Request
    COAP_RSP_BAD_OPTION = COAP_CODE(4, 2),                ///< 4.02 Bad Option
    COAP_RSP_NOT_FOUND = COAP_CODE(4, 4),                 ///< 4.04 Not Found
    COAP_RSP_METHOD_NOT_ALLOWED = COAP_CODE(4, 5),        ///< 4.05 Method Not Allowed
    COAP_RSP_NOT_ACCEPTABLE = COAP_CODE(4, 6),            ///< 4.06 Not Acceptable
    COAP_RSP_REQUEST_ENTITY_INCOMPLETE = COAP_CODE(4, 8), ///< 4.08 Request Entity Incomplete (RFC 7959 sec 2.9.2)
    COAP_RSP_REQUEST_ENTITY_TOO_LARGE = COAP_CODE(4, 13), ///< 4.13 Request Entity Too Large (RFC 7959 sec 2.9.3)
    COAP_RSP_INTERNAL_SERVER_ERROR = COAP_CODE(5, 0),     ///< 5.00 Internal Server Error
    COAP_RSP_NOT_IMPLEMENTED = COAP_CODE(5, 1),           ///< 5.01 Not Implemented
    COAP_RSP_PROXYING_NOT_SUPPORTED = COAP_CODE(5, 5),    ///< 5.05, the server is no proxy
);

/** @brief CoAP Content-Formats (RFC 7252 sec 12.3 Table 9; 60 from the IANA sub-registry, RFC 8949). */
EMBED_ENUM_BYTE(CoapContentFormat,
                COAP_CF_TEXT = 0,      ///< text/plain;charset=utf-8
                COAP_CF_LINK = 40,     ///< application/link-format (RFC 6690)
                COAP_CF_XML = 41,      ///< application/xml
                COAP_CF_OCTET = 42,    ///< application/octet-stream
                COAP_CF_JSON = 50,     ///< application/json
                COAP_CF_CBOR = 60,     ///< application/cbor (RFC 8949)
                COAP_CF_NONE = 0xFFFF, ///< no Content-Format option present or emitted
);

/**
 * @brief A decoded request handed to a resource handler.
 *
 * Every pointer references scratch that lives for the handler call. Copy out what outlives it.
 */
typedef struct
{
    CoapMethod method;                ///< the Method Code the request carries
    const char *path;                 ///< the Uri-Path segments rejoined, leading '/' included
    const char *query;                ///< the Uri-Query segments rejoined by '&', or "" when absent
    const embed_u8 *payload;          ///< the request payload, EMBED_NULL when payload_len is 0
    embed_word payload_len;           ///< its length in bytes
    CoapContentFormat content_format; ///< the request's Content-Format, or COAP_CF_NONE
    CoapContentFormat accept;         ///< the one format that the client takes (Accept), or COAP_CF_NONE
} CoapRequest;

/**
 * @brief The response a resource handler fills in.
 *
 * @c code starts at 2.05 Content. The handler writes the body into @c payload, up to @c payload_cap. It then sets
 * @c payload_len and @c content_format.
 */
typedef struct
{
    embed_u8 code;                    ///< the Response Code byte, a ::CoapResponseCode
    CoapContentFormat content_format; ///< what the body is, or COAP_CF_NONE
    embed_u8 *payload;                ///< where the handler writes the body
    embed_word payload_cap;           ///< how much room that has
    embed_word payload_len;           ///< how much it wrote
} CoapResponse;

/** @brief Resource handler: read @p req, fill @p resp. */
typedef void (*CoapHandler)(const CoapRequest *req, CoapResponse *resp);

/** @brief One row of the resource table: a path, the methods it answers, and what answers them. */
typedef struct
{
    const char *path;    ///< its Uri-Path, which must outlive the server
    embed_u8 methods;    ///< the Method Codes it answers, as COAP_ALLOW_* bits
    CoapHandler handler; ///< what an allowed method on that path dispatches to
} CoapResourceArgs;

/** @brief RFC 7252 sec 3: one request datagram in, one response datagram out. */
typedef struct
{
    const embed_u8 *req; ///< the request datagram's octets
    embed_word req_len;  ///< how many
    embed_u8 *resp;      ///< the place of the response datagram
    embed_word resp_cap; ///< how much room that has
} CoapMessageArgs;

/** @brief RFC 7641: the Observe option a response carries, and the resource a notification renders. */
typedef struct
{
    embed_i32 seq;    ///< the sequence number a 2.xx notification carries (sec 4.4); below 0 omits the option
    const char *path; ///< the resource a notification re-renders (sec 4.2)
} CoapObserveArgs;

/** @brief RFC 7252 sec 4.5: the client and the Message ID of an exchange, and the answer that the cache keeps. */
typedef struct
{
    const char *src_ip;   ///< the source endpoint's address, as text
    embed_u16 src_port;   ///< its port
    embed_bool secure;    ///< the message came over DTLS
    embed_u16 mid;        ///< the Message ID that endpoint sent
    const embed_u8 *resp; ///< the response a store caches for it
    embed_word resp_len;  ///< how many octets that is
} CoapExchangeArgs;

/** @brief The UDP endpoint the server receives on (RFC 7252 sec 12.6: port 5683, service "coap"). */
typedef struct
{
    embed_u16 port; ///< the port a begin binds
} CoapBindArgs;

/** @brief The server's own state and the calls that reach it, described only in coap.c. */
struct CoapInternal;

/**
 * @brief The CoAP server.
 *
 * A caller sets the members a call takes, invokes it through ::Coap, and reads the outcome off the
 * same handle.
 *
 * One server owns one resource table. Each call has its own group of operands, and no member is common to all of them.
 *
 * @var CoapVars::resource
 *                          the row an add registers
 * @var CoapVars::msg
 *                          the request datagram a process reads and the response it writes
 * @var CoapVars::observe
 *                          the Observe sequence a response carries and the resource a notify renders
 * @var CoapVars::exchange
 *                          the client and the Message ID of an exchange
 * @var CoapVars::bind
 *                          the UDP port a begin binds
 * @var CoapVars::ok
 *                          a call's true/false outcome
 * @var CoapVars::n
 *                          the octets a call produced: the response datagram's length, or a cached response's
 * @var CoapVars::bytes
 *                          the cached response a deduplication lookup reports, EMBED_NULL on a miss
 * @var CoapNs::reset
 *                             empty the resource table and every cache
 * @var CoapNs::add_resource
 *                             register @c resource; @c ok is false when the table is full
 * @var CoapNs::process
 *                             answer one request datagram with no Observe option
 * @var CoapNs::process_observe
 *                               the same, with @c observe.seq in a 2.xx response (RFC 7641 sec 4.2)
 * @var CoapNs::dedup_lookup
 *                             report the response already sent for @c exchange (RFC 7252 sec 4.5)
 * @var CoapNs::dedup_store
 *                             keep the response of @c exchange for a repeated request
 * @var CoapNs::begin
 *                             bind @c bind.port and route its datagrams into the server
 * @var CoapNs::notify
 *                             send the current representation of @c observe.path to every observer
 */
typedef struct
{
    CoapResourceArgs resource; ///< the operands of add_resource
    CoapMessageArgs msg;       ///< the operands of process
    CoapObserveArgs observe;   ///< what the Observe option carries
    CoapExchangeArgs exchange; ///< the client and the Message ID
    CoapBindArgs bind;         ///< the operand of begin
    embed_bool ok;
    embed_word n;
    const embed_u8 *bytes;
#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
#endif
#if PROTOCORE_ENABLE_COAP_OBSERVE
#endif
} CoapVars;

/** @brief The operands and the outcome. */
extern CoapVars CoapV;

/** @brief The entries. */
typedef struct
{
    void (*const reset)(embed_u8 *work);
    void (*const add_resource)(embed_u8 *work);
    void (*const process)(embed_u8 *work);
    void (*const process_observe)(embed_u8 *work);
    void (*const dedup_lookup)(embed_u8 *work);
    void (*const dedup_store)(embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const notify)(embed_u8 *work);
} CoapNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in CoapV, or a region of the borrow at a fixed offset.
void protocore_coap_reset(embed_u8 *work);
void protocore_coap_add_resource(embed_u8 *work);
void protocore_coap_process(embed_u8 *work);
void protocore_coap_process_observe(embed_u8 *work);
#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
void protocore_coap_dedup_lookup(embed_u8 *work);
void protocore_coap_dedup_store(embed_u8 *work);
#endif
void protocore_coap_begin(embed_u8 *work);
#if PROTOCORE_ENABLE_COAP_OBSERVE
void protocore_coap_notify(embed_u8 *work);
#endif

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Coap.reset(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const CoapNs Coap __attribute__((unused)) = {
    .reset = protocore_coap_reset,
    .add_resource = protocore_coap_add_resource,
    .process = protocore_coap_process,
    .process_observe = protocore_coap_process_observe,
#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
    .dedup_lookup = protocore_coap_dedup_lookup,
    .dedup_store = protocore_coap_dedup_store,
#else
    .dedup_lookup = EMBED_NULL,
    .dedup_store = EMBED_NULL,
#endif
    .begin = protocore_coap_begin,
#if PROTOCORE_ENABLE_COAP_OBSERVE
    .notify = protocore_coap_notify,
#else
    .notify = EMBED_NULL,
#endif
};

/**
 * @brief The PROTOCORE_COAP_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_coap_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_COAP

#endif // PROTOCORE_COAP_H
