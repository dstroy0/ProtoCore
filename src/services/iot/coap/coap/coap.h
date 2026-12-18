// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file coap.h
 * @brief The CoAP server (RFC 7252): the message codec, a fixed resource table, and the UDP binding.
 *
 * RFC 7252 sec 3 gives the message: a 4-byte header carrying Version (Ver), Type (T), Token Length
 * (TKL), Code and Message ID, then the Token of TKL bytes, then zero or more Options in TLV form,
 * then the Payload behind the one-byte Payload Marker 0xFF.
 *
 * A request is answered piggybacked (RFC 7252 sec 5.2.1): a Confirmable request takes an
 * Acknowledgement carrying the response, a Non-confirmable request takes a Non-confirmable response
 * (sec 5.2.3). Separate responses (sec 5.2.2) are not produced - a request is answered before its
 * handler returns - and the server never sends a Confirmable message. Thus nothing is retransmitted.
 *
 * Message deduplication (RFC 7252 sec 4.5) is kept: a Confirmable message repeated within
 * @ref PROTOCORE_COAP_DEDUP_LIFETIME_MS is recognized by its Message ID and source endpoint and
 * re-answered from a cache. Thus the request is processed only once.
 *
 * Resource discovery is served at "/.well-known/core" in the CoRE Link Format (RFC 6690 sec 4,
 * sec 2). The codec reads the Uri-Path (11), Content-Format (12) and Uri-Query (15) options
 * (RFC 7252 sec 5.10); an unrecognized option of class critical answers 4.02 Bad Option and an
 * elective one is ignored (sec 5.4.1). Block-wise transfer with the Block2 (23) and Block1 (27)
 * options (RFC 7959 sec 2.1) is compiled in by PROTOCORE_ENABLE_COAP_BLOCK; resource observation
 * with the Observe (6) option (RFC 7641 sec 2) by PROTOCORE_ENABLE_COAP_OBSERVE.
 *
 * The resource table is a fixed array of PROTOCORE_COAP_MAX_RESOURCES rows in storage. A path is
 * referenced by pointer and must outlive the server.
 *
 * The module exports one symbol, @ref Coap. Everything in coap.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_COAP_H
#define PROTOCORE_COAP_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

#if PROTOCORE_ENABLE_COAP

EMBED_BEGIN_DECLS

/** @brief RFC 7252 sec 3 Code: a 3-bit class and a 5-bit detail, written "c.dd". */
#define COAP_CODE(c, dd) ((uint8_t)(((c) << 5) | ((dd) & 0x1F)))

// One bit per Method Code (RFC 7252 sec 12.1.1: GET 0.01, POST 0.02, PUT 0.03, DELETE 0.04), the bit
// position being the code. OR'd into the mask a resource registers. Thus they stay integer constants.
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
    const uint8_t *payload;           ///< the request payload, NULL when payload_len is 0
    size_t payload_len;               ///< its length in bytes
    CoapContentFormat content_format; ///< the request's Content-Format, or COAP_CF_NONE
} CoapRequest;

/**
 * @brief The response a resource handler fills in.
 *
 * @c code starts at 2.05 Content. The body goes into @c payload within @c payload_cap, with
 * @c payload_len set to what was written and @c content_format naming its format.
 */
typedef struct
{
    uint8_t code;                     ///< the Response Code byte, a ::CoapResponseCode
    CoapContentFormat content_format; ///< what the body is, or COAP_CF_NONE
    uint8_t *payload;                 ///< where the handler writes the body
    size_t payload_cap;               ///< how much room that has
    size_t payload_len;               ///< how much it wrote
} CoapResponse;

/** @brief Resource handler: read @p req, fill @p resp. */
typedef void (*CoapHandler)(const CoapRequest *req, CoapResponse *resp);

/** @brief One row of the resource table: a path, the methods it answers, and what answers them. */
typedef struct
{
    const char *path;    ///< the Uri-Path it is reached at, referenced by pointer and not copied
    uint8_t methods;     ///< the Method Codes it answers, as COAP_ALLOW_* bits
    CoapHandler handler; ///< what an allowed method on that path dispatches to
} CoapResourceArgs;

/** @brief RFC 7252 sec 3: one request datagram in, one response datagram out. */
typedef struct
{
    const uint8_t *req; ///< the request datagram's octets
    size_t req_len;     ///< how many
    uint8_t *resp;      ///< where the response datagram is built
    size_t resp_cap;    ///< how much room that has
} CoapMessageArgs;

/** @brief RFC 7641: the Observe option a response carries, and the resource a notification renders. */
typedef struct
{
    int32_t seq;      ///< the sequence number a 2.xx notification carries (sec 4.4); below 0 omits the option
    const char *path; ///< the resource a notification re-renders (sec 4.2)
} CoapObserveArgs;

/** @brief RFC 7252 sec 4.5: the exchange a deduplication entry is keyed by, and what it caches. */
typedef struct
{
    const char *src_ip;  ///< the source endpoint's address, as text
    uint16_t src_port;   ///< its port
    uint16_t mid;        ///< the Message ID that endpoint sent
    const uint8_t *resp; ///< the response a store caches for it
    size_t resp_len;     ///< how many octets that is
} CoapExchangeArgs;

/** @brief The UDP endpoint the server receives on (RFC 7252 sec 12.6: port 5683, service "coap"). */
typedef struct
{
    uint16_t port; ///< the port a begin binds
} CoapBindArgs;

/** @brief The server's own state and the calls that reach it, described only in coap.c. */
struct CoapInternal;

/**
 * @brief The CoAP server.
 *
 * A caller sets the members a call takes, invokes it through ::Coap, and reads the outcome off the
 * same handle.
 *
 * No slot member: one server owns one resource table, and each call names its own subject inside its
 * own argument group. Thus no member is common to all of them.
 *
 * @var CoapVars::resource
 *                          the row an add registers
 * @var CoapVars::msg
 *                          the request datagram a process reads and the response it writes
 * @var CoapVars::observe
 *                          the Observe sequence a response carries and the resource a notify renders
 * @var CoapVars::exchange
 *                          the endpoint and Message ID a deduplication entry is keyed by
 * @var CoapVars::bind
 *                          the UDP port a begin binds
 * @var CoapVars::ok
 *                          a call's true/false outcome
 * @var CoapVars::n
 *                          the octets a call produced: the response datagram's length, or a cached response's
 * @var CoapVars::bytes
 *                          the cached response a deduplication lookup reports, NULL on a miss
 * @var CoapNs::reset
 *                             empty the resource table and every cache
 * @var CoapNs::add_resource
 *                             register @c resource, reporting false when the table is full
 * @var CoapNs::process
 *                             answer one request datagram, emitting no Observe option
 * @var CoapNs::process_observe
 *                               the same, carrying @c observe.seq in a 2.xx response (RFC 7641 sec 4.2)
 * @var CoapNs::dedup_lookup
 *                             report the response already sent for @c exchange (RFC 7252 sec 4.5)
 * @var CoapNs::dedup_store
 *                             cache the response sent for @c exchange so a repeat is answered from it
 * @var CoapNs::begin
 *                             bind @c bind.port and route its datagrams into the server
 * @var CoapNs::notify
 *                             send the current representation of @c observe.path to every observer
 */
typedef struct
{
    CoapResourceArgs resource; ///< what registering a resource takes
    CoapMessageArgs msg;       ///< what answering one datagram takes
    CoapObserveArgs observe;   ///< what the Observe option carries
    CoapExchangeArgs exchange; ///< what a deduplication entry is keyed by
    CoapBindArgs bind;         ///< what binding the receive port takes
    embed_bool ok;
    size_t n;
    const uint8_t *bytes;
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
    void (*const reset)(uint8_t *work);
    void (*const add_resource)(uint8_t *work);
    void (*const process)(uint8_t *work);
    void (*const process_observe)(uint8_t *work);
    void (*const dedup_lookup)(uint8_t *work);
    void (*const dedup_store)(uint8_t *work);
    void (*const begin)(uint8_t *work);
    void (*const notify)(uint8_t *work);
} CoapNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in CoapV, or a region of the borrow at a fixed offset.
void protocore_coap_reset(uint8_t *work);
void protocore_coap_add_resource(uint8_t *work);
void protocore_coap_process(uint8_t *work);
void protocore_coap_process_observe(uint8_t *work);
#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
void protocore_coap_dedup_lookup(uint8_t *work);
void protocore_coap_dedup_store(uint8_t *work);
#endif
void protocore_coap_begin(uint8_t *work);
#if PROTOCORE_ENABLE_COAP_OBSERVE
void protocore_coap_notify(uint8_t *work);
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
    .dedup_lookup = NULL,
    .dedup_store = NULL,
#endif
    .begin = protocore_coap_begin,
#if PROTOCORE_ENABLE_COAP_OBSERVE
    .notify = protocore_coap_notify,
#else
    .notify = NULL,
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
uint8_t *protocore_coap_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_COAP

#endif // PROTOCORE_COAP_H
