// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file opcua_client.h
 * @brief OPC UA Binary client - request builders + response parsers (PROTOCORE_ENABLE_OPCUA_CLIENT).
 *
 * The client side of the OPC UA Binary protocol, the mirror of services/opcua: it
 * builds the request messages a client sends (Hello, OpenSecureChannel,
 * CreateSession, ActivateSession, Read, Browse, CloseSession, CloseSecureChannel)
 * and parses the server's responses, reusing the same little-endian codec
 * (UaWriter / UaReader / NodeId / Variant / DataValue / QualifiedName /
 * LocalizedText) declared in opcua.h.
 *
 * It is **transport-agnostic**: every function works on caller-provided byte
 * buffers. Thus the application owns the outbound socket (for example an Arduino
 * WiFiClient) and just pumps these bytes. An OpcUaClient holds the small amount of
 * per-connection state (SecureChannelId, security TokenId, the session's
 * AuthenticationToken, and the monotonically increasing sequence / request ids).
 *
 * SecurityPolicy is None (no signing/encryption), matching the server. The response
 * parsers target that encoding (empty diagnostics, null string tables). No heap,
 * no stdlib.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_OPCUA_CLIENT_H
#define PROTOCORE_OPCUA_CLIENT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_OPCUA_CLIENT

EMBED_BEGIN_DECLS

#include "services/opcua/opcua.h"
// Dependency (OPCUA_CLIENT requires OPCUA) is enforced centrally in protocore_config.h.

/** @brief Per-connection OPC UA client state (SecureChannel + Session + counters). */
typedef struct
{
    embed_u32 channel_id;            ///< SecureChannelId (from the OPN response).
    embed_u32 token_id;              ///< security TokenId (from the OPN response; sent in every MSG).
    embed_u16 session_auth_ns;       ///< session AuthenticationToken NodeId namespace (from CreateSession).
    embed_u32 session_auth_id;       ///< session AuthenticationToken NodeId identifier.
    embed_bool session_auth_numeric; ///< whether the AuthenticationToken is numeric.
    embed_u32 seq;                   ///< client SequenceNumber (incremented per message).
    embed_u32 request_id;            ///< client RequestId (incremented per message).
    embed_u32 request_handle;        ///< client RequestHandle (incremented per request).
} OpcUaClient;

/** @brief Zero a client's state before the first connection. */
void protocore_opcua_client_init(OpcUaClient *c);

// ---------------------------------------------------------------------------
// Request builders (return bytes written to @p out, or 0 if it does not fit)
// ---------------------------------------------------------------------------

/** @brief Build a `HEL` Hello, advertising PROTOCORE_OPCUA_BUF buffer sizes. */
embed_word protocore_opcua_client_hello(const char *endpoint_url, embed_u8 *out, embed_word cap);

/** @brief Build an `OPN` OpenSecureChannelRequest (Issue, SecurityPolicy None). */
embed_word protocore_opcua_client_open(OpcUaClient *c, embed_u8 *out, embed_word cap);

/** @brief Build a `MSG` GetEndpointsRequest (no session needed). */
embed_word protocore_opcua_client_get_endpoints(OpcUaClient *c, const char *endpoint_url, embed_u8 *out,
                                                embed_word cap);

/** @brief Build a `MSG` CreateSessionRequest. */
embed_word protocore_opcua_client_create_session(OpcUaClient *c, const char *session_name, const char *endpoint_url,
                                                 embed_u8 *out, embed_word cap);

/** @brief Build a `MSG` ActivateSessionRequest (anonymous user identity token). */
embed_word protocore_opcua_client_activate_session(OpcUaClient *c, embed_u8 *out, embed_word cap);

/** @brief Build a `MSG` ReadRequest for @p n nodes (each a NodeId + AttributeId). */
embed_word protocore_opcua_client_read(OpcUaClient *c, const OpcUaReadItem *items, embed_u32 n, embed_u8 *out,
                                       embed_word cap);

/** @brief Build a `MSG` BrowseRequest for one node (forward references). */
embed_word protocore_opcua_client_browse(OpcUaClient *c, embed_u16 ns, embed_u32 id, embed_u8 *out, embed_word cap);

/** @brief Build a `MSG` WriteRequest writing @p n values (each item carries its Variant). */
embed_word protocore_opcua_client_write(OpcUaClient *c, const OpcUaWriteItem *items, embed_u32 n, embed_u8 *out,
                                        embed_word cap);

/** @brief Build a `MSG` CloseSessionRequest. */
embed_word protocore_opcua_client_close_session(OpcUaClient *c, embed_u8 *out, embed_word cap);

/** @brief Build a `CLO` CloseSecureChannel message (the server closes the socket). */
embed_word protocore_opcua_client_close_channel(embed_u8 *out, embed_word cap);

// ---------------------------------------------------------------------------
// Response parsers (consume the server reply; update client state)
// ---------------------------------------------------------------------------

/** @brief Negotiated buffer sizes from an `ACK`. */
typedef struct
{
    embed_u32 recv_buf_size;
    embed_u32 send_buf_size;
    embed_u32 max_msg_size;
    embed_u32 max_chunk_count;
} OpcUaAckInfo;

/** @brief Parse an `ACK`. @return true if valid. */
embed_bool protocore_opcua_client_on_ack(const embed_u8 *msg, embed_word len, OpcUaAckInfo *out);

/** @brief Parse an `OPN` OpenSecureChannelResponse; sets channel_id + token_id. @return true if Good. */
embed_bool protocore_opcua_client_on_open(OpcUaClient *c, const embed_u8 *msg, embed_word len);

/** @brief Parse a GetEndpointsResponse. @return the advertised endpoint count, or -1 on error. */
embed_i32 protocore_opcua_client_on_get_endpoints(const embed_u8 *msg, embed_word len);

/** @brief Parse a CreateSessionResponse; stores the session AuthenticationToken. @return true if Good. */
embed_bool protocore_opcua_client_on_create_session(OpcUaClient *c, const embed_u8 *msg, embed_word len);

/** @brief Parse an ActivateSessionResponse. @return true if ServiceResult is Good. */
embed_bool protocore_opcua_client_on_activate_session(const embed_u8 *msg, embed_word len);

/**
 * @brief Parse a ReadResponse into @p vals / @p statuses (one per result, capped at @p max).
 * @note A returned OPCUA_VAR_STRING value points into @p msg (keep it alive while used).
 * @return number of results, or -1 on a malformed/non-Good response.
 */
embed_i32 protocore_opcua_client_on_read(const embed_u8 *msg, embed_word len, OpcUaVariant *vals, embed_u32 *statuses,
                                         embed_u32 max);

/** @brief One reference parsed from a BrowseResponse (self-contained; name is copied). */
typedef struct
{
    embed_u32 ref_type_id;
    embed_bool is_forward;
    embed_u16 target_ns;
    embed_u32 target_id;
    embed_u32 node_class;
    char browse_name[32];
} OpcUaClientRef;

/**
 * @brief Parse a BrowseResponse, flattening all results' references into @p refs (capped at @p max).
 * @return number of references, or -1 on a malformed/non-Good response.
 */
embed_i32 protocore_opcua_client_on_browse(const embed_u8 *msg, embed_word len, OpcUaClientRef *refs, embed_u32 max);

/**
 * @brief Parse a WriteResponse into @p results (one StatusCode per written node, capped at @p max).
 * @return number of results, or -1 on a malformed/non-Good response.
 */
embed_i32 protocore_opcua_client_on_write(const embed_u8 *msg, embed_word len, embed_u32 *results, embed_u32 max);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OPCUA_CLIENT

#endif // PROTOCORE_OPCUA_CLIENT_H
