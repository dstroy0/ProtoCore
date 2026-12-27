// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file opcua.h
 * @brief OPC UA Binary server: handshake + SecureChannel + Session + Read/Write + Browse (PROTOCORE_ENABLE_OPCUA).
 *
 * OPC UA (IEC 62541) Binary, with SecurityPolicy None. The module holds these parts:
 *   - The codec of the OPC UA Binary built-in types (Part 6 sec 5.2). It writes and reads Boolean, the integers,
 *     Float, Double, String and ByteString, and it checks each bound.
 *   - NodeId, ExtensionObject, DateTime, Variant, DataValue, QualifiedName, LocalizedText and ReferenceDescription,
 *     on top of that codec.
 *   - The framing of UA-TCP (UACP) messages (`MessageType`, the chunk octet and `MessageSize`), and the Hello /
 *     Acknowledge handshake (Part 6 sec 7.1.2).
 *   - OpenSecureChannel (Part 6 sec 7.1.3, Part 4 sec 5.5.2). The server gives a SecureChannelId and a security
 *     token.
 *   - CreateSession and ActivateSession (Part 4 sec 5.6), GetEndpoints, and CloseSession.
 *   - The Read and Write services (Part 4 sec 5.10), and the Browse and BrowseNext services (Part 4 sec 5.8). Each
 *     service calls a resolver that the application registers.
 *   - A ServiceFault for each other service. Thus a standard client always gets a reply.
 *
 * The codec, the framing and the builders are pure, and the host suites test them. protocore_opcua_rx() is the TCP
 * data handler of ProtoConn::PROTO_OPCUA. A program calls `listen(4840, ProtoConn::PROTO_OPCUA)`, and a client then
 * gets through the handshake. A `CLO` message closes the connection. The python asyncua client checks the server end
 * to end. The module uses no heap and no standard library.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_OPCUA_H
#define PROTOCORE_OPCUA_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_OPCUA

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// OPC UA Binary built-in type codec (little-endian; OPC UA Part 6 §5.2)
// ---------------------------------------------------------------------------

/** @brief Bounds-checked little-endian writer. */
typedef struct
{
    embed_u8 *o;
    embed_word cap;
    embed_word n;
    embed_bool ok;
} UaWriter;
void protocore_ua_w_u8(UaWriter *w, embed_u8 v);
void protocore_ua_w_u16(UaWriter *w, embed_u16 v);
void protocore_ua_w_u32(UaWriter *w, embed_u32 v);
void protocore_ua_w_u64(UaWriter *w, embed_u64 v);
void protocore_ua_w_i32(UaWriter *w, embed_i32 v);
void protocore_ua_w_f32(UaWriter *w, float v);
void protocore_ua_w_f64(UaWriter *w, double v);
void protocore_ua_w_bool(UaWriter *w, embed_bool v);
/** @brief Encode a String/ByteString: int32 length (-1 = null) then the bytes. */
void protocore_ua_w_string(UaWriter *w, const char *s, embed_i32 len);

/** @brief Bounds-checked little-endian reader; @c err latches on underrun. */
typedef struct
{
    const embed_u8 *p;
    embed_word len;
    embed_word off;
    embed_bool err;
} UaReader;
embed_u8 protocore_ua_r_u8(UaReader *r);
embed_u16 protocore_ua_r_u16(UaReader *r);
embed_u32 protocore_ua_r_u32(UaReader *r);
embed_u64 protocore_ua_r_u64(UaReader *r);
embed_i32 protocore_ua_r_i32(UaReader *r);
float protocore_ua_r_f32(UaReader *r);
double protocore_ua_r_f64(UaReader *r);
embed_bool protocore_ua_r_bool(UaReader *r);
/**
 * @brief Decode a String/ByteString into @p out (NUL-terminated, bounded).
 * @param r        the reader, with its position in the message.
 * @param out      the destination buffer.
 * @param cap      the capacity of @p out, in bytes.
 * @param out_len  set to the decoded length (or -1 for a null string).
 * @return false on underrun or if the value does not fit @p cap.
 */
embed_bool protocore_ua_r_string(UaReader *r, char *out, embed_word cap, embed_i32 *out_len);

// ---------------------------------------------------------------------------
// UA-TCP (UACP) message framing
// ---------------------------------------------------------------------------

/** @brief Parsed UACP message header (8 bytes). */
typedef struct
{
    char type[3];   ///< "HEL" / "ACK" / "ERR" / "OPN" / "MSG" / "CLO".
    char chunk;     ///< 'F' final, 'C' intermediate, 'A' abort.
    embed_u32 size; ///< the size of the whole message, with this 8-byte header.
} UaMsgHeader;

/** @brief Parse the 8-byte UACP header from @p buf (need >= 8 bytes). */
embed_bool protocore_opcua_parse_header(const embed_u8 *buf, embed_word len, UaMsgHeader *h);

// ---------------------------------------------------------------------------
// Hello / Acknowledge handshake (OPC UA Part 6 §7.1.2)
// ---------------------------------------------------------------------------

/** @brief Decoded Hello message body. */
typedef struct
{
    embed_u32 protocol_version;
    embed_u32 recv_buf_size;
    embed_u32 send_buf_size;
    embed_u32 max_msg_size;
    embed_u32 max_chunk_count;
} OpcUaHello;

/** @brief Parse a complete `HEL` message (header + body). @return true if valid. */
embed_bool protocore_opcua_parse_hello(const embed_u8 *msg, embed_word len, OpcUaHello *out);

/**
 * @brief Build the `ACK` reply to a parsed Hello. The buffer sizes go down to the PROTOCORE_OPCUA_BUF limit of
 *        the server.
 * @return total ACK message bytes written to @p out, or 0 if it does not fit.
 */
embed_word protocore_opcua_build_ack(const OpcUaHello *hello, embed_u8 *out, embed_word cap);

// Common transport-level status codes for a UACP ERR message (OPC UA Part 6 §7.1.2.4).
#define PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TYPE_INVALID 0x807E0000u
#define PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TOO_LARGE 0x80800000u
#define PROTOCORE_OPCUA_BAD_TCP_NOT_ENOUGH_RESOURCES 0x80810000u
#define PROTOCORE_OPCUA_BAD_TCP_INTERNAL_ERROR 0x80820000u

/**
 * @brief Build a transport-level `ERR` message: `ERR F <size> <error:UInt32> <reason:String>`. A server sends it
 *        before it closes the connection of a failed handshake.
 * @param error_code an OPC UA StatusCode (PROTOCORE_OPCUA_BAD_TCP_*).
 * @param reason     a short UTF-8 diagnostic, or null for a null String.
 * @param out        the destination buffer.
 * @param cap        the capacity of @p out, in bytes.
 * @return total ERR message bytes written to @p out, or 0 on a null buffer / overflow.
 */
embed_word protocore_opcua_build_error(embed_u32 error_code, const char *reason, embed_u8 *out, embed_word cap);

// ---------------------------------------------------------------------------
// NodeId / ExtensionObject / DateTime (OPC UA Part 6 §5.2.2)
// ---------------------------------------------------------------------------

/** @brief Numeric NodeId (the only kind the SecureChannel service needs). */
typedef struct
{
    embed_u16 ns;       ///< NamespaceIndex.
    embed_u32 id;       ///< Numeric identifier.
    embed_bool numeric; ///< false for a String/Guid/ByteString id (value skipped on read).
} UaNodeId;

/** @brief Encode a numeric NodeId in the smallest of the TwoByte, FourByte and Numeric forms. */
void protocore_ua_w_nodeid_numeric(UaWriter *w, embed_u16 ns, embed_u32 id);

/**
 * @brief Decode a NodeId. A numeric form fills @p out. The reader reads past a String, Guid or ByteString id, and
 *        sets out->numeric to false. An unknown form latches @c err.
 */
embed_bool protocore_ua_r_nodeid(UaReader *r, UaNodeId *out);

/** @brief Convert a Unix epoch (seconds) to an OPC UA DateTime (100 ns ticks since 1601), 0 for <= 0. */
embed_i64 protocore_opcua_filetime_from_unix(embed_i64 unix_seconds);

/** @brief Numeric NodeIds (namespace 0) the SecureChannel service uses (binary encoding ids). */
#define OPCUA_ID_OPEN_REQ 446  ///< OpenSecureChannelRequest_Encoding_DefaultBinary.
#define OPCUA_ID_OPEN_RESP 449 ///< OpenSecureChannelResponse_Encoding_DefaultBinary.

/** @brief SecurityPolicy "None" URI (no signing/encryption). */
#define OPCUA_POLICY_NONE_URI "http://opcfoundation.org/UA/SecurityPolicy#None"

// ---------------------------------------------------------------------------
// SecureChannel - OpenSecureChannel (OPN), SecurityPolicy None
// ---------------------------------------------------------------------------

/** @brief Fields extracted from an OpenSecureChannelRequest we need to reply. */
typedef struct
{
    embed_u32 secure_channel_id;           ///< 0 on a fresh issue; non-zero on renew.
    embed_u32 sequence_number;             ///< Client SequenceHeader SequenceNumber.
    embed_u32 request_id;                  ///< Client SequenceHeader RequestId (echoed).
    embed_u32 request_handle;              ///< RequestHeader RequestHandle (echoed).
    embed_u32 client_protocol_version;     ///< ClientProtocolVersion.
    embed_u32 security_token_request_type; ///< 0 = Issue, 1 = Renew.
    embed_u32 message_security_mode;       ///< 1 = None, 2 = Sign, 3 = SignAndEncrypt.
    embed_u32 requested_lifetime;          ///< RequestedLifetime (ms).
} OpcUaOpenChannel;

/** @brief Parse a complete `OPN` message (SecurityPolicy None). @return true if valid. */
embed_bool protocore_opcua_parse_open(const embed_u8 *msg, embed_word len, OpcUaOpenChannel *out);

/**
 * @brief Build the `OPN` OpenSecureChannelResponse to a parsed request.
 * @param req        the parsed request. The response echoes its RequestId and RequestHandle.
 * @param channel_id SecureChannelId the server assigns/keeps.
 * @param token_id   security TokenId the server issues.
 * @param seq_number server SequenceNumber for this message.
 * @param now_ft     OPC UA DateTime for the response/token timestamps (0 = unset).
 * @param lifetime   RevisedLifetime (ms) granted to the token.
 * @param out        the destination buffer.
 * @param cap        the capacity of @p out, in bytes.
 * @return total OPN message bytes written, or 0 if it does not fit @p cap.
 */
embed_word protocore_opcua_build_open_response(const OpcUaOpenChannel *req, embed_u32 channel_id, embed_u32 token_id,
                                               embed_u32 seq_number, embed_i64 now_ft, embed_u32 lifetime,
                                               embed_u8 *out, embed_word cap);

// ---------------------------------------------------------------------------
// Session - CreateSession / ActivateSession (MSG service calls, SecurityPolicy None)
// ---------------------------------------------------------------------------

/** @brief Numeric NodeIds (namespace 0) for the Session services (binary encoding ids). */
#define OPCUA_ID_CREATE_SESSION_REQ 461    ///< CreateSessionRequest_Encoding_DefaultBinary.
#define OPCUA_ID_CREATE_SESSION_RESP 464   ///< CreateSessionResponse_Encoding_DefaultBinary.
#define OPCUA_ID_ACTIVATE_SESSION_REQ 467  ///< ActivateSessionRequest_Encoding_DefaultBinary.
#define OPCUA_ID_ACTIVATE_SESSION_RESP 470 ///< ActivateSessionResponse_Encoding_DefaultBinary.

/** @brief Common fields of a `MSG` (secure conversation) service request. */
typedef struct
{
    embed_u32 secure_channel_id; ///< SecureChannelId (echoed in the response).
    embed_u32 token_id;          ///< SymmetricSecurityHeader TokenId.
    embed_u32 sequence_number;   ///< SequenceHeader SequenceNumber.
    embed_u32 request_id;        ///< SequenceHeader RequestId (echoed in the response).
    embed_u32 type_id;           ///< Body TypeId NodeId (numeric id; 0 if non-numeric).
    embed_u32 request_handle;    ///< RequestHeader RequestHandle (echoed in the response).
} OpcUaMsg;

/**
 * @brief Parse a `MSG` envelope: security + sequence headers, body TypeId, and the
 *        leading RequestHeader (every service request starts with one).
 * @return true if valid. @p out->type_id selects the service to dispatch.
 */
embed_bool protocore_opcua_parse_msg(const embed_u8 *msg, embed_word len, OpcUaMsg *out);

/** @brief Identity the server advertises in GetEndpoints / CreateSession endpoint descriptions. */
typedef struct
{
    const char *endpoint_url;     ///< e.g. "opc.tcp://192.168.1.85:4840".
    const char *application_uri;  ///< server ApplicationUri.
    const char *application_name; ///< server ApplicationName (display text).
} OpcUaServerInfo;

/**
 * @brief Build a `MSG` CreateSessionResponse (SecurityPolicy None). The server gives a SessionId and an
 *        AuthenticationToken. ServerEndpoints holds one None endpoint. Thus the endpoint check of a client matches
 *        GetEndpoints.
 * @param req             the parsed request (TokenId/RequestId/RequestHandle echoed).
 * @param session_id      numeric SessionId identifier the server assigns (namespace 1).
 * @param auth_token      numeric AuthenticationToken the server assigns (namespace 1).
 * @param revised_timeout RevisedSessionTimeout (ms).
 * @param info            server identity for the advertised endpoint (may be null for defaults).
 * @param seq             server SequenceNumber for this message.
 * @param now_ft          OPC UA DateTime for the response timestamp (0 = unset).
 * @param out             the destination buffer.
 * @param cap             the capacity of @p out, in bytes.
 * @return total MSG bytes written, or 0 if it does not fit @p cap.
 */
embed_word protocore_opcua_build_create_session_response(const OpcUaMsg *req, embed_u32 session_id,
                                                         embed_u32 auth_token, double revised_timeout,
                                                         const OpcUaServerInfo *info, embed_u32 seq, embed_i64 now_ft,
                                                         embed_u8 *out, embed_word cap);

/**
 * @brief Build a `MSG` ActivateSessionResponse (SecurityPolicy None): ServiceResult Good,
 *        empty ServerNonce / Results / DiagnosticInfos.
 * @return total MSG bytes written, or 0 if it does not fit @p cap.
 */
embed_word protocore_opcua_build_activate_session_response(const OpcUaMsg *req, embed_u32 seq, embed_i64 now_ft,
                                                           embed_u8 *out, embed_word cap);

// ---------------------------------------------------------------------------
// Read service (MSG, SecurityPolicy None) + Variant / DataValue encoding
// ---------------------------------------------------------------------------

/** @brief Numeric NodeIds (namespace 0) for the Read service (binary encoding ids). */
#define OPCUA_ID_READ_REQ 631  ///< ReadRequest_Encoding_DefaultBinary.
#define OPCUA_ID_READ_RESP 634 ///< ReadResponse_Encoding_DefaultBinary.

/** @brief The OPC UA Attribute id a Read usually wants (the node's Value). */
#define OPCUA_ATTR_VALUE 13

/** @brief StatusCodes the Read service returns. */
#define OPCUA_STATUS_GOOD 0x00000000u
#define OPCUA_STATUS_BAD_NODE_ID_UNKNOWN 0x80340000u

/** @brief OPC UA built-in type ids for the scalar Variants the Read service encodes. */
EMBED_ENUM_BYTE(OpcUaVariantType, OPCUA_VAR_NULL = 0, OPCUA_VAR_BOOL = 1, OPCUA_VAR_INT32 = 6, OPCUA_VAR_UINT32 = 7,
                OPCUA_VAR_INT64 = 8, OPCUA_VAR_UINT64 = 9, OPCUA_VAR_FLOAT = 10, OPCUA_VAR_DOUBLE = 11,
                OPCUA_VAR_STRING = 12, );

/** @brief A scalar OPC UA Variant value (the supported built-in types). */
typedef struct
{
    OpcUaVariantType type; ///< 0 = null Variant.
    embed_bool b;          ///< OPCUA_VAR_BOOL.
    embed_i32 i32;         ///< OPCUA_VAR_INT32.
    embed_u32 u32;         ///< OPCUA_VAR_UINT32.
    embed_i64 i64;         ///< OPCUA_VAR_INT64.
    embed_u64 u64;         ///< OPCUA_VAR_UINT64.
    float f32;             ///< OPCUA_VAR_FLOAT.
    double f64;            ///< OPCUA_VAR_DOUBLE.
    const char *str;       ///< OPCUA_VAR_STRING (referenced, not copied).
    embed_i32 str_len;     ///< string length (-1 = null string).
} OpcUaVariant;

/** @brief Encode a scalar Variant: encoding byte (built-in type id) then the value. */
void protocore_ua_w_variant(UaWriter *w, const OpcUaVariant *v);

/** @brief Encode a DataValue: a value/status mask byte then the Variant and/or StatusCode. */
void protocore_ua_w_datavalue(UaWriter *w, const OpcUaVariant *v, embed_u32 status);

/**
 * @brief Decode a scalar Variant. A decoded OPCUA_VAR_STRING points into the source
 *        buffer (keep it alive). Non-scalar/array Variants latch @c err.
 */
embed_bool protocore_ua_r_variant(UaReader *r, OpcUaVariant *out);

/**
 * @brief Decode a DataValue: the mask octet, then the Variant value and the StatusCode when the mask has them.
 *        The reader reads past SourceTimestamp, ServerTimestamp and their picoseconds.
 * @param r         the reader, with its position in the message.
 * @param out_value filled with the value (type 0 if no value field present).
 * @param out_status set to the StatusCode (0 if not present).
 */
embed_bool protocore_ua_r_datavalue(UaReader *r, OpcUaVariant *out_value, embed_u32 *out_status);

/** @brief One NodeId + attribute the client wants to read (a ReadValueId). */
typedef struct
{
    embed_u16 ns;
    embed_u32 id;
    embed_bool numeric;
    embed_u32 attribute;
} OpcUaReadItem;

/** @brief Parsed ReadRequest: the MSG envelope plus the (bounded) NodesToRead list. */
typedef struct
{
    OpcUaMsg msg;    ///< envelope + RequestHeader (type_id = ReadRequest).
    embed_u32 total; ///< nodes requested (may exceed the captured count).
    embed_u32 count; ///< nodes captured (clamped to PROTOCORE_OPCUA_READ_MAX).
    OpcUaReadItem items[PROTOCORE_OPCUA_READ_MAX];
} OpcUaReadRequest;

/** @brief Parse a `MSG` ReadRequest. @return true if valid. */
embed_bool protocore_opcua_parse_read(const embed_u8 *msg, embed_word len, OpcUaReadRequest *out);

/**
 * @brief Build a `MSG` ReadResponse: one DataValue per captured NodesToRead entry.
 * @param req      the parsed request. The response echoes its RequestId and RequestHandle.
 * @param values   per-node values (values[i] paired with req->items[i]); null type = no value.
 * @param statuses per-node StatusCodes (0 = Good).
 * @param seq      server SequenceNumber for this message.
 * @param now_ft   OPC UA DateTime for the response timestamp (0 = unset).
 * @param out      the destination buffer.
 * @param cap      the capacity of @p out, in bytes.
 * @return total MSG bytes written, or 0 if it does not fit @p cap.
 */
embed_word protocore_opcua_build_read_response(const OpcUaReadRequest *req, const OpcUaVariant *values,
                                               const embed_u32 *statuses, embed_u32 seq, embed_i64 now_ft,
                                               embed_u8 *out, embed_word cap);

/**
 * @brief Application Read resolver: fill @p out for (ns, id, attribute). Return false
 *        for an unknown node/attribute (the server answers BadNodeIdUnknown).
 */
typedef embed_bool (*OpcUaReadHandler)(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out);

/** @brief Register the Read resolver the ProtoConn::PROTO_OPCUA server calls for each ReadRequest node. */
void protocore_opcua_set_read_handler(OpcUaReadHandler fn);

/** @brief The Read resolver registered above, or null while none is. */
OpcUaReadHandler protocore_opcua_read_handler(void);

// ---------------------------------------------------------------------------
// Browse service + Close (MSG, SecurityPolicy None)
// ---------------------------------------------------------------------------

/** @brief Numeric NodeIds (namespace 0) for Browse / Close services (binary encoding ids). */
#define OPCUA_ID_BROWSE_REQ 527            ///< BrowseRequest_Encoding_DefaultBinary.
#define OPCUA_ID_BROWSE_RESP 530           ///< BrowseResponse_Encoding_DefaultBinary.
#define PROTOCORE_UA_ID_BRWS_NEXT_REQ 533  ///< BrowseNextRequest_Encoding_DefaultBinary.
#define PROTOCORE_UA_ID_BRWS_NEXT_RESP 536 ///< BrowseNextResponse_Encoding_DefaultBinary.
#define OPCUA_ID_CLOSE_SESSION_REQ 473     ///< CloseSessionRequest_Encoding_DefaultBinary.
#define OPCUA_ID_CLOSE_SESSION_RESP 476    ///< CloseSessionResponse_Encoding_DefaultBinary.

/** @brief Common NodeClass / ReferenceType / TypeDefinition ids (namespace 0) for Browse results. */
#define OPCUA_NODECLASS_OBJECT 1
#define OPCUA_NODECLASS_VARIABLE 2
#define OPCUA_REFTYPE_ORGANIZES 35
#define OPCUA_REFTYPE_HAS_PROPERTY 46
#define OPCUA_REFTYPE_HAS_COMPONENT 47
/** @brief The reference an add-in hangs off its host by (Part 3): how DI and Machinery attach Identification. */
#define OPCUA_REFTYPE_HAS_ADDIN 17604
#define OPCUA_TYPEDEF_BASE_OBJECT 58
/** @brief The type of a plain container of other nodes, as every published model types its folders. */
#define OPCUA_TYPEDEF_FOLDER 61
#define OPCUA_TYPEDEF_BASE_DATA_VARIABLE 63
#define OPCUA_TYPEDEF_PROPERTY 68

// ---------------------------------------------------------------------------
// The NamespaceArray
// ---------------------------------------------------------------------------
//
// Part 3 sec 8.2.2: the NamespaceIndex of a NodeId is an index into the NamespaceArray of the server, and index 0
// is always the OPC UA core namespace. The server owns the index, and a model does not. Thus a model states the URI
// that it publishes, and the server answers with the index of that URI. Two models cannot both claim index 1.

/** @brief How many namespaces beyond the core one this server can hold. */
#ifndef PROTOCORE_OPCUA_NAMESPACES
#define PROTOCORE_OPCUA_NAMESPACES 4
#endif

/** @brief Index 0 of every server's NamespaceArray (Part 3 sec 8.2.2). */
#define OPCUA_CORE_NS_URI "http://opcfoundation.org/UA/"

/** @brief The longest namespace URI a compare walks. */
#ifndef PROTOCORE_OPCUA_NS_URI_MAX
#define PROTOCORE_OPCUA_NS_URI_MAX 128
#endif

/** @brief The namespace URI a register names. */
typedef struct
{
    const char *uri; ///< the model's namespace URI, referenced and not copied
} OpcUaNamespaceArgs;

/**
 * @brief Register @p uri when it is not there yet, and report the index that it holds.
 *
 * Reports 0 when the table is full: index 0 is the core namespace, which no model owns. Thus a caller
 * that lands there knows it did not get one.
 */
embed_u16 protocore_opcua_namespace_index(const char *uri);

/** @brief The URI at @p index, or EMBED_NULL past the end of the array. */
const char *protocore_opcua_namespace_uri(embed_u16 index);

/** @brief How many namespaces the array holds, the core one included. */
embed_u16 protocore_opcua_namespace_count(void);

/** @brief Encode a QualifiedName: NamespaceIndex (UInt16) + Name (String). */
void protocore_ua_w_qualifiedname(UaWriter *w, embed_u16 ns, const char *name);

/** @brief Encode a LocalizedText: a present-fields mask then the optional Locale / Text Strings. */
void protocore_ua_w_localizedtext(UaWriter *w, const char *locale, const char *text);

/** @brief One reference (ReferenceDescription) that a Browse returns. It points to its texts, and it does not copy
 * them. */
typedef struct
{
    embed_u32 ref_type_id;    ///< ReferenceType NodeId numeric id (e.g. OPCUA_REFTYPE_ORGANIZES).
    embed_bool is_forward;    ///< IsForward.
    embed_u16 target_ns;      ///< target NodeId namespace.
    embed_u32 target_id;      ///< target NodeId numeric id.
    embed_u16 browse_name_ns; ///< BrowseName namespace.
    const char *browse_name;  ///< BrowseName.Name.
    const char *display_name; ///< DisplayName text.
    embed_u32 node_class;     ///< NodeClass (e.g. OPCUA_NODECLASS_VARIABLE).
    embed_u16 type_def_ns;    ///< TypeDefinition namespace index; 0 for the core types below.
    embed_u32 type_def_id;    ///< TypeDefinition NodeId numeric id (e.g. OPCUA_TYPEDEF_BASE_DATA_VARIABLE).
} OpcUaReference;

/** @brief Encode a ReferenceDescription. */
void protocore_ua_w_reference(UaWriter *w, const OpcUaReference *ref);

/** @brief One NodeId the client wants to browse (a BrowseDescription). */
typedef struct
{
    embed_u16 ns;
    embed_u32 id;
    embed_bool numeric;
} OpcUaBrowseItem;

/** @brief Parsed BrowseRequest: the MSG envelope plus the (bounded) NodesToBrowse list. */
typedef struct
{
    OpcUaMsg msg;
    embed_u32 requested_max; ///< RequestedMaxReferencesPerNode; 0 sets no bound.
    embed_u32 total;
    embed_u32 count;
    OpcUaBrowseItem items[PROTOCORE_OPCUA_BROWSE_MAX];
} OpcUaBrowseRequest;

/** @brief Parse a `MSG` BrowseRequest. @return true if valid. */
embed_bool protocore_opcua_parse_browse(const embed_u8 *msg, embed_word len, OpcUaBrowseRequest *out);

/**
 * @brief The part of the reference list of one node that a BrowseResult holds: the references from index @c first,
 *        and @c capacity of them at most.
 */
typedef struct
{
    OpcUaReference *entries; ///< the room for the references of the window, @c capacity of them.
    embed_u32 first;         ///< the index of the first reference of the window in the list of the node.
    embed_u32 capacity;      ///< the count of references that @c entries holds.
} OpcUaBrowseWindow;

/**
 * @brief The entry of @p window for the reference at @p index in the list of the node.
 * @return the entry, or null when @p index is outside the window.
 */
OpcUaReference *protocore_opcua_browse_entry(const OpcUaBrowseWindow *window, embed_u32 index);

/**
 * @brief Application Browse resolver. It lists the references of (ns, id) in the same order on each call. It fills
 *        the entry of @p window for each index that protocore_opcua_browse_entry gives.
 * @return the count of all the references of the node, or -1 for an unknown node (the server answers
 *         BadNodeIdUnknown for that BrowseResult).
 */
typedef embed_i32 (*OpcUaBrowseHandler)(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window);

/** @brief Register the Browse resolver the ProtoConn::PROTO_OPCUA server calls for each browsed node. */
void protocore_opcua_set_browse_handler(OpcUaBrowseHandler fn);

/** @brief The Browse resolver registered above, or null while none is. */
OpcUaBrowseHandler protocore_opcua_browse_handler(void);

/** @brief StatusCode for a ContinuationPoint that the server does not hold (OPC UA Part 6 StatusCodes). */
#define PROTOCORE_UA_BAD_CNTN_PNT_INVLD 0x804A0000u
/** @brief StatusCode for a long reference list when each ContinuationPoint is in use (OPC UA Part 6 StatusCodes). */
#define PROTOCORE_UA_BAD_NO_CNTN_PNTS 0x804B0000u

/**
 * @brief One ContinuationPoint (OPC UA Part 4 sec 7.9): the place in the reference list of a node where the next
 *        BrowseNext starts.
 */
typedef struct
{
    embed_u32 token;    ///< the four octets of the ContinuationPoint, little-endian; 0 for a free point.
    embed_u16 ns;       ///< the namespace of the node.
    embed_u32 id;       ///< the numeric id of the node.
    embed_u32 next;     ///< the index of the first reference that the server did not send.
    embed_u32 capacity; ///< the references in each BrowseResult.
} OpcUaBrowsePoint;

/** @brief The ContinuationPoints of a Session. A table of zeros holds no point. */
typedef struct
{
    OpcUaBrowsePoint point[PROTOCORE_OPCUA_BROWSE_POINTS];
    embed_u32 last_token; ///< the token of the last point that the server took.
} OpcUaBrowsePoints;

/**
 * @brief Build a `MSG` BrowseResponse: one BrowseResult per browsed node. Each result holds the references the
 *        @p handler lists, up to PROTOCORE_OPCUA_REF_MAX or RequestedMaxReferencesPerNode. A longer list takes a
 *        point of @p points, and the result carries it as its ContinuationPoint. A longer list with no free point,
 *        or with a null @p points, gets BadNoContinuationPoints.
 * @return total MSG bytes written, or 0 if it does not fit @p cap. A response that does not fit leaves @p points
 *         as it was.
 */
embed_word protocore_opcua_build_browse_response(const OpcUaBrowseRequest *req, OpcUaBrowseHandler handler,
                                                 OpcUaBrowsePoints *points, embed_u32 seq, embed_i64 now_ft,
                                                 embed_u8 *out, embed_word cap);

/** @brief Parsed BrowseNextRequest: the MSG envelope plus the (bounded) ContinuationPoints list. */
typedef struct
{
    OpcUaMsg msg;
    embed_bool release; ///< ReleaseContinuationPoints.
    embed_u32 total;
    embed_u32 count;
    embed_u32 token[PROTOCORE_OPCUA_BROWSE_MAX]; ///< each ContinuationPoint; 0 for one of another length than 4.
} OpcUaBrowseNextRequest;

/** @brief Parse a `MSG` BrowseNextRequest. @return true if valid. */
embed_bool protocore_opcua_parse_browse_next(const embed_u8 *msg, embed_word len, OpcUaBrowseNextRequest *out);

/**
 * @brief Build a `MSG` BrowseNextResponse (OPC UA Part 4 sec 5.8.3): one BrowseResult per ContinuationPoint. A point
 *        of @p points gives the next references of its node, and the server frees it. A longer rest takes a new
 *        point. With ReleaseContinuationPoints, the server frees each point and sends no references. A point that
 *        @p points does not hold gets BadContinuationPointInvalid.
 * @return total MSG bytes written, or 0 if it does not fit @p cap. A response that does not fit leaves @p points
 *         as it was.
 */
embed_word protocore_opcua_build_browse_next_response(const OpcUaBrowseNextRequest *req, OpcUaBrowseHandler handler,
                                                      OpcUaBrowsePoints *points, embed_u32 seq, embed_i64 now_ft,
                                                      embed_u8 *out, embed_word cap);

/** @brief Build a `MSG` CloseSessionResponse (ResponseHeader only, ServiceResult Good). */
embed_word protocore_opcua_build_close_session_response(const OpcUaMsg *req, embed_u32 seq, embed_i64 now_ft,
                                                        embed_u8 *out, embed_word cap);

// ---------------------------------------------------------------------------
// GetEndpoints + ServiceFault (third-party client interop)
// ---------------------------------------------------------------------------

/** @brief Numeric NodeIds (namespace 0) for GetEndpoints / ServiceFault (binary encoding ids). */
#define OPCUA_ID_GET_ENDPOINTS_REQ 428  ///< GetEndpointsRequest_Encoding_DefaultBinary.
#define OPCUA_ID_GET_ENDPOINTS_RESP 431 ///< GetEndpointsResponse_Encoding_DefaultBinary.
#define OPCUA_ID_SERVICE_FAULT 397      ///< ServiceFault_Encoding_DefaultBinary.

/** @brief StatusCode for an unsupported service (returned in a ServiceFault). */
#define OPCUA_STATUS_BAD_SERVICE_UNSUPPORTED 0x800B0000u
/** @brief StatusCode for an answer that does not fit in the response buffer (OPC UA Part 6 StatusCodes). */
#define PROTOCORE_UA_BAD_RESP_TOO_LARGE 0x80B90000u

/** @brief Encode one EndpointDescription (SecurityMode/Policy None, one Anonymous user-token policy). */
void protocore_ua_w_endpoint_description(UaWriter *w, const OpcUaServerInfo *info);

/** @brief Build a `MSG` GetEndpointsResponse with a single SecurityPolicy None endpoint. */
embed_word protocore_opcua_build_get_endpoints_response(const OpcUaMsg *req, const OpcUaServerInfo *info, embed_u32 seq,
                                                        embed_i64 now_ft, embed_u8 *out, embed_word cap);

/**
 * @brief Build a `MSG` ServiceFault (TypeId i=397): a bare ResponseHeader with @p service_result. It is the reply
 *        to an unsupported or unknown service request.
 */
embed_word protocore_opcua_build_service_fault(const OpcUaMsg *req, embed_u32 service_result, embed_u32 seq,
                                               embed_i64 now_ft, embed_u8 *out, embed_word cap);

/** @brief Set the endpoint URL the ProtoConn::PROTO_OPCUA server advertises (GetEndpoints / CreateSession). */
void protocore_opcua_set_endpoint_url(const char *url);

// ---------------------------------------------------------------------------
// Write service (MSG, SecurityPolicy None)
// ---------------------------------------------------------------------------

/** @brief Numeric NodeIds (namespace 0) for the Write service (binary encoding ids). */
#define OPCUA_ID_WRITE_REQ 673  ///< WriteRequest_Encoding_DefaultBinary.
#define OPCUA_ID_WRITE_RESP 676 ///< WriteResponse_Encoding_DefaultBinary.

/** @brief StatusCode for a node or an attribute that a client cannot write. */
#define OPCUA_STATUS_BAD_NOT_WRITABLE 0x803B0000u
/** @brief StatusCode for a written value whose type is not the type of the variable (OPC UA Part 6 StatusCodes). */
#define PROTOCORE_UA_BAD_TYPE_MISMATCH 0x80740000u
/** @brief StatusCode for a written value outside the range of the variable (OPC UA Part 6 StatusCodes). */
#define PROTOCORE_UA_BAD_OUT_OF_RANGE 0x803C0000u

/** @brief One value the client wants to write (a WriteValue). */
typedef struct
{
    embed_u16 ns;
    embed_u32 id;
    embed_bool numeric;
    embed_u32 attribute;
    OpcUaVariant value; ///< the DataValue's Variant (string values point into the source buffer).
} OpcUaWriteItem;

/** @brief Parsed WriteRequest: the MSG envelope plus the (bounded) NodesToWrite list. */
typedef struct
{
    OpcUaMsg msg;
    embed_u32 total;
    embed_u32 count;
    OpcUaWriteItem items[PROTOCORE_OPCUA_WRITE_MAX];
} OpcUaWriteRequest;

/** @brief Parse a `MSG` WriteRequest. @return true if valid. */
embed_bool protocore_opcua_parse_write(const embed_u8 *msg, embed_word len, OpcUaWriteRequest *out);

/**
 * @brief Build a `MSG` WriteResponse: one StatusCode per NodesToWrite entry.
 * @param req     the parsed request. The response echoes its RequestId and RequestHandle.
 * @param results per-node StatusCodes (0 = Good); may be null (all Good).
 * @param seq     server SequenceNumber for this message.
 * @param now_ft  OPC UA DateTime for the response timestamp (0 = unset).
 * @param out     the destination buffer.
 * @param cap     the capacity of @p out, in bytes.
 * @return total MSG bytes written, or 0 if it does not fit @p cap.
 */
embed_word protocore_opcua_build_write_response(const OpcUaWriteRequest *req, const embed_u32 *results, embed_u32 seq,
                                                embed_i64 now_ft, embed_u8 *out, embed_word cap);

/**
 * @brief Application Write resolver: apply @p value to (ns, id, attribute) and return a
 *        StatusCode (0 = Good). Return a Bad code (e.g. OPCUA_STATUS_BAD_NODE_ID_UNKNOWN
 *        or OPCUA_STATUS_BAD_NOT_WRITABLE) to reject the write.
 */
typedef embed_u32 (*OpcUaWriteHandler)(embed_u16 ns, embed_u32 id, embed_u32 attribute, const OpcUaVariant *value);

/** @brief Register the Write resolver the ProtoConn::PROTO_OPCUA server calls for each WriteRequest node. */
void protocore_opcua_set_write_handler(OpcUaWriteHandler fn);

// ---------------------------------------------------------------------------
// ESP32 TCP server (ProtoConn::PROTO_OPCUA data handler)
// ---------------------------------------------------------------------------

/**
 * @brief ProtoConn::PROTO_OPCUA data handler: the handshake, the SecureChannel, the Session and the services.
 *
 * The session layer calls it for each connection that an OPC UA listener accepts
 * (`listen(4840, ProtoConn::PROTO_OPCUA)`). It reads each framed message from the receive ring of the connection.
 * `HEL` gets the negotiated `ACK`, and `OPN` gets an OpenSecureChannelResponse (SecurityPolicy None). A `MSG` of
 * GetEndpoints, CreateSession, ActivateSession, Read, Write, Browse, BrowseNext or CloseSession gets its response.
 * Read, Write, Browse and BrowseNext call the registered resolvers, and an unknown service gets a ServiceFault.
 * `CLO` (CloseSecureChannel) closes the connection.
 *
 * PROTOCORE_OPCUA_MAX_CONNS clients have room at one time, and each one can send messages of PROTOCORE_OPCUA_BUF
 * octets. A client past that count gets an `ERR` message, and the server closes its connection. A header with an
 * unknown type or with a size past the limit gets the same answer.
 */
void protocore_opcua_rx(embed_u8 slot);

/** @brief The OPC UA ProtoHandler (accessor; nullptr on host builds; installed by the builtins list). */
struct ProtoHandler;
const struct ProtoHandler *protocore_opcua_protocore_handler(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OPCUA

#endif // PROTOCORE_OPCUA_H
