// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file opcua_client.c
 * @brief OPC UA Binary client - request builders + response parsers (implementation).
 *
 * Pure byte-buffer logic on the opcua.h codec. The transport, the heap and the stdlib are outside it.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_OPCUA_CLIENT

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/opcua/opcua_client/opcua_client.h"

EMBED_BEGIN_DECLS

void protocore_opcua_client_init(OpcUaClient *c)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = c, .val = 0, .bytes = EMBED_SIZEOF(*c));
}

// ---------------------------------------------------------------------------
// Builder helpers
// ---------------------------------------------------------------------------
static embed_word cw_patch(UaWriter *w)
{
    if (!w->ok)
    {
        return 0;
    }
    w->o[4] = (embed_u8)w->n;
    w->o[5] = (embed_u8)(w->n >> 8);
    w->o[6] = (embed_u8)(w->n >> 16);
    w->o[7] = (embed_u8)(w->n >> 24);
    return w->n;
}

// RequestHeader: the session AuthenticationToken (if available and requested) or a
// null NodeId, then the fixed trailer. RequestHandle increments per request.
static void cw_request_header(OpcUaClient *c, UaWriter *w, embed_bool with_session_token)
{
    if (with_session_token && c->session_auth_id)
    {
        protocore_ua_w_nodeid_numeric(w, c->session_auth_ns, c->session_auth_id);
    }
    else
    {
        protocore_ua_w_nodeid_numeric(w, 0, 0);
    }
    protocore_ua_w_u64(w, 0);                   // Timestamp (unset)
    protocore_ua_w_u32(w, ++c->request_handle); // RequestHandle
    protocore_ua_w_u32(w, 0);                   // ReturnDiagnostics
    protocore_ua_w_string(w, EMBED_NULL, -1);   // AuditEntryId
    protocore_ua_w_u32(w, 0);                   // TimeoutHint
    protocore_ua_w_nodeid_numeric(w, 0, 0);     // AdditionalHeader NodeId (null)
    protocore_ua_w_u8(w, 0x00);                 // ... ExtensionObject "no body"
}

// MSG envelope prefix: header (size placeholder) + SymmetricSecurityHeader (TokenId)
// + SequenceHeader (SequenceNumber, RequestId) + body TypeId.
static void cw_msg(OpcUaClient *c, UaWriter *w, embed_u32 type_id)
{
    protocore_ua_w_u8(w, 'M');
    protocore_ua_w_u8(w, 'S');
    protocore_ua_w_u8(w, 'G');
    protocore_ua_w_u8(w, 'F');
    protocore_ua_w_u32(w, 0);               // size placeholder
    protocore_ua_w_u32(w, c->channel_id);   // SecureChannelId
    protocore_ua_w_u32(w, c->token_id);     // SymmetricSecurityHeader.TokenId
    protocore_ua_w_u32(w, ++c->seq);        // SequenceNumber
    protocore_ua_w_u32(w, ++c->request_id); // RequestId
    protocore_ua_w_nodeid_numeric(w, 0, type_id);
}

// ---------------------------------------------------------------------------
// Request builders
// ---------------------------------------------------------------------------
embed_word protocore_opcua_client_hello(const char *endpoint_url, embed_u8 *out, embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 'H');
    protocore_ua_w_u8(&w, 'E');
    protocore_ua_w_u8(&w, 'L');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, 0);                   // size placeholder
    protocore_ua_w_u32(&w, 0);                   // ProtocolVersion
    protocore_ua_w_u32(&w, PROTOCORE_OPCUA_BUF); // ReceiveBufferSize
    protocore_ua_w_u32(&w, PROTOCORE_OPCUA_BUF); // SendBufferSize
    protocore_ua_w_u32(&w, 0);                   // MaxMessageSize (no limit)
    protocore_ua_w_u32(&w, 0);                   // MaxChunkCount
    protocore_ua_w_string(
        &w, endpoint_url,
        endpoint_url ? (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = endpoint_url, .cap = w.cap) : -1);
    return cw_patch(&w);
}

embed_word protocore_opcua_client_open(OpcUaClient *c, embed_u8 *out, embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 'O');
    protocore_ua_w_u8(&w, 'P');
    protocore_ua_w_u8(&w, 'N');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, 0); // size placeholder
    protocore_ua_w_u32(&w, 0); // SecureChannelId (0 = request a new channel)
    protocore_ua_w_string(&w, OPCUA_POLICY_NONE_URI, (embed_i32)(EMBED_SIZEOF(OPCUA_POLICY_NONE_URI) - 1));
    protocore_ua_w_string(&w, EMBED_NULL, -1); // SenderCertificate
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ReceiverCertificateThumbprint
    protocore_ua_w_u32(&w, ++c->seq);          // SequenceNumber
    protocore_ua_w_u32(&w, ++c->request_id);   // RequestId
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_OPEN_REQ);
    cw_request_header(c, &w, EMBED_FALSE);
    protocore_ua_w_u32(&w, 0);                 // ClientProtocolVersion
    protocore_ua_w_u32(&w, 0);                 // RequestType = Issue
    protocore_ua_w_u32(&w, 1);                 // MessageSecurityMode = None
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ClientNonce
    protocore_ua_w_u32(&w, 3600000);           // RequestedLifetime (ms)
    return cw_patch(&w);
}

embed_word protocore_opcua_client_get_endpoints(OpcUaClient *c, const char *endpoint_url, embed_u8 *out, embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    cw_msg(c, &w, OPCUA_ID_GET_ENDPOINTS_REQ);
    cw_request_header(c, &w, EMBED_FALSE); // GetEndpoints needs no session
    protocore_ua_w_string(&w, endpoint_url,
                          endpoint_url
                              ? (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = endpoint_url, .cap = w.cap)
                              : -1); // EndpointUrl
    protocore_ua_w_i32(&w, -1);      // LocaleIds[] (null)
    protocore_ua_w_i32(&w, -1);      // ProfileUris[] (null)
    return cw_patch(&w);
}

embed_word protocore_opcua_client_create_session(OpcUaClient *c, const char *session_name, const char *endpoint_url,
                                                 embed_u8 *out, embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    cw_msg(c, &w, OPCUA_ID_CREATE_SESSION_REQ);
    cw_request_header(c, &w, EMBED_FALSE);
    // ClientDescription (ApplicationDescription).
    protocore_ua_w_string(&w, "urn:det:opcua:client", 20);                  // ApplicationUri
    protocore_ua_w_string(&w, "urn:det:opcua", 13);                         // ProductUri
    protocore_ua_w_localizedtext(&w, EMBED_NULL, "protocore_opcua_client"); // ApplicationName
    protocore_ua_w_u32(&w, 1);                                              // ApplicationType = Client
    protocore_ua_w_string(&w, EMBED_NULL, -1);                              // GatewayServerUri
    protocore_ua_w_string(&w, EMBED_NULL, -1);                              // DiscoveryProfileUri
    protocore_ua_w_i32(&w, -1);                                             // DiscoveryUrls[] (null)
    protocore_ua_w_string(&w, EMBED_NULL, -1);                              // ServerUri
    protocore_ua_w_string(&w, endpoint_url,
                          endpoint_url
                              ? (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = endpoint_url, .cap = w.cap)
                              : -1); // EndpointUrl
    protocore_ua_w_string(&w, session_name,
                          session_name
                              ? (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = session_name, .cap = w.cap)
                              : -1);           // SessionName
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ClientNonce (ByteString)
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ClientCertificate
    protocore_ua_w_f64(&w, 1200000.0);         // RequestedSessionTimeout
    protocore_ua_w_u32(&w, 0);                 // MaxResponseMessageSize
    return cw_patch(&w);
}

embed_word protocore_opcua_client_activate_session(OpcUaClient *c, embed_u8 *out, embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    cw_msg(c, &w, OPCUA_ID_ACTIVATE_SESSION_REQ);
    cw_request_header(c, &w, EMBED_TRUE);
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ClientSignature.Algorithm
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ClientSignature.Signature
    protocore_ua_w_i32(&w, -1);                // ClientSoftwareCertificates[] (null)
    protocore_ua_w_i32(&w, -1);                // LocaleIds[] (null)
    // UserIdentityToken: ExtensionObject(AnonymousIdentityToken i=321) with a String PolicyId body.
    protocore_ua_w_nodeid_numeric(&w, 0, 321); // AnonymousIdentityToken_Encoding_DefaultBinary
    protocore_ua_w_u8(&w, 0x01);               // ExtensionObject body = ByteString
    protocore_ua_w_i32(&w, 4 + 9);             // body length = encoded String "anonymous" (4-byte len + 9 chars)
    protocore_ua_w_string(&w, "anonymous", 9); // PolicyId
    protocore_ua_w_string(&w, EMBED_NULL, -1); // UserTokenSignature.Algorithm
    protocore_ua_w_string(&w, EMBED_NULL, -1); // UserTokenSignature.Signature
    return cw_patch(&w);
}

embed_word protocore_opcua_client_read(OpcUaClient *c, const OpcUaReadItem *items, embed_u32 n, embed_u8 *out,
                                       embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    cw_msg(c, &w, OPCUA_ID_READ_REQ);
    cw_request_header(c, &w, EMBED_TRUE);
    protocore_ua_w_f64(&w, 0.0);          // MaxAge
    protocore_ua_w_u32(&w, 0);            // TimestampsToReturn (Source)
    protocore_ua_w_i32(&w, (embed_i32)n); // NodesToRead count
    for (embed_u32 i = 0; i < n; i++)
    {
        protocore_ua_w_nodeid_numeric(&w, items[i].ns, items[i].id);
        protocore_ua_w_u32(&w, items[i].attribute);
        protocore_ua_w_string(&w, EMBED_NULL, -1); // IndexRange
        protocore_ua_w_u16(&w, 0);                 // DataEncoding QualifiedName.ns
        protocore_ua_w_string(&w, EMBED_NULL, -1); // QualifiedName.name
    }
    return cw_patch(&w);
}

embed_word protocore_opcua_client_browse(OpcUaClient *c, embed_u16 ns, embed_u32 id, embed_u8 *out, embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    cw_msg(c, &w, OPCUA_ID_BROWSE_REQ);
    cw_request_header(c, &w, EMBED_TRUE);
    protocore_ua_w_nodeid_numeric(&w, 0, 0);   // View.ViewId (null)
    protocore_ua_w_u64(&w, 0);                 // View.Timestamp
    protocore_ua_w_u32(&w, 0);                 // View.ViewVersion
    protocore_ua_w_u32(&w, 0);                 // RequestedMaxReferencesPerNode
    protocore_ua_w_i32(&w, 1);                 // NodesToBrowse count
    protocore_ua_w_nodeid_numeric(&w, ns, id); // BrowseDescription.NodeId
    protocore_ua_w_u32(&w, 0);                 // BrowseDirection (Forward)
    protocore_ua_w_nodeid_numeric(&w, 0, 0);   // ReferenceTypeId (null = all)
    protocore_ua_w_bool(&w, EMBED_TRUE);       // IncludeSubtypes
    protocore_ua_w_u32(&w, 0);                 // NodeClassMask
    protocore_ua_w_u32(&w, 0x3F);              // ResultMask
    return cw_patch(&w);
}

embed_word protocore_opcua_client_write(OpcUaClient *c, const OpcUaWriteItem *items, embed_u32 n, embed_u8 *out,
                                        embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    cw_msg(c, &w, OPCUA_ID_WRITE_REQ);
    cw_request_header(c, &w, EMBED_TRUE);
    protocore_ua_w_i32(&w, (embed_i32)n); // NodesToWrite count
    for (embed_u32 i = 0; i < n; i++)
    {
        protocore_ua_w_nodeid_numeric(&w, items[i].ns, items[i].id);      // NodeId
        protocore_ua_w_u32(&w, items[i].attribute);                       // AttributeId
        protocore_ua_w_string(&w, EMBED_NULL, -1);                        // IndexRange
        protocore_ua_w_datavalue(&w, &items[i].value, OPCUA_STATUS_GOOD); // Value (DataValue, value-only)
    }
    return cw_patch(&w);
}

embed_word protocore_opcua_client_close_session(OpcUaClient *c, embed_u8 *out, embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    cw_msg(c, &w, OPCUA_ID_CLOSE_SESSION_REQ);
    cw_request_header(c, &w, EMBED_TRUE);
    protocore_ua_w_bool(&w, EMBED_TRUE); // DeleteSubscriptions
    return cw_patch(&w);
}

embed_word protocore_opcua_client_close_channel(embed_u8 *out, embed_word cap)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 'C');
    protocore_ua_w_u8(&w, 'L');
    protocore_ua_w_u8(&w, 'O');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, 0); // size placeholder (patched to 8)
    return cw_patch(&w);
}

// ---------------------------------------------------------------------------
// Parser helpers
// ---------------------------------------------------------------------------
static void cr_skip(UaReader *r, embed_word n)
{
    // Both callers skip only after they read a length above 0. A reader with a latched error reads each
    // length as 0. Thus r->err is clear here.
    if (r->off + n > r->len)
    {
        r->err = EMBED_TRUE;
        return;
    }
    r->off += n;
}

static void cr_skip_string(UaReader *r)
{
    embed_i32 l = protocore_ua_r_i32(r);
    if (l > 0)
    {
        cr_skip(r, (embed_word)l);
    }
}

static void cr_skip_string_array(UaReader *r)
{
    embed_i32 n = protocore_ua_r_i32(r);
    for (embed_i32 i = 0; i < n; i++)
    {
        cr_skip_string(r);
    }
}

// Consume a ResponseHeader (SecurityPolicy None encoding: empty diagnostics, no body
// AdditionalHeader). Captures the ServiceResult.
static embed_bool cr_response_header(UaReader *r, embed_u32 *service_result)
{
    (void)protocore_ua_r_u64(r); // Timestamp
    (void)protocore_ua_r_u32(r); // RequestHandle
    // Each caller gives the address of a local. Thus service_result is never EMBED_NULL.
    *service_result = protocore_ua_r_u32(r);
    (void)protocore_ua_r_u8(r); // ServiceDiagnostics (DiagnosticInfo, empty)
    cr_skip_string_array(r);    // StringTable
    UaNodeId ah;
    protocore_ua_r_nodeid(r, &ah); // AdditionalHeader NodeId
    (void)protocore_ua_r_u8(r);    // AdditionalHeader ExtensionObject (no body)
    return !r->err;
}

// Open a MSG response: validate type + body TypeId, then consume the ResponseHeader.
static embed_bool cr_msg_open(const embed_u8 *msg, embed_word len, UaReader *r, embed_u32 expect_type,
                              embed_u32 *service_result)
{
    UaMsgHeader h;
    if (!protocore_opcua_parse_header(msg, len, &h) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = h.type, .other = "MSG", .bytes = 3) != 0 || h.size != len)
    {
        return EMBED_FALSE;
    }
    *r = (UaReader){msg + 8, len - 8, 0, EMBED_FALSE};
    (void)protocore_ua_r_u32(r); // SecureChannelId
    (void)protocore_ua_r_u32(r); // TokenId
    (void)protocore_ua_r_u32(r); // SequenceNumber
    (void)protocore_ua_r_u32(r); // RequestId
    UaNodeId tid;
    if (!protocore_ua_r_nodeid(r, &tid))
    {
        return EMBED_FALSE;
    }
    if (!(tid.numeric && tid.id == expect_type))
    {
        return EMBED_FALSE;
    }
    return cr_response_header(r, service_result);
}

// ---------------------------------------------------------------------------
// Response parsers
// ---------------------------------------------------------------------------
embed_bool protocore_opcua_client_on_ack(const embed_u8 *msg, embed_word len, OpcUaAckInfo *out)
{
    UaMsgHeader h;
    if (!protocore_opcua_parse_header(msg, len, &h) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = h.type, .other = "ACK", .bytes = 3) != 0)
    {
        return EMBED_FALSE;
    }
    if (h.size != len || len < 8 + 20)
    {
        return EMBED_FALSE;
    }
    UaReader r = {msg + 8, len - 8, 0, EMBED_FALSE};
    (void)protocore_ua_r_u32(&r); // ProtocolVersion
    out->recv_buf_size = protocore_ua_r_u32(&r);
    out->send_buf_size = protocore_ua_r_u32(&r);
    out->max_msg_size = protocore_ua_r_u32(&r);
    out->max_chunk_count = protocore_ua_r_u32(&r);
    return !r.err;
}

embed_bool protocore_opcua_client_on_open(OpcUaClient *c, const embed_u8 *msg, embed_word len)
{
    UaMsgHeader h;
    if (!protocore_opcua_parse_header(msg, len, &h) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = h.type, .other = "OPN", .bytes = 3) != 0 || h.size != len)
    {
        return EMBED_FALSE;
    }
    UaReader r = {msg + 8, len - 8, 0, EMBED_FALSE};
    (void)protocore_ua_r_u32(&r); // SecureChannelId (asymmetric security header)
    cr_skip_string(&r);           // SecurityPolicyUri
    cr_skip_string(&r);           // SenderCertificate
    cr_skip_string(&r);           // ReceiverCertificateThumbprint
    (void)protocore_ua_r_u32(&r); // SequenceNumber
    (void)protocore_ua_r_u32(&r); // RequestId
    UaNodeId tid;
    if (!protocore_ua_r_nodeid(&r, &tid) || !(tid.numeric && tid.id == OPCUA_ID_OPEN_RESP))
    {
        return EMBED_FALSE;
    }
    embed_u32 svc = 0;
    if (!cr_response_header(&r, &svc))
    {
        return EMBED_FALSE;
    }
    (void)protocore_ua_r_u32(&r);           // ServerProtocolVersion
    c->channel_id = protocore_ua_r_u32(&r); // SecurityToken.ChannelId
    c->token_id = protocore_ua_r_u32(&r);   // SecurityToken.TokenId
    (void)protocore_ua_r_u64(&r);           // CreatedAt
    (void)protocore_ua_r_u32(&r);           // RevisedLifetime
    return !r.err && svc == OPCUA_STATUS_GOOD;
}

embed_i32 protocore_opcua_client_on_get_endpoints(const embed_u8 *msg, embed_word len)
{
    UaReader r;
    embed_u32 svc = 0;
    if (!cr_msg_open(msg, len, &r, OPCUA_ID_GET_ENDPOINTS_RESP, &svc) || svc != OPCUA_STATUS_GOOD)
    {
        return -1;
    }
    embed_i32 cnt = protocore_ua_r_i32(&r); // Endpoints[] count
    return (cnt < 0 || r.err) ? -1 : cnt;
}

embed_bool protocore_opcua_client_on_create_session(OpcUaClient *c, const embed_u8 *msg, embed_word len)
{
    UaReader r;
    embed_u32 svc = 0;
    if (!cr_msg_open(msg, len, &r, OPCUA_ID_CREATE_SESSION_RESP, &svc))
    {
        return EMBED_FALSE;
    }
    UaNodeId sid;
    protocore_ua_r_nodeid(&r, &sid); // SessionId
    UaNodeId atok;
    protocore_ua_r_nodeid(&r, &atok); // AuthenticationToken
    c->session_auth_ns = atok.ns;
    c->session_auth_id = atok.id;
    c->session_auth_numeric = atok.numeric;
    return !r.err && svc == OPCUA_STATUS_GOOD;
}

embed_bool protocore_opcua_client_on_activate_session(const embed_u8 *msg, embed_word len)
{
    UaReader r;
    embed_u32 svc = 0;
    if (!cr_msg_open(msg, len, &r, OPCUA_ID_ACTIVATE_SESSION_RESP, &svc))
    {
        return EMBED_FALSE;
    }
    return svc == OPCUA_STATUS_GOOD;
}

// Reads one Variant (OPC UA Part 6, the binary Variant encoding) of the types this client knows. A string points into
// the message. Another type sets the error of the reader.
static void variant_read(UaReader *r, OpcUaVariant *v)
{
    OpcUaVariantType vt = (OpcUaVariantType)protocore_ua_r_u8(r);
    v->type = vt;
    switch (vt)
    {
    case OPCUA_VAR_BOOL:
        v->b = protocore_ua_r_bool(r);
        break;
    case OPCUA_VAR_INT32:
        v->i32 = protocore_ua_r_i32(r);
        break;
    case OPCUA_VAR_UINT32:
        v->u32 = protocore_ua_r_u32(r);
        break;
    case OPCUA_VAR_FLOAT:
        v->f32 = protocore_ua_r_f32(r);
        break;
    case OPCUA_VAR_DOUBLE:
        v->f64 = protocore_ua_r_f64(r);
        break;
    case OPCUA_VAR_STRING: {
        embed_i32 sl = protocore_ua_r_i32(r);
        v->str_len = sl;
        if (sl > 0)
        {
            v->str = (const char *)(r->p + r->off); // points into msg
            cr_skip(r, (embed_word)sl);
        }
        break;
    }
    default:
        r->err = EMBED_TRUE; // unsupported Variant type
        break;
    }
}

embed_i32 protocore_opcua_client_on_read(const embed_u8 *msg, embed_word len, OpcUaVariant *vals, embed_u32 *statuses,
                                         embed_u32 max)
{
    UaReader r;
    embed_u32 svc = 0;
    if (!cr_msg_open(msg, len, &r, OPCUA_ID_READ_RESP, &svc) || svc != OPCUA_STATUS_GOOD)
    {
        return -1;
    }
    embed_i32 cnt = protocore_ua_r_i32(&r); // Results count
    if (cnt < 0)
    {
        return -1;
    }
    embed_u32 out_n = 0;
    for (embed_i32 i = 0; i < cnt; i++)
    {
        embed_u8 encoding_mask = protocore_ua_r_u8(&r);
        OpcUaVariant v;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &v, .val = 0, .bytes = EMBED_SIZEOF(v));
        embed_u32 st = OPCUA_STATUS_GOOD;
        if (encoding_mask & 0x01) // Value (Variant) present
        {
            variant_read(&r, &v);
        }
        if (encoding_mask & 0x02) // StatusCode present
        {
            st = protocore_ua_r_u32(&r);
        }
        if (out_n < max)
        {
            if (vals)
            {
                vals[out_n] = v;
            }
            if (statuses)
            {
                statuses[out_n] = st;
            }
            out_n++;
        }
    }
    return r.err ? -1 : (embed_i32)out_n;
}

embed_i32 protocore_opcua_client_on_write(const embed_u8 *msg, embed_word len, embed_u32 *results, embed_u32 max)
{
    UaReader r;
    embed_u32 svc = 0;
    if (!cr_msg_open(msg, len, &r, OPCUA_ID_WRITE_RESP, &svc) || svc != OPCUA_STATUS_GOOD)
    {
        return -1;
    }
    embed_i32 cnt = protocore_ua_r_i32(&r); // Results count
    if (cnt < 0)
    {
        return -1;
    }
    embed_u32 out_n = 0;
    for (embed_i32 i = 0; i < cnt; i++)
    {
        embed_u32 st = protocore_ua_r_u32(&r);
        if (out_n < max)
        {
            if (results)
            {
                results[out_n] = st;
            }
            out_n++;
        }
    }
    return r.err ? -1 : (embed_i32)out_n;
}

embed_i32 protocore_opcua_client_on_browse(const embed_u8 *msg, embed_word len, OpcUaClientRef *refs, embed_u32 max)
{
    UaReader r;
    embed_u32 svc = 0;
    if (!cr_msg_open(msg, len, &r, OPCUA_ID_BROWSE_RESP, &svc) || svc != OPCUA_STATUS_GOOD)
    {
        return -1;
    }
    embed_i32 nres = protocore_ua_r_i32(&r); // Results count
    if (nres < 0)
    {
        return -1;
    }
    embed_u32 out_n = 0;
    for (embed_i32 ri = 0; ri < nres; ri++)
    {
        (void)protocore_ua_r_u32(&r); // BrowseResult.StatusCode
        cr_skip_string(&r);           // ContinuationPoint (ByteString)
        embed_i32 nrefs = protocore_ua_r_i32(&r);
        for (embed_i32 j = 0; j < nrefs; j++)
        {
            OpcUaClientRef ref;
            EMBED_CALL(memor.set, MemoriaCfg, .dst = &ref, .val = 0, .bytes = EMBED_SIZEOF(ref));
            UaNodeId rt;
            protocore_ua_r_nodeid(&r, &rt);
            ref.ref_type_id = rt.id;
            ref.is_forward = protocore_ua_r_bool(&r);
            UaNodeId tgt;
            protocore_ua_r_nodeid(&r, &tgt);
            ref.target_ns = tgt.ns;
            ref.target_id = tgt.id;
            (void)protocore_ua_r_u16(&r); // BrowseName.NamespaceIndex
            embed_i32 bnl = 0;
            protocore_ua_r_string(&r, ref.browse_name, EMBED_SIZEOF(ref.browse_name), &bnl);
            embed_u8 m = protocore_ua_r_u8(&r); // DisplayName LocalizedText mask
            if (m & 0x01)
            {
                cr_skip_string(&r); // Locale
            }
            if (m & 0x02)
            {
                cr_skip_string(&r); // Text
            }
            ref.node_class = protocore_ua_r_u32(&r);
            UaNodeId td;
            protocore_ua_r_nodeid(&r, &td); // TypeDefinition
            if (out_n < max && refs)
            {
                refs[out_n] = ref;
            }
            if (out_n < max)
            {
                out_n++;
            }
        }
    }
    return r.err ? -1 : (embed_i32)out_n;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OPCUA_CLIENT
