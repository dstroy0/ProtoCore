// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file opcua.c
 * @brief OPC UA Binary server: handshake + SecureChannel + Session + Read/Write + Browse.
 *
 * The file holds the codec of the OPC UA Binary types, in little-endian order. It builds and parses the handshake,
 * OpenSecureChannel, CreateSession, ActivateSession, GetEndpoints, Read, Write, Browse, BrowseNext and CloseSession,
 * and a ServiceFault for each other service. On a build with a network stack, the server reads the
 * ProtoConn::PROTO_OPCUA receive ring. It answers HEL with ACK, OPN with an OpenSecureChannelResponse, and each MSG
 * with the response of its service. It closes the connection on CLO. The file uses SecurityPolicy None, no heap and
 * no standard library.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_OPCUA

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/opcua/opcua.h"

// protocore_opcua_protocore_handler() names ProtoHandler in both build arms. Thus the include cannot sit behind
// the PROTOCORE_HAS_NET_STACK guard below.
#include "server/core/proto_handler/proto_handler.h"

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Built-in type codec
// ---------------------------------------------------------------------------
#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/transport/tcp/conn_io/conn_io.h"   // the frames of a connection
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the accepted connection
#include "network_drivers/transport/tcp/tcp.h"
#if PROTOCORE_ENABLE_TIME_SOURCE
#include "server/clock/time_source/time_source.h" // protocore_time_now: the registry's best source
#elif PROTOCORE_ENABLE_NTP
#include "network_drivers/application/ntp_service/ntp_service.h" // NtpService.epoch: the only clock here
#endif

// The Unix seconds of now, as http_clock.c reads them: the registry of time sources first, then NTP. Zero before
// a source has the time.
static embed_i64 opcua_unix_now(void)
{
#if PROTOCORE_ENABLE_TIME_SOURCE
    return (embed_i64)protocore_time_now();
#elif PROTOCORE_ENABLE_NTP
    NtpService.epoch(protocore_ntp_service_span());
    return (embed_i64)NtpServiceV.value;
#else
    return 0;
#endif
}
#endif
static void w_bytes(UaWriter *w, const void *src, embed_word n)
{
    if (!w->ok || w->n + n > w->cap)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->o + w->n, .src = src,
               .bytes = n); // NOSONAR - bound proven above; analyzer follows an infeasible path
    w->n += n;
}

void protocore_ua_w_u8(UaWriter *w, embed_u8 v)
{
    w_bytes(w, &v, 1);
}
void protocore_ua_w_u16(UaWriter *w, embed_u16 v)
{
    embed_u8 b[2] = {(embed_u8)v, (embed_u8)(v >> 8)};
    w_bytes(w, b, 2);
}
void protocore_ua_w_u32(UaWriter *w, embed_u32 v)
{
    embed_u8 b[4] = {(embed_u8)v, (embed_u8)(v >> 8), (embed_u8)(v >> 16), (embed_u8)(v >> 24)};
    w_bytes(w, b, 4);
}
void protocore_ua_w_u64(UaWriter *w, embed_u64 v)
{
    embed_u8 b[8];
    for (int i = 0; i < 8; i++)
    {
        b[i] = (embed_u8)(v >> (8 * i));
    }
    w_bytes(w, b, 8);
}
void protocore_ua_w_i32(UaWriter *w, embed_i32 v)
{
    protocore_ua_w_u32(w, (embed_u32)v);
}
void protocore_ua_w_f32(UaWriter *w, float v)
{
    embed_u32 u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &u, .src = &v, .bytes = 4);
    protocore_ua_w_u32(w, u);
}
void protocore_ua_w_f64(UaWriter *w, double v)
{
    embed_u64 u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &u, .src = &v, .bytes = 8);
    protocore_ua_w_u64(w, u);
}
void protocore_ua_w_bool(UaWriter *w, embed_bool v)
{
    protocore_ua_w_u8(w, v ? 1 : 0);
}
void protocore_ua_w_string(UaWriter *w, const char *s, embed_i32 len)
{
    protocore_ua_w_i32(w, len);
    if (len > 0 && s)
    {
        w_bytes(w, s, (embed_word)len);
    }
}

static embed_bool r_take(UaReader *r, void *dst, embed_word n)
{
    if (r->err || r->off + n > r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = r->p + r->off, .bytes = n);
    r->off += n;
    return EMBED_TRUE;
}

embed_u8 protocore_ua_r_u8(UaReader *r)
{
    embed_u8 v = 0;
    r_take(r, &v, 1);
    return v;
}
embed_u16 protocore_ua_r_u16(UaReader *r)
{
    embed_u8 b[2] = {0, 0};
    r_take(r, b, 2);
    return (embed_u16)(b[0] | (b[1] << 8));
}
embed_u32 protocore_ua_r_u32(UaReader *r)
{
    embed_u8 b[4] = {0, 0, 0, 0};
    r_take(r, b, 4);
    return (embed_u32)b[0] | ((embed_u32)b[1] << 8) | ((embed_u32)b[2] << 16) | ((embed_u32)b[3] << 24);
}
embed_u64 protocore_ua_r_u64(UaReader *r)
{
    embed_u8 b[8];
    if (!r_take(r, b, 8))
    {
        return 0;
    }
    embed_u64 v = 0;
    for (int i = 0; i < 8; i++)
    {
        v |= (embed_u64)b[i] << (8 * i);
    }
    return v;
}
embed_i32 protocore_ua_r_i32(UaReader *r)
{
    return (embed_i32)protocore_ua_r_u32(r);
}
float protocore_ua_r_f32(UaReader *r)
{
    embed_u32 u = protocore_ua_r_u32(r);
    float v;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &v, .src = &u, .bytes = 4);
    return v;
}
double protocore_ua_r_f64(UaReader *r)
{
    embed_u64 u = protocore_ua_r_u64(r);
    double v;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &v, .src = &u, .bytes = 8);
    return v;
}
embed_bool protocore_ua_r_bool(UaReader *r)
{
    return protocore_ua_r_u8(r) != 0;
}
embed_bool protocore_ua_r_string(UaReader *r, char *out, embed_word cap, embed_i32 *out_len)
{
    embed_i32 len = protocore_ua_r_i32(r);
    if (r->err)
    {
        return EMBED_FALSE;
    }
    if (out_len)
    {
        *out_len = len;
    }
    if (len < 0) // null string
    {
        if (cap)
        {
            out[0] = '\0';
        }
        return EMBED_TRUE;
    }
    if ((embed_word)len + 1 > cap || r->off + (embed_word)len > r->len)
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = r->p + r->off, .bytes = (embed_word)len);
    out[len] = '\0';
    r->off += (embed_word)len;
    return EMBED_TRUE;
}

static void r_skip(UaReader *r, embed_word n)
{
    if (r->err || r->off + n > r->len)
    {
        r->err = EMBED_TRUE;
        return;
    }
    r->off += n;
}

// ---------------------------------------------------------------------------
// NodeId / ExtensionObject / DateTime
// ---------------------------------------------------------------------------
void protocore_ua_w_nodeid_numeric(UaWriter *w, embed_u16 ns, embed_u32 id)
{
    if (ns == 0 && id <= 0xFF) // TwoByte
    {
        protocore_ua_w_u8(w, 0x00);
        protocore_ua_w_u8(w, (embed_u8)id);
    }
    else if (ns <= 0xFF && id <= 0xFFFF) // FourByte
    {
        protocore_ua_w_u8(w, 0x01);
        protocore_ua_w_u8(w, (embed_u8)ns);
        protocore_ua_w_u16(w, (embed_u16)id);
    }
    else // Numeric
    {
        protocore_ua_w_u8(w, 0x02);
        protocore_ua_w_u16(w, ns);
        protocore_ua_w_u32(w, id);
    }
}

embed_bool protocore_ua_r_nodeid(UaReader *r, UaNodeId *out)
{
    embed_u8 enc = protocore_ua_r_u8(r);
    embed_u8 kind = enc & 0x0F; // strip the NamespaceUri (0x80) / ServerIndex (0x40) flags
    out->ns = 0;
    out->id = 0;
    out->numeric = EMBED_TRUE;
    switch (kind)
    {
    case 0x00: // TwoByte
        out->id = protocore_ua_r_u8(r);
        break;
    case 0x01: // FourByte
        out->ns = protocore_ua_r_u8(r);
        out->id = protocore_ua_r_u16(r);
        break;
    case 0x02: // Numeric
        out->ns = protocore_ua_r_u16(r);
        out->id = protocore_ua_r_u32(r);
        break;
    case 0x03: // String
    case 0x05: // ByteString
    {
        out->ns = protocore_ua_r_u16(r);
        out->numeric = EMBED_FALSE;
        embed_i32 l = protocore_ua_r_i32(r);
        if (l > 0)
        {
            r_skip(r, (embed_word)l);
        }
        break;
    }
    case 0x04: // Guid
        out->ns = protocore_ua_r_u16(r);
        out->numeric = EMBED_FALSE;
        r_skip(r, 16);
        break;
    default:
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    if (enc & 0x80) // NamespaceUri (String)
    {
        embed_i32 l = protocore_ua_r_i32(r);
        if (l > 0)
        {
            r_skip(r, (embed_word)l);
        }
    }
    if (enc & 0x40) // ServerIndex (UInt32)
    {
        (void)protocore_ua_r_u32(r);
    }
    return !r->err;
}

// Skip an ExtensionObject: NodeId TypeId + encoding byte (+ ByteString/XML body).
static embed_bool r_ext_object_skip(UaReader *r)
{
    UaNodeId tid;
    if (!protocore_ua_r_nodeid(r, &tid))
    {
        return EMBED_FALSE;
    }
    embed_u8 body_enc = protocore_ua_r_u8(r);
    if (body_enc == 0x00) // no body
    {
        return !r->err;
    }
    embed_i32 l = protocore_ua_r_i32(r); // ByteString (0x01) or XmlElement (0x02) body
    if (l > 0)
    {
        r_skip(r, (embed_word)l);
    }
    return !r->err;
}

// Reads a RequestHeader (the prefix of each service request), and gives its RequestHandle. The reader reads past
// the AuthenticationToken, the Timestamp, the diagnostics, the audit id, the timeout and the AdditionalHeader.
static embed_bool r_request_header(UaReader *r, embed_u32 *request_handle)
{
    UaNodeId auth;
    protocore_ua_r_nodeid(r, &auth);         // AuthenticationToken
    (void)protocore_ua_r_u64(r);             // Timestamp (DateTime)
    *request_handle = protocore_ua_r_u32(r); // RequestHandle. Each caller gives the address of a field.
    (void)protocore_ua_r_u32(r);             // ReturnDiagnostics
    embed_i32 aid = protocore_ua_r_i32(r);   // AuditEntryId (String)
    if (aid > 0)
    {
        r_skip(r, (embed_word)aid);
    }
    (void)protocore_ua_r_u32(r); // TimeoutHint
    return r_ext_object_skip(r); // AdditionalHeader (ExtensionObject)
}

// Parses the preamble of a MSG envelope: the security and sequence headers, the TypeId of the body, and the
// RequestHeader. On success, r points at the service body and m holds the envelope. A malformed frame gives false.
static embed_bool r_msg_preamble(const embed_u8 *msg, embed_word len, UaReader *r, OpcUaMsg *m)
{
    UaMsgHeader h;
    if (!protocore_opcua_parse_header(msg, len, &h) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = h.type, .other = "MSG", .bytes = 3) != 0)
    {
        return EMBED_FALSE;
    }
    if (h.size != len)
    {
        return EMBED_FALSE;
    }

    UaReader rr = {msg + 8, len - 8, 0, EMBED_FALSE};
    *r = rr;
    m->secure_channel_id = protocore_ua_r_u32(r); // SecureChannelId
    m->token_id = protocore_ua_r_u32(r);
    m->sequence_number = protocore_ua_r_u32(r);
    m->request_id = protocore_ua_r_u32(r);

    UaNodeId tid;
    if (!protocore_ua_r_nodeid(r, &tid)) // body TypeId
    {
        return EMBED_FALSE;
    }
    m->type_id = tid.numeric ? tid.id : 0;
    return r_request_header(r, &m->request_handle);
}

embed_i64 protocore_opcua_filetime_from_unix(embed_i64 unix_seconds)
{
    if (unix_seconds <= 0)
    {
        return 0;
    }
    return (unix_seconds + 11644473600LL) * 10000000LL; // 1601->1970 offset, seconds -> 100 ns ticks
}

// ---------------------------------------------------------------------------
// UACP framing + handshake
// ---------------------------------------------------------------------------
embed_bool protocore_opcua_parse_header(const embed_u8 *buf, embed_word len, UaMsgHeader *h)
{
    if (!buf || len < 8 || !h)
    {
        return EMBED_FALSE;
    }
    h->type[0] = (char)buf[0];
    h->type[1] = (char)buf[1];
    h->type[2] = (char)buf[2];
    h->chunk = (char)buf[3];
    h->size = (embed_u32)buf[4] | ((embed_u32)buf[5] << 8) | ((embed_u32)buf[6] << 16) | ((embed_u32)buf[7] << 24);
    return EMBED_TRUE;
}

embed_bool protocore_opcua_parse_hello(const embed_u8 *msg, embed_word len, OpcUaHello *out)
{
    UaMsgHeader h;
    if (!protocore_opcua_parse_header(msg, len, &h) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = h.type, .other = "HEL", .bytes = 3) != 0)
    {
        return EMBED_FALSE;
    }
    if (h.size != len || h.size < 8 + 20) // 8-byte header + at least the five sizes
    {
        return EMBED_FALSE;
    }
    UaReader r = {msg + 8, len - 8, 0, EMBED_FALSE};
    out->protocol_version = protocore_ua_r_u32(&r);
    out->recv_buf_size = protocore_ua_r_u32(&r);
    out->send_buf_size = protocore_ua_r_u32(&r);
    out->max_msg_size = protocore_ua_r_u32(&r);
    out->max_chunk_count = protocore_ua_r_u32(&r);
    return !r.err; // EndpointUrl (a String) follows; not needed for negotiation
}

static embed_u32 neg(embed_u32 client, embed_u32 server)
{
    if (client == 0)
    {
        return server;
    }
    return client < server ? client : server;
}

embed_word protocore_opcua_build_ack(const OpcUaHello *hello, embed_u8 *out, embed_word cap)
{
    if (!hello || !out)
    {
        return 0;
    }
    const embed_u32 total = 8 + 20; // header + 5 x UInt32
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 'A');
    protocore_ua_w_u8(&w, 'C');
    protocore_ua_w_u8(&w, 'K');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, total);
    protocore_ua_w_u32(&w, 0);                                              // ProtocolVersion
    protocore_ua_w_u32(&w, neg(hello->send_buf_size, PROTOCORE_OPCUA_BUF)); // our ReceiveBufferSize
    protocore_ua_w_u32(&w, neg(hello->recv_buf_size, PROTOCORE_OPCUA_BUF)); // our SendBufferSize
    protocore_ua_w_u32(&w, neg(hello->max_msg_size, PROTOCORE_OPCUA_BUF));  // MaxMessageSize
    protocore_ua_w_u32(&w, 1);                                              // MaxChunkCount (single-chunk)
    return w.ok ? w.n : 0;
}

embed_word protocore_opcua_build_error(embed_u32 error_code, const char *reason, embed_u8 *out, embed_word cap)
{
    if (!out)
    {
        return 0;
    }
    embed_i32 rlen = reason ? (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = reason, .cap = cap) : -1;
    // The layout on the wire: the four type octets, the total size (UInt32) and the error code (UInt32). Then the
    // reason String follows as an Int32 length and its octets.
    const embed_u32 total = 8 + 4 + 4 + (rlen > 0 ? (embed_u32)rlen : 0);
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 'E');
    protocore_ua_w_u8(&w, 'R');
    protocore_ua_w_u8(&w, 'R');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, total);
    protocore_ua_w_u32(&w, error_code);
    protocore_ua_w_string(&w, reason, rlen);
    return w.ok ? w.n : 0;
}

// ---------------------------------------------------------------------------
// SecureChannel - OpenSecureChannel (OPN), SecurityPolicy None
// ---------------------------------------------------------------------------
embed_bool protocore_opcua_parse_open(const embed_u8 *msg, embed_word len, OpcUaOpenChannel *out)
{
    UaMsgHeader h;
    if (!protocore_opcua_parse_header(msg, len, &h) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = h.type, .other = "OPN", .bytes = 3) != 0)
    {
        return EMBED_FALSE;
    }
    if (h.size != len)
    {
        return EMBED_FALSE;
    }

    UaReader r = {msg + 8, len - 8, 0, EMBED_FALSE};

    // Asymmetric security header (SecurityPolicy None -> no certs).
    out->secure_channel_id = protocore_ua_r_u32(&r);
    embed_i32 pol = protocore_ua_r_i32(&r); // SecurityPolicyUri (String)
    if (pol > 0)
    {
        r_skip(&r, (embed_word)pol);
    }
    embed_i32 sc = protocore_ua_r_i32(&r); // SenderCertificate (ByteString)
    if (sc > 0)
    {
        r_skip(&r, (embed_word)sc);
    }
    embed_i32 rt = protocore_ua_r_i32(&r); // ReceiverCertificateThumbprint (ByteString)
    if (rt > 0)
    {
        r_skip(&r, (embed_word)rt);
    }

    // Sequence header.
    out->sequence_number = protocore_ua_r_u32(&r);
    out->request_id = protocore_ua_r_u32(&r);

    // Body: TypeId NodeId (must be OpenSecureChannelRequest).
    UaNodeId tid;
    if (!protocore_ua_r_nodeid(&r, &tid))
    {
        return EMBED_FALSE;
    }
    if (!(tid.numeric && tid.ns == 0 && tid.id == OPCUA_ID_OPEN_REQ))
    {
        return EMBED_FALSE;
    }

    // RequestHeader.
    if (!r_request_header(&r, &out->request_handle))
    {
        return EMBED_FALSE;
    }

    // OpenSecureChannelRequest body.
    out->client_protocol_version = protocore_ua_r_u32(&r);
    out->security_token_request_type = protocore_ua_r_u32(&r);
    out->message_security_mode = protocore_ua_r_u32(&r);
    embed_i32 nonce = protocore_ua_r_i32(&r); // ClientNonce (ByteString)
    if (nonce > 0)
    {
        r_skip(&r, (embed_word)nonce);
    }
    out->requested_lifetime = protocore_ua_r_u32(&r);
    return !r.err;
}

embed_word protocore_opcua_build_open_response(const OpcUaOpenChannel *req, embed_u32 channel_id, embed_u32 token_id,
                                               embed_u32 seq_number, embed_i64 now_ft, embed_u32 lifetime,
                                               embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};

    // Message header (size patched after).
    protocore_ua_w_u8(&w, 'O');
    protocore_ua_w_u8(&w, 'P');
    protocore_ua_w_u8(&w, 'N');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, 0); // size placeholder

    // Asymmetric security header (SecurityPolicy None: null sender cert + thumbprint).
    protocore_ua_w_u32(&w, channel_id);
    protocore_ua_w_string(&w, OPCUA_POLICY_NONE_URI, (embed_i32)(EMBED_SIZEOF(OPCUA_POLICY_NONE_URI) - 1));
    protocore_ua_w_string(&w, EMBED_NULL, -1); // SenderCertificate
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ReceiverCertificateThumbprint

    // Sequence header.
    protocore_ua_w_u32(&w, seq_number);
    protocore_ua_w_u32(&w, req->request_id); // RequestId echoed

    // Body: TypeId = OpenSecureChannelResponse.
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_OPEN_RESP);

    // ResponseHeader.
    protocore_ua_w_u64(&w, (embed_u64)now_ft);   // Timestamp
    protocore_ua_w_u32(&w, req->request_handle); // RequestHandle echoed
    protocore_ua_w_u32(&w, 0);                   // ServiceResult = Good
    protocore_ua_w_u8(&w, 0x00);                 // ServiceDiagnostics (DiagnosticInfo: no fields)
    protocore_ua_w_i32(&w, -1);                  // StringTable (null array)
    protocore_ua_w_nodeid_numeric(&w, 0, 0);     // AdditionalHeader: null NodeId ...
    protocore_ua_w_u8(&w, 0x00);                 // ... + ExtensionObject "no body"

    // OpenSecureChannelResponse body.
    protocore_ua_w_u32(&w, 0);                 // ServerProtocolVersion
    protocore_ua_w_u32(&w, channel_id);        // ChannelSecurityToken.ChannelId
    protocore_ua_w_u32(&w, token_id);          // .TokenId
    protocore_ua_w_u64(&w, (embed_u64)now_ft); // .CreatedAt
    protocore_ua_w_u32(&w, lifetime);          // .RevisedLifetime
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ServerNonce (null for None)

    if (!w.ok)
    {
        return 0;
    }
    out[4] = (embed_u8)w.n;
    out[5] = (embed_u8)(w.n >> 8);
    out[6] = (embed_u8)(w.n >> 16);
    out[7] = (embed_u8)(w.n >> 24);
    return w.n;
}

// ---------------------------------------------------------------------------
// Session - CreateSession / ActivateSession (MSG service calls)
// ---------------------------------------------------------------------------

// Writes the 4-byte MessageSize field of a UACP message after the writer writes the body.
static embed_word patch_size(UaWriter *w)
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

// Write a MSG envelope prefix: UACP header (size placeholder) + SecureChannelId +
// SymmetricSecurityHeader (TokenId) + SequenceHeader (SequenceNumber, RequestId).
static void w_msg_prefix(UaWriter *w, embed_u32 channel_id, embed_u32 token_id, embed_u32 seq, embed_u32 request_id)
{
    protocore_ua_w_u8(w, 'M');
    protocore_ua_w_u8(w, 'S');
    protocore_ua_w_u8(w, 'G');
    protocore_ua_w_u8(w, 'F');
    protocore_ua_w_u32(w, 0);          // size placeholder
    protocore_ua_w_u32(w, channel_id); // SecureChannelId
    protocore_ua_w_u32(w, token_id);   // SymmetricSecurityHeader.TokenId
    protocore_ua_w_u32(w, seq);        // SequenceHeader.SequenceNumber
    protocore_ua_w_u32(w, request_id); // SequenceHeader.RequestId
}

// Write a ResponseHeader (the prefix of every service response).
static void w_response_header(UaWriter *w, embed_i64 now_ft, embed_u32 request_handle, embed_u32 service_result)
{
    protocore_ua_w_u64(w, (embed_u64)now_ft); // Timestamp
    protocore_ua_w_u32(w, request_handle);    // RequestHandle echoed
    protocore_ua_w_u32(w, service_result);    // ServiceResult
    protocore_ua_w_u8(w, 0x00);               // ServiceDiagnostics (DiagnosticInfo: no fields)
    protocore_ua_w_i32(w, -1);                // StringTable (null array)
    protocore_ua_w_nodeid_numeric(w, 0, 0);   // AdditionalHeader: null NodeId ...
    protocore_ua_w_u8(w, 0x00);               // ... + ExtensionObject "no body"
}

embed_bool protocore_opcua_parse_msg(const embed_u8 *msg, embed_word len, OpcUaMsg *out)
{
    UaMsgHeader h;
    if (!protocore_opcua_parse_header(msg, len, &h) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = h.type, .other = "MSG", .bytes = 3) != 0)
    {
        return EMBED_FALSE;
    }
    if (h.size != len)
    {
        return EMBED_FALSE;
    }

    UaReader r = {msg + 8, len - 8, 0, EMBED_FALSE};
    out->secure_channel_id = protocore_ua_r_u32(&r); // SecureChannelId
    out->token_id = protocore_ua_r_u32(&r);          // SymmetricSecurityHeader.TokenId
    out->sequence_number = protocore_ua_r_u32(&r);   // SequenceHeader.SequenceNumber
    out->request_id = protocore_ua_r_u32(&r);        // SequenceHeader.RequestId

    UaNodeId tid;
    if (!protocore_ua_r_nodeid(&r, &tid)) // body TypeId
    {
        return EMBED_FALSE;
    }
    out->type_id = tid.numeric ? tid.id : 0;

    return r_request_header(&r, &out->request_handle);
}

// Transport profile URI for UA-TCP / UA-SecureConversation / UA Binary: an OPC UA
// spec identifier string, never dereferenced as a URL.
static const char OPCUA_TRANSPORT_URI[] =
    "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"; // NOSONAR

// The defaults of the server identity (PROTOCORE_OPCUA_DEFAULT_ENDPOINT, _APP_URI and _APP_NAME) are in
// protocore_config.h under PROTOCORE_ENABLE_OPCUA. Thus a deployment can override them. The struct default and the
// builder fallback both use them, and the two cannot differ.

#if PROTOCORE_HAS_NET_STACK
// The header of each message: the type, the chunk type and the MessageSize (Part 6 sec 7.1.2.2).
#define OPCUA_HEAD_LEN 8u

// One client, and the message that comes in from it. The server takes the octets out of the receive ring at once. Thus
// a message can be larger than the ring, and the TCP window stays open.
typedef struct
{
    embed_u8 msg[PROTOCORE_OPCUA_BUF];
    embed_word held;  ///< octets of the message that came
    embed_u32 serial; ///< the serial of the connection; a new one on the same index has another serial
    embed_u8 slot;
    embed_bool used;
} OpcuaConn;
#endif

// All the OPC UA state, in one owner of internal linkage. It holds the identity that the server advertises, and the
// Read, Write and Browse resolvers of the application. On a build with a network stack, it also holds the receive and
// response buffers. It holds the SecureChannel, the Session and the ContinuationPoints of the one client too. No
// other translation unit can reach it.
typedef struct
{
    OpcUaServerInfo server_info;
    OpcUaReadHandler read_handler;
    OpcUaWriteHandler write_handler;
    OpcUaBrowseHandler browse_handler;
    // The NamespaceArray (Part 3 sec 8.2.2). Index 0 is the core namespace, and no model gets it. Thus the index of a
    // model is 1 or more, and two models get different indexes.
    const char *ns_uri[PROTOCORE_OPCUA_NAMESPACES + 1];
    embed_u16 ns_n;
#if PROTOCORE_HAS_NET_STACK
    OpcuaConn conns[PROTOCORE_OPCUA_MAX_CONNS];
    embed_u8 resp[2048]; // the answer to one message (ACK, ERR, OPN or MSG)
    embed_u32 channel_id;
    embed_u32 token_id;
    embed_u32 seq;
    embed_u32 session_id;
    embed_u32 auth_token;
    OpcUaBrowsePoints points; // the ContinuationPoints of the Session
#endif
} OpcuaCtx;
// server_info has the only default that is not zero: the response builders read it directly. Thus the initializer
// sets it here, and the zero fill sets each other member to 0 or EMBED_NULL.
static OpcuaCtx s_opcua = {
    .server_info = {PROTOCORE_OPCUA_DEFAULT_ENDPOINT, PROTOCORE_OPCUA_DEFAULT_APP_URI,
                    PROTOCORE_OPCUA_DEFAULT_APP_NAME},
};

void protocore_opcua_set_endpoint_url(const char *url)
{
    s_opcua.server_info.endpoint_url = url;
}

// ---------------------------------------------------------------------------
// The NamespaceArray (Part 3 sec 8.2.2)
// ---------------------------------------------------------------------------

// Index 0 is the core namespace. No model owns it, and no search compares against it.
static void ns_seed(void)
{
    if (s_opcua.ns_n == 0)
    {
        s_opcua.ns_uri[0] = OPCUA_CORE_NS_URI;
        s_opcua.ns_n = 1;
    }
}

embed_u16 protocore_opcua_namespace_index(const char *uri)
{
    ns_seed();
    if (!uri)
    {
        return 0;
    }
    for (embed_u16 i = 1; i < s_opcua.ns_n; i++)
    {
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = s_opcua.ns_uri[i], .other = uri,
                       .cap = PROTOCORE_OPCUA_NS_URI_MAX, .ci = EMBED_FALSE))
        {
            return i;
        }
    }
    if (s_opcua.ns_n > PROTOCORE_OPCUA_NAMESPACES)
    {
        return 0; // the array is full: 0 is the core namespace. Thus a caller sees it got none
    }
    s_opcua.ns_uri[s_opcua.ns_n] = uri;
    return s_opcua.ns_n++;
}

const char *protocore_opcua_namespace_uri(embed_u16 index)
{
    ns_seed();
    return index < s_opcua.ns_n ? s_opcua.ns_uri[index] : EMBED_NULL;
}

embed_u16 protocore_opcua_namespace_count(void)
{
    ns_seed();
    return s_opcua.ns_n;
}

void protocore_ua_w_endpoint_description(UaWriter *w, const OpcUaServerInfo *info)
{
    const char *url = (info && info->endpoint_url) ? info->endpoint_url : PROTOCORE_OPCUA_DEFAULT_ENDPOINT;
    const char *auri = (info && info->application_uri) ? info->application_uri : PROTOCORE_OPCUA_DEFAULT_APP_URI;
    const char *aname = (info && info->application_name) ? info->application_name : PROTOCORE_OPCUA_DEFAULT_APP_NAME;

    protocore_ua_w_string(w, url,
                          (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = url, .cap = w->cap)); // EndpointUrl
    // Server (ApplicationDescription).
    protocore_ua_w_string(
        w, auri, (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = auri, .cap = w->cap)); // ApplicationUri
    protocore_ua_w_string(w, "urn:det:opcua", 13);                                                // ProductUri
    protocore_ua_w_localizedtext(w, EMBED_NULL, aname);                                           // ApplicationName
    protocore_ua_w_u32(w, 0);                 // ApplicationType = Server
    protocore_ua_w_string(w, EMBED_NULL, -1); // GatewayServerUri
    protocore_ua_w_string(w, EMBED_NULL, -1); // DiscoveryProfileUri
    protocore_ua_w_i32(w, -1);                // DiscoveryUrls[] (null)
    protocore_ua_w_string(w, EMBED_NULL, -1); // ServerCertificate (ByteString, null)
    protocore_ua_w_u32(w, 1);                 // MessageSecurityMode = None
    protocore_ua_w_string(w, OPCUA_POLICY_NONE_URI,
                          (embed_i32)(EMBED_SIZEOF(OPCUA_POLICY_NONE_URI) - 1)); // SecurityPolicyUri
    // UserIdentityTokens[] - one Anonymous policy.
    protocore_ua_w_i32(w, 1);
    protocore_ua_w_string(w, "anonymous", 9); // UserTokenPolicy.PolicyId
    protocore_ua_w_u32(w, 0);                 // TokenType = Anonymous
    protocore_ua_w_string(w, EMBED_NULL, -1); // IssuedTokenType
    protocore_ua_w_string(w, EMBED_NULL, -1); // IssuerEndpointUrl
    protocore_ua_w_string(w, EMBED_NULL, -1); // SecurityPolicyUri
    protocore_ua_w_string(w, OPCUA_TRANSPORT_URI,
                          (embed_i32)(EMBED_SIZEOF(OPCUA_TRANSPORT_URI) - 1)); // TransportProfileUri
    protocore_ua_w_u8(w, 0);                                                   // SecurityLevel (Byte)
}

embed_word protocore_opcua_build_create_session_response(const OpcUaMsg *req, embed_u32 session_id,
                                                         embed_u32 auth_token, double revised_timeout,
                                                         const OpcUaServerInfo *info, embed_u32 seq, embed_i64 now_ft,
                                                         embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->secure_channel_id, req->token_id, seq, req->request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_CREATE_SESSION_RESP);
    w_response_header(&w, now_ft, req->request_handle, 0);

    protocore_ua_w_nodeid_numeric(&w, 1, session_id); // SessionId (server-assigned)
    protocore_ua_w_nodeid_numeric(&w, 1, auth_token); // AuthenticationToken (server-assigned)
    protocore_ua_w_f64(&w, revised_timeout);          // RevisedSessionTimeout (ms)
    protocore_ua_w_string(&w, EMBED_NULL, -1);        // ServerNonce (none for SecurityPolicy None)
    protocore_ua_w_string(&w, EMBED_NULL, -1);        // ServerCertificate
    protocore_ua_w_i32(&w, 1);                        // ServerEndpoints[] - advertise one None endpoint
    protocore_ua_w_endpoint_description(&w, info);
    protocore_ua_w_i32(&w, 0);                 // ServerSoftwareCertificates[] (empty)
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ServerSignature.Algorithm (null String)
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ServerSignature.Signature (null ByteString)
    protocore_ua_w_u32(&w, 0);                 // MaxRequestMessageSize (0 = no limit)
    return patch_size(&w);
}

embed_word protocore_opcua_build_get_endpoints_response(const OpcUaMsg *req, const OpcUaServerInfo *info, embed_u32 seq,
                                                        embed_i64 now_ft, embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->secure_channel_id, req->token_id, seq, req->request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_GET_ENDPOINTS_RESP);
    w_response_header(&w, now_ft, req->request_handle, 0);
    protocore_ua_w_i32(&w, 1); // Endpoints[] - one SecurityPolicy None endpoint
    protocore_ua_w_endpoint_description(&w, info);
    return patch_size(&w);
}

embed_word protocore_opcua_build_service_fault(const OpcUaMsg *req, embed_u32 service_result, embed_u32 seq,
                                               embed_i64 now_ft, embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->secure_channel_id, req->token_id, seq, req->request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_SERVICE_FAULT);
    w_response_header(&w, now_ft, req->request_handle, service_result); // ServiceFault = ResponseHeader only
    return patch_size(&w);
}

embed_word protocore_opcua_build_activate_session_response(const OpcUaMsg *req, embed_u32 seq, embed_i64 now_ft,
                                                           embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->secure_channel_id, req->token_id, seq, req->request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_ACTIVATE_SESSION_RESP);
    w_response_header(&w, now_ft, req->request_handle, 0);

    protocore_ua_w_string(&w, EMBED_NULL, -1); // ServerNonce (none for SecurityPolicy None)
    protocore_ua_w_i32(&w, 0);                 // Results[] (empty)
    protocore_ua_w_i32(&w, 0);                 // DiagnosticInfos[] (empty)
    return patch_size(&w);
}

// ---------------------------------------------------------------------------
// Read service - Variant / DataValue encoding + ReadRequest/ReadResponse
// ---------------------------------------------------------------------------
void protocore_ua_w_variant(UaWriter *w, const OpcUaVariant *v)
{
    if (!v || v->type == OPCUA_VAR_NULL)
    {
        protocore_ua_w_u8(w, (embed_u8)OPCUA_VAR_NULL); // Null Variant (encoding byte 0)
        return;
    }
    protocore_ua_w_u8(w, (embed_u8)v->type); // encoding byte = built-in type id (scalar; no array bits)
    switch (v->type)
    {
    case OPCUA_VAR_BOOL:
        protocore_ua_w_bool(w, v->b);
        break;
    case OPCUA_VAR_INT32:
        protocore_ua_w_i32(w, v->i32);
        break;
    case OPCUA_VAR_UINT32:
        protocore_ua_w_u32(w, v->u32);
        break;
    case OPCUA_VAR_INT64:
        protocore_ua_w_u64(w, (embed_u64)v->i64); // Int64 is two's-complement little-endian - same 8 bytes as UInt64
        break;
    case OPCUA_VAR_UINT64:
        protocore_ua_w_u64(w, v->u64);
        break;
    case OPCUA_VAR_FLOAT:
        protocore_ua_w_f32(w, v->f32);
        break;
    case OPCUA_VAR_DOUBLE:
        protocore_ua_w_f64(w, v->f64);
        break;
    case OPCUA_VAR_STRING:
        protocore_ua_w_string(w, v->str, v->str_len);
        break;
    default:
        w->ok = EMBED_FALSE; // unsupported type id: fail closed
        break;
    }
}

void protocore_ua_w_datavalue(UaWriter *w, const OpcUaVariant *v, embed_u32 status)
{
    embed_bool has_value = v && v->type != OPCUA_VAR_NULL;
    embed_u8 encoding_mask = 0;
    if (has_value)
    {
        encoding_mask |= 0x01; // Value present
    }
    if (status != OPCUA_STATUS_GOOD)
    {
        encoding_mask |= 0x02; // StatusCode present
    }
    protocore_ua_w_u8(w, encoding_mask);
    if (has_value)
    {
        protocore_ua_w_variant(w, v);
    }
    if (status != OPCUA_STATUS_GOOD)
    {
        protocore_ua_w_u32(w, status);
    }
}

embed_bool protocore_ua_r_variant(UaReader *r, OpcUaVariant *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    embed_u8 enc = protocore_ua_r_u8(r);
    if (enc & 0x80) // the array bit: this scalar decoder does not decode arrays
    {
        r->err = EMBED_TRUE;
        return EMBED_FALSE;
    }
    out->type = (OpcUaVariantType)(enc & 0x3F); // built-in type id (mask off array dimension flags)
    switch (out->type)
    {
    case OPCUA_VAR_NULL:
        break;
    case OPCUA_VAR_BOOL:
        out->b = protocore_ua_r_bool(r);
        break;
    case OPCUA_VAR_INT32:
        out->i32 = protocore_ua_r_i32(r);
        break;
    case OPCUA_VAR_UINT32:
        out->u32 = protocore_ua_r_u32(r);
        break;
    case OPCUA_VAR_INT64:
        out->i64 = (embed_i64)protocore_ua_r_u64(r);
        break;
    case OPCUA_VAR_UINT64:
        out->u64 = protocore_ua_r_u64(r);
        break;
    case OPCUA_VAR_FLOAT:
        out->f32 = protocore_ua_r_f32(r);
        break;
    case OPCUA_VAR_DOUBLE:
        out->f64 = protocore_ua_r_f64(r);
        break;
    case OPCUA_VAR_STRING: {
        embed_i32 sl = protocore_ua_r_i32(r);
        out->str_len = sl;
        if (sl > 0)
        {
            if (r->off + (embed_word)sl > r->len)
            {
                r->err = EMBED_TRUE;
                return EMBED_FALSE;
            }
            out->str = (const char *)(r->p + r->off); // points into the source buffer
            r->off += (embed_word)sl;
        }
        break;
    }
    default:
        r->err = EMBED_TRUE; // unsupported built-in type
        return EMBED_FALSE;
    }
    return !r->err;
}

embed_bool protocore_ua_r_datavalue(UaReader *r, OpcUaVariant *out_value, embed_u32 *out_status)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out_value, .val = 0, .bytes = EMBED_SIZEOF(*out_value));
    if (out_status)
    {
        *out_status = OPCUA_STATUS_GOOD;
    }
    embed_u8 encoding_mask = protocore_ua_r_u8(r);
    // Value (Variant)
    if ((encoding_mask & 0x01) && !protocore_ua_r_variant(r, out_value))
    {
        return EMBED_FALSE;
    }
    if (encoding_mask & 0x02) // StatusCode
    {
        embed_u32 st = protocore_ua_r_u32(r);
        if (out_status)
        {
            *out_status = st;
        }
    }
    if (encoding_mask & 0x04) // SourceTimestamp (DateTime)
    {
        (void)protocore_ua_r_u64(r);
    }
    if (encoding_mask & 0x10) // SourcePicoseconds (UInt16)
    {
        (void)protocore_ua_r_u16(r);
    }
    if (encoding_mask & 0x08) // ServerTimestamp (DateTime)
    {
        (void)protocore_ua_r_u64(r);
    }
    if (encoding_mask & 0x20) // ServerPicoseconds (UInt16)
    {
        (void)protocore_ua_r_u16(r);
    }
    return !r->err;
}

// The first three fields of a ReadValueId and of a WriteValue: NodeId, AttributeId and IndexRange. The server takes the
// whole value. Thus it steps over the IndexRange.
static embed_bool r_attribute_ref(UaReader *r, UaNodeId *nid, embed_u32 *attr)
{
    if (!protocore_ua_r_nodeid(r, nid))
    {
        return EMBED_FALSE;
    }
    *attr = protocore_ua_r_u32(r);
    const embed_i32 index_range = protocore_ua_r_i32(r);
    if (index_range > 0)
    {
        r_skip(r, (embed_word)index_range); // Explicit cast takes a length that is above zero
    }
    return EMBED_TRUE;
}

embed_bool protocore_opcua_parse_read(const embed_u8 *msg, embed_word len, OpcUaReadRequest *out)
{
    UaReader r;
    if (!r_msg_preamble(msg, len, &r, &out->msg))
    {
        return EMBED_FALSE;
    }

    // ReadRequest body.
    (void)protocore_ua_r_f64(&r);           // MaxAge
    (void)protocore_ua_r_u32(&r);           // TimestampsToReturn (enum)
    embed_i32 cnt = protocore_ua_r_i32(&r); // NodesToRead array length
    out->total = (cnt < 0) ? 0 : (embed_u32)cnt;
    out->count = 0;
    for (embed_i32 i = 0; i < cnt; i++)
    {
        UaNodeId nid;
        embed_u32 attr = 0;
        if (!r_attribute_ref(&r, &nid, &attr)) // ReadValueId
        {
            return EMBED_FALSE;
        }
        (void)protocore_ua_r_u16(&r);          // DataEncoding (QualifiedName) NamespaceIndex
        embed_i32 qn = protocore_ua_r_i32(&r); // QualifiedName.Name (String)
        if (qn > 0)
        {
            r_skip(&r, (embed_word)qn);
        }
        if (out->count < PROTOCORE_OPCUA_READ_MAX)
        {
            OpcUaReadItem *it = &out->items[out->count++];
            it->ns = nid.ns;
            it->id = nid.id;
            it->numeric = nid.numeric;
            it->attribute = attr;
        }
    }
    return !r.err;
}

embed_word protocore_opcua_build_read_response(const OpcUaReadRequest *req, const OpcUaVariant *values,
                                               const embed_u32 *statuses, embed_u32 seq, embed_i64 now_ft,
                                               embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->msg.secure_channel_id, req->msg.token_id, seq, req->msg.request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_READ_RESP);
    w_response_header(&w, now_ft, req->msg.request_handle, 0);

    protocore_ua_w_i32(&w, (embed_i32)req->count); // Results[] (one DataValue per captured node)
    for (embed_u32 i = 0; i < req->count; i++)
    {
        protocore_ua_w_datavalue(&w, values ? &values[i] : EMBED_NULL, statuses ? statuses[i] : OPCUA_STATUS_GOOD);
    }
    protocore_ua_w_i32(&w, 0); // DiagnosticInfos[] (empty)
    return patch_size(&w);
}

// Application Read resolver (set via protocore_opcua_set_read_handler), used by protocore_opcua_rx.
void protocore_opcua_set_read_handler(OpcUaReadHandler fn)
{
    s_opcua.read_handler = fn;
}

OpcUaReadHandler protocore_opcua_read_handler(void)
{
    return s_opcua.read_handler;
}

// ---------------------------------------------------------------------------
// Write service - WriteRequest/WriteResponse
// ---------------------------------------------------------------------------
embed_bool protocore_opcua_parse_write(const embed_u8 *msg, embed_word len, OpcUaWriteRequest *out)
{
    UaReader r;
    if (!r_msg_preamble(msg, len, &r, &out->msg))
    {
        return EMBED_FALSE;
    }

    embed_i32 cnt = protocore_ua_r_i32(&r); // NodesToWrite array length
    out->total = (cnt < 0) ? 0 : (embed_u32)cnt;
    out->count = 0;
    for (embed_i32 i = 0; i < cnt; i++)
    {
        UaNodeId nid;
        embed_u32 attr = 0;
        if (!r_attribute_ref(&r, &nid, &attr)) // WriteValue
        {
            return EMBED_FALSE;
        }
        OpcUaVariant val;
        if (!protocore_ua_r_datavalue(&r, &val, EMBED_NULL)) // Value (DataValue)
        {
            return EMBED_FALSE;
        }
        if (out->count < PROTOCORE_OPCUA_WRITE_MAX)
        {
            OpcUaWriteItem *it = &out->items[out->count++];
            it->ns = nid.ns;
            it->id = nid.id;
            it->numeric = nid.numeric;
            it->attribute = attr;
            it->value = val;
        }
    }
    return !r.err;
}

embed_word protocore_opcua_build_write_response(const OpcUaWriteRequest *req, const embed_u32 *results, embed_u32 seq,
                                                embed_i64 now_ft, embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->msg.secure_channel_id, req->msg.token_id, seq, req->msg.request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_WRITE_RESP);
    w_response_header(&w, now_ft, req->msg.request_handle, 0);

    protocore_ua_w_i32(&w, (embed_i32)req->count); // Results[] (one StatusCode per node)
    for (embed_u32 i = 0; i < req->count; i++)
    {
        protocore_ua_w_u32(&w, results ? results[i] : OPCUA_STATUS_GOOD);
    }
    protocore_ua_w_i32(&w, 0); // DiagnosticInfos[] (empty)
    return patch_size(&w);
}

// Application Write resolver (set via protocore_opcua_set_write_handler), used by protocore_opcua_rx.
void protocore_opcua_set_write_handler(OpcUaWriteHandler fn)
{
    s_opcua.write_handler = fn;
}

// ---------------------------------------------------------------------------
// Browse service + CloseSession
// ---------------------------------------------------------------------------
void protocore_ua_w_qualifiedname(UaWriter *w, embed_u16 ns, const char *name)
{
    protocore_ua_w_u16(w, ns);
    protocore_ua_w_string(w, name,
                          name ? (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = w->cap) : -1);
}

void protocore_ua_w_localizedtext(UaWriter *w, const char *locale, const char *text)
{
    embed_u8 encoding_mask = 0;
    if (locale)
    {
        encoding_mask |= 0x01; // Locale present
    }
    if (text)
    {
        encoding_mask |= 0x02; // Text present
    }
    protocore_ua_w_u8(w, encoding_mask);
    if (locale)
    {
        protocore_ua_w_string(w, locale,
                              (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = locale, .cap = w->cap));
    }
    if (text)
    {
        protocore_ua_w_string(w, text, (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = w->cap));
    }
}

void protocore_ua_w_reference(UaWriter *w, const OpcUaReference *ref)
{
    if (!ref)
    {
        w->ok = EMBED_FALSE; // a lost reference fails the frame closed, and the writer writes nothing of it
        return;
    }
    protocore_ua_w_nodeid_numeric(w, 0, ref->ref_type_id);            // ReferenceTypeId
    protocore_ua_w_bool(w, ref->is_forward);                          // IsForward
    protocore_ua_w_nodeid_numeric(w, ref->target_ns, ref->target_id); // NodeId (ExpandedNodeId, numeric, no flags)
    protocore_ua_w_qualifiedname(w, ref->browse_name_ns, ref->browse_name); // BrowseName
    protocore_ua_w_localizedtext(w, EMBED_NULL, ref->display_name);         // DisplayName
    protocore_ua_w_u32(w, ref->node_class);                                 // NodeClass
    // TypeDefinition is an ExpandedNodeId. Thus a type of a companion model carries the namespace index of that model,
    // and not the core index.
    protocore_ua_w_nodeid_numeric(w, ref->type_def_ns, ref->type_def_id);
}

embed_bool protocore_opcua_parse_browse(const embed_u8 *msg, embed_word len, OpcUaBrowseRequest *out)
{
    UaReader r;
    if (!r_msg_preamble(msg, len, &r, &out->msg))
    {
        return EMBED_FALSE;
    }

    // BrowseRequest body: View (ViewDescription) + RequestedMaxReferencesPerNode + NodesToBrowse.
    UaNodeId view;
    protocore_ua_r_nodeid(&r, &view); // View.ViewId
    (void)protocore_ua_r_u64(&r);     // View.Timestamp
    (void)protocore_ua_r_u32(&r);     // View.ViewVersion
    out->requested_max = protocore_ua_r_u32(&r);

    embed_i32 cnt = protocore_ua_r_i32(&r); // NodesToBrowse array length
    out->total = (cnt < 0) ? 0 : (embed_u32)cnt;
    out->count = 0;
    for (embed_i32 i = 0; i < cnt; i++)
    {
        UaNodeId nid;
        if (!protocore_ua_r_nodeid(&r, &nid)) // BrowseDescription.NodeId
        {
            return EMBED_FALSE;
        }
        (void)protocore_ua_r_u32(&r); // BrowseDirection
        UaNodeId rt;
        protocore_ua_r_nodeid(&r, &rt); // ReferenceTypeId
        (void)protocore_ua_r_bool(&r);  // IncludeSubtypes
        (void)protocore_ua_r_u32(&r);   // NodeClassMask
        (void)protocore_ua_r_u32(&r);   // ResultMask
        if (out->count < PROTOCORE_OPCUA_BROWSE_MAX)
        {
            OpcUaBrowseItem *it = &out->items[out->count++];
            it->ns = nid.ns;
            it->id = nid.id;
            it->numeric = nid.numeric;
        }
    }
    return !r.err;
}

OpcUaReference *protocore_opcua_browse_entry(const OpcUaBrowseWindow *window, embed_u32 index)
{
    if (index < window->first || index - window->first >= window->capacity)
    {
        return EMBED_NULL;
    }
    return &window->entries[index - window->first];
}

// Takes a free point of @p points and gives it a new token. Gives null when each point is in use, or when @p points
// is null.
static OpcUaBrowsePoint *browse_point_take(OpcUaBrowsePoints *points)
{
    if (!points)
    {
        return EMBED_NULL;
    }
    for (embed_u32 k = 0; k < PROTOCORE_OPCUA_BROWSE_POINTS; k++)
    {
        if (points->point[k].token == 0u)
        {
            points->last_token++;
            // A token of 0 marks a free point. Thus the count skips 0 when it wraps.
            if (points->last_token == 0u)
            {
                points->last_token = 1u;
            }
            points->point[k].token = points->last_token;
            return &points->point[k];
        }
    }
    return EMBED_NULL;
}

// The point of @p points that has @p token, or null when no point has it.
static OpcUaBrowsePoint *browse_point_find(OpcUaBrowsePoints *points, embed_u32 token)
{
    if (!points || token == 0u)
    {
        return EMBED_NULL;
    }
    for (embed_u32 k = 0; k < PROTOCORE_OPCUA_BROWSE_POINTS; k++)
    {
        if (points->point[k].token == token)
        {
            return &points->point[k];
        }
    }
    return EMBED_NULL;
}

// Writes a BrowseResult with @p status, a null ContinuationPoint and no references.
static void w_browse_status(UaWriter *w, embed_u32 status)
{
    protocore_ua_w_u32(w, status);
    protocore_ua_w_string(w, EMBED_NULL, -1);
    protocore_ua_w_i32(w, 0);
}

// Writes the BrowseResult of (ns, id): the references from index @p first, and @p capacity of them at most. The
// @p capacity is PROTOCORE_OPCUA_REF_MAX at most. A rest past the window takes a point of @p points, and the result
// carries the token of the point as its ContinuationPoint (Part 4 sec 7.9).
static void w_browse_result(UaWriter *w, OpcUaBrowseHandler handler, OpcUaBrowsePoints *points, embed_u16 ns,
                            embed_u32 id, embed_u32 first, embed_u32 capacity)
{
    OpcUaReference refs[PROTOCORE_OPCUA_REF_MAX];
    const OpcUaBrowseWindow window = {refs, first, capacity};
    embed_i32 total = -1;
    if (handler)
    {
        total = handler(ns, id, &window);
    }
    if (total < 0)
    {
        w_browse_status(w, OPCUA_STATUS_BAD_NODE_ID_UNKNOWN);
        return;
    }
    // Explicit cast: the total is not negative here, and so the cast keeps its value
    const embed_u32 all = (embed_u32)total;
    embed_u32 count = 0;
    if (all > first)
    {
        count = all - first;
    }
    OpcUaBrowsePoint *point = EMBED_NULL;
    if (count > capacity)
    {
        point = browse_point_take(points);
        if (!point)
        {
            w_browse_status(w, PROTOCORE_UA_BAD_NO_CNTN_PNTS);
            return;
        }
        point->ns = ns;
        point->id = id;
        point->next = first + capacity;
        point->capacity = capacity;
        count = capacity;
    }
    protocore_ua_w_u32(w, OPCUA_STATUS_GOOD); // StatusCode
    if (point)
    {
        protocore_ua_w_i32(w, 4);            // ContinuationPoint (ByteString of four octets)
        protocore_ua_w_u32(w, point->token); // the token of the point
    }
    else
    {
        protocore_ua_w_string(w, EMBED_NULL, -1); // ContinuationPoint (ByteString, null)
    }
    // Explicit cast: the count is PROTOCORE_OPCUA_REF_MAX at most, and so it fits an Int32
    protocore_ua_w_i32(w, (embed_i32)count); // References[]
    for (embed_u32 j = 0; j < count; j++)
    {
        protocore_ua_w_reference(w, &refs[j]);
    }
}

// A response that does not fit @p cap sends nothing. Thus the builder puts back the points that it took or freed.
static embed_word browse_finish(UaWriter *w, OpcUaBrowsePoints *points, const OpcUaBrowsePoints *kept)
{
    protocore_ua_w_i32(w, 0); // DiagnosticInfos[] (empty)
    const embed_word n = patch_size(w);
    if (n == 0u && points)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = points, .src = kept, .bytes = EMBED_SIZEOF(*points));
    }
    return n;
}

embed_word protocore_opcua_build_browse_response(const OpcUaBrowseRequest *req, OpcUaBrowseHandler handler,
                                                 OpcUaBrowsePoints *points, embed_u32 seq, embed_i64 now_ft,
                                                 embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    OpcUaBrowsePoints kept = {0};
    if (points)
    {
        kept = *points;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->msg.secure_channel_id, req->msg.token_id, seq, req->msg.request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_BROWSE_RESP);
    w_response_header(&w, now_ft, req->msg.request_handle, 0);

    // Part 4 sec 5.8.2: RequestedMaxReferencesPerNode bounds each result, and 0 sets no bound.
    embed_u32 capacity = PROTOCORE_OPCUA_REF_MAX;
    if (req->requested_max != 0u && req->requested_max < capacity)
    {
        capacity = req->requested_max;
    }
    protocore_ua_w_i32(&w, (embed_i32)req->count); // Results[] (one BrowseResult per browsed node)
    for (embed_u32 i = 0; i < req->count; i++)
    {
        w_browse_result(&w, handler, points, req->items[i].ns, req->items[i].id, 0u, capacity);
    }
    return browse_finish(&w, points, &kept);
}

embed_bool protocore_opcua_parse_browse_next(const embed_u8 *msg, embed_word len, OpcUaBrowseNextRequest *out)
{
    UaReader r;
    if (!r_msg_preamble(msg, len, &r, &out->msg))
    {
        return EMBED_FALSE;
    }
    out->release = protocore_ua_r_bool(&r);
    const embed_i32 cnt = protocore_ua_r_i32(&r); // ContinuationPoints array length
    out->total = 0;
    if (cnt > 0)
    {
        out->total = (embed_u32)cnt;
    }
    out->count = 0;
    for (embed_i32 i = 0; i < cnt && !r.err; i++)
    {
        // The server sends each ContinuationPoint as four octets. Thus a point of another length names no point.
        const embed_i32 length = protocore_ua_r_i32(&r);
        embed_u32 token = 0u;
        if (length == 4)
        {
            token = protocore_ua_r_u32(&r);
        }
        else if (length > 0)
        {
            r_skip(&r, (embed_word)length);
        }
        if (out->count < PROTOCORE_OPCUA_BROWSE_MAX)
        {
            out->token[out->count] = token;
            out->count++;
        }
    }
    return !r.err;
}

embed_word protocore_opcua_build_browse_next_response(const OpcUaBrowseNextRequest *req, OpcUaBrowseHandler handler,
                                                      OpcUaBrowsePoints *points, embed_u32 seq, embed_i64 now_ft,
                                                      embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    OpcUaBrowsePoints kept = {0};
    if (points)
    {
        kept = *points;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->msg.secure_channel_id, req->msg.token_id, seq, req->msg.request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, PROTOCORE_UA_ID_BRWS_NEXT_RESP);
    w_response_header(&w, now_ft, req->msg.request_handle, 0);

    protocore_ua_w_i32(&w, (embed_i32)req->count); // Results[] (one BrowseResult per ContinuationPoint)
    for (embed_u32 i = 0; i < req->count; i++)
    {
        OpcUaBrowsePoint *const point = browse_point_find(points, req->token[i]);
        if (!point)
        {
            w_browse_status(&w, PROTOCORE_UA_BAD_CNTN_PNT_INVLD);
            continue;
        }
        // Part 4 sec 5.8.3: each BrowseNext uses its point up. Thus the server frees it, and a rest takes a new one.
        const OpcUaBrowsePoint place = *point;
        point->token = 0u;
        if (req->release)
        {
            w_browse_status(&w, OPCUA_STATUS_GOOD);
            continue;
        }
        w_browse_result(&w, handler, points, place.ns, place.id, place.next, place.capacity);
    }
    return browse_finish(&w, points, &kept);
}

embed_word protocore_opcua_build_close_session_response(const OpcUaMsg *req, embed_u32 seq, embed_i64 now_ft,
                                                        embed_u8 *out, embed_word cap)
{
    if (!req || !out)
    {
        return 0;
    }
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    w_msg_prefix(&w, req->secure_channel_id, req->token_id, seq, req->request_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_CLOSE_SESSION_RESP);
    w_response_header(&w, now_ft, req->request_handle, 0); // ResponseHeader only
    return patch_size(&w);
}

// Application Browse resolver (set via protocore_opcua_set_browse_handler), used by protocore_opcua_rx.
void protocore_opcua_set_browse_handler(OpcUaBrowseHandler fn)
{
    s_opcua.browse_handler = fn;
}

OpcUaBrowseHandler protocore_opcua_browse_handler(void)
{
    return s_opcua.browse_handler;
}

// ---------------------------------------------------------------------------
// ESP32 TCP server (ProtoConn::PROTO_OPCUA)
// ---------------------------------------------------------------------------
#if PROTOCORE_HAS_NET_STACK

// Frees each ContinuationPoint. The ContinuationPoints belong to one Session (Part 4 sec 5.8.2). Thus a new Session,
// a closed Session and a new SecureChannel free them. The last token stays. Thus an old token names no new point.
static void opcua_points_free(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_opcua.points.point, .val = 0,
               .bytes = EMBED_SIZEOF(s_opcua.points.point));
}

// Answers one MSG request: it builds the response of the service in s_opcua.resp, and gives its length. A request
// that does not parse sets *malformed and gives 0. An unknown service gets a ServiceFault, and so does a request whose
// answer does not fit. Thus each client gets an answer.
static embed_word opcua_service_answer(const OpcUaMsg *msg, const embed_u8 *octets, embed_word msg_size, embed_u32 seq,
                                       embed_i64 now, embed_bool *malformed)
{
    embed_word n = 0;
    if (msg->type_id == OPCUA_ID_GET_ENDPOINTS_REQ)
    {
        n = protocore_opcua_build_get_endpoints_response(msg, &s_opcua.server_info, seq, now, s_opcua.resp,
                                                         EMBED_SIZEOF(s_opcua.resp));
    }
    else if (msg->type_id == OPCUA_ID_CREATE_SESSION_REQ)
    {
        opcua_points_free();
        n = protocore_opcua_build_create_session_response(msg, ++s_opcua.session_id, ++s_opcua.auth_token, 1200000.0,
                                                          &s_opcua.server_info, seq, now, s_opcua.resp,
                                                          EMBED_SIZEOF(s_opcua.resp));
    }
    else if (msg->type_id == OPCUA_ID_ACTIVATE_SESSION_REQ)
    {
        n = protocore_opcua_build_activate_session_response(msg, seq, now, s_opcua.resp, EMBED_SIZEOF(s_opcua.resp));
    }
    else if (msg->type_id == OPCUA_ID_READ_REQ)
    {
        OpcUaReadRequest rr;
        if (!protocore_opcua_parse_read(octets, msg_size, &rr))
        {
            *malformed = EMBED_TRUE;
            return 0;
        }
        OpcUaVariant vals[PROTOCORE_OPCUA_READ_MAX];
        embed_u32 sts[PROTOCORE_OPCUA_READ_MAX];
        for (embed_u32 i = 0; i < rr.count; i++)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = &vals[i], .val = 0, .bytes = EMBED_SIZEOF(vals[i]));
            embed_bool ok = s_opcua.read_handler &&
                            s_opcua.read_handler(rr.items[i].ns, rr.items[i].id, rr.items[i].attribute, &vals[i]);
            sts[i] = ok ? OPCUA_STATUS_GOOD : OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
        }
        n = protocore_opcua_build_read_response(&rr, vals, sts, seq, now, s_opcua.resp, EMBED_SIZEOF(s_opcua.resp));
    }
    else if (msg->type_id == OPCUA_ID_BROWSE_REQ)
    {
        OpcUaBrowseRequest br;
        if (!protocore_opcua_parse_browse(octets, msg_size, &br))
        {
            *malformed = EMBED_TRUE;
            return 0;
        }
        n = protocore_opcua_build_browse_response(&br, s_opcua.browse_handler, &s_opcua.points, seq, now, s_opcua.resp,
                                                  EMBED_SIZEOF(s_opcua.resp));
    }
    else if (msg->type_id == PROTOCORE_UA_ID_BRWS_NEXT_REQ)
    {
        OpcUaBrowseNextRequest bn;
        if (!protocore_opcua_parse_browse_next(octets, msg_size, &bn))
        {
            *malformed = EMBED_TRUE;
            return 0;
        }
        n = protocore_opcua_build_browse_next_response(&bn, s_opcua.browse_handler, &s_opcua.points, seq, now,
                                                       s_opcua.resp, EMBED_SIZEOF(s_opcua.resp));
    }
    else if (msg->type_id == OPCUA_ID_WRITE_REQ)
    {
        OpcUaWriteRequest wr;
        if (!protocore_opcua_parse_write(octets, msg_size, &wr))
        {
            *malformed = EMBED_TRUE;
            return 0;
        }
        embed_u32 res[PROTOCORE_OPCUA_WRITE_MAX];
        for (embed_u32 i = 0; i < wr.count; i++)
        {
            res[i] = s_opcua.write_handler ? s_opcua.write_handler(wr.items[i].ns, wr.items[i].id,
                                                                   wr.items[i].attribute, &wr.items[i].value)
                                           : OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
        }
        n = protocore_opcua_build_write_response(&wr, res, seq, now, s_opcua.resp, EMBED_SIZEOF(s_opcua.resp));
    }
    else if (msg->type_id == OPCUA_ID_CLOSE_SESSION_REQ)
    {
        opcua_points_free();
        n = protocore_opcua_build_close_session_response(msg, seq, now, s_opcua.resp, EMBED_SIZEOF(s_opcua.resp));
    }
    else
    {
        n = protocore_opcua_build_service_fault(msg, OPCUA_STATUS_BAD_SERVICE_UNSUPPORTED, seq, now, s_opcua.resp,
                                                EMBED_SIZEOF(s_opcua.resp));
    }
    if (n == 0)
    {
        n = protocore_opcua_build_service_fault(msg, PROTOCORE_UA_BAD_RESP_TOO_LARGE, seq, now, s_opcua.resp,
                                                EMBED_SIZEOF(s_opcua.resp));
    }
    return n;
}

// The entry of the client on connection @p slot, or EMBED_NULL.
static OpcuaConn *opcua_conn_of(embed_u8 slot)
{
    for (embed_word i = 0; i < PROTOCORE_OPCUA_MAX_CONNS; i++)
    {
        if (s_opcua.conns[i].used && s_opcua.conns[i].slot == slot && s_opcua.conns[i].serial == conn_pool[slot].serial)
        {
            return &s_opcua.conns[i];
        }
    }
    return EMBED_NULL;
}

// The connection @p slot is over. Its entry goes to the next client.
static void opcua_closed(embed_u8 slot)
{
    OpcuaConn *const conn = opcua_conn_of(slot);
    if (conn != EMBED_NULL)
    {
        conn->used = EMBED_FALSE;
    }
}

static void opcua_end(embed_u8 slot)
{
    opcua_closed(slot);
    conn_io_close(slot);
}

// Sends the Error message with @p code, and closes the connection (Part 6 sec 7.1.2.5).
static void opcua_refuse(embed_u8 slot, embed_u32 code, const char *reason)
{
    const embed_word len = protocore_opcua_build_error(code, reason, s_opcua.resp, EMBED_SIZEOF(s_opcua.resp));
    conn_io_send(slot, s_opcua.resp, len);
    opcua_end(slot);
}

// True where a new client can take @p conn. A stop of the server ends a connection with no event. Thus an entry can
// still be in use after the end of its connection, or when a new one has its index.
static embed_bool opcua_conn_vacant(const OpcuaConn *conn)
{
    if (!conn->used || conn->serial != conn_pool[conn->slot].serial)
    {
        return EMBED_TRUE;
    }
    ConnPoolV.slot = conn->slot;
    ConnPool.active(protocore_conn_pool_span());
    return (embed_bool)!ConnPoolV.ok;
}

static void opcua_accept(embed_u8 slot)
{
    for (embed_word i = 0; i < PROTOCORE_OPCUA_MAX_CONNS; i++)
    {
        OpcuaConn *const conn = &s_opcua.conns[i];
        if (opcua_conn_vacant(conn))
        {
            conn->used = EMBED_TRUE;
            conn->slot = slot;
            conn->serial = conn_pool[slot].serial;
            conn->held = 0;
            return;
        }
    }
    opcua_refuse(slot, PROTOCORE_OPCUA_BAD_TCP_NOT_ENOUGH_RESOURCES, "too many clients");
}

// Moves octets from the ring until @p conn holds @p want octets of its message. True when it holds them.
static embed_bool opcua_take(OpcuaConn *conn, embed_word want)
{
    const embed_word waits = conn_io_available(conn->slot);
    const embed_word need = want - conn->held;
    const embed_word len = waits < need ? waits : need;
    conn_io_peek(conn->slot, 0, conn->msg + conn->held, len);
    conn_io_consume(conn->slot, len);
    conn->held += len;
    return (embed_bool)(conn->held == want);
}

static embed_bool opcua_type_is(const UaMsgHeader *h, const char *type)
{
    return (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = h->type, .other = type, .bytes = 3) == 0);
}

// The answer to a Hello, in s_opcua.resp. Zero when the message is malformed.
static embed_word opcua_hello_answer(const embed_u8 *msg, embed_word len)
{
    OpcUaHello hello;
    return protocore_opcua_parse_hello(msg, len, &hello)
               ? protocore_opcua_build_ack(&hello, s_opcua.resp, EMBED_SIZEOF(s_opcua.resp))
               : 0;
}

// The answer to an OpenSecureChannel, in s_opcua.resp. Zero when the message is malformed.
static embed_word opcua_open_answer(const embed_u8 *msg, embed_word len, embed_i64 now)
{
    OpcUaOpenChannel oc;
    if (!protocore_opcua_parse_open(msg, len, &oc))
    {
        return 0;
    }
    if (oc.secure_channel_id == 0) // a new channel, thus the server assigns its id
    {
        opcua_points_free();
        oc.secure_channel_id = ++s_opcua.channel_id;
    }
    const embed_u32 token = ++s_opcua.token_id;
    const embed_u32 seq = ++s_opcua.seq;
    const embed_u32 lifetime = oc.requested_lifetime ? oc.requested_lifetime : 3600000u;
    return protocore_opcua_build_open_response(&oc, oc.secure_channel_id, token, seq, now, lifetime, s_opcua.resp,
                                               EMBED_SIZEOF(s_opcua.resp));
}

// Answers the whole message of @p conn. EMBED_FALSE when the connection must close: the message is malformed, or it is
// a CloseSecureChannel.
static embed_bool opcua_message_answered(const OpcuaConn *conn, const UaMsgHeader *h)
{
    const embed_i64 now = protocore_opcua_filetime_from_unix(opcua_unix_now());
    embed_word n = 0;
    embed_bool stays = EMBED_FALSE;
    if (opcua_type_is(h, "HEL"))
    {
        n = opcua_hello_answer(conn->msg, h->size);
        stays = (embed_bool)(n > 0);
    }
    else if (opcua_type_is(h, "OPN"))
    {
        n = opcua_open_answer(conn->msg, h->size, now);
        stays = (embed_bool)(n > 0);
    }
    else if (opcua_type_is(h, "MSG"))
    {
        OpcUaMsg m;
        embed_bool malformed = (embed_bool)!protocore_opcua_parse_msg(conn->msg, h->size, &m);
        if (!malformed)
        {
            n = opcua_service_answer(&m, conn->msg, h->size, ++s_opcua.seq, now, &malformed);
        }
        stays = (embed_bool)!malformed;
    }
    conn_io_send(conn->slot, s_opcua.resp, n);
    return stays;
}

void protocore_opcua_rx(embed_u8 slot)
{
    OpcuaConn *const conn = opcua_conn_of(slot);
    // Read each message that is whole. A client can send a message behind another one, and does not wait between them.
    while (conn != EMBED_NULL && conn->used)
    {
        if (conn->held < OPCUA_HEAD_LEN && !opcua_take(conn, OPCUA_HEAD_LEN))
        {
            return;
        }
        UaMsgHeader h;
        (void)protocore_opcua_parse_header(conn->msg, OPCUA_HEAD_LEN, &h); // it has the 8 octets that it reads
        if (h.size < OPCUA_HEAD_LEN || !(opcua_type_is(&h, "HEL") || opcua_type_is(&h, "OPN") ||
                                         opcua_type_is(&h, "MSG") || opcua_type_is(&h, "CLO")))
        {
            opcua_refuse(slot, PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TYPE_INVALID, "message type");
            return;
        }
        if (h.size > EMBED_SIZEOF(conn->msg))
        {
            opcua_refuse(slot, PROTOCORE_OPCUA_BAD_TCP_MESSAGE_TOO_LARGE, "message size");
            return;
        }
        if (!opcua_take(conn, h.size))
        {
            return;
        }
        conn->held = 0;
        if (!opcua_message_answered(conn, &h))
        {
            opcua_end(slot);
        }
    }
}

// The OPC UA ProtoHandler, the dispatch seam of Layer 5. An abort goes to on_close. Session.proto->register_builtins()
// installs it.
static const ProtoHandler s_opcua_handler = {
    .on_accept = opcua_accept, .on_data = protocore_opcua_rx, .on_close = opcua_closed};
const ProtoHandler *protocore_opcua_protocore_handler(void)
{
    return &s_opcua_handler;
}

#else // host build: the suites test the codec and the handshake directly, and rx is a stub that does nothing

void protocore_opcua_rx(embed_u8 slot)
{
    (void)slot;
}
const ProtoHandler *protocore_opcua_protocore_handler(void)
{
    return EMBED_NULL;
}

#endif // PROTOCORE_HAS_NET_STACK

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OPCUA
