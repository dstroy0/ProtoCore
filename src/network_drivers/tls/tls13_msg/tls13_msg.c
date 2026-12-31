// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tls13_msg.c
 * @brief TLS 1.3 handshake messages for the QUIC handshake (see tls13_msg.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)

#if PROTOCORE_ENABLE_PQC_KEX
#include "src/crypto/pqc/ml_kem.h"
#endif
#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the selected ProtocolName's length
#include "locus_carcerum/locus_carcerum.h"       // mmgr_buf_zero
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "shared/octets/octets.h"
#include "src/crypto/asymmetric/ed25519.h"

EMBED_BEGIN_DECLS

// TLS extension types used here (RFC 8446 sec 4.2 + RFC 9001).
#define TLS_EXT_SERVER_NAME 0x0000
#define TLS_EXT_SUPPORTED_GROUPS 0x000a
#define TLS_EXT_SIGNATURE_ALGORITHMS 0x000d
#define TLS_EXT_ALPN 0x0010
#define TLS_EXT_CLIENT_CERTIFICATE_TYPE 0x0013 ///< RFC 7250 (IANA 19)
#define TLS_EXT_SERVER_CERTIFICATE_TYPE 0x0014 ///< RFC 7250 (IANA 20)
#define TLS_EXT_SUPPORTED_VERSIONS 0x002b
#define TLS_EXT_COOKIE 0x002c
#define TLS_EXT_KEY_SHARE 0x0033
#define TLS_EXT_CONNECTION_ID 0x0036        ///< RFC 9146 / RFC 9147 §9
#define PROTOCORE_TLS_EXT_PSK 0x0029u       ///< pre_shared_key (RFC 8446 sec 4.2.11)
#define PROTOCORE_TLS_EXT_PSK_MODES 0x002du ///< psk_key_exchange_modes (RFC 8446 sec 4.2.9)
#define PROTOCORE_TLS_PSK_DHE_KE 1u         ///< PskKeyExchangeMode psk_dhe_ke (RFC 8446 sec 4.2.9)

// ---------------------------------------------------------------------------
// A minimal bounds-checked byte writer (back-patches length prefixes).
// ---------------------------------------------------------------------------
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_word pos;
    embed_bool ok;
} Writer;

static void w_u8(Writer *w, embed_u8 v)
{
    // pos <= cap is an invariant, because every write moves pos by exactly the checked amount. Thus
    // the comparison has no embed_word addition that can wrap (cpp:S3519).
    if (w->pos >= w->cap)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    w->buf[w->pos++] = v;
}
static void w_u16(Writer *w, embed_u16 v)
{
    w_u8(w, (embed_u8)(v >> 8));
    w_u8(w, (embed_u8)v);
}
static void w_u24(Writer *w, embed_u32 v)
{
    w_u8(w, (embed_u8)(v >> 16));
    w_u8(w, (embed_u8)(v >> 8));
    w_u8(w, (embed_u8)v);
}
static void w_bytes(Writer *w, const embed_u8 *b, embed_word n)
{
    if (n == 0)
    {
        return;
    }
    // Each write keeps pos at cap or below it. Thus cap - pos has no underflow, and the code never forms pos + n.
    if (n > w->cap - w->pos)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->buf + w->pos, .src = b, .bytes = n);
    w->pos += n;
}
// Reserve a 2- or 3-byte length placeholder; returns its position for w_patch16/24.
static embed_word w_mark(Writer *w, embed_word nbytes)
{
    embed_word at = w->pos;
    for (embed_word i = 0; i < nbytes; i++)
    {
        w_u8(w, 0);
    }
    return at;
}
static void w_patch16(Writer *w, embed_word at)
{
    if (!w->ok)
    {
        return;
    }
    embed_u16 len = (embed_u16)(w->pos - at - 2);
    w->buf[at] = (embed_u8)(len >> 8);
    w->buf[at + 1] = (embed_u8)len;
}
static void w_patch24(Writer *w, embed_word at)
{
    if (!w->ok)
    {
        return;
    }
    embed_u32 len = (embed_u32)(w->pos - at - 3);
    w->buf[at] = (embed_u8)(len >> 16);
    w->buf[at + 1] = (embed_u8)(len >> 8);
    w->buf[at + 2] = (embed_u8)len;
}

// A bounds-checked reader.
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_word pos;
} Reader;
static embed_bool r_u8(Reader *r, embed_u8 *v)
{
    if (r->pos + 1 > r->len)
    {
        return EMBED_FALSE;
    }
    *v = r->buf[r->pos++];
    return EMBED_TRUE;
}
static embed_bool r_u16(Reader *r, embed_u16 *v)
{
    if (r->pos + 2 > r->len)
    {
        return EMBED_FALSE;
    }
    *v = (embed_u16)((r->buf[r->pos] << 8) | r->buf[r->pos + 1]);
    r->pos += 2;
    return EMBED_TRUE;
}
static embed_bool r_u24(Reader *r, embed_u32 *v)
{
    if (r->pos + 3 > r->len)
    {
        return EMBED_FALSE;
    }
    *v = (embed_u32)((r->buf[r->pos] << 16) | (r->buf[r->pos + 1] << 8) | r->buf[r->pos + 2]);
    r->pos += 3;
    return EMBED_TRUE;
}
// Take a view of the next n bytes.
static embed_bool r_take(Reader *r, embed_word n, const embed_u8 **out)
{
    if (r->pos + n > r->len)
    {
        return EMBED_FALSE;
    }
    *out = r->buf + r->pos;
    r->pos += n;
    return EMBED_TRUE;
}

// Read the next extension of the block that @p r is in: its type, its length and its body. False where the extension
// does not end in the block, or where its type came before.
//
// RFC 8446 sec 4.2: "There MUST NOT be more than one extension of the same type in a given extension block." The mask
// @p seen has one bit for each type below 64, and each type that this module reads is one of them.
static embed_bool r_extension(Reader *r, embed_u64 *seen, embed_u16 *type, embed_u16 *len, const embed_u8 **body)
{
    if (!r_u16(r, type) || !r_u16(r, len) || !r_take(r, *len, body))
    {
        return EMBED_FALSE;
    }
    if (*type >= 64u)
    {
        return EMBED_TRUE;
    }
    const embed_u64 bit = 1ULL << *type;
    const embed_bool first = (embed_bool)((*seen & bit) == 0u);
    *seen |= bit;
    return first;
}

// The alert for an extension that has no place in a message of the server. RFC 8446 sec 4.2: a type that this module
// reads, in a message that does not have it, is an illegal_parameter. A type that the client did not offer is an
// unsupported_extension.
static embed_u8 extension_refusal(embed_u16 type)
{
    const embed_u64 read_here =
        (1ULL << TLS_EXT_SERVER_NAME) | (1ULL << TLS_EXT_SUPPORTED_GROUPS) | (1ULL << TLS_EXT_SIGNATURE_ALGORITHMS) |
        (1ULL << TLS_EXT_ALPN) | (1ULL << TLS_EXT_CLIENT_CERTIFICATE_TYPE) | (1ULL << TLS_EXT_SERVER_CERTIFICATE_TYPE) |
        (1ULL << PROTOCORE_TLS_EXT_PSK) | (1ULL << TLS_EXT_SUPPORTED_VERSIONS) | (1ULL << TLS_EXT_COOKIE) |
        (1ULL << PROTOCORE_TLS_EXT_PSK_MODES) | (1ULL << TLS_EXT_KEY_SHARE) | (1ULL << TLS_EXT_CONNECTION_ID);
    if (type < 64u && ((read_here >> type) & 1u) != 0u)
    {
        return TLS_ALERT_ILLEGAL_PARAMETER;
    }
    return TLS_ALERT_UNSUPPORTED_EXTENSION;
}

// ---------------------------------------------------------------------------
// ClientHello parsing
// ---------------------------------------------------------------------------
// Scan a list of 2-byte values for a target (used for versions/groups/sig algs).
static embed_bool list16_contains(const embed_u8 *body, embed_word body_len, embed_word list_len, embed_u16 target)
{
    if (list_len > body_len || (list_len % 2) != 0)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i + 1 < list_len; i += 2)
    {
        if (((body[i] << 8) | body[i + 1]) == target)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// If the extension @p body is one list alone: a length of @p head octets, then that many octets. RFC 8446 sec 6:
// "Peers which receive a message which cannot be parsed according to the syntax (e.g., have a length extending beyond
// the message boundary or contain an out-of-range length) MUST terminate the connection with a "decode_error" alert."
static embed_bool list_whole(const embed_u8 *body, embed_word blen, embed_word head, embed_word least)
{
    if (blen < head + least)
    {
        return EMBED_FALSE;
    }
    const embed_word len = head == 1u ? (embed_word)body[0] : ((embed_word)body[0] << 8) | body[1];
    return (embed_bool)(len == blen - head);
}

// KEY_SHARE (RFC 8446 §4.2.8): 2-byte client_shares length, then KeyShareEntry { group(2), key_exchange<2> }. An empty
// list is good. A share whose length is not that of its group, and a second share for one group, are illegal.
static embed_u8 parse_key_share(const embed_u8 *body, embed_word blen, Tls13ClientHello *out)
{
    if (!list_whole(body, blen, 2u, 0u))
    {
        return TLS_ALERT_DECODE_ERROR;
    }
    embed_word i = 2;
    while (i < blen)
    {
        if (blen - i < 5u) // a group, a length, and one octet at least
        {
            return TLS_ALERT_DECODE_ERROR;
        }
        const embed_u16 group = (embed_u16)((body[i] << 8) | body[i + 1]); // explicit casts: two octets each
        const embed_u16 klen = (embed_u16)((body[i + 2] << 8) | body[i + 3]);
        i += 4;
        if (klen == 0u || klen > blen - i)
        {
            return TLS_ALERT_DECODE_ERROR;
        }
        if (group == TLS_GROUP_X25519)
        {
            if (klen != 32u || out->has_key_share)
            {
                return TLS_ALERT_ILLEGAL_PARAMETER;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->client_x25519, .src = body + i, .bytes = 32);
            out->has_key_share = EMBED_TRUE;
        }
#if PROTOCORE_ENABLE_PQC_KEX
        else if (group == TLS_GROUP_X25519MLKEM768)
        {
            // draft-ietf-tls-ecdhe-mlkem sec 4.1: the ML-KEM-768 key, then the X25519 key. A client can send an X25519
            // share of its own beside it, with a different key. Thus the X25519 half has a field of its own.
            if (klen != IDEMIP_ML_KEM_PUBLIC_LEN + 32u || out->has_hybrid_share)
            {
                return TLS_ALERT_ILLEGAL_PARAMETER;
            }
            out->client_mlkem_ek = body + i;
            out->client_hybrid_x25519 = body + i + IDEMIP_ML_KEM_PUBLIC_LEN;
            out->has_hybrid_share = EMBED_TRUE;
        }
#endif
        i += klen;
    }
    return 0u;
}

// ALPN (RFC 7301 sec 3.1): 2-byte list length, then entries of 1-byte name length + name. No name is empty. Flags an
// "h3" offer. The parse keeps the whole list, and a server selects from it.
static embed_u8 parse_alpn(const embed_u8 *body, embed_word blen, Tls13ClientHello *out)
{
    if (!list_whole(body, blen, 2u, 2u))
    {
        return TLS_ALERT_DECODE_ERROR;
    }
    embed_word i = 2;
    while (i < blen)
    {
        const embed_word nl = body[i++];
        if (nl == 0u || nl > blen - i)
        {
            return TLS_ALERT_DECODE_ERROR;
        }
        if (nl == 2u && body[i] == 'h' && body[i + 1] == '3')
        {
            out->offers_h3_alpn = EMBED_TRUE;
        }
        i += nl;
    }
    out->alpn_list = body;
    out->alpn_list_len = blen;
    return 0u;
}

// SNI (RFC 6066 §3): ServerNameList of 2-byte length, then entries type(1), name<2>. Take the first host_name.
static embed_u8 parse_server_name(const embed_u8 *body, embed_word blen, Tls13ClientHello *out)
{
    if (!list_whole(body, blen, 2u, 4u))
    {
        return TLS_ALERT_DECODE_ERROR;
    }
    embed_word i = 2;
    while (i < blen)
    {
        if (blen - i < 4u) // a type, a length, and one octet at least
        {
            return TLS_ALERT_DECODE_ERROR;
        }
        const embed_u8 type = body[i];
        const embed_word nl = ((embed_word)body[i + 1u] << 8) | body[i + 2u];
        i += 3u;
        if (nl == 0u || nl > blen - i)
        {
            return TLS_ALERT_DECODE_ERROR;
        }
        if (type == 0u && out->sni == EMBED_NULL)
        {
            out->sni = body + i;
            out->sni_len = nl;
        }
        i += nl;
    }
    return 0u;
}

#if PROTOCORE_ENABLE_TLS_RESUMPTION
// pre_shared_key in a ClientHello (RFC 8446 sec 4.2.11): the identities list, then the binders list.
// The parser keeps the first identity and the first binder. The two lists must have the same count
// of entries, or the extension is malformed. The offset of the binders list stays too, because the
// binder covers the hello up to that offset (sec 4.2.11.2).
static embed_bool parse_pre_shared_key(const embed_u8 *body, embed_word body_length, const embed_u8 *message,
                                       Tls13ClientHello *out)
{
    Reader reader = {body, body_length, 0u};
    embed_u16 identities_length = 0u;
    if (!r_u16(&reader, &identities_length) || reader.pos + identities_length > reader.len)
    {
        return EMBED_FALSE;
    }
    const embed_word identities_end = reader.pos + identities_length;
    embed_word identity_count = 0u;
    while (reader.pos < identities_end)
    {
        embed_u16 identity_length = 0u;
        const embed_u8 *identity = EMBED_NULL;
        embed_u16 age_high = 0u;
        embed_u16 age_low = 0u;
        if (!r_u16(&reader, &identity_length) || identity_length == 0u ||
            !r_take(&reader, identity_length, &identity) || !r_u16(&reader, &age_high) || !r_u16(&reader, &age_low) ||
            reader.pos > identities_end)
        {
            return EMBED_FALSE;
        }
        if (identity_count == 0u)
        {
            out->psk_identity = identity;
            out->psk_identity_length = identity_length;
            // Each 16-bit half widens to 32 bits before the shift, because the age is a 32-bit field.
            out->psk_obfuscated_age = ((embed_u32)age_high << 16u) | (embed_u32)age_low;
        }
        identity_count++;
    }
    // The body is a view into the message. Thus the difference is the offset of the binders list in the
    // message, and it is not negative.
    out->psk_binders_offset = (embed_word)(body + reader.pos - message);
    embed_u16 binders_length = 0u;
    if (!r_u16(&reader, &binders_length) || reader.pos + binders_length != reader.len)
    {
        return EMBED_FALSE;
    }
    embed_word binder_count = 0u;
    while (reader.pos < reader.len)
    {
        embed_u8 binder_length = 0u;
        const embed_u8 *binder = EMBED_NULL;
        (void)r_u8(&reader, &binder_length); // the loop has one octet or more
        if (binder_length < 32u || !r_take(&reader, binder_length, &binder))
        {
            return EMBED_FALSE;
        }
        if (binder_count == 0u)
        {
            out->psk_binder = binder;
            out->psk_binder_length = binder_length;
        }
        binder_count++;
    }
    return identity_count != 0u && identity_count == binder_count;
}
#endif

// If the list @p body has one octet or two for its length, and then numbers of 16 bits, with one at least.
static embed_bool numbers_whole(const embed_u8 *body, embed_word blen, embed_word head)
{
    return (embed_bool)(list_whole(body, blen, head, 2u) && ((blen - head) & 1u) == 0u);
}

// Read one extension of a ClientHello. The result is 0, or the alert for an extension that breaks its syntax. An
// extension that this module does not know has no effect (RFC 8446 sec 4.1.2).
static embed_u8 parse_extension(embed_u16 type, const embed_u8 *body, embed_word blen, Tls13ClientHello *out,
                                embed_bool dtls)
{
    embed_bool good = EMBED_TRUE;
    switch (type)
    {
    case TLS_EXT_SUPPORTED_VERSIONS:
        // 1-byte list length, then 2-byte versions. DTLS 1.3 advertises 0xFEFC, TLS 1.3 advertises 0x0304.
        good = numbers_whole(body, blen, 1u);
        out->offers_tls13 =
            (embed_bool)(good && list16_contains(body + 1, blen - 1u, blen - 1u,
                                                 dtls ? PROTOCORE_TLS_VERSION_DTLS_1_3 : TLS_VERSION_1_3));
        break;
    case TLS_EXT_SUPPORTED_GROUPS:
        good = numbers_whole(body, blen, 2u);
        out->offers_x25519 = (embed_bool)(good && list16_contains(body + 2, blen - 2u, blen - 2u, TLS_GROUP_X25519));
#if PROTOCORE_ENABLE_PQC_KEX
        out->offers_x25519mlkem768 =
            (embed_bool)(good && list16_contains(body + 2, blen - 2u, blen - 2u, TLS_GROUP_X25519MLKEM768));
#endif
        break;
    case TLS_EXT_SIGNATURE_ALGORITHMS:
        good = numbers_whole(body, blen, 2u);
        out->has_signature_algorithms = EMBED_TRUE;
        out->offers_ed25519 = (embed_bool)(good && list16_contains(body + 2, blen - 2u, blen - 2u, TLS_SIG_ED25519));
        break;
    case TLS_EXT_KEY_SHARE:
        return parse_key_share(body, blen, out);
    case TLS_EXT_ALPN:
        return parse_alpn(body, blen, out);
    case TLS_EXT_SERVER_NAME:
        return parse_server_name(body, blen, out);
    case TLS_EXT_SERVER_CERTIFICATE_TYPE:
        // server_certificate_type (RFC 7250 sec 4.2): a 1-byte list length, then 1-byte CertificateType values. The
        // parse reads the whole list for each build. Sec 4.2 outcome 2 depends on the types that the client named, and
        // not on the types that this end supports.
        good = list_whole(body, blen, 1u, 1u);
        out->has_server_cert_type = good;
        for (embed_word i = 1u; good && i < blen; i++)
        {
            out->offers_x509_server_cert |= (embed_bool)(body[i] == TLS_CERT_TYPE_X509);
#if PROTOCORE_ENABLE_TLS_RPK
            out->offers_rpk_server_cert |= (embed_bool)(body[i] == TLS_CERT_TYPE_RAW_PUBLIC_KEY);
#endif
        }
        break;
    case TLS_EXT_QUIC_TRANSPORT_PARAMS:
        out->quic_tp = body;
        out->quic_tp_len = blen;
        break;
    case TLS_EXT_COOKIE:
        // Cookie { opaque cookie<1..2^16-1> } (RFC 8446 §4.2.2): 2-byte length then the cookie bytes.
        good = list_whole(body, blen, 2u, 1u);
        out->cookie = good ? body + 2 : EMBED_NULL;
        out->cookie_len = good ? blen - 2u : 0u;
        break;
    case TLS_EXT_CONNECTION_ID:
        // ConnectionId { opaque cid<0..2^8-1> } (RFC 9146 §3): a 1-byte length, then a CID. The server puts that CID in
        // the records that it sends to the client. An empty CID is legal.
        good = list_whole(body, blen, 1u, 0u);
        out->has_conn_id = good;
        out->conn_id = good ? body + 1 : EMBED_NULL;
        out->conn_id_len = good ? blen - 1u : 0u;
        break;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    case PROTOCORE_TLS_EXT_PSK_MODES:
        // PskKeyExchangeModes (RFC 8446 sec 4.2.9): a 1-byte list length, then 1-byte modes.
        good = list_whole(body, blen, 1u, 1u);
        for (embed_word i = 1u; good && i < blen; i++)
        {
            out->offers_psk_dhe_ke |= (embed_bool)(body[i] == PROTOCORE_TLS_PSK_DHE_KE);
        }
        break;
#endif
    default:
        break;
    }
    return good ? 0u : TLS_ALERT_DECODE_ERROR;
}

// The alert for a ClientHello of TLS 1.3 that does not have each extension it needs, or 0. RFC 8446 sec 9.2: "Servers
// receiving a ClientHello which does not conform to these requirements MUST abort the handshake with a
// "missing_extension" alert." Sec 4.2.9 has the same rule for a PSK with no psk_key_exchange_modes. @p seen has a bit
// for each type.
static embed_u8 missing_extension(embed_u64 seen)
{
    const embed_bool psk = (embed_bool)((seen >> PROTOCORE_TLS_EXT_PSK) & 1u);
    const embed_bool modes = (embed_bool)((seen >> PROTOCORE_TLS_EXT_PSK_MODES) & 1u);
    const embed_bool groups = (embed_bool)((seen >> TLS_EXT_SUPPORTED_GROUPS) & 1u);
    const embed_bool shares = (embed_bool)((seen >> TLS_EXT_KEY_SHARE) & 1u);
    const embed_bool signatures = (embed_bool)((seen >> TLS_EXT_SIGNATURE_ALGORITHMS) & 1u);
    const embed_bool whole = psk ? modes : (embed_bool)(signatures & groups);
    return whole && groups == shares ? 0u : TLS_ALERT_MISSING_EXTENSION;
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_tls13_msg_cert_verify_content(const embed_u8 *work);

void protocore_tls13_msg_parse_client_hello(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *msg = Tls13MsgV.parse_client_hello_args.msg;
    embed_word len = Tls13MsgV.parse_client_hello_args.len;
    Tls13ClientHello *out = Tls13MsgV.parse_client_hello_args.out;
    embed_bool dtls = Tls13MsgV.parse_client_hello_args.dtls;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .bytes = EMBED_SIZEOF(*out), .val = 0);
    // Each return before the end is a refusal. RFC 8446 sec 6: a message that does not parse is a decode_error.
    Tls13MsgV.ok = EMBED_FALSE;
    Tls13MsgV.alert = TLS_ALERT_DECODE_ERROR;

    Reader r = {msg, len, 0};
    embed_u8 type = 0;
    embed_u32 body_len = 0;
    if (!r_u8(&r, &type) || type != TLS_HS_CLIENT_HELLO || !r_u24(&r, &body_len))
    {
        return;
    }
    // The handshake body must fit. Bytes after it are not part of this message.
    if (r.pos + body_len > len)
    {
        return;
    }
    r.len = r.pos + body_len;

    embed_u16 legacy_version = 0;
    const embed_u8 *random = EMBED_NULL;
    embed_u8 sid_len = 0;
    if (!r_u16(&r, &legacy_version) || !r_take(&r, 32, &random) || !r_u8(&r, &sid_len) || sid_len > 32 ||
        !r_take(&r, sid_len, &out->session_id))
    {
        return;
    }
    out->session_id_len = sid_len;

    // DTLS ClientHello carries a legacy_cookie between session_id and cipher_suites (RFC 9147 §5.3);
    // it is zero-length in DTLS 1.3 but the field is always present. TLS/QUIC ClientHellos omit it.
    embed_u8 legacy_cookie_len = 0;
    const embed_u8 *legacy_cookie = EMBED_NULL;
    if (dtls && (!r_u8(&r, &legacy_cookie_len) || !r_take(&r, legacy_cookie_len, &legacy_cookie)))
    {
        return;
    }

    embed_u16 cs_len = 0;
    const embed_u8 *cs = EMBED_NULL;
    embed_u8 comp_len = 0;
    const embed_u8 *comp = EMBED_NULL;
    if (!r_u16(&r, &cs_len) || (cs_len % 2) != 0 || !r_take(&r, cs_len, &cs) || !r_u8(&r, &comp_len) ||
        comp_len == 0u || !r_take(&r, comp_len, &comp))
    {
        return;
    }
    // RFC 8446 sec 4.1.3: the server selects its suite "from the list in ClientHello.cipher_suites".
    // Thus the offer of the client must get to the caller. The parse must not step over it.
    out->offers_aes128gcm_sha256 = list16_contains(cs, cs_len, cs_len, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    out->offers_aes256gcm_sha384 = list16_contains(cs, cs_len, cs_len, PROTOCORE_TLS_SUITE_AES_256_GCM_SHA384);

    // RFC 8446 sec 4.1.2: a message of an older version can end here. If not, the extensions are the last field, and
    // the block ends at the end of the body.
    embed_u16 ext_total = 0;
    if (r.pos != r.len && (!r_u16(&r, &ext_total) || r.pos + ext_total != r.len))
    {
        return;
    }
    embed_u64 seen = 0u;
    while (r.pos < r.len)
    {
        embed_u16 etype = 0;
        embed_u16 elen = 0;
        const embed_u8 *ebody = EMBED_NULL;
        if (!r_extension(&r, &seen, &etype, &elen, &ebody))
        {
            return;
        }
        // RFC 8446 sec 4.2.11: "The "pre_shared_key" extension MUST be the last extension in the ClientHello". Servers
        // "MUST check that it is the last extension and otherwise fail the handshake with an "illegal_parameter"
        // alert."
        if (etype == PROTOCORE_TLS_EXT_PSK && r.pos != r.len)
        {
            Tls13MsgV.alert = TLS_ALERT_ILLEGAL_PARAMETER;
            return;
        }
#if PROTOCORE_ENABLE_TLS_RESUMPTION
        if (etype == PROTOCORE_TLS_EXT_PSK && !parse_pre_shared_key(ebody, elen, msg, out))
        {
            return;
        }
#endif
        const embed_u8 refused = parse_extension(etype, ebody, elen, out, dtls);
        if (refused != 0u)
        {
            Tls13MsgV.alert = refused;
            return;
        }
    }
    // The rules from here on are those of a ClientHello of TLS 1.3. The caller refuses an older one with
    // protocol_version (appendix D.2).
    //
    // RFC 8446 sec 4.1.2: legacy_compression_methods has one octet, and it is zero. "If a TLS 1.3 ClientHello is
    // received with any other value in this field, the server MUST abort the handshake with an "illegal_parameter"
    // alert." RFC 9147 sec 5.3 has the same rule for a legacy_cookie that is not empty.
    const embed_bool legacy_good = (embed_bool)(comp_len == 1u && comp[0] == 0u && legacy_cookie_len == 0u);
    if (out->offers_tls13 && !legacy_good)
    {
        Tls13MsgV.alert = TLS_ALERT_ILLEGAL_PARAMETER;
        return;
    }
    Tls13MsgV.alert = out->offers_tls13 ? missing_extension(seen) : 0u;
    Tls13MsgV.ok = (embed_bool)(Tls13MsgV.alert == 0u);
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------
void protocore_tls13_msg_build_server_hello(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.build_server_hello_args.out;
    embed_word cap = Tls13MsgV.build_server_hello_args.cap;
    const embed_u8 *random = Tls13MsgV.build_server_hello_args.random;
    const embed_u8 *session_id = Tls13MsgV.build_server_hello_args.session_id;
    embed_u8 session_id_len = Tls13MsgV.build_server_hello_args.session_id_len;
    const embed_u8 *share = Tls13MsgV.build_server_hello_args.share;
    embed_word share_len = Tls13MsgV.build_server_hello_args.share_len;
    embed_u16 group = Tls13MsgV.build_server_hello_args.group;
    embed_u16 suite = Tls13MsgV.build_server_hello_args.suite;
    embed_bool dtls = Tls13MsgV.build_server_hello_args.dtls;
    const embed_u8 *conn_id = Tls13MsgV.build_server_hello_args.conn_id;
    embed_word conn_id_len = Tls13MsgV.build_server_hello_args.conn_id_len;

    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, TLS_HS_SERVER_HELLO);
    embed_word hs_len = w_mark(&w, 3);

    // legacy_version is 0x0303 (TLS 1.2) for TLS/QUIC, 0xFEFD (DTLS 1.2) for DTLS (RFC 9147 §5.3).
    w_u16(&w, dtls ? PROTOCORE_TLS_LEGACY_VERSION_DTLS : (embed_u16)0x0303);
    w_bytes(&w, random, 32);
    w_u8(&w, session_id_len);
    w_bytes(&w, session_id, session_id_len);
    w_u16(&w, suite);
    w_u8(&w, 0x00); // legacy_compression_method

    embed_word ext_len = w_mark(&w, 2);
    // RFC 8446 sec 4.2 permits any order of ServerHello extensions. This order is the order of the RFC 8448
    // ServerHello dumps: pre_shared_key (sec 4 only), then key_share, then supported_versions.
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // pre_shared_key in a ServerHello (RFC 8446 sec 4.2.11): the 2-byte selected_identity.
    if (Tls13MsgV.build_server_hello_args.psk_selected)
    {
        w_u16(&w, PROTOCORE_TLS_EXT_PSK);
        w_u16(&w, 2u);
        w_u16(&w, Tls13MsgV.build_server_hello_args.psk_selected_identity);
    }
    Tls13MsgV.build_server_hello_args.psk_selected = EMBED_FALSE;
#endif
    // key_share -> server KeyShareEntry { group, key_exchange }.
    w_u16(&w, TLS_EXT_KEY_SHARE);
    w_u16(&w, (embed_u16)(4 + share_len));
    w_u16(&w, group);
    w_u16(&w, (embed_u16)share_len);
    w_bytes(&w, share, share_len);
    // supported_versions -> selected version (DTLS 1.3 = 0xFEFC, TLS 1.3 = 0x0304).
    w_u16(&w, TLS_EXT_SUPPORTED_VERSIONS);
    w_u16(&w, 2);
    w_u16(&w, dtls ? PROTOCORE_TLS_VERSION_DTLS_1_3 : TLS_VERSION_1_3);
    // connection_id (RFC 9146 / RFC 9147 §9) -> the server's CID the client must place in the records
    // it sends. Sent in the ServerHello (epoch 0) so the client uses it from its first protected record.
    if (conn_id)
    {
        w_u16(&w, TLS_EXT_CONNECTION_ID);
        w_u16(&w, (embed_u16)(1 + conn_id_len));
        w_u8(&w, (embed_u8)conn_id_len);
        w_bytes(&w, conn_id, conn_id_len);
    }
    w_patch16(&w, ext_len);

    w_patch24(&w, hs_len);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

// The octets of the longest host_name and of the longest ProtocolName that a hello offers.
#define TLS_NAME_MAX 255u

// The schemes that this end verifies, the best one first. A client that takes a raw public key offers the first alone.
static const embed_u16 X509_SCHEMES[] = {
    TLS_SIG_ED25519,
    TLS_SIG_ECDSA_SECP256R1_SHA256,
    TLS_SIG_RSA_PSS_RSAE_SHA256,
    PROTOCORE_TLS_PKCS1_SHA256,
    PROTOCORE_TLS_PKCS1_SHA384,
    PROTOCORE_TLS_PKCS1_SHA512,
};

void protocore_tls13_msg_build_client_hello(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.build_client_hello_args.out;
    embed_word cap = Tls13MsgV.build_client_hello_args.cap;
    const embed_u8 *random = Tls13MsgV.build_client_hello_args.random;
    const embed_u8 *session_id = Tls13MsgV.build_client_hello_args.session_id;
    embed_u8 session_id_len = Tls13MsgV.build_client_hello_args.session_id_len;
    const embed_u8 *share = Tls13MsgV.build_client_hello_args.share;
    embed_word share_len = Tls13MsgV.build_client_hello_args.share_len;
    embed_u16 group = Tls13MsgV.build_client_hello_args.group;
    embed_u16 suite = Tls13MsgV.build_client_hello_args.suite;
    const char *sni = Tls13MsgV.build_client_hello_args.sni;
    const char *alpn = Tls13MsgV.build_client_hello_args.alpn;
    const embed_u8 *cookie = Tls13MsgV.build_client_hello_args.cookie;
    embed_word cookie_len = Tls13MsgV.build_client_hello_args.cookie_len;
    embed_bool rpk_server_cert = Tls13MsgV.build_client_hello_args.rpk_server_cert;
    embed_bool dtls = Tls13MsgV.build_client_hello_args.dtls;
    const embed_bool x509_server_cert = Tls13MsgV.build_client_hello_args.x509_server_cert;

    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, TLS_HS_CLIENT_HELLO);
    embed_word hs_len = w_mark(&w, 3);

    // RFC 8446 sec 4.1.2: legacy_version "MUST be set to 0x0303". DTLS writes the same field as 0xFEFD
    // (RFC 9147 sec 5.3).
    w_u16(&w, dtls ? PROTOCORE_TLS_LEGACY_VERSION_DTLS : (embed_u16)0x0303);
    w_bytes(&w, random, 32);
    w_u8(&w, session_id_len);
    w_bytes(&w, session_id, session_id_len);
    if (dtls)
    {
        w_u8(&w, 0); // legacy_cookie: zero length for a DTLS 1.3-only client (RFC 9147 §5.3)
    }
    w_u16(&w, 2); // cipher_suites: the one suite this hello offers
    w_u16(&w, suite);
    // RFC 8446 sec 4.1.2: legacy_compression_methods "MUST contain exactly one byte, set to zero".
    w_u8(&w, 1);
    w_u8(&w, 0x00);

    embed_word ext_len = w_mark(&w, 2);
    // supported_versions: the ClientHello form is a u8-length-prefixed list (sec 4.2.1).
    w_u16(&w, TLS_EXT_SUPPORTED_VERSIONS);
    w_u16(&w, 3);
    w_u8(&w, 2);
    w_u16(&w, dtls ? PROTOCORE_TLS_VERSION_DTLS_1_3 : TLS_VERSION_1_3);
    // supported_groups (sec 4.2.7): the one group this share is from.
    w_u16(&w, TLS_EXT_SUPPORTED_GROUPS);
    w_u16(&w, 4);
    w_u16(&w, 2);
    w_u16(&w, group);
    // signature_algorithms (sec 4.2.3): each scheme that this end verifies. A raw public key is Ed25519 alone. With no
    // signature_algorithms_cert, the list is also for the signatures in the certificates.
    const embed_word schemes = x509_server_cert ? EMBED_SIZEOF(X509_SCHEMES) / EMBED_SIZEOF(X509_SCHEMES[0]) : 1u;
    w_u16(&w, TLS_EXT_SIGNATURE_ALGORITHMS);
    // Explicit casts narrow the count of a small table
    w_u16(&w, (embed_u16)(2u * schemes + 2u));
    w_u16(&w, (embed_u16)(2u * schemes));
    for (embed_word k = 0u; k < schemes; k++)
    {
        w_u16(&w, X509_SCHEMES[k]);
    }
    // key_share: KeyShareEntry client_shares<0..2^16-1>, one entry (sec 4.2.8).
    w_u16(&w, TLS_EXT_KEY_SHARE);
    w_u16(&w, (embed_u16)(share_len + 6));
    w_u16(&w, (embed_u16)(share_len + 4));
    w_u16(&w, group);
    w_u16(&w, (embed_u16)share_len);
    w_bytes(&w, share, share_len);
    // server_name: one host_name in a ServerNameList (RFC 6066 sec 3). A name in the DNS has 255 octets at most. A cut
    // name is the name of another server. Thus a longer name, or an empty one, gives no hello.
    if (sni)
    {
        const embed_word nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sni, .cap = TLS_NAME_MAX + 1u);
        w.ok = (embed_bool)(w.ok && nl != 0u && nl <= TLS_NAME_MAX);
        w_u16(&w, TLS_EXT_SERVER_NAME);
        w_u16(&w, (embed_u16)(nl + 5));
        w_u16(&w, (embed_u16)(nl + 3));
        w_u8(&w, 0); // NameType host_name
        w_u16(&w, (embed_u16)nl);
        w_bytes(&w, (const embed_u8 *)sni, nl);
    }
    // ALPN: one ProtocolName<1..2^8-1> in the list (RFC 7301 sec 3.1).
    if (alpn)
    {
        const embed_word nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = alpn, .cap = TLS_NAME_MAX + 1u);
        w.ok = (embed_bool)(w.ok && nl != 0u && nl <= TLS_NAME_MAX);
        w_u16(&w, TLS_EXT_ALPN);
        w_u16(&w, (embed_u16)(nl + 3));
        w_u16(&w, (embed_u16)(nl + 1));
        w_u8(&w, (embed_u8)nl);
        w_bytes(&w, (const embed_u8 *)alpn, nl);
    }
    // cookie: echoed from the HelloRetryRequest that asked for it (sec 4.2.2).
    if (cookie && cookie_len)
    {
        w_u16(&w, TLS_EXT_COOKIE);
        w_u16(&w, (embed_u16)(cookie_len + 2));
        w_u16(&w, (embed_u16)cookie_len);
        w_bytes(&w, cookie, cookie_len);
    }
    // server_certificate_type: a 1-byte list of CertificateType (RFC 7250 sec 4.2), the form the
    // server reads back.
    if (rpk_server_cert)
    {
        w_u16(&w, TLS_EXT_SERVER_CERTIFICATE_TYPE);
        w_u16(&w, 2);
        w_u8(&w, 1);
        w_u8(&w, TLS_CERT_TYPE_RAW_PUBLIC_KEY);
    }
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // psk_key_exchange_modes and pre_shared_key (RFC 8446 sec 4.2.9, 4.2.11), with pre_shared_key as
    // the last extension. The binder is zero bytes here, and the caller writes the binder over them.
    const embed_u8 *psk_identity = Tls13MsgV.build_client_hello_args.psk_identity;
    Tls13MsgV.build_client_hello_args.psk_identity = EMBED_NULL;
    if (psk_identity)
    {
        const embed_word binder_length = Tls13MsgV.build_client_hello_args.psk_binder_length;
        const embed_u32 obfuscated_age = Tls13MsgV.build_client_hello_args.psk_obfuscated_age;
        w_u16(&w, PROTOCORE_TLS_EXT_PSK_MODES);
        w_u16(&w, 2u);
        w_u8(&w, 1u);
        w_u8(&w, PROTOCORE_TLS_PSK_DHE_KE);
        w_u16(&w, PROTOCORE_TLS_EXT_PSK);
        const embed_word extension_at = w_mark(&w, 2u);
        const embed_word identities_at = w_mark(&w, 2u);
        const embed_word identity_at = w_mark(&w, 2u);
        w_bytes(&w, psk_identity, Tls13MsgV.build_client_hello_args.psk_identity_length);
        w_patch16(&w, identity_at);
        // The age is a 32-bit field, and the writer takes it as two 16-bit halves.
        w_u16(&w, (embed_u16)(obfuscated_age >> 16u));
        w_u16(&w, (embed_u16)(obfuscated_age & 0xFFFFu));
        w_patch16(&w, identities_at);
        const embed_word binders_at = w_mark(&w, 2u);
        // The binder is the Hash.length of the suite, 32 or 48 bytes, and thus it fits its 1-byte length.
        w_u8(&w, (embed_u8)binder_length);
        (void)w_mark(&w, binder_length);
        w_patch16(&w, binders_at);
        w_patch16(&w, extension_at);
    }
#endif
    w_patch16(&w, ext_len);

    w_patch24(&w, hs_len);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

// The handshake header of a message of the expected type, with the body framed exactly. Every
// parser below starts here. Thus one place refuses a length that does not frame its own message.
static embed_bool hs_body(const embed_u8 *msg, embed_word len, embed_u8 want, Reader *r)
{
    embed_u8 type = 0;
    embed_u32 body_len = 0;
    r->buf = msg;
    r->len = len;
    r->pos = 0;
    if (!r_u8(r, &type) || type != want || !r_u24(r, &body_len))
    {
        return EMBED_FALSE;
    }
    if (r->pos + body_len != len)
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// One CertificateEntry (sec 4.4.2): cert_data<1..2^24-1>, then extensions<0..2^16-1>.
static embed_bool r_certificate_entry(Reader *r, const embed_u8 **cert, embed_word *cert_len)
{
    embed_u32 length = 0u;
    embed_u16 ext_len = 0u;
    const embed_u8 *ext = EMBED_NULL;
    if (!r_u24(r, &length) || length == 0u || !r_take(r, length, cert) || !r_u16(r, &ext_len) ||
        !r_take(r, ext_len, &ext))
    {
        return EMBED_FALSE;
    }
    *cert_len = length;
    return EMBED_TRUE;
}

void protocore_tls13_msg_parse_certificate(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *msg = Tls13MsgV.parse_certificate_args.msg;
    embed_word len = Tls13MsgV.parse_certificate_args.len;
    const embed_u8 **cert = Tls13MsgV.parse_certificate_args.cert;
    embed_word *cert_len = Tls13MsgV.parse_certificate_args.cert_len;

    Reader r;
    if (!hs_body(msg, len, TLS_HS_CERTIFICATE, &r))
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 ctx_len = 0;
    const embed_u8 *ctx = EMBED_NULL;
    if (!r_u8(&r, &ctx_len) || !r_take(&r, ctx_len, &ctx))
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    embed_u32 list_len = 0;
    if (!r_u24(&r, &list_len) || r.pos + list_len != r.len)
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    // The end-entity certificate is the first CertificateEntry (sec 4.4.2).
    Tls13MsgV.ok = r_certificate_entry(&r, cert, cert_len);
    Tls13MsgV.parse_certificate_args.rest = msg + r.pos;
    Tls13MsgV.parse_certificate_args.rest_len = r.len - r.pos;
    const embed_u8 *other = EMBED_NULL;
    embed_word other_len = 0u;
    while (Tls13MsgV.ok && r.pos < r.len)
    {
        Tls13MsgV.ok = r_certificate_entry(&r, &other, &other_len);
    }
}

void protocore_tls13_msg_parse_cert_verify(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *msg = Tls13MsgV.parse_cert_verify_args.msg;
    embed_word len = Tls13MsgV.parse_cert_verify_args.len;
    embed_u16 *scheme = Tls13MsgV.parse_cert_verify_args.scheme;
    const embed_u8 **sig = Tls13MsgV.parse_cert_verify_args.sig;
    embed_word *sig_len = Tls13MsgV.parse_cert_verify_args.sig_len;

    Reader r;
    if (!hs_body(msg, len, TLS_HS_CERTIFICATE_VERIFY, &r))
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    embed_u16 slen = 0;
    if (!r_u16(&r, scheme) || !r_u16(&r, &slen) || !r_take(&r, slen, sig) || r.pos != r.len)
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    *sig_len = slen;
    Tls13MsgV.ok = EMBED_TRUE;
}

void protocore_tls13_msg_parse_finished(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *msg = Tls13MsgV.parse_finished_args.msg;
    embed_word len = Tls13MsgV.parse_finished_args.len;
    const embed_u8 **vd = Tls13MsgV.parse_finished_args.vd;
    embed_word verify_len = Tls13MsgV.parse_finished_args.verify_len;

    Reader r;
    if (!hs_body(msg, len, TLS_HS_FINISHED, &r))
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    // sec 4.4.4: verify_data is Hash.length octets, and the body is exactly that.
    Tls13MsgV.ok = r_take(&r, verify_len, vd) && r.pos == r.len;
}

// The one protocol name of an ALPN answer: a list of the 2-byte length, with one entry of a 1-byte length and the name.
// RFC 7301 sec 3.2: the list MUST contain exactly one name, and sec 3.1 has no empty name.
static embed_bool parse_alpn_answer(const embed_u8 *body, embed_word blen, Tls13EncryptedExtensions *out)
{
    Reader list = {body, blen, 0u};
    embed_u16 list_len = 0u;
    embed_u8 name_len = 0u;
    if (!r_u16(&list, &list_len) || list.pos + list_len != blen || !r_u8(&list, &name_len) || name_len == 0u ||
        !r_take(&list, name_len, &out->alpn))
    {
        return EMBED_FALSE;
    }
    out->alpn_len = name_len;
    return (embed_bool)(list.pos == blen);
}

void protocore_tls13_msg_parse_encrypted_extensions(const embed_u8 *work)
{
    (void)work;
    Tls13EncryptedExtensions *const out = Tls13MsgV.parse_encrypted_extensions_args.out;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .bytes = EMBED_SIZEOF(*out), .val = 0);
    Tls13MsgV.alert = TLS_ALERT_DECODE_ERROR;
    Tls13MsgV.ok = EMBED_FALSE;

    Reader r;
    embed_u16 exts_len = 0u;
    if (!hs_body(Tls13MsgV.parse_encrypted_extensions_args.msg, Tls13MsgV.parse_encrypted_extensions_args.len,
                 TLS_HS_ENCRYPTED_EXTENSIONS, &r) ||
        !r_u16(&r, &exts_len) || r.pos + exts_len != r.len)
    {
        return;
    }
    embed_u64 seen = 0u;
    while (r.pos < r.len)
    {
        embed_u16 ext = 0u;
        embed_u16 blen = 0u;
        const embed_u8 *body = EMBED_NULL;
        embed_bool whole = r_extension(&r, &seen, &ext, &blen, &body);
        switch (ext)
        {
        case TLS_EXT_SERVER_NAME:
            whole = (embed_bool)(whole && blen == 0u); // RFC 6066 sec 3: the answer has an empty body
            break;
        case TLS_EXT_SUPPORTED_GROUPS:
            break; // sec 4.2.7: a client can keep the list for its next connection, and this one does not
        case TLS_EXT_ALPN:
            whole = (embed_bool)(whole && parse_alpn_answer(body, blen, out));
            break;
        case TLS_EXT_SERVER_CERTIFICATE_TYPE:
            // RFC 7250 sec 3: the one type that the server selected. The offer has RawPublicKey only.
            whole = (embed_bool)(whole && blen == 1u);
            if (whole && body[0] != TLS_CERT_TYPE_RAW_PUBLIC_KEY)
            {
                Tls13MsgV.alert = TLS_ALERT_ILLEGAL_PARAMETER;
                whole = EMBED_FALSE;
            }
            out->raw_public_key = whole;
            break;
        default:
            if (whole)
            {
                Tls13MsgV.alert = extension_refusal(ext);
            }
            whole = EMBED_FALSE;
            break;
        }
        if (!whole)
        {
            return;
        }
    }
    Tls13MsgV.ok = EMBED_TRUE;
}

void protocore_tls13_msg_parse_server_hello(const embed_u8 *work)
{
    (void)work;
    Tls13MsgV.alert = TLS_ALERT_DECODE_ERROR;
    const embed_u8 *msg = Tls13MsgV.parse_server_hello_args.msg;
    embed_word len = Tls13MsgV.parse_server_hello_args.len;
    Tls13ServerHello *out = Tls13MsgV.parse_server_hello_args.out;
    embed_bool dtls = Tls13MsgV.parse_server_hello_args.dtls;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .bytes = EMBED_SIZEOF(*out), .val = 0);

    Reader r = {msg, len, 0};
    embed_u8 type = 0;
    embed_u32 body_len = 0;
    if (!r_u8(&r, &type) || type != TLS_HS_SERVER_HELLO || !r_u24(&r, &body_len))
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    if (r.pos + body_len > len)
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    r.len = r.pos + body_len;

    embed_u16 legacy_version = 0;
    if (!r_u16(&r, &legacy_version) || !r_take(&r, 32, &out->random))
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    // Sec 4.1.3: a ServerHello with this Random is a HelloRetryRequest, and not a real ServerHello.
    out->is_hrr = protocore_octets_eq(out->random, protocore_tls13_hrr_random, 32);

    embed_u8 sid_len = 0;
    if (!r_u8(&r, &sid_len) || sid_len > 32 || !r_take(&r, sid_len, &out->session_id))
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    out->session_id_len = sid_len;

    embed_u8 comp = 0;
    if (!r_u16(&r, &out->cipher_suite) || !r_u8(&r, &comp))
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    // sec 4.1.3: legacy_compression_method is a single byte and "MUST be 0".
    if (comp != 0)
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }

    // The extensions are the last field. Thus the block ends at the end of the body (sec 4.1.3).
    embed_u16 exts_len = 0;
    if (!r_u16(&r, &exts_len) || r.pos + exts_len != r.len)
    {
        Tls13MsgV.ok = EMBED_FALSE;
        return;
    }
    const embed_u16 want_version = dtls ? PROTOCORE_TLS_VERSION_DTLS_1_3 : TLS_VERSION_1_3;
    embed_u64 seen = 0u;
    while (r.pos < r.len)
    {
        embed_u16 ext = 0u;
        embed_u16 blen = 0u;
        const embed_u8 *body = EMBED_NULL;
        if (!r_extension(&r, &seen, &ext, &blen, &body))
        {
            Tls13MsgV.ok = EMBED_FALSE;
            return;
        }
        switch (ext)
        {
        case TLS_EXT_SUPPORTED_VERSIONS:
            // The ServerHello form is one selected_version, not a list (sec 4.2.1).
            if (blen == 2 && ((body[0] << 8) | body[1]) == want_version)
            {
                out->selected_tls13 = EMBED_TRUE;
            }
            break;
        case TLS_EXT_KEY_SHARE:
            out->has_key_share = EMBED_TRUE;
            // KeyShareHelloRetryRequest is the selected_group alone (sec 4.2.8).
            if (out->is_hrr && blen != 2)
            {
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            if (out->is_hrr)
            {
                out->group = (embed_u16)((body[0] << 8) | body[1]);
                break;
            }
            if (blen < 4)
            {
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            out->group = (embed_u16)((body[0] << 8) | body[1]);
            out->share_len = (embed_word)((body[2] << 8) | body[3]);
            if (4 + out->share_len != blen)
            {
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            out->share = body + 4;
            break;
        case TLS_EXT_COOKIE:
            // The table of sec 4.2 has cookie in a HelloRetryRequest, and not in a ServerHello.
            if (!out->is_hrr)
            {
                Tls13MsgV.alert = extension_refusal(ext);
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            if (blen < 2)
            {
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            out->cookie_len = (embed_word)((body[0] << 8) | body[1]);
            if (2 + out->cookie_len != blen)
            {
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            out->cookie = body + 2;
            break;
        case TLS_EXT_CONNECTION_ID:
            // RFC 9147 sec 9: the extension is for DTLS, and a HelloRetryRequest does not have it.
            if (!dtls || out->is_hrr)
            {
                Tls13MsgV.alert = extension_refusal(ext);
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            if (blen < 1 || (embed_word)body[0] + 1 != blen)
            {
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            out->has_conn_id = EMBED_TRUE;
            out->conn_id_len = body[0];
            out->conn_id = body + 1;
            break;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
        case PROTOCORE_TLS_EXT_PSK:
            // pre_shared_key in a ServerHello (RFC 8446 sec 4.2.11): the 2-byte selected_identity. The table of
            // sec 4.2 does not have it in a HelloRetryRequest.
            if (out->is_hrr)
            {
                Tls13MsgV.alert = extension_refusal(ext);
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            if (blen != 2u)
            {
                Tls13MsgV.ok = EMBED_FALSE;
                return;
            }
            out->has_psk = EMBED_TRUE;
            // Two big-endian bytes make the 16-bit index, and thus the value fits 16 bits.
            out->psk_selected_identity = (embed_u16)(((unsigned)body[0] << 8u) | (unsigned)body[1]);
            break;
#endif
        default:
            // sec 4.2: a client MUST abort where the server sends an extension that the client did not offer.
            Tls13MsgV.alert = extension_refusal(ext);
            Tls13MsgV.ok = EMBED_FALSE;
            return;
        }
    }
    Tls13MsgV.ok = EMBED_TRUE;
}

// SHA-256("HelloRetryRequest") - RFC 8446 §4.1.3. A ServerHello with this random is a HelloRetryRequest.
const embed_u8 protocore_tls13_hrr_random[32] = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                                 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                                 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

void protocore_tls13_msg_build_hello_retry_request(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.build_hello_retry_request_args.out;
    embed_word cap = Tls13MsgV.build_hello_retry_request_args.cap;
    const embed_u8 *session_id = Tls13MsgV.build_hello_retry_request_args.session_id;
    embed_u8 session_id_len = Tls13MsgV.build_hello_retry_request_args.session_id_len;
    embed_u16 selected_group = Tls13MsgV.build_hello_retry_request_args.selected_group;
    embed_u16 suite = Tls13MsgV.build_hello_retry_request_args.suite;
    const embed_u8 *cookie = Tls13MsgV.build_hello_retry_request_args.cookie;
    embed_word cookie_len = Tls13MsgV.build_hello_retry_request_args.cookie_len;
    embed_bool dtls = Tls13MsgV.build_hello_retry_request_args.dtls;

    if (cookie_len > 0xFFFD)
    {
        Tls13MsgV.n = 0; // cookie extension body (cookie_len + 2) must fit a uint16
        return;
    }
    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, TLS_HS_SERVER_HELLO);
    embed_word hs_len = w_mark(&w, 3);

    // legacy_version and the supported_versions selection use the DTLS codepoints for DTLS 1.3
    // (0xFEFD / 0xFEFC, RFC 9147 §5.3), the TLS ones (0x0303 / 0x0304) otherwise - a HelloRetryRequest
    // is a ServerHello. Thus it carries the same version fields.
    w_u16(&w, dtls ? PROTOCORE_TLS_LEGACY_VERSION_DTLS : (embed_u16)0x0303); // legacy_version
    w_bytes(&w, protocore_tls13_hrr_random, 32);
    w_u8(&w, session_id_len);
    w_bytes(&w, session_id, session_id_len);
    w_u16(&w, suite);
    w_u8(&w, 0x00); // legacy_compression_method

    embed_word ext_len = w_mark(&w, 2);
    // supported_versions -> the selected version.
    w_u16(&w, TLS_EXT_SUPPORTED_VERSIONS);
    w_u16(&w, 2);
    w_u16(&w, dtls ? PROTOCORE_TLS_VERSION_DTLS_1_3 : TLS_VERSION_1_3);
    // key_share (HelloRetryRequest form) -> just the selected group (RFC 8446 §4.2.8). A client that sent the share of
    // that group refuses the extension. Thus group 0 leaves it out.
    if (selected_group != 0u)
    {
        w_u16(&w, TLS_EXT_KEY_SHARE);
        w_u16(&w, 2);
        w_u16(&w, selected_group);
    }
    // cookie -> the return-routability token the client must echo (RFC 8446 §4.2.2).
    if (cookie_len)
    {
        w_u16(&w, TLS_EXT_COOKIE);
        w_u16(&w, (embed_u16)(cookie_len + 2));
        w_u16(&w, (embed_u16)cookie_len);
        w_bytes(&w, cookie, cookie_len);
    }
    w_patch16(&w, ext_len);

    w_patch24(&w, hs_len);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

#if PROTOCORE_ENABLE_TLS_RPK
// server_certificate_type response (RFC 7250 sec 4.2): a single CertificateType value, RawPublicKey.
static void w_server_cert_type_rpk(Writer *w)
{
    w_u16(w, TLS_EXT_SERVER_CERTIFICATE_TYPE);
    w_u16(w, 1); // extension_data length
    w_u8(w, TLS_CERT_TYPE_RAW_PUBLIC_KEY);
}
#endif

void protocore_tls13_msg_build_encrypted_extensions_empty(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.build_encrypted_extensions_empty_args.out;
    embed_word cap = Tls13MsgV.build_encrypted_extensions_empty_args.cap;
    embed_bool rpk_server_cert = Tls13MsgV.build_encrypted_extensions_empty_args.rpk_server_cert;
    const char *alpn = Tls13MsgV.build_encrypted_extensions_empty_args.alpn;

    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, TLS_HS_ENCRYPTED_EXTENSIONS);
    embed_word hs_len = w_mark(&w, 3);
    // No transport params here. This message can carry two extensions. The first is the
    // server_certificate_type (RFC 7250), when the handshake selected RawPublicKey. The second is a
    // single selected ALPN protocol (RFC 7301 sec 3.2: the list MUST hold exactly one name).
    embed_word ext_len = w_mark(&w, 2);
    if (alpn)
    {
        const embed_word nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = alpn,
                                         .cap = 255); // ProtocolName is 1..255 octets (RFC 7301 sec 3.1)
        w_u16(&w, TLS_EXT_ALPN);
        w_u16(&w, (embed_u16)(nl + 3)); // 2 list length + 1 name length + the name
        w_u16(&w, (embed_u16)(nl + 1));
        w_u8(&w, (embed_u8)nl);
        w_bytes(&w, (const embed_u8 *)alpn, nl);
    }
#if PROTOCORE_ENABLE_TLS_RPK
    if (rpk_server_cert)
    {
        w_server_cert_type_rpk(&w);
    }
#else
    (void)rpk_server_cert;
#endif
    w_patch16(&w, ext_len);
    w_patch24(&w, hs_len);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

void protocore_tls13_msg_build_message_hash(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.build_message_hash_args.out;
    embed_word cap = Tls13MsgV.build_message_hash_args.cap;
    const embed_u8 *ch1_hash = Tls13MsgV.build_message_hash_args.ch1_hash;

    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, 254); // message_hash synthetic handshake type (RFC 8446 §4.4.1)
    w_u24(&w, 32); // Hash.length for SHA-256
    w_bytes(&w, ch1_hash, 32);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

void protocore_tls13_msg_build_encrypted_extensions(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.build_encrypted_extensions_args.out;
    embed_word cap = Tls13MsgV.build_encrypted_extensions_args.cap;
    const embed_u8 *quic_tp = Tls13MsgV.build_encrypted_extensions_args.quic_tp;
    embed_word quic_tp_len = Tls13MsgV.build_encrypted_extensions_args.quic_tp_len;
    embed_bool rpk_server_cert = Tls13MsgV.build_encrypted_extensions_args.rpk_server_cert;

    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, TLS_HS_ENCRYPTED_EXTENSIONS);
    embed_word hs_len = w_mark(&w, 3);

    embed_word ext_len = w_mark(&w, 2);
    // ALPN -> ProtocolNameList [ "h3" ].
    w_u16(&w, TLS_EXT_ALPN);
    w_u16(&w, 5); // ext body length: 2 (list len) + 1 + 2
    w_u16(&w, 3); // ProtocolNameList length
    w_u8(&w, 2);  // name length
    w_bytes(&w, (const embed_u8 *)"h3", 2);
    // quic_transport_parameters.
    w_u16(&w, TLS_EXT_QUIC_TRANSPORT_PARAMS);
    w_u16(&w, (embed_u16)quic_tp_len);
    w_bytes(&w, quic_tp, quic_tp_len);
#if PROTOCORE_ENABLE_TLS_RPK
    // negotiated server_certificate_type = RawPublicKey (RFC 7250), when selected.
    if (rpk_server_cert)
    {
        w_server_cert_type_rpk(&w);
    }
#else
    (void)rpk_server_cert;
#endif
    w_patch16(&w, ext_len);

    w_patch24(&w, hs_len);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

// The octets of the first DER certificate at @p der: a SEQUENCE with its header (X.690 sec 8.1.3). A text that is not a
// whole SEQUENCE is one certificate to its end.
static embed_word der_certificate_length(const embed_u8 *der, embed_word left)
{
    if (left < 2u || der[0] != 0x30u)
    {
        return left;
    }
    const embed_word form = der[1];
    if (form < 0x80u)
    {
        return (form + 2u <= left) ? form + 2u : left;
    }
    // The long form gives the count of the length octets. A certificate message has a length of three octets at most.
    const embed_word octets = form & 0x7Fu;
    if (octets == 0u || octets > 3u || left < 2u + octets)
    {
        return left;
    }
    embed_word length = 0u;
    for (embed_word k = 0u; k < octets; k++)
    {
        length = (length << 8) | der[2u + k];
    }
    return (length <= left - 2u - octets) ? length + 2u + octets : left;
}

// RFC 8446 sec 4.4.2: "The sender's certificate MUST come in the first CertificateEntry in the list. Each following
// certificate SHOULD directly certify the one immediately preceding it."
void protocore_tls13_msg_build_certificate(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.build_certificate_args.out;
    embed_word cap = Tls13MsgV.build_certificate_args.cap;
    const embed_u8 *cert_der = Tls13MsgV.build_certificate_args.cert_der;
    embed_word cert_len = Tls13MsgV.build_certificate_args.cert_len;

    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, TLS_HS_CERTIFICATE);
    embed_word hs_len = w_mark(&w, 3);

    w_u8(&w, 0); // certificate_request_context: empty
    embed_word list_len = w_mark(&w, 3);
    embed_word at = 0u;
    while (at < cert_len)
    {
        const embed_word length = der_certificate_length(cert_der + at, cert_len - at);
        w_u24(&w, (embed_u32)length); // CertificateEntry cert_data length
        w_bytes(&w, cert_der + at, length);
        w_u16(&w, 0); // entry extensions: empty
        at += length;
    }
    w_patch24(&w, list_len);

    w_patch24(&w, hs_len);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

void protocore_tls13_msg_cert_verify_content(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.cert_verify_content_args.out;
    embed_word cap = Tls13MsgV.cert_verify_content_args.cap;
    const embed_u8 *transcript_hash = Tls13MsgV.cert_verify_content_args.transcript_hash;
    embed_word hash_len = Tls13MsgV.cert_verify_content_args.hash_len;
    embed_bool is_server = Tls13MsgV.cert_verify_content_args.is_server;

    // RFC 8446 sec 4.4.3: 64 spaces || context string || 0x00 || transcript hash.
    static const char SRV[] = "TLS 1.3, server CertificateVerify";
    static const char CLI[] = "TLS 1.3, client CertificateVerify";
    const char *ctx = is_server ? SRV : CLI;
    embed_word ctx_len = is_server ? EMBED_SIZEOF(SRV) - 1 : EMBED_SIZEOF(CLI) - 1;
    if (hash_len > PROTOCORE_TLS13_SECRET_MAX)
    {
        Tls13MsgV.n = 0;
        return;
    }
    embed_word total = 64 + ctx_len + 1 + hash_len;
    if (total > cap)
    {
        Tls13MsgV.n = 0;
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x20, .bytes = 64);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 64, .src = ctx, .bytes = ctx_len);
    out[64 + ctx_len] = 0x00;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 64 + ctx_len + 1, .src = transcript_hash, .bytes = hash_len);
    Tls13MsgV.n = total;
}

void protocore_tls13_msg_build_cert_verify(const embed_u8 *work)
{
    embed_u8 *sign_work = Tls13MsgV.build_cert_verify_args.sign_work;
    embed_u8 *out = Tls13MsgV.build_cert_verify_args.out;
    embed_word cap = Tls13MsgV.build_cert_verify_args.cap;
    const embed_u8 *transcript_hash = Tls13MsgV.build_cert_verify_args.transcript_hash;
    embed_word hash_len = Tls13MsgV.build_cert_verify_args.hash_len;
    const embed_u8 *seed = Tls13MsgV.build_cert_verify_args.seed;

    embed_u8 content[64 + 33 + 1 + PROTOCORE_TLS13_SECRET_MAX];
    Tls13MsgV.cert_verify_content_args.out = content;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(content);
    Tls13MsgV.cert_verify_content_args.transcript_hash = transcript_hash;
    Tls13MsgV.cert_verify_content_args.hash_len = hash_len;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    protocore_tls13_msg_cert_verify_content(work);
    Tls13MsgV.cert_verify_content_args.out = EMBED_NULL;
    embed_word clen = Tls13MsgV.n;
    if (!clen)
    {
        Tls13MsgV.n = 0;
        return;
    }
    embed_u8 sig[IDEMIP_ED25519_SIG_LEN];
    ed25519.sign(sign_work, seed, content, clen, sig);
    // The region holds the hash of the seed after the call
    mmgr_buf_zero(sign_work, IDEMIP_ED25519_WORK_BYTES);

    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, TLS_HS_CERTIFICATE_VERIFY);
    embed_word hs_len = w_mark(&w, 3);
    w_u16(&w, TLS_SIG_ED25519);
    w_u16(&w, IDEMIP_ED25519_SIG_LEN);
    w_bytes(&w, sig, IDEMIP_ED25519_SIG_LEN);
    w_patch24(&w, hs_len);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

void protocore_tls13_msg_build_finished(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Tls13MsgV.build_finished_args.out;
    embed_word cap = Tls13MsgV.build_finished_args.cap;
    const embed_u8 *verify_data = Tls13MsgV.build_finished_args.verify_data;
    embed_word verify_len = Tls13MsgV.build_finished_args.verify_len;

    Writer w = {out, cap, 0, EMBED_TRUE};
    w_u8(&w, TLS_HS_FINISHED);
    embed_word hs_len = w_mark(&w, 3);
    w_bytes(&w, verify_data, verify_len);
    w_patch24(&w, hs_len);
    Tls13MsgV.n = w.ok ? w.pos : 0;
}

#if PROTOCORE_ENABLE_TLS_RESUMPTION
void protocore_tls13_msg_build_new_session_ticket(const embed_u8 *work)
{
    (void)work;
    const Tls13MsgBuildNewSessionTicketArgs *const args = &Tls13MsgV.build_new_session_ticket_args;
    // RFC 8446 sec 4.6.1: the nonce has a 1-byte length and the ticket a 2-byte length of at least 1.
    if (args->nonce_length > 255u || args->ticket_length == 0u || args->ticket_length > 65535u)
    {
        Tls13MsgV.n = 0u;
        return;
    }
    Writer writer = {args->out, args->cap, 0u, EMBED_TRUE};
    w_u8(&writer, PROTOCORE_TLS_HS_NEW_TICKET);
    const embed_word body_length_at = w_mark(&writer, 3u);
    // Each 32-bit field goes out as two 16-bit halves, high half first.
    w_u16(&writer, (embed_u16)(args->lifetime_seconds >> 16u));
    w_u16(&writer, (embed_u16)(args->lifetime_seconds & 0xFFFFu));
    w_u16(&writer, (embed_u16)(args->age_add >> 16u));
    w_u16(&writer, (embed_u16)(args->age_add & 0xFFFFu));
    // The check above bounds both lengths, and thus each fits its length field.
    w_u8(&writer, (embed_u8)args->nonce_length);
    w_bytes(&writer, args->nonce, args->nonce_length);
    w_u16(&writer, (embed_u16)args->ticket_length);
    w_bytes(&writer, args->ticket, args->ticket_length);
    w_u16(&writer, 0u);
    w_patch24(&writer, body_length_at);
    Tls13MsgV.n = writer.ok ? writer.pos : 0u;
}

void protocore_tls13_msg_parse_new_session_ticket(const embed_u8 *work)
{
    (void)work;
    const Tls13MsgParseNewSessionTicketArgs *const args = &Tls13MsgV.parse_new_session_ticket_args;
    Reader reader;
    embed_u16 lifetime_high = 0u;
    embed_u16 lifetime_low = 0u;
    embed_u16 age_add_high = 0u;
    embed_u16 age_add_low = 0u;
    embed_u8 nonce_length = 0u;
    const embed_u8 *nonce = EMBED_NULL;
    embed_u16 ticket_length = 0u;
    const embed_u8 *ticket = EMBED_NULL;
    embed_u16 extensions_length = 0u;
    const embed_u8 *extensions = EMBED_NULL;
    // RFC 8446 sec 4.6.1: the ticket is at least 1 byte, and the extensions end the body exactly.
    Tls13MsgV.ok = hs_body(args->msg, args->len, PROTOCORE_TLS_HS_NEW_TICKET, &reader) &&
                   r_u16(&reader, &lifetime_high) && r_u16(&reader, &lifetime_low) && r_u16(&reader, &age_add_high) &&
                   r_u16(&reader, &age_add_low) && r_u8(&reader, &nonce_length) &&
                   r_take(&reader, nonce_length, &nonce) && r_u16(&reader, &ticket_length) && ticket_length != 0u &&
                   r_take(&reader, ticket_length, &ticket) && r_u16(&reader, &extensions_length) &&
                   r_take(&reader, extensions_length, &extensions) && reader.pos == reader.len;
    // A message that does not parse writes nothing to the caller.
    if (!Tls13MsgV.ok)
    {
        return;
    }
    Tls13NewSessionTicket *const out = args->out;
    // Each 16-bit half widens to 32 bits before the shift, because both fields are 32-bit.
    out->lifetime_seconds = ((embed_u32)lifetime_high << 16u) | (embed_u32)lifetime_low;
    out->age_add = ((embed_u32)age_add_high << 16u) | (embed_u32)age_add_low;
    out->nonce = nonce;
    out->nonce_length = nonce_length;
    out->ticket = ticket;
    out->ticket_length = ticket_length;
}
#endif

/** @brief The operands and the outcome. */
Tls13MsgVars Tls13MsgV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS
