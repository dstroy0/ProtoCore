// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ikev2.c
 * @brief IKEv2 (RFC 7296): the wire codec, the key schedule, and the handshake driver - see ikev2.h.
 *
 * Each call reads its arguments off ::Ike and leaves its outcome there. The framing helpers keep
 * natural arguments where one call composes another. sa_init_build lays four payloads down, and the
 * handshake driver lays whole messages down. A shared cursor would collide.
 */

#include "protocore_config.h" // The entry point: the enable gate below, and the widths.
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_IKEV2

#include "memoria_operor/memoria_operor.h"
#include "services/security/ikev2/ikev2/ikev2.h"

#include "src/crypto/aead/aes_gcm.h"          // The AEAD of the Encrypted payload (RFC 5282) (aes_gcm).
#include "src/crypto/asymmetric/ecdsa_p256.h" // The ECDSA AUTH (RFC 7427 sec 3) (ecdsa_p256).
#include "src/crypto/asymmetric/rsa.h"        // The RSA AUTH (RFC 7296 sec 3.8) (rsa).
#include "src/crypto/asymmetric/x25519.h"     // The key exchange of group 31 (x25519).

#include "server/core/worker/worker.h" // The borrow of the AEAD context of each call.
#include "src/common.h"                // The compare in constant time (span.eq).
#include "src/sha256.h" // The COOKIE hash (RFC 7296 sec 2.6), and the PRF_HMAC_SHA2_256 (RFC 4868 sec 4) (sha256).

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

EMBED_BEGIN_DECLS

// Octet layout of an SK-framed message (RFC 7296 sec 3.14 with RFC 5282 sec 3): [0,28) IKE header,
// [28,32) the Encrypted payload's generic header, [32,40) IV, then Ciphertext and its 16-octet ICV.
// The associated data is [0,32) (RFC 5282 sec 5.1).
static const embed_word IKE_SK_HDR_OFF = PROTOCORE_IKE_HDR_LEN;
static const embed_word IKE_SK_IV_OFF = PROTOCORE_IKE_HDR_LEN + PROTOCORE_IKE_PAYLOAD_HDR_LEN;
static const embed_word IKE_SK_CT_OFF =
    PROTOCORE_IKE_HDR_LEN + PROTOCORE_IKE_PAYLOAD_HDR_LEN + PROTOCORE_IKE_GCM_IV_LEN;

// ---------------------------------------------------------------------------
// The handle's state
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Big-endian scalars and the generic payload header (RFC 7296 sec 3.1, sec 3.2)
// ---------------------------------------------------------------------------

static inline void put16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)v;
}
static inline void put32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)v;
}
static inline embed_u16 get16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}
static inline embed_u32 get32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

// Write Next Payload, a clear C bit and RESERVED, and Payload Length; false when it does not fit.
static embed_bool put_pl_hdr(embed_u8 *buf, embed_word cap, IkePayloadType next_payload, embed_word total_len)
{
    if (total_len > 0xFFFF || cap < total_len)
    {
        return EMBED_FALSE;
    }
    buf[0] = (embed_u8)next_payload;
    buf[1] = 0x00;
    put16(buf + 2, (embed_u16)total_len);
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// IKE header (RFC 7296 sec 3.1)
// ---------------------------------------------------------------------------

static embed_word ike_hdr_build(embed_u8 *buf, embed_word cap, const IkeHeader *h)
{
    if (!buf || cap < PROTOCORE_IKE_HDR_LEN)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = h->init_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 8, .src = h->resp_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    buf[16] = (embed_u8)h->next_payload;
    buf[17] = h->version;
    buf[18] = (embed_u8)h->exchange;
    buf[19] = h->flags;
    put32(buf + 20, h->message_id);
    put32(buf + 24, h->length);
    return PROTOCORE_IKE_HDR_LEN;
}

static embed_bool ike_hdr_parse(const embed_u8 *buf, embed_word len, IkeHeader *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    if (!buf || len < PROTOCORE_IKE_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->init_spi, .src = buf, .bytes = PROTOCORE_IKE_SPI_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->resp_spi, .src = buf + 8, .bytes = PROTOCORE_IKE_SPI_LEN);
    out->next_payload = (IkePayloadType)buf[16];
    out->version = buf[17];
    out->exchange = (IkeExchange)buf[18];
    out->flags = buf[19];
    out->message_id = get32(buf + 20);
    out->length = get32(buf + 24);
    return EMBED_TRUE;
}

// Length sits at octets 24..27 of the header.
static embed_bool ike_set_length(embed_u8 *buf, embed_word buf_cap, embed_u32 total_len)
{
    if (!buf || buf_cap < PROTOCORE_IKE_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    put32(buf + 24, total_len);
    return EMBED_TRUE;
}

void protocore_ike_hdr_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_hdr_build(IkeV.out.buf, IkeV.out.cap, &IkeV.hdr);
}

void protocore_ike_hdr_parse(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_hdr_parse(IkeV.wire.msg, IkeV.wire.len, &IkeV.hdr);
}

void protocore_ike_set_length(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_set_length(IkeV.out.buf, IkeV.out.cap, IkeV.msg.length);
}

// ---------------------------------------------------------------------------
// The payload chain (RFC 7296 sec 3.2)
// ---------------------------------------------------------------------------

static void ike_payload_iter_init(IkePayloadIter *it, IkePayloadType first_type, const embed_u8 *area,
                                  embed_word area_len)
{
    if (!it)
    {
        return;
    }
    it->area = area;
    it->len = area_len;
    it->off = 0;
    it->next_type = first_type;
}

// Payload Length counts the generic header. Thus a value under 4 or past the area is malformed.
static embed_bool ike_payload_next(IkePayloadIter *it, IkePayload *out)
{
    out->type = IKE_PL_NONE;
    out->next_payload = IKE_PL_NONE;
    out->critical = EMBED_FALSE;
    out->body = EMBED_NULL;
    out->body_len = 0;
    if (!it || !it->area || it->next_type == IKE_PL_NONE)
    {
        return EMBED_FALSE;
    }
    if (it->off + PROTOCORE_IKE_PAYLOAD_HDR_LEN > it->len)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *p = it->area + it->off;
    embed_u8 next = p[0];
    embed_bool critical = (p[1] & PROTOCORE_IKE_CRITICAL) != 0;
    embed_u16 plen = get16(p + 2);
    if (plen < PROTOCORE_IKE_PAYLOAD_HDR_LEN || it->off + plen > it->len)
    {
        return EMBED_FALSE;
    }
    out->type = it->next_type;
    out->next_payload = (IkePayloadType)next;
    out->critical = critical;
    out->body = p + PROTOCORE_IKE_PAYLOAD_HDR_LEN;
    out->body_len = (embed_word)plen - PROTOCORE_IKE_PAYLOAD_HDR_LEN;
    it->next_type = (IkePayloadType)next;
    it->off += plen;
    return EMBED_TRUE;
}

void protocore_ike_payload_iter_init(const embed_u8 *work)
{
    (void)work;
    ike_payload_iter_init(IkeV.walk.chain, IkeV.walk.first_type, IkeV.wire.msg, IkeV.wire.len);
}

void protocore_ike_payload_next(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_payload_next(IkeV.walk.chain, &IkeV.payload);
}

void protocore_ike_payload_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = IkeV.out.buf;
    const embed_u8 *body = IkeV.pl.data;
    embed_word body_len = IkeV.pl.data_len;
    IkeV.n = 0;
    if (!buf || (body_len && !body))
    {
        return;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + body_len;
    if (total > 0xFFFF || IkeV.out.cap < total)
    {
        return;
    }
    buf[0] = (embed_u8)IkeV.pl.next_payload;
    buf[1] = IkeV.pl.critical ? PROTOCORE_IKE_CRITICAL : 0x00;
    put16(buf + 2, (embed_u16)total);
    if (body_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + PROTOCORE_IKE_PAYLOAD_HDR_LEN, .src = body, .bytes = body_len);
    }
    IkeV.n = total;
}

// ---------------------------------------------------------------------------
// Typed payload builders (RFC 7296 sec 3.3 through sec 3.15)
// ---------------------------------------------------------------------------

// The largest SA payload: the generic header, the proposal header, an SPI of 255 octets, and 255 transforms that each
// carry a Key Length. The Payload Length field of 16 bits holds it.
_Static_assert(PROTOCORE_IKE_PAYLOAD_HDR_LEN + 8u + 255u + 255u * 12u <= 0xFFFFu,
               "the largest SA payload passes the Payload Length field of 16 bits");

// SA payload with one Proposal Substructure, with Last Substruc 0. Each transform but the last has Last Substruc 3.
// A transform that asks for a key length carries a Key Length attribute in TV form (sec 3.3.5).
static embed_word ike_sa_build(embed_u8 *buf, embed_word cap, IkePayloadType next_payload, embed_u8 proposal_num,
                               IkeProtocol protocol_id, const embed_u8 *spi, embed_u8 spi_size,
                               const IkeTransform *transforms, embed_u8 num_transforms)
{
    if (!buf || !transforms || num_transforms == 0)
    {
        return 0;
    }
    if (spi_size && !spi)
    {
        return 0;
    }

    const embed_word prop_hdr = 8; // Last Substruc, RESERVED, Proposal Length, Num, Protocol, SPI Size, Num Transforms
    embed_word off = PROTOCORE_IKE_PAYLOAD_HDR_LEN + prop_hdr + spi_size;
    if (cap < off)
    {
        return 0;
    }

    embed_word tstart = off;
    for (embed_u8 i = 0; i < num_transforms; i++)
    {
        embed_bool has_key = transforms[i].key_length >= 0;
        embed_word tlen = 8 + (has_key ? 4 : 0);
        if (off + tlen > cap)
        {
            return 0;
        }
        buf[off + 0] = (i + 1 == num_transforms) ? 0 : 3; // Last Substruc: 0 last, 3 more transforms
        buf[off + 1] = 0;
        put16(buf + off + 2, (embed_u16)tlen);
        buf[off + 4] = (embed_u8)transforms[i].type;
        buf[off + 5] = 0;
        put16(buf + off + 6, transforms[i].id);
        if (has_key)
        {
            put16(buf + off + 8, (embed_u16)(0x8000u | IKE_ATTR_KEY_LENGTH)); // AF set: TV form
            put16(buf + off + 10, (embed_u16)transforms[i].key_length);
        }
        off += tlen;
    }

    embed_word prop_len = prop_hdr + spi_size + (off - tstart);
    embed_word sa_total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + prop_len;

    buf[0] = (embed_u8)next_payload;
    buf[1] = 0;
    put16(buf + 2, (embed_u16)sa_total);
    embed_u8 *pr = buf + PROTOCORE_IKE_PAYLOAD_HDR_LEN;
    pr[0] = 0; // Last Substruc: the only proposal
    pr[1] = 0;
    put16(pr + 2, (embed_u16)prop_len);
    pr[4] = proposal_num;
    pr[5] = (embed_u8)protocol_id;
    pr[6] = spi_size;
    pr[7] = num_transforms;
    if (spi_size)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pr + prop_hdr, .src = spi, .bytes = spi_size);
    }
    return sa_total;
}

// KE payload: Diffie-Hellman Group Num, RESERVED, then Key Exchange Data (sec 3.4).
static embed_word ike_ke_build(embed_u8 *buf, embed_word cap, IkePayloadType next_payload, embed_u16 dh_group,
                               const embed_u8 *data, embed_word data_len)
{
    if (!buf || (data_len && !data))
    {
        return 0;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4 + data_len;
    if (!put_pl_hdr(buf, cap, next_payload, total))
    {
        return 0;
    }
    put16(buf + 4, dh_group);
    buf[6] = 0;
    buf[7] = 0;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 8, .src = data, .bytes = data_len);
    }
    return total;
}

// Nonce payload: the generic header then Nonce Data (sec 3.9).
static embed_word ike_nonce_build(embed_u8 *buf, embed_word cap, IkePayloadType next_payload, const embed_u8 *nonce,
                                  embed_word nonce_len)
{
    if (!buf || (nonce_len && !nonce))
    {
        return 0;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + nonce_len;
    if (!put_pl_hdr(buf, cap, next_payload, total))
    {
        return 0;
    }
    if (nonce_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 4, .src = nonce, .bytes = nonce_len);
    }
    return total;
}

// ID payload: ID Type, three RESERVED octets, then Identification Data (sec 3.5).
static embed_word ike_id_build(embed_u8 *buf, embed_word cap, IkePayloadType next_payload, IkeIdType id_type,
                               const embed_u8 *data, embed_word data_len)
{
    if (!buf || (data_len && !data))
    {
        return 0;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4 + data_len;
    if (!put_pl_hdr(buf, cap, next_payload, total))
    {
        return 0;
    }
    buf[4] = (embed_u8)id_type;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 8, .src = data, .bytes = data_len);
    }
    return total;
}

// AUTH payload: Auth Method, three RESERVED octets, then Authentication Data (sec 3.8).
static embed_word ike_auth_build(embed_u8 *buf, embed_word cap, IkePayloadType next_payload, IkeAuthMethod auth_method,
                                 const embed_u8 *data, embed_word data_len)
{
    if (!buf || (data_len && !data))
    {
        return 0;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4 + data_len;
    if (!put_pl_hdr(buf, cap, next_payload, total))
    {
        return 0;
    }
    buf[4] = (embed_u8)auth_method;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 8, .src = data, .bytes = data_len);
    }
    return total;
}

// Notify payload: Protocol ID, SPI Size, Notify Message Type, the SPI, then Notification Data (sec 3.10).
static embed_word ike_notify_build(embed_u8 *buf, embed_word cap, IkePayloadType next_payload, IkeProtocol protocol_id,
                                   const embed_u8 *spi, embed_u8 spi_size, embed_u16 notify_type, const embed_u8 *data,
                                   embed_word data_len)
{
    if (!buf || (spi_size && !spi) || (data_len && !data))
    {
        return 0;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4 + spi_size + data_len;
    if (!put_pl_hdr(buf, cap, next_payload, total))
    {
        return 0;
    }
    buf[4] = (embed_u8)protocol_id;
    buf[5] = spi_size;
    put16(buf + 6, notify_type);
    embed_word off = 8;
    if (spi_size)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = spi, .bytes = spi_size);
        off += spi_size;
    }
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = data, .bytes = data_len);
    }
    return total;
}

void protocore_ike_sa_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n =
        ike_sa_build(IkeV.out.buf, IkeV.out.cap, IkeV.pl.next_payload, IkeV.prop.proposal_num, IkeV.prop.protocol_id,
                     IkeV.prop.spi, IkeV.prop.spi_size, IkeV.prop.transforms, IkeV.prop.num_transforms);
}

void protocore_ike_ke_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_ke_build(IkeV.out.buf, IkeV.out.cap, IkeV.pl.next_payload, IkeV.ke.dh_group, IkeV.pl.data,
                          IkeV.pl.data_len);
}

void protocore_ike_nonce_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_nonce_build(IkeV.out.buf, IkeV.out.cap, IkeV.pl.next_payload, IkeV.pl.data, IkeV.pl.data_len);
}

void protocore_ike_id_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n =
        ike_id_build(IkeV.out.buf, IkeV.out.cap, IkeV.pl.next_payload, IkeV.id.id_type, IkeV.pl.data, IkeV.pl.data_len);
}

void protocore_ike_auth_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_auth_build(IkeV.out.buf, IkeV.out.cap, IkeV.pl.next_payload, IkeV.auth.auth_method, IkeV.pl.data,
                            IkeV.pl.data_len);
}

// CERT and CERTREQ share the layout: Cert Encoding then the data (sec 3.6, sec 3.7).
void protocore_ike_cert_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = IkeV.out.buf;
    const embed_u8 *data = IkeV.pl.data;
    embed_word data_len = IkeV.pl.data_len;
    IkeV.n = 0;
    if (!buf || (data_len && !data))
    {
        return;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 1 + data_len;
    if (!put_pl_hdr(buf, IkeV.out.cap, IkeV.pl.next_payload, total))
    {
        return;
    }
    buf[4] = IkeV.id.cert_encoding;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 5, .src = data, .bytes = data_len);
    }
    IkeV.n = total;
}

void protocore_ike_notify_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_notify_build(IkeV.out.buf, IkeV.out.cap, IkeV.pl.next_payload, IkeV.prop.protocol_id, IkeV.prop.spi,
                              IkeV.prop.spi_size, IkeV.notify.notify_type, IkeV.pl.data, IkeV.pl.data_len);
}

// Delete payload: Protocol ID, SPI Size, Num of SPIs, then the SPI list (sec 3.11).
void protocore_ike_delete_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = IkeV.out.buf;
    embed_u8 spi_size = IkeV.prop.spi_size;
    embed_u16 num_spis = IkeV.prop.num_spis;
    const embed_u8 *spis = IkeV.pl.data;
    IkeV.n = 0;
    if (!buf)
    {
        return;
    }
    embed_word spis_len = (embed_word)spi_size * num_spis;
    if (spis_len && !spis)
    {
        return;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4 + spis_len;
    if (!put_pl_hdr(buf, IkeV.out.cap, IkeV.pl.next_payload, total))
    {
        return;
    }
    buf[4] = (embed_u8)IkeV.prop.protocol_id;
    buf[5] = spi_size;
    put16(buf + 6, num_spis);
    if (spis_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 8, .src = spis, .bytes = spis_len);
    }
    IkeV.n = total;
}

// The largest TS payload: the header and 255 selectors of IPv6 addresses. The Payload Length field of 16 bits holds it.
_Static_assert(PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4u + 255u * (8u + 2u * 16u) <= 0xFFFFu,
               "the largest TS payload passes the Payload Length field of 16 bits");

// TS payload: Number of TSs, three RESERVED octets, then each Traffic Selector (sec 3.13, sec 3.13.1).
void protocore_ike_ts_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = IkeV.out.buf;
    embed_word cap = IkeV.out.cap;
    const IkeTrafficSelector *sels = IkeV.ts.sels;
    embed_u8 num = IkeV.ts.num;
    IkeV.n = 0;
    if (!buf || !sels || num == 0)
    {
        return;
    }
    embed_word off = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4;
    if (cap < off)
    {
        return;
    }
    for (embed_u8 i = 0; i < num; i++)
    {
        const IkeTrafficSelector *s = &sels[i];
        if ((s->addr_len != 4 && s->addr_len != 16) || !s->start_addr || !s->end_addr)
        {
            return;
        }
        embed_word sel_len = 8 + 2 * s->addr_len; // TS Type, IP Protocol ID, Selector Length, ports, addresses
        if (off + sel_len > cap)
        {
            return;
        }
        buf[off + 0] = (embed_u8)s->ts_type;
        buf[off + 1] = s->ip_protocol;
        put16(buf + off + 2, (embed_u16)sel_len);
        put16(buf + off + 4, s->start_port);
        put16(buf + off + 6, s->end_port);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off + 8, .src = s->start_addr, .bytes = s->addr_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off + 8 + s->addr_len, .src = s->end_addr, .bytes = s->addr_len);
        off += sel_len;
    }
    buf[0] = (embed_u8)IkeV.pl.next_payload;
    buf[1] = 0;
    put16(buf + 2, (embed_u16)off);
    buf[4] = num;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0;
    IkeV.n = off;
}

// CP payload: CFG Type, three RESERVED octets, then each attribute as type, length, value (sec 3.15.1).
void protocore_ike_cp_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = IkeV.out.buf;
    const IkeCfgAttr *attrs = IkeV.cp.attrs;
    embed_u8 num_attrs = IkeV.cp.num_attrs;
    IkeV.n = 0;
    if (!buf || (num_attrs && !attrs))
    {
        return;
    }
    embed_word attrs_len = 0;
    for (embed_u8 i = 0; i < num_attrs; i++)
    {
        if (attrs[i].value_len && !attrs[i].value)
        {
            return;
        }
        attrs_len += 4 + attrs[i].value_len;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4 + attrs_len;
    if (!put_pl_hdr(buf, IkeV.out.cap, IkeV.pl.next_payload, total))
    {
        return;
    }
    buf[4] = (embed_u8)IkeV.cp.cfg_type;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0;
    embed_word off = 8;
    for (embed_u8 i = 0; i < num_attrs; i++)
    {
        put16(buf + off, (embed_u16)(attrs[i].type & 0x7FFF)); // the reserved high bit stays clear
        put16(buf + off + 2, attrs[i].value_len);
        off += 4;
        if (attrs[i].value_len)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = attrs[i].value, .bytes = attrs[i].value_len);
            off += attrs[i].value_len;
        }
    }
    IkeV.n = total;
}

// Encrypted payload envelope: the generic header, then IV, Ciphertext and Integrity Checksum Data
// laid end to end (sec 3.14 as RFC 5282 sec 3 rewrites it). The AEAD itself is sk_aead_seal's.
void protocore_ike_sk_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = IkeV.out.buf;
    const embed_u8 *iv = IkeV.sk.iv;
    embed_word iv_len = IkeV.sk.iv_len;
    const embed_u8 *ct = IkeV.sk.ct;
    embed_word ct_len = IkeV.sk.ct_len;
    const embed_u8 *icv = IkeV.sk.icv;
    embed_word icv_len = IkeV.sk.icv_len;
    IkeV.n = 0;
    if (!buf || (iv_len && !iv) || (ct_len && !ct) || (icv_len && !icv))
    {
        return;
    }
    embed_word total = PROTOCORE_IKE_PAYLOAD_HDR_LEN + iv_len + ct_len + icv_len;
    if (!put_pl_hdr(buf, IkeV.out.cap, IkeV.pl.next_payload, total))
    {
        return;
    }
    embed_word off = PROTOCORE_IKE_PAYLOAD_HDR_LEN;
    if (iv_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = iv, .bytes = iv_len);
        off += iv_len;
    }
    if (ct_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = ct, .bytes = ct_len);
        off += ct_len;
    }
    if (icv_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = icv, .bytes = icv_len);
    }
    IkeV.n = total;
}

// ---------------------------------------------------------------------------
// Message fragmentation (RFC 7383)
// ---------------------------------------------------------------------------

// Encrypted Fragment payload: Fragment Number and Total Fragments, then IV, Ciphertext and ICV
// (RFC 7383 sec 2.5). Both counters are non-zero and Fragment Number is at most Total Fragments.
void protocore_ike_skf_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = IkeV.out.buf;
    embed_u16 frag_num = IkeV.frag.frag_num;
    embed_u16 total = IkeV.frag.total;
    const embed_u8 *iv = IkeV.sk.iv;
    embed_word iv_len = IkeV.sk.iv_len;
    const embed_u8 *ct = IkeV.sk.ct;
    embed_word ct_len = IkeV.sk.ct_len;
    const embed_u8 *icv = IkeV.sk.icv;
    embed_word icv_len = IkeV.sk.icv_len;
    IkeV.n = 0;
    if (!buf || (iv_len && !iv) || (ct_len && !ct) || (icv_len && !icv))
    {
        return;
    }
    if (frag_num == 0 || total == 0 || frag_num > total)
    {
        return;
    }
    embed_word body = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4 + iv_len + ct_len + icv_len;
    if (!put_pl_hdr(buf, IkeV.out.cap, IkeV.pl.next_payload, body))
    {
        return;
    }
    put16(buf + PROTOCORE_IKE_PAYLOAD_HDR_LEN, frag_num);
    put16(buf + PROTOCORE_IKE_PAYLOAD_HDR_LEN + 2, total);
    embed_word off = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 4;
    if (iv_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = iv, .bytes = iv_len);
        off += iv_len;
    }
    if (ct_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = ct, .bytes = ct_len);
        off += ct_len;
    }
    if (icv_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + off, .src = icv, .bytes = icv_len);
    }
    IkeV.n = body;
}

void protocore_ike_skf_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = IkeV.wire.msg;
    embed_word body_len = IkeV.wire.len;
    embed_word iv_len = IkeV.sk.iv_len;
    embed_word icv_len = IkeV.sk.icv_len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &IkeV.sk_ref, .val = 0, .bytes = EMBED_SIZEOF(IkeV.sk_ref));
    IkeV.ok = EMBED_FALSE;
    if (!body || body_len < 4 + iv_len + icv_len)
    {
        return;
    }
    embed_u16 fn = get16(body);
    embed_u16 tf = get16(body + 2);
    if (fn == 0 || tf == 0 || fn > tf) // RFC 7383 sec 2.6: both non-zero, Fragment Number at most Total
    {
        return;
    }
    IkeV.sk_ref.frag_num = fn;
    IkeV.sk_ref.total = tf;
    IkeV.sk_ref.iv = body + 4;
    IkeV.sk_ref.ct = body + 4 + iv_len;
    IkeV.sk_ref.ct_len = body_len - 4 - iv_len - icv_len;
    IkeV.sk_ref.icv = body + body_len - icv_len;
    IkeV.ok = EMBED_TRUE;
}

static embed_bool ike_frag_reasm_complete(const IkeFragReasm *r)
{
    return r && r->total != 0 && r->count == r->total;
}

void protocore_ike_frag_reasm_init(const embed_u8 *work)
{
    (void)work;
    IkeFragReasm *r = IkeV.frag.reasm;
    if (!r)
    {
        return;
    }
    r->total = 0;
    r->count = 0;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = r->present, .val = 0, .bytes = EMBED_SIZEOF(r->present));
    r->pool = IkeV.out.buf;
    r->pool_cap = IkeV.out.cap;
    r->pool_used = 0;
}

// RFC 7383 sec 2.6: reject a zero counter and a Fragment Number past Total. Reject a Total that disagrees with the
// fragments in the queue, and a replay of a stored Fragment Number.
void protocore_ike_frag_reasm_add(const embed_u8 *work)
{
    (void)work;
    IkeFragReasm *r = IkeV.frag.reasm;
    embed_u16 frag_num = IkeV.frag.frag_num;
    embed_u16 total = IkeV.frag.total;
    const embed_u8 *chunk = IkeV.frag.chunk;
    embed_word len = IkeV.frag.chunk_len;
    IkeV.ok = EMBED_FALSE;
    if (!r || !r->pool || (len && !chunk))
    {
        return;
    }
    if (frag_num == 0 || total == 0 || frag_num > total || total > PROTOCORE_IKE_FRAG_MAX)
    {
        return;
    }
    if (r->total == 0)
    {
        r->total = total;
    }
    else if (r->total != total)
    {
        return;
    }
    embed_u16 idx = (embed_u16)(frag_num - 1);
    if (r->present[idx])
    {
        return;
    }
    if (len > r->pool_cap - r->pool_used)
    {
        return;
    }
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r->pool + r->pool_used, .src = chunk, .bytes = len);
    }
    r->off[idx] = r->pool_used;
    r->len[idx] = len;
    r->present[idx] = EMBED_TRUE;
    r->pool_used += len;
    r->count++;
    IkeV.ok = EMBED_TRUE;
}

void protocore_ike_frag_reasm_complete(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_frag_reasm_complete(IkeV.frag.reasm);
}

// Merge the staged contents 1..Total into one Encrypted payload content (RFC 7383 sec 2.6).
void protocore_ike_frag_reasm_assemble(const embed_u8 *work)
{
    (void)work;
    const IkeFragReasm *r = IkeV.frag.reasm;
    embed_u8 *out = IkeV.out.buf;
    IkeV.n = 0;
    if (!ike_frag_reasm_complete(r) || !out)
    {
        return;
    }
    embed_word off = 0;
    for (embed_u16 i = 0; i < r->total; i++)
    {
        if (off + r->len[i] > IkeV.out.cap)
        {
            return;
        }
        if (r->len[i])
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + off, .src = r->pool + r->off[i], .bytes = r->len[i]);
        }
        off += r->len[i];
    }
    IkeV.n = off;
}

// ---------------------------------------------------------------------------
// Stateless COOKIE (RFC 7296 sec 2.6)
// ---------------------------------------------------------------------------

// Cookie = VersionIDofSecret | Hash(Ni | IPi | SPIi | secret), the hash SHA-256.
static embed_word ike_cookie_compute(embed_u8 *work, embed_u8 version, const embed_u8 *secret, embed_word secret_len,
                                     const embed_u8 *ni, embed_word ni_len, const embed_u8 *ipi, embed_word ipi_len,
                                     const embed_u8 *spii, embed_u8 *out, embed_word out_cap)
{
    if (!out || out_cap < PROTOCORE_IKE_COOKIE_LEN || !spii)
    {
        return 0;
    }
    if ((ni_len && !ni) || (ipi_len && !ipi) || (secret_len && !secret))
    {
        return 0;
    }
    sha256.begin(work);
    if (ni_len)
    {
        sha256.take(work, ni, ni_len);
    }
    if (ipi_len)
    {
        sha256.take(work, ipi, ipi_len);
    }
    sha256.take(work, spii, PROTOCORE_IKE_SPI_LEN);
    if (secret_len)
    {
        sha256.take(work, secret, secret_len);
    }
    out[0] = version;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + 1, .at = sha256.finish(work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    return PROTOCORE_IKE_COOKIE_LEN;
}

void protocore_ike_cookie_compute(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_cookie_compute(IkeV.work, IkeV.notify.version, IkeV.notify.secret, IkeV.notify.secret_len,
                                IkeV.notify.ni, IkeV.notify.ni_len, IkeV.notify.ipi, IkeV.notify.ipi_len,
                                IkeV.notify.spii, IkeV.out.buf, IkeV.out.cap);
}

// The VersionIDofSecret octet names which secret to recompute with. Thus it comes off the cookie itself.
void protocore_ike_cookie_verify(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *cookie = IkeV.notify.cookie;
    IkeV.ok = EMBED_FALSE;
    if (!cookie || IkeV.notify.cookie_len != PROTOCORE_IKE_COOKIE_LEN)
    {
        return;
    }
    embed_u8 expect[PROTOCORE_IKE_COOKIE_LEN];
    if (ike_cookie_compute(IkeV.work, cookie[0], IkeV.notify.secret, IkeV.notify.secret_len, IkeV.notify.ni,
                           IkeV.notify.ni_len, IkeV.notify.ipi, IkeV.notify.ipi_len, IkeV.notify.spii, expect,
                           EMBED_SIZEOF(expect)) != PROTOCORE_IKE_COOKIE_LEN)
    {
        return;
    }
    // Compare the whole cookie without an early out.
    embed_u8 diff = 0;
    for (embed_word i = 0; i < PROTOCORE_IKE_COOKIE_LEN; i++)
    {
        diff |= (embed_u8)(expect[i] ^ cookie[i]);
    }
    IkeV.ok = diff == 0;
}

// A COOKIE is a Notify with Protocol ID and SPI Size zero (RFC 7296 sec 2.6, sec 3.10).
void protocore_ike_cookie_notify_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_notify_build(IkeV.out.buf, IkeV.out.cap, IkeV.pl.next_payload, IKE_PROTO_NONE, EMBED_NULL, 0,
                              PROTOCORE_IKE_N_COOKIE, IkeV.notify.cookie, IkeV.notify.cookie_len);
}

// ---------------------------------------------------------------------------
// Typed payload parsers (each reads a payload body off wire)
// ---------------------------------------------------------------------------

static embed_bool ike_ke_parse(const embed_u8 *body, embed_word body_len, IkeKeRef *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    if (!body || body_len < 4) // Diffie-Hellman Group Num and RESERVED
    {
        return EMBED_FALSE;
    }
    out->dh_group = get16(body);
    out->ke_data = body + 4;
    out->ke_len = body_len - 4;
    return EMBED_TRUE;
}

void protocore_ike_ke_parse(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_ke_parse(IkeV.wire.msg, IkeV.wire.len, &IkeV.ke_ref);
}

// ID Type then three RESERVED octets precede Identification Data (sec 3.5).
void protocore_ike_id_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = IkeV.wire.msg;
    embed_word body_len = IkeV.wire.len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &IkeV.id_ref, .val = 0, .bytes = EMBED_SIZEOF(IkeV.id_ref));
    IkeV.id_ref.id_type = IKE_ID_RESERVED;
    IkeV.ok = EMBED_FALSE;
    if (!body || body_len < 4)
    {
        return;
    }
    IkeV.id_ref.id_type = (IkeIdType)body[0];
    IkeV.id_ref.id_data = body + 4;
    IkeV.id_ref.id_len = body_len - 4;
    IkeV.ok = EMBED_TRUE;
}

// Auth Method then three RESERVED octets precede Authentication Data (sec 3.8).
static embed_bool ike_auth_parse(const embed_u8 *body, embed_word body_len, IkeAuthRef *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    out->auth_method = IKE_AUTH_RESERVED;
    if (!body || body_len < 4)
    {
        return EMBED_FALSE;
    }
    out->auth_method = (IkeAuthMethod)body[0];
    out->auth_data = body + 4;
    out->auth_len = body_len - 4;
    return EMBED_TRUE;
}

void protocore_ike_auth_parse(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_auth_parse(IkeV.wire.msg, IkeV.wire.len, &IkeV.auth_ref);
}

// Protocol ID, SPI Size, Notify Message Type, then the SPI and Notification Data (sec 3.10).
void protocore_ike_notify_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = IkeV.wire.msg;
    embed_word body_len = IkeV.wire.len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &IkeV.notify_ref, .val = 0, .bytes = EMBED_SIZEOF(IkeV.notify_ref));
    IkeV.ok = EMBED_FALSE;
    if (!body || body_len < 4)
    {
        return;
    }
    embed_u8 ss = body[1];
    if (body_len < (embed_word)4 + ss)
    {
        return;
    }
    IkeV.notify_ref.protocol_id = (IkeProtocol)body[0];
    IkeV.notify_ref.spi_size = ss;
    IkeV.notify_ref.notify_type = get16(body + 2);
    IkeV.notify_ref.spi = ss ? body + 4 : EMBED_NULL;
    IkeV.notify_ref.data = body + 4 + ss;
    IkeV.notify_ref.data_len = body_len - 4 - ss;
    IkeV.ok = EMBED_TRUE;
}

// Protocol ID, SPI Size, Num of SPIs, then that many SPIs (sec 3.11).
void protocore_ike_delete_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = IkeV.wire.msg;
    embed_word body_len = IkeV.wire.len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &IkeV.delete_ref, .val = 0, .bytes = EMBED_SIZEOF(IkeV.delete_ref));
    IkeV.ok = EMBED_FALSE;
    if (!body || body_len < 4)
    {
        return;
    }
    embed_u8 ss = body[1];
    embed_u16 num = get16(body + 2);
    if (body_len < (embed_word)4 + (embed_word)ss * num)
    {
        return;
    }
    IkeV.delete_ref.protocol_id = (IkeProtocol)body[0];
    IkeV.delete_ref.spi_size = ss;
    IkeV.delete_ref.num_spis = num;
    IkeV.delete_ref.spis = (ss && num) ? body + 4 : EMBED_NULL;
    IkeV.ok = EMBED_TRUE;
}

// The Encrypted payload body carves into IV, Ciphertext and ICV by the negotiated lengths (sec 3.14).
void protocore_ike_sk_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = IkeV.wire.msg;
    embed_word body_len = IkeV.wire.len;
    embed_word iv_len = IkeV.sk.iv_len;
    embed_word icv_len = IkeV.sk.icv_len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &IkeV.sk_ref, .val = 0, .bytes = EMBED_SIZEOF(IkeV.sk_ref));
    IkeV.ok = EMBED_FALSE;
    if (!body || body_len < iv_len + icv_len)
    {
        return;
    }
    IkeV.sk_ref.iv = iv_len ? body : EMBED_NULL;
    IkeV.sk_ref.ct = body + iv_len;
    IkeV.sk_ref.ct_len = body_len - iv_len - icv_len;
    IkeV.sk_ref.icv = icv_len ? body + body_len - icv_len : EMBED_NULL;
    IkeV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Proposal and Transform Substructures (RFC 7296 sec 3.3.1, sec 3.3.2)
// ---------------------------------------------------------------------------

// Proposal Length bounds the substructure and must cover its header and SPI.
static embed_bool ike_sa_first_proposal(const embed_u8 *body, embed_word body_len, IkeProposalRef *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    if (!body || body_len < 8)
    {
        return EMBED_FALSE;
    }
    embed_u16 plen = get16(body + 2);
    embed_u8 ss = body[6];
    if (plen < 8 || (embed_word)plen > body_len || (embed_word)8 + ss > plen)
    {
        return EMBED_FALSE;
    }
    out->last = (body[0] == 0); // Last Substruc: 0 last, 2 more proposals
    out->proposal_num = body[4];
    out->protocol_id = (IkeProtocol)body[5];
    out->spi_size = ss;
    out->num_transforms = body[7];
    out->spi = ss ? body + 8 : EMBED_NULL;
    out->transforms = body + 8 + ss;
    out->transforms_len = (embed_word)plen - 8 - ss;
    return EMBED_TRUE;
}

void protocore_ike_sa_first_proposal(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_sa_first_proposal(IkeV.wire.msg, IkeV.wire.len, &IkeV.proposal);
}

void protocore_ike_transform_iter_init(const embed_u8 *work)
{
    (void)work;
    IkeTransformIter *it = IkeV.walk.transforms;
    const IkeProposalRef *p = IkeV.walk.proposal;
    if (!it)
    {
        return;
    }
    it->area = p ? p->transforms : EMBED_NULL;
    it->len = p ? p->transforms_len : 0;
    it->off = 0;
}

// Transform Length bounds the substructure. Its attributes are TV when the AF bit is 1, and TLV otherwise. The walk
// decodes only Key Length (sec 3.3.5).
void protocore_ike_transform_next(const embed_u8 *work)
{
    (void)work;
    IkeTransformIter *it = IkeV.walk.transforms;
    IkeTransformRef *out = &IkeV.transform;
    out->type = IKE_TRANSFORM_ENCR;
    out->id = 0;
    out->key_length = -1;
    out->last = EMBED_TRUE;
    IkeV.ok = EMBED_FALSE;
    if (!it || !it->area || it->off + 8 > it->len)
    {
        return;
    }
    const embed_u8 *t = it->area + it->off;
    embed_u16 tlen = get16(t + 2);
    if (tlen < 8 || it->off + tlen > it->len)
    {
        return;
    }
    out->last = (t[0] == 0); // Last Substruc: 0 last, 3 more transforms
    out->type = (IkeTransformType)t[4];
    out->id = get16(t + 6);

    embed_word ao = 8;
    while (ao + 4 <= tlen)
    {
        embed_u16 af_type = get16(t + ao);
        embed_u16 atype = af_type & 0x7FFF;
        if (af_type & 0x8000)
        {
            if (atype == IKE_ATTR_KEY_LENGTH)
            {
                out->key_length = get16(t + ao + 2);
            }
            ao += 4;
        }
        else
        {
            embed_u16 alen = get16(t + ao + 2);
            ao += (embed_word)4 + alen;
        }
    }
    it->off += tlen;
    IkeV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Traffic Selectors and Configuration attributes (RFC 7296 sec 3.13, sec 3.15)
// ---------------------------------------------------------------------------

void protocore_ike_ts_count(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = IkeV.wire.msg;
    IkeV.u8 = (!body || IkeV.wire.len < 4) ? 0 : body[0];
}

// Selector Length bounds each selector; its address halves are equal. Thus the remainder after the
// 8-octet head is even (sec 3.13.1).
void protocore_ike_ts_get(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = IkeV.wire.msg;
    embed_word body_len = IkeV.wire.len;
    embed_u8 index = IkeV.ts.index;
    IkeTrafficSelector *out = &IkeV.sel;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    IkeV.ok = EMBED_FALSE;
    if (!body || body_len < 4)
    {
        return;
    }
    embed_u8 num = body[0];
    if (index >= num)
    {
        return;
    }
    embed_word off = 4;
    // The check above puts index under num. Iteration `index` either rejects a malformed selector or returns the
    // match. Thus the loop has no exit test of its own.
    for (embed_u8 i = 0;; i++)
    {
        if (off + 8 > body_len)
        {
            return;
        }
        embed_u16 sel_len = get16(body + off + 2);
        if (sel_len < 8 || off + sel_len > body_len || ((sel_len - 8) % 2) != 0)
        {
            return;
        }
        if (i == index)
        {
            embed_word addr_len = (embed_word)(sel_len - 8) / 2;
            out->ts_type = (IkeTsType)body[off];
            out->ip_protocol = body[off + 1];
            out->start_port = get16(body + off + 4);
            out->end_port = get16(body + off + 6);
            out->start_addr = body + off + 8;
            out->end_addr = body + off + 8 + addr_len;
            out->addr_len = addr_len;
            IkeV.ok = EMBED_TRUE;
            return;
        }
        off += sel_len;
    }
}

// CFG Type then three RESERVED octets precede the attribute area (sec 3.15).
void protocore_ike_cp_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = IkeV.wire.msg;
    embed_word body_len = IkeV.wire.len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &IkeV.cp_ref, .val = 0, .bytes = EMBED_SIZEOF(IkeV.cp_ref));
    IkeV.cp_ref.cfg_type = IKE_CFG_REQUEST;
    IkeV.ok = EMBED_FALSE;
    if (!body || body_len < 4)
    {
        return;
    }
    IkeV.cp_ref.cfg_type = (IkeCfgType)body[0];
    IkeV.cp_ref.attrs = body + 4;
    IkeV.cp_ref.attrs_len = body_len - 4;
    IkeV.ok = EMBED_TRUE;
}

void protocore_ike_cp_attr_iter_init(const embed_u8 *work)
{
    (void)work;
    IkeCfgAttrIter *it = IkeV.walk.attrs;
    if (!it)
    {
        return;
    }
    it->area = IkeV.wire.msg;
    it->len = IkeV.wire.len;
    it->off = 0;
}

// Each attribute is a 15-bit type, a 2-octet length, and that many value octets (sec 3.15.1).
void protocore_ike_cp_attr_next(const embed_u8 *work)
{
    (void)work;
    IkeCfgAttrIter *it = IkeV.walk.attrs;
    IkeCfgAttr *out = &IkeV.attr;
    IkeV.ok = EMBED_FALSE;
    if (!it || !it->area)
    {
        return;
    }
    if (it->off + 4 > it->len)
    {
        return;
    }
    const embed_u8 *p = it->area + it->off;
    embed_u16 vlen = get16(p + 2);
    if (it->off + 4 + vlen > it->len)
    {
        return;
    }
    out->type = get16(p) & 0x7FFF; // the mask clears the reserved high bit
    out->value_len = vlen;
    out->value = vlen ? (p + 4) : EMBED_NULL;
    it->off += 4 + vlen;
    IkeV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// prf+ and the SK_* schedule (RFC 7296 sec 2.13, sec 2.14, sec 2.17, sec 2.18)
// ---------------------------------------------------------------------------

// prf+(K,S) = T1 | T2 | ... where T1 = prf(K, S | 0x01) and Ti = prf(K, Ti-1 | S | i).
static embed_bool ike_prf_plus(embed_u8 *work, const embed_u8 *key, embed_word key_len, const embed_u8 *seed,
                               embed_word seed_len, embed_u8 *out, embed_word out_len)
{
    if (!key || !seed || !out || out_len == 0)
    {
        return EMBED_FALSE;
    }
    // The counter is a single octet. Thus prf+ has no definition past 255 blocks (sec 2.13).
    if (out_len > (embed_word)255 * IDEMIP_SHA256_LEN)
    {
        return EMBED_FALSE;
    }

    embed_u8 t[IDEMIP_SHA256_LEN];
    embed_word t_len = 0; // T0 is empty. Thus the first block omits it
    embed_word produced = 0;
    embed_u8 counter = 0;
    while (produced < out_len)
    {
        counter++;
        sha256.hmac_begin(work, key, key_len);
        if (t_len)
        {
            sha256.take(work, t, t_len);
        }
        sha256.take(work, seed, seed_len);
        sha256.take(work, &counter, 1);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = t, .at = sha256.hmac_finish(work),
                   .size = (embed_word)IDEMIP_SHA256_LEN);
        t_len = IDEMIP_SHA256_LEN;

        embed_word take = out_len - produced;
        if (take > IDEMIP_SHA256_LEN)
        {
            take = IDEMIP_SHA256_LEN;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + produced, .src = t, .bytes = take);
        produced += take;
    }
    return EMBED_TRUE;
}

void protocore_ike_prf_plus(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_prf_plus(IkeV.work, IkeV.keymat.prf_key, IkeV.keymat.prf_key_len, IkeV.keymat.seed,
                           IkeV.keymat.seed_len, IkeV.out.buf, IkeV.out.cap);
}

// Build S = Ni | Nr | SPIi | SPIr; returns its length, or 0 on a nonce length out of range.
static embed_word build_ni_nr_spi(embed_u8 *s, const embed_u8 *ni, embed_word ni_len, const embed_u8 *nr,
                                  embed_word nr_len, const embed_u8 *spi_i, const embed_u8 *spi_r)
{
    if (ni_len == 0 || ni_len > PROTOCORE_IKE_NONCE_MAX || nr_len == 0 || nr_len > PROTOCORE_IKE_NONCE_MAX)
    {
        return 0;
    }
    embed_word nlen = ni_len + nr_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s, .src = ni, .bytes = ni_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + ni_len, .src = nr, .bytes = nr_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + nlen, .src = spi_i, .bytes = PROTOCORE_IKE_SPI_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + nlen + PROTOCORE_IKE_SPI_LEN, .src = spi_r,
               .bytes = PROTOCORE_IKE_SPI_LEN);
    return nlen + 2 * PROTOCORE_IKE_SPI_LEN;
}

// {SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr} = prf+(SKEYSEED, S), taken in that order.
// The initial and the rekey schedules differ only in how they compute SKEYSEED.
static embed_bool sk_split_from_skeyseed(embed_u8 *work, const embed_u8 skeyseed[PROTOCORE_IKE_PRF_LEN],
                                         const embed_u8 *s, embed_word s_len, const IkeKeyLengths *lens,
                                         IkeKeyMaterial *out)
{
    // An AEAD cipher makes SK_ai and SK_ar zero octets (RFC 5282 sec 7.1); the rest are present.
    if (lens->sk_d == 0 || lens->sk_d > PROTOCORE_IKE_SK_MAX || lens->sk_a > PROTOCORE_IKE_SK_MAX || lens->sk_e == 0 ||
        lens->sk_e > PROTOCORE_IKE_SK_MAX || lens->sk_p == 0 || lens->sk_p > PROTOCORE_IKE_SK_MAX)
    {
        return EMBED_FALSE;
    }
    embed_word total = lens->sk_d + 2 * lens->sk_a + 2 * lens->sk_e + 2 * lens->sk_p;
    embed_u8 ks[7 * PROTOCORE_IKE_SK_MAX];
    // The seven keys fit in 255 blocks, and each pointer here holds an address. Thus prf+ always succeeds.
    _Static_assert(7u * PROTOCORE_IKE_SK_MAX <= 255u * IDEMIP_SHA256_LEN,
                   "the seven keys of sec 2.14 pass the 255 blocks of prf+");
    (void)ike_prf_plus(work, skeyseed, PROTOCORE_IKE_PRF_LEN, s, s_len, ks, total);

    embed_word o = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sk_d, .src = ks + o, .bytes = lens->sk_d);
    o += lens->sk_d;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sk_ai, .src = ks + o, .bytes = lens->sk_a);
    o += lens->sk_a;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sk_ar, .src = ks + o, .bytes = lens->sk_a);
    o += lens->sk_a;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sk_ei, .src = ks + o, .bytes = lens->sk_e);
    o += lens->sk_e;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sk_er, .src = ks + o, .bytes = lens->sk_e);
    o += lens->sk_e;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sk_pi, .src = ks + o, .bytes = lens->sk_p);
    o += lens->sk_p;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sk_pr, .src = ks + o, .bytes = lens->sk_p);
    out->sk_d_len = lens->sk_d;
    out->sk_a_len = lens->sk_a;
    out->sk_e_len = lens->sk_e;
    out->sk_p_len = lens->sk_p;
    return EMBED_TRUE;
}

// SKEYSEED = prf(Ni | Nr, g^ir) (sec 2.14).
static embed_bool ike_derive_keys(embed_u8 *work, const embed_u8 *dh_secret, embed_word dh_len, const embed_u8 *ni,
                                  embed_word ni_len, const embed_u8 *nr, embed_word nr_len, const embed_u8 *spi_i,
                                  const embed_u8 *spi_r, const IkeKeyLengths *lens, IkeKeyMaterial *out)
{
    if (!dh_secret || !ni || !nr || !spi_i || !spi_r || !lens || !out)
    {
        return EMBED_FALSE;
    }
    // The Ni | Nr prefix of S is also the SKEYSEED key. Thus one buffer serves both.
    embed_u8 s[2 * PROTOCORE_IKE_NONCE_MAX + 2 * PROTOCORE_IKE_SPI_LEN];
    embed_word s_len = build_ni_nr_spi(s, ni, ni_len, nr, nr_len, spi_i, spi_r);
    if (s_len == 0)
    {
        return EMBED_FALSE;
    }
    embed_u8 skeyseed[PROTOCORE_IKE_PRF_LEN];
    sha256.hmac_begin(work, s, ni_len + nr_len);
    sha256.take(work, dh_secret, dh_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = skeyseed, .at = sha256.hmac_finish(work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    return sk_split_from_skeyseed(work, skeyseed, s, s_len, lens, out);
}

void protocore_ike_derive_keys(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_derive_keys(IkeV.work, IkeV.keymat.dh_secret, IkeV.keymat.dh_len, IkeV.keymat.ni, IkeV.keymat.ni_len,
                              IkeV.keymat.nr, IkeV.keymat.nr_len, IkeV.keymat.spi_i, IkeV.keymat.spi_r,
                              IkeV.keymat.lens, IkeV.keymat.keys);
}

// SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr), then the sec 2.14 split with the new SPIs (sec 2.18).
void protocore_ike_rekey_derive_keys(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *sk_d_old = IkeV.keymat.sk_d;
    const embed_u8 *dh_secret = IkeV.keymat.dh_secret;
    embed_word dh_len = IkeV.keymat.dh_len;
    const embed_u8 *ni = IkeV.keymat.ni;
    embed_word ni_len = IkeV.keymat.ni_len;
    const embed_u8 *nr = IkeV.keymat.nr;
    embed_word nr_len = IkeV.keymat.nr_len;
    IkeV.ok = EMBED_FALSE;
    if (!sk_d_old || !dh_secret || !ni || !nr || !IkeV.keymat.spi_i || !IkeV.keymat.spi_r || !IkeV.keymat.lens ||
        !IkeV.keymat.keys)
    {
        return;
    }
    if (dh_len == 0 || dh_len > PROTOCORE_IKE_X25519_LEN || ni_len > PROTOCORE_IKE_NONCE_MAX ||
        nr_len > PROTOCORE_IKE_NONCE_MAX)
    {
        return;
    }

    embed_u8 seed[PROTOCORE_IKE_X25519_LEN + 2 * PROTOCORE_IKE_NONCE_MAX];
    embed_word sl = dh_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed, .src = dh_secret, .bytes = dh_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + sl, .src = ni, .bytes = ni_len);
    sl += ni_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + sl, .src = nr, .bytes = nr_len);
    sl += nr_len;
    embed_u8 skeyseed[PROTOCORE_IKE_PRF_LEN];
    sha256.hmac_begin(IkeV.work, sk_d_old, IkeV.keymat.sk_d_len);
    sha256.take(IkeV.work, seed, sl);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = skeyseed, .at = sha256.hmac_finish(IkeV.work),
               .size = (embed_word)IDEMIP_SHA256_LEN);

    embed_u8 s[2 * PROTOCORE_IKE_NONCE_MAX + 2 * PROTOCORE_IKE_SPI_LEN];
    embed_word s_len = build_ni_nr_spi(s, ni, ni_len, nr, nr_len, IkeV.keymat.spi_i, IkeV.keymat.spi_r);
    if (s_len == 0)
    {
        return;
    }
    IkeV.ok = sk_split_from_skeyseed(IkeV.work, skeyseed, s, s_len, IkeV.keymat.lens, IkeV.keymat.keys);
}

// KEYMAT = prf+(SK_d, Ni | Nr), or prf+(SK_d, g^ir (new) | Ni | Nr) when the exchange carried KE (sec 2.17).
void protocore_ike_child_keymat(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *sk_d = IkeV.keymat.sk_d;
    const embed_u8 *dh_secret = IkeV.keymat.dh_secret;
    embed_word dh_len = IkeV.keymat.dh_len;
    const embed_u8 *ni = IkeV.keymat.ni;
    embed_word ni_len = IkeV.keymat.ni_len;
    const embed_u8 *nr = IkeV.keymat.nr;
    embed_word nr_len = IkeV.keymat.nr_len;
    IkeV.ok = EMBED_FALSE;
    if (!sk_d || !ni || !nr || !IkeV.out.buf || IkeV.out.cap == 0)
    {
        return;
    }
    if (ni_len > PROTOCORE_IKE_NONCE_MAX || nr_len > PROTOCORE_IKE_NONCE_MAX || dh_len > PROTOCORE_IKE_X25519_LEN)
    {
        return;
    }

    embed_u8 seed[PROTOCORE_IKE_X25519_LEN + 2 * PROTOCORE_IKE_NONCE_MAX];
    embed_word o = 0;
    if (dh_secret && dh_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed, .src = dh_secret, .bytes = dh_len);
        o = dh_len;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + o, .src = ni, .bytes = ni_len);
    o += ni_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + o, .src = nr, .bytes = nr_len);
    o += nr_len;
    IkeV.ok = ike_prf_plus(IkeV.work, sk_d, IkeV.keymat.sk_d_len, seed, o, IkeV.out.buf, IkeV.out.cap);
}

// SK_d, SK_pi and SK_pr take the PRF's preferred key length (sec 2.13). The cipher key takes the Key
// Length attribute, plus the 4-octet salt for AES-GCM (RFC 5282 sec 7.1).
static embed_bool ike_suite_keylengths(const IkeSuite *suite, IkeKeyLengths *out)
{
    if (!suite)
    {
        return EMBED_FALSE;
    }
    if (suite->prf != IKE_PRF_HMAC_SHA2_256) // the only PRF this schedule implements
    {
        return EMBED_FALSE;
    }

    out->sk_d = PROTOCORE_IKE_PRF_LEN;
    out->sk_p = PROTOCORE_IKE_PRF_LEN;

    if (suite->integ == 0)
    {
        out->sk_a = 0;
    }
    else if (suite->integ == IKE_INTEG_HMAC_SHA2_256_128)
    {
        out->sk_a = 32; // the hash output length (RFC 4868 sec 2.1.1)
    }
    else
    {
        return EMBED_FALSE;
    }

    if (suite->encr_keylen <= 0 || (suite->encr_keylen % 8) != 0)
    {
        return EMBED_FALSE;
    }
    embed_word ek = (embed_word)(suite->encr_keylen / 8);
    if (suite->encr == IKE_ENCR_AES_GCM_16)
    {
        ek += PROTOCORE_IKE_GCM_SALT_LEN;
    }
    if (ek > PROTOCORE_IKE_SK_MAX)
    {
        return EMBED_FALSE;
    }
    out->sk_e = ek;
    return EMBED_TRUE;
}

void protocore_ike_suite_keylengths(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = IkeV.keymat.lens != EMBED_NULL && ike_suite_keylengths(IkeV.keymat.suite, IkeV.keymat.lens);
}

// ---------------------------------------------------------------------------
// The Encrypted payload's AEAD (RFC 5282)
// ---------------------------------------------------------------------------

// The nonce is the salt concatenated with the IV, in that order (RFC 5282 sec 4).
static void ike_gcm_nonce(embed_u8 nonce[IDEMIP_AEAD_NONCE_LEN], const embed_u8 *salt, const embed_u8 *iv)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce, .src = salt, .bytes = PROTOCORE_IKE_GCM_SALT_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce + PROTOCORE_IKE_GCM_SALT_LEN, .src = iv,
               .bytes = PROTOCORE_IKE_GCM_IV_LEN);
}

// The Ciphertext field is the ciphertext followed by the Authentication Tag (RFC 5282 sec 3.2).
static embed_bool ike_sk_aead_seal(const embed_u8 *key, const embed_u8 *salt, const embed_u8 *iv, const embed_u8 *aad,
                                   embed_word aad_len, const embed_u8 *pt, embed_word pt_len, embed_u8 *out)
{
    if (!key || !salt || !iv || !out || (pt_len && !pt) || (aad_len && !aad))
    {
        return EMBED_FALSE;
    }
    embed_u8 nonce[IDEMIP_AEAD_NONCE_LEN];
    ike_gcm_nonce(nonce, salt, iv);
    // A fresh IV per message makes the context single use: init, seal once, wipe. A full secure pool or a key that
    // does not load gives FALSE.
    embed_u8 *gcm =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES, protocore_secure_owner());
    if (gcm == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    (void)aes_gcm.key(gcm, key, IDEMIP_AES256_KEY_LEN); // the key length is right
    const AeadRecord record = {.nonce = nonce,
                               .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                               .aad = aad,
                               .aad_len = aad_len,
                               .in = pt,
                               .len = pt_len,
                               .out = out};
    const embed_bool ok = aes_gcm.seal(gcm, &record, out + pt_len);
    mmgr_buf_zero(gcm, IDEMIP_AES_GCM_WORK_BYTES);
    protocore_secure_guard()->buf_release(gcm, protocore_secure_owner());
    return ok;
}

static embed_bool ike_sk_aead_open(const embed_u8 *key, const embed_u8 *salt, const embed_u8 *iv, const embed_u8 *aad,
                                   embed_word aad_len, const embed_u8 *ct, embed_word ct_len, const embed_u8 *icv,
                                   embed_u8 *out)
{
    if (!key || !salt || !iv || !icv || !out || (ct_len && !ct) || (aad_len && !aad))
    {
        return EMBED_FALSE;
    }
    embed_u8 nonce[IDEMIP_AEAD_NONCE_LEN];
    ike_gcm_nonce(nonce, salt, iv);
    // A full secure pool or a key that does not load gives FALSE, as a tag that does not match does.
    embed_u8 *gcm =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES, protocore_secure_owner());
    if (gcm == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    (void)aes_gcm.key(gcm, key, IDEMIP_AES256_KEY_LEN); // the key length is right
    const AeadRecord record = {.nonce = nonce,
                               .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                               .aad = aad,
                               .aad_len = aad_len,
                               .in = ct,
                               .len = ct_len,
                               .out = out};
    const embed_bool ok = aes_gcm.open(gcm, &record, icv);
    mmgr_buf_zero(gcm, IDEMIP_AES_GCM_WORK_BYTES);
    protocore_secure_guard()->buf_release(gcm, protocore_secure_owner());
    return ok;
}

void protocore_ike_sk_aead_seal(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_sk_aead_seal(IkeV.sk.key, IkeV.sk.salt, IkeV.sk.iv, IkeV.sk.aad, IkeV.sk.aad_len, IkeV.sk.pt,
                               IkeV.sk.pt_len, IkeV.out.buf);
}

void protocore_ike_sk_aead_open(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_sk_aead_open(IkeV.sk.key, IkeV.sk.salt, IkeV.sk.iv, IkeV.sk.aad, IkeV.sk.aad_len, IkeV.sk.ct,
                               IkeV.sk.ct_len, IkeV.sk.icv, IkeV.out.buf);
}

// ---------------------------------------------------------------------------
// The Diffie-Hellman exchange (RFC 7296 sec 3.4, RFC 8031)
// ---------------------------------------------------------------------------

// One scalar multiplication, out of a borrow taken and released per call. The entries below take
// only their operands. Thus the bytes the curve runs in are this file's.
static embed_bool ike_x25519(embed_bool base, const embed_u8 *scalar, const embed_u8 *point, embed_u8 *out)
{
    embed_u8 *const curve_work =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_X25519_WORK_BYTES, protocore_secure_owner());
    if (curve_work == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    embed_bool ok = EMBED_TRUE;
    if (base)
    {
        x25519.public_key(curve_work, scalar, out);
    }
    else
    {
        ok = x25519.shared(curve_work, scalar, point, out);
    }
    protocore_secure_guard()->buf_release(curve_work, protocore_secure_owner());
    return ok;
}

// Group 31: the Key Exchange Data is X25519(private, base), 32 octets (RFC 8031 sec 3.1).
void protocore_ike_dh_public(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *our_priv = IkeV.ke.our_priv;
    embed_u8 *out = IkeV.out.buf;
    IkeV.n = 0;
    if (!our_priv || !out)
    {
        return;
    }
    if (IkeV.ke.dh_group == IKE_DH_CURVE25519)
    {
        if (IkeV.ke.our_priv_len != PROTOCORE_IKE_X25519_LEN || IkeV.out.cap < PROTOCORE_IKE_X25519_LEN)
        {
            return;
        }
        if (!ike_x25519(EMBED_TRUE, our_priv, EMBED_NULL, out))
        {
            return;
        }
        IkeV.n = PROTOCORE_IKE_X25519_LEN;
    }
    // Groups 19 and 14 are a later increment.
}

// Group 31: g^ir is X25519(private, the peer's Key Exchange Data), used directly (RFC 8031 sec 2).
static embed_word ike_dh_compute(embed_u16 group, const embed_u8 *our_priv, embed_word priv_len,
                                 const embed_u8 *peer_pub, embed_word pub_len, embed_u8 *out, embed_word out_cap)
{
    if (!our_priv || !peer_pub || !out)
    {
        return 0;
    }
    if (group == IKE_DH_CURVE25519)
    {
        if (priv_len != PROTOCORE_IKE_X25519_LEN || pub_len != PROTOCORE_IKE_X25519_LEN ||
            out_cap < PROTOCORE_IKE_X25519_LEN)
        {
            return 0;
        }
        if (!ike_x25519(EMBED_FALSE, our_priv, peer_pub, out))
        {
            return 0;
        }
        return PROTOCORE_IKE_X25519_LEN;
    }
    return 0;
}

void protocore_ike_dh_compute(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_dh_compute(IkeV.ke.dh_group, IkeV.ke.our_priv, IkeV.ke.our_priv_len, IkeV.ke.peer_pub,
                            IkeV.ke.peer_pub_len, IkeV.out.buf, IkeV.out.cap);
}

// ---------------------------------------------------------------------------
// Authentication of the IKE SA (RFC 7296 sec 2.15, RFC 7427)
// ---------------------------------------------------------------------------

// AUTH = prf( prf(Shared Secret, "Key Pad for IKEv2"), SignedOctets ) where SignedOctets is
// RealMessage | NonceData | MACedID and MACedID = prf(SK_p, RestOfIDPayload).
// Each input holds an address: the public entry tests them, and the handshake passes its own buffers.
static void ike_auth_psk(embed_u8 *work, const embed_u8 *psk, embed_word psk_len, const embed_u8 *real_msg,
                         embed_word real_len, const embed_u8 *peer_nonce, embed_word nonce_len, const embed_u8 *sk_p,
                         embed_word sk_p_len, const embed_u8 *id_body, embed_word id_body_len, embed_u8 *out)
{
    embed_u8 macid[PROTOCORE_IKE_AUTH_LEN];
    sha256.hmac_begin(work, sk_p, sk_p_len);
    sha256.take(work, id_body, id_body_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = macid, .at = sha256.hmac_finish(work),
               .size = (embed_word)IDEMIP_SHA256_LEN);

    embed_u8 keypad[PROTOCORE_IKE_AUTH_LEN];
    static const char pad[] = PROTOCORE_IKE_PSK_PAD; // 17 characters: the MAC does not take the NUL
    sha256.hmac_begin(work, psk, psk_len);
    sha256.take(work, (const embed_u8 *)pad, EMBED_SIZEOF(pad) - 1);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = keypad, .at = sha256.hmac_finish(work),
               .size = (embed_word)IDEMIP_SHA256_LEN);

    // Streamed. Thus RealMessage is never copied again.
    sha256.hmac_begin(work, keypad, EMBED_SIZEOF(keypad));
    sha256.take(work, real_msg, real_len);
    sha256.take(work, peer_nonce, nonce_len);
    sha256.take(work, macid, EMBED_SIZEOF(macid));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha256.hmac_finish(work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
}

void protocore_ike_auth_psk(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = IkeV.out.cap >= PROTOCORE_IKE_AUTH_LEN && IkeV.auth.psk && IkeV.auth.real_msg && IkeV.auth.peer_nonce &&
              IkeV.auth.sk_p && IkeV.id.id_body && IkeV.out.buf;
    if (IkeV.ok)
    {
        ike_auth_psk(IkeV.work, IkeV.auth.psk, IkeV.auth.psk_len, IkeV.auth.real_msg, IkeV.auth.real_len,
                     IkeV.auth.peer_nonce, IkeV.auth.peer_nonce_len, IkeV.auth.sk_p, IkeV.auth.sk_p_len,
                     IkeV.id.id_body, IkeV.id.id_body_len, IkeV.out.buf);
    }
}

// SignedOctets = RealMessage | NonceData | MACedID, assembled whole because a signer hashes it whole.
static embed_word ike_signed_octets(embed_u8 *work, embed_u8 *scratch, embed_word cap, const embed_u8 *real,
                                    embed_word real_len, const embed_u8 *nonce, embed_word nonce_len,
                                    const embed_u8 *sk_p, embed_word sk_p_len, const embed_u8 *id_body,
                                    embed_word id_body_len)
{
    if (!scratch || !real || !nonce || !sk_p || !id_body)
    {
        return 0;
    }
    embed_word total = real_len + nonce_len + PROTOCORE_IKE_AUTH_LEN;
    if (total > cap)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = scratch, .src = real, .bytes = real_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = scratch + real_len, .src = nonce, .bytes = nonce_len);
    sha256.hmac_begin(work, sk_p, sk_p_len);
    sha256.take(work, id_body, id_body_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = scratch + real_len + nonce_len, .at = sha256.hmac_finish(work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    return total;
}

void protocore_ike_signed_octets(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_signed_octets(IkeV.work, IkeV.auth.scratch, IkeV.auth.scratch_cap, IkeV.auth.real_msg,
                               IkeV.auth.real_len, IkeV.auth.peer_nonce, IkeV.auth.peer_nonce_len, IkeV.auth.sk_p,
                               IkeV.auth.sk_p_len, IkeV.id.id_body, IkeV.id.id_body_len);
}

EMBED_STATIC_ASSERT(PROTOCORE_RSA_KEY_BYTES * 8u <= IDEMIP_RSA_BITS_MAX,
                    "IDEMIP_RSA_BITS_MAX must cover PROTOCORE_RSA_KEY_BYTES: raise it in idemip_capabilities.h");

// The working set of one signature or of one check of a signature, from the secure pool. A full pool gives EMBED_NULL.
static embed_u8 *ike_signature_cell(embed_word size)
{
    return (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(size, protocore_secure_owner());
}

// Zero the working set and give it back.
static void ike_signature_end(embed_u8 *cell)
{
    protocore_secure_guard()->buf_release(cell, protocore_secure_owner());
}

// The signer hashes the assembled octets with SHA-256 itself (RFC 7427 sec 3).
void protocore_ike_auth_sign_ecdsa_p256(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = EMBED_FALSE;
    if (!IkeV.out.buf || IkeV.out.cap < PROTOCORE_IKE_ECDSA_P256_SIG_LEN || !IkeV.auth.priv)
    {
        return;
    }
    embed_word n = ike_signed_octets(IkeV.work, IkeV.auth.scratch, IkeV.auth.scratch_cap, IkeV.auth.real_msg,
                                     IkeV.auth.real_len, IkeV.auth.peer_nonce, IkeV.auth.peer_nonce_len, IkeV.auth.sk_p,
                                     IkeV.auth.sk_p_len, IkeV.id.id_body, IkeV.id.id_body_len);
    if (n == 0)
    {
        return;
    }
    embed_u8 *const cell = ike_signature_cell(IDEMIP_ECDSA_P256_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return;
    }
    IkeV.ok = ecdsa_p256.sign(cell, IkeV.auth.priv, IkeV.auth.scratch, n, IkeV.out.buf);
    ike_signature_end(cell);
}

void protocore_ike_auth_verify_ecdsa_p256(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = EMBED_FALSE;
    if (!IkeV.auth.pub || !IkeV.auth.sig)
    {
        return;
    }
    embed_word n = ike_signed_octets(IkeV.work, IkeV.auth.scratch, IkeV.auth.scratch_cap, IkeV.auth.real_msg,
                                     IkeV.auth.real_len, IkeV.auth.peer_nonce, IkeV.auth.peer_nonce_len, IkeV.auth.sk_p,
                                     IkeV.auth.sk_p_len, IkeV.id.id_body, IkeV.id.id_body_len);
    if (n == 0)
    {
        return;
    }
    embed_u8 *const cell = ike_signature_cell(IDEMIP_ECDSA_P256_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return;
    }
    IkeV.ok = ecdsa_p256.verify(cell, IkeV.auth.pub, IkeV.auth.scratch, n, IkeV.auth.sig);
    ike_signature_end(cell);
}

// Auth Method 1, RSA Digital Signature: RSASSA-PKCS1-v1_5 over the same octets (RFC 7296 sec 3.8).
void protocore_ike_auth_verify_rsa_sha256(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = EMBED_FALSE;
    if (!IkeV.auth.rsa_n || !IkeV.auth.rsa_e || !IkeV.auth.sig)
    {
        return;
    }
    embed_word n = ike_signed_octets(IkeV.work, IkeV.auth.scratch, IkeV.auth.scratch_cap, IkeV.auth.real_msg,
                                     IkeV.auth.real_len, IkeV.auth.peer_nonce, IkeV.auth.peer_nonce_len, IkeV.auth.sk_p,
                                     IkeV.auth.sk_p_len, IkeV.id.id_body, IkeV.id.id_body_len);
    if (n == 0)
    {
        return;
    }
    embed_u8 *const cell = ike_signature_cell(IDEMIP_RSA_VERIFY_BYTES);
    if (cell == EMBED_NULL)
    {
        return;
    }
    // The key has the form that ikev2.h states: a modulus of PROTOCORE_RSA_KEY_BYTES and an exponent of 4 octets.
    const RsaKey key = {.modulus = IkeV.auth.rsa_n,
                        .modulus_len = PROTOCORE_RSA_KEY_BYTES,
                        .exponent = IkeV.auth.rsa_e,
                        .exponent_len = 4u};
    const RsaMessage message = {.text = IkeV.auth.scratch, .len = n, .digest = IDEMIP_SHA256_LEN};
    IkeV.ok = rsa.pkcs1_verify(cell, &key, &message, IkeV.auth.sig, IkeV.auth.sig_len);
    ike_signature_end(cell);
}

// ---------------------------------------------------------------------------
// IKE_SA_INIT message assembly (RFC 7296 sec 1.2)
// ---------------------------------------------------------------------------

// HDR, SA, KE, Nonce with the chain's Next Payload fields and the header Length all set.
static embed_word ike_sa_init_build(embed_u8 *buf, embed_word cap, const embed_u8 *init_spi, const embed_u8 *resp_spi,
                                    embed_u32 msg_id, embed_bool is_response, embed_u8 proposal_num,
                                    const IkeTransform *transforms, embed_u8 num_transforms, embed_u16 dh_group,
                                    const embed_u8 *ke_data, embed_word ke_len, const embed_u8 *nonce,
                                    embed_word nonce_len)
{
    if (!buf || !init_spi || !resp_spi || !transforms || num_transforms == 0 || (ke_len && !ke_data) ||
        (nonce_len && !nonce))
    {
        return 0;
    }

    IkeHeader h;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h.init_spi, .src = init_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h.resp_spi, .src = resp_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    h.next_payload = IKE_PL_SA;
    h.version = PROTOCORE_IKE_VERSION;
    h.exchange = IKE_SA_INIT;
    h.flags = is_response ? PROTOCORE_IKE_FLAG_RESPONSE : PROTOCORE_IKE_FLAG_INITIATOR;
    h.message_id = msg_id;
    h.length = 0; // patched once the payloads are down

    embed_word off = ike_hdr_build(buf, cap, &h);
    if (off == 0)
    {
        return 0;
    }
    // SPI Size is zero in an initial IKE SA negotiation: the SPI is in the header (sec 3.3.1).
    embed_word n = ike_sa_build(buf + off, cap - off, IKE_PL_KE, proposal_num, IKE_PROTO_IKE, EMBED_NULL, 0, transforms,
                                num_transforms);
    if (n == 0)
    {
        return 0;
    }
    off += n;
    n = ike_ke_build(buf + off, cap - off, IKE_PL_NONCE, dh_group, ke_data, ke_len);
    if (n == 0)
    {
        return 0;
    }
    off += n;
    n = ike_nonce_build(buf + off, cap - off, IKE_PL_NONE, nonce, nonce_len);
    if (n == 0)
    {
        return 0;
    }
    off += n;

    ike_set_length(buf, cap, (embed_u32)off);
    return off;
}

void protocore_ike_sa_init_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_sa_init_build(IkeV.out.buf, IkeV.out.cap, IkeV.msg.init_spi, IkeV.msg.resp_spi, IkeV.msg.message_id,
                               IkeV.msg.is_response, IkeV.prop.proposal_num, IkeV.prop.transforms,
                               IkeV.prop.num_transforms, IkeV.ke.dh_group, IkeV.ke.our_pub, IkeV.ke.our_pub_len,
                               IkeV.sess.our_nonce, IkeV.sess.our_nonce_len);
}

// A Length that lies about the message fails closed.
static embed_bool ike_sa_init_parse(const embed_u8 *msg, embed_word len, IkeSaInitMsg *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));

    IkeHeader h;
    if (!ike_hdr_parse(msg, len, &h))
    {
        return EMBED_FALSE;
    }
    if (h.exchange != IKE_SA_INIT)
    {
        return EMBED_FALSE;
    }
    if (h.length < PROTOCORE_IKE_HDR_LEN || h.length > len)
    {
        return EMBED_FALSE;
    }

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->init_spi, .src = h.init_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->resp_spi, .src = h.resp_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    out->is_response = (h.flags & PROTOCORE_IKE_FLAG_RESPONSE) != 0;

    IkePayloadIter it;
    ike_payload_iter_init(&it, h.next_payload, msg + PROTOCORE_IKE_HDR_LEN, h.length - PROTOCORE_IKE_HDR_LEN);
    IkePayload pl;
    embed_bool have_sa = EMBED_FALSE;
    embed_bool have_ke = EMBED_FALSE;
    embed_bool have_nonce = EMBED_FALSE;
    while (ike_payload_next(&it, &pl))
    {
        if (pl.type == IKE_PL_SA && !have_sa)
        {
            have_sa = ike_sa_first_proposal(pl.body, pl.body_len, &out->proposal);
        }
        else if (pl.type == IKE_PL_KE && !have_ke)
        {
            IkeKeRef ke;
            have_ke = ike_ke_parse(pl.body, pl.body_len, &ke);
            out->dh_group = ke.dh_group;
            out->ke_data = ke.ke_data;
            out->ke_len = ke.ke_len;
        }
        else if (pl.type == IKE_PL_NONCE && !have_nonce)
        {
            out->nonce = pl.body; // a Nonce payload body is Nonce Data
            out->nonce_len = pl.body_len;
            have_nonce = EMBED_TRUE;
        }
    }
    return have_sa && have_ke && have_nonce;
}

void protocore_ike_sa_init_parse(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_sa_init_parse(IkeV.wire.msg, IkeV.wire.len, &IkeV.sa_init);
}

// ---------------------------------------------------------------------------
// SK-protected message assembly (RFC 7296 sec 3.14, RFC 5282)
// ---------------------------------------------------------------------------

// HDR | SK{ IV | AEAD(inner | Pad Length) | ICV }. The plaintext pads to nothing. Thus the trailer is
// the single Pad Length octet 0x00 (sec 3.14). The associated data is the header through the
// Encrypted payload's own header (RFC 5282 sec 5.1).
static embed_word ike_sk_message_build(embed_u8 *buf, embed_word cap, const embed_u8 *init_spi,
                                       const embed_u8 *resp_spi, embed_u32 msg_id, IkeExchange exchange, embed_u8 flags,
                                       IkePayloadType first_inner_type, const embed_u8 *inner, embed_word inner_len,
                                       const embed_u8 *key, const embed_u8 *salt, const embed_u8 *iv)
{
    if (!buf || !init_spi || !resp_spi || !key || !salt || !iv || (inner_len && !inner))
    {
        return 0;
    }

    embed_word pt_len = inner_len + 1;
    embed_word sk_len = PROTOCORE_IKE_PAYLOAD_HDR_LEN + PROTOCORE_IKE_GCM_IV_LEN + pt_len + PROTOCORE_IKE_AEAD_ICV_LEN;
    embed_word total = PROTOCORE_IKE_HDR_LEN + sk_len;
    if (total > 0xFFFF || cap < total)
    {
        return 0;
    }

    IkeHeader h;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h.init_spi, .src = init_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h.resp_spi, .src = resp_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    h.next_payload = IKE_PL_SK;
    h.version = PROTOCORE_IKE_VERSION;
    h.exchange = exchange;
    h.flags = flags;
    h.message_id = msg_id;
    h.length = (embed_u32)total;
    // The check above puts total, and thus the header, inside cap.
    (void)ike_hdr_build(buf, cap, &h);

    // The Encrypted payload's Next Payload is the type of the first embedded payload (sec 3.14).
    buf[IKE_SK_HDR_OFF + 0] = (embed_u8)first_inner_type;
    buf[IKE_SK_HDR_OFF + 1] = 0;
    put16(buf + IKE_SK_HDR_OFF + 2, (embed_u16)sk_len);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + IKE_SK_IV_OFF, .src = iv, .bytes = PROTOCORE_IKE_GCM_IV_LEN);
    if (inner_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + IKE_SK_CT_OFF, .src = inner, .bytes = inner_len);
    }
    buf[IKE_SK_CT_OFF + inner_len] = 0x00; // Pad Length: no padding octets

    // The inner payloads are in the clear in buf until the seal. A seal that fails wipes them, and gives no message.
    if (!ike_sk_aead_seal(key, salt, iv, buf, IKE_SK_IV_OFF, buf + IKE_SK_CT_OFF, pt_len, buf + IKE_SK_CT_OFF))
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0, .bytes = total);
        return 0;
    }
    return total;
}

// In IKE_AUTH the initiator sends the request and the responder the response. Thus the flag is exactly
// I for a request and R for a response.
static embed_word ike_auth_msg_build(embed_u8 *buf, embed_word cap, const embed_u8 *init_spi, const embed_u8 *resp_spi,
                                     embed_u32 msg_id, embed_bool is_response, IkePayloadType first_inner_type,
                                     const embed_u8 *inner, embed_word inner_len, const embed_u8 *key,
                                     const embed_u8 *salt, const embed_u8 *iv)
{
    embed_u8 flags = is_response ? PROTOCORE_IKE_FLAG_RESPONSE : PROTOCORE_IKE_FLAG_INITIATOR;
    return ike_sk_message_build(buf, cap, init_spi, resp_spi, msg_id, IKE_AUTH, flags, first_inner_type, inner,
                                inner_len, key, salt, iv);
}

void protocore_ike_auth_msg_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_auth_msg_build(IkeV.out.buf, IkeV.out.cap, IkeV.msg.init_spi, IkeV.msg.resp_spi, IkeV.msg.message_id,
                                IkeV.msg.is_response, IkeV.msg.first_inner_type, IkeV.msg.inner, IkeV.msg.inner_len,
                                IkeV.sk.key, IkeV.sk.salt, IkeV.sk.iv);
}

// Verify the ICV, decrypt in place, then strip Padding and Pad Length (sec 3.14).
static embed_bool ike_auth_msg_open(embed_u8 *msg, embed_word len, const embed_u8 *key, const embed_u8 *salt,
                                    IkeInnerRef *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    if (!msg || !key || !salt)
    {
        return EMBED_FALSE;
    }

    IkeHeader h;
    if (!ike_hdr_parse(msg, len, &h))
    {
        return EMBED_FALSE;
    }
    if (h.next_payload != IKE_PL_SK) // an Encrypted payload is the whole message body here
    {
        return EMBED_FALSE;
    }
    if (h.length < IKE_SK_CT_OFF || h.length > len)
    {
        return EMBED_FALSE;
    }

    // The Encrypted payload's own Payload Length bounds its body.
    embed_word sk_len = ((embed_word)msg[IKE_SK_HDR_OFF + 2] << 8) | msg[IKE_SK_HDR_OFF + 3];
    if (sk_len < PROTOCORE_IKE_PAYLOAD_HDR_LEN + PROTOCORE_IKE_GCM_IV_LEN + 1 + PROTOCORE_IKE_AEAD_ICV_LEN ||
        IKE_SK_HDR_OFF + sk_len > h.length)
    {
        return EMBED_FALSE;
    }

    const embed_u8 *ivp = msg + IKE_SK_IV_OFF;
    embed_u8 *ct = msg + IKE_SK_CT_OFF;
    embed_word ct_len = sk_len - PROTOCORE_IKE_PAYLOAD_HDR_LEN - PROTOCORE_IKE_GCM_IV_LEN - PROTOCORE_IKE_AEAD_ICV_LEN;
    const embed_u8 *icv = ct + ct_len;

    if (!ike_sk_aead_open(key, salt, ivp, msg, IKE_SK_IV_OFF, ct, ct_len, icv, ct))
    {
        return EMBED_FALSE;
    }

    embed_u8 pad_len = ct[ct_len - 1];
    if ((embed_word)pad_len + 1 > ct_len) // Padding plus Pad Length cannot exceed the plaintext
    {
        return EMBED_FALSE;
    }
    out->first_inner_type = (IkePayloadType)msg[IKE_SK_HDR_OFF];
    out->inner = ct;
    out->inner_len = ct_len - 1 - pad_len;
    return EMBED_TRUE;
}

void protocore_ike_auth_msg_open(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_auth_msg_open(IkeV.sk.msg, IkeV.sk.msg_len, IkeV.sk.key, IkeV.sk.salt, &IkeV.opened);
}

// ---------------------------------------------------------------------------
// The IKE SA's key material (RFC 7296 sec 2.14)
// ---------------------------------------------------------------------------

// Both peers feed the schedule the same SPIs and nonces. Thus both derive the same SK_* keys.
static embed_bool ike_sa_keys_from_init(IkeSa *sa, const embed_u8 *our_dh_priv, embed_word our_dh_priv_len,
                                        const embed_u8 *peer_ke, embed_word peer_ke_len, const embed_u8 *ni,
                                        embed_word ni_len, const embed_u8 *nr, embed_word nr_len)
{
    if (!sa || !our_dh_priv || !peer_ke || !ni || !nr)
    {
        return EMBED_FALSE;
    }
    IkeKeyLengths lens;
    if (!ike_suite_keylengths(&sa->suite, &lens))
    {
        return EMBED_FALSE;
    }

    embed_u8 shared[PROTOCORE_IKE_X25519_LEN]; // group 31 yields a 32-octet secret
    embed_word sh =
        ike_dh_compute(sa->suite.dh, our_dh_priv, our_dh_priv_len, peer_ke, peer_ke_len, shared, EMBED_SIZEOF(shared));
    if (sh == 0)
    {
        return EMBED_FALSE;
    }
    return ike_derive_keys(sa->work, shared, sh, ni, ni_len, nr, nr_len, sa->init_spi, sa->resp_spi, &lens, &sa->keys);
}

void protocore_ike_sa_keys_from_init(const embed_u8 *work)
{
    (void)work;
    IkeV.ok = ike_sa_keys_from_init(IkeV.sess.sa, IkeV.ke.our_priv, IkeV.ke.our_priv_len, IkeV.ke.peer_pub,
                                    IkeV.ke.peer_pub_len, IkeV.keymat.ni, IkeV.keymat.ni_len, IkeV.keymat.nr,
                                    IkeV.keymat.nr_len);
}

// ---------------------------------------------------------------------------
// The initiator's driver (RFC 7296 sec 1.2)
// ---------------------------------------------------------------------------

// The Responder's SPI is zero in the first message of an initial exchange (sec 2.6), and the
// Message ID of the IKE_SA_INIT pair is zero (sec 2.2).
void protocore_ike_initiator_start(const embed_u8 *work)
{
    (void)work;
    IkeHandshake *hs = IkeV.sess.hs;
    const embed_u8 *our_spi = IkeV.sess.our_spi;
    const embed_u8 *our_dh_priv = IkeV.ke.our_priv;
    const embed_u8 *our_dh_pub = IkeV.ke.our_pub;
    const embed_u8 *our_nonce = IkeV.sess.our_nonce;
    embed_word nonce_len = IkeV.sess.our_nonce_len;
    const IkeSuite *suite = IkeV.keymat.suite;
    IkeV.n = 0;
    if (!hs || !our_spi || !our_dh_priv || !our_dh_pub || !our_nonce || !suite || !IkeV.prop.transforms ||
        IkeV.prop.num_transforms == 0)
    {
        return;
    }
    if (nonce_len == 0 || nonce_len > PROTOCORE_IKE_NONCE_MAX)
    {
        return;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = hs, .val = 0, .bytes = EMBED_SIZEOF(*hs));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->sa.init_spi, .src = our_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    hs->sa.is_initiator = EMBED_TRUE;
    hs->sa.suite = *suite;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->our_dh_priv, .src = our_dh_priv, .bytes = PROTOCORE_IKE_X25519_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->our_nonce, .src = our_nonce, .bytes = nonce_len);
    hs->our_nonce_len = (embed_u16)nonce_len;

    embed_u8 zero_spi[PROTOCORE_IKE_SPI_LEN] = {0};
    embed_word n = ike_sa_init_build(IkeV.out.buf, IkeV.out.cap, our_spi, zero_spi, 0, EMBED_FALSE, 1,
                                     IkeV.prop.transforms, IkeV.prop.num_transforms, suite->dh, our_dh_pub,
                                     PROTOCORE_IKE_X25519_LEN, our_nonce, nonce_len);
    if (n == 0 || n > PROTOCORE_IKE_MSG_MAX) // RealMessage1 has to fit the stored copy (sec 2.15)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->init_msg, .src = IkeV.out.buf, .bytes = n);
    hs->init_msg_len = (embed_u16)n;
    hs->state = IKE_ST_SA_INIT_SENT;
    IkeV.n = n;
}

// The response must carry the R flag, echo our Initiator's SPI, and offer the group we proposed.
void protocore_ike_initiator_on_sa_init(const embed_u8 *work)
{
    (void)work;
    IkeHandshake *hs = IkeV.sess.hs;
    const embed_u8 *resp = IkeV.wire.msg;
    embed_word resp_len = IkeV.wire.len;
    IkeV.ok = EMBED_FALSE;
    if (!hs || !resp || hs->state != IKE_ST_SA_INIT_SENT)
    {
        return;
    }

    IkeSaInitMsg m;
    if (!ike_sa_init_parse(resp, resp_len, &m))
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    if (!m.is_response ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = m.init_spi, .other = hs->sa.init_spi,
                   .bytes = PROTOCORE_IKE_SPI_LEN) != 0 ||
        m.dh_group != hs->sa.suite.dh)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->sa.resp_spi, .src = m.resp_spi, .bytes = PROTOCORE_IKE_SPI_LEN);

    // The handshake keeps Nr. The initiator verifies the AUTH of the responder over it later (sec 2.15).
    if (m.nonce_len == 0 || m.nonce_len > PROTOCORE_IKE_NONCE_MAX)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->peer_nonce, .src = m.nonce, .bytes = m.nonce_len);
    hs->peer_nonce_len = (embed_u16)m.nonce_len;

    // RealMessage2 is the octets the responder signs (sec 2.15).
    if (resp_len > PROTOCORE_IKE_MSG_MAX)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->resp_msg, .src = resp, .bytes = resp_len);
    hs->resp_msg_len = (embed_u16)resp_len;

    // For the initiator Ni is ours and Nr is the responder's.
    if (!ike_sa_keys_from_init(&hs->sa, hs->our_dh_priv, PROTOCORE_IKE_X25519_LEN, m.ke_data, m.ke_len, hs->our_nonce,
                               hs->our_nonce_len, m.nonce, m.nonce_len))
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    hs->state = IKE_ST_SA_INIT_DONE;
    IkeV.ok = EMBED_TRUE;
}

// Find the ID payload that the caller names and the AUTH payload in a decrypted chain. The Auth Method must equal
// Shared Key Message Integrity Code, with a MAC of full length (sec 2.15, sec 3.8).
static embed_bool ike_find_id_auth(IkePayloadType first, const embed_u8 *inner, embed_word inner_len,
                                   IkePayloadType id_type, const embed_u8 **id_body, embed_word *id_body_len,
                                   const embed_u8 **authdata, embed_word *authdata_len)
{
    IkePayloadIter it;
    ike_payload_iter_init(&it, first, inner, inner_len);
    IkePayload pl;
    const embed_u8 *auth_body = EMBED_NULL;
    embed_word auth_body_len = 0;
    *id_body = EMBED_NULL;
    *id_body_len = 0;
    while (ike_payload_next(&it, &pl))
    {
        if (pl.type == id_type && !*id_body)
        {
            *id_body = pl.body;
            *id_body_len = pl.body_len;
        }
        else if (pl.type == IKE_PL_AUTH && !auth_body)
        {
            auth_body = pl.body;
            auth_body_len = pl.body_len;
        }
    }
    IkeAuthRef a;
    if (!*id_body || !auth_body || !ike_auth_parse(auth_body, auth_body_len, &a) || a.auth_method != IKE_AUTH_PSK ||
        a.auth_len != PROTOCORE_IKE_AUTH_LEN)
    {
        return EMBED_FALSE;
    }
    *authdata = a.auth_data;
    *authdata_len = a.auth_len;
    return EMBED_TRUE;
}

// SK{ IDi, AUTH } keyed by SK_ei, whose 4-octet tail is the salt (RFC 5282 sec 7.1). The AUTH covers
// RealMessage1 | NonceRData | prf(SK_pi, RestOfInitIDPayload) (sec 2.15).
void protocore_ike_initiator_build_auth_psk(const embed_u8 *work)
{
    (void)work;
    IkeHandshake *hs = IkeV.sess.hs;
    const embed_u8 *idi_data = IkeV.pl.data;
    embed_word idi_len = IkeV.pl.data_len;
    const embed_u8 *psk = IkeV.auth.psk;
    const embed_u8 *iv = IkeV.sk.iv;
    IkeV.n = 0;
    if (!hs || !idi_data || !psk || !iv || !IkeV.out.buf)
    {
        return;
    }
    if (hs->state != IKE_ST_SA_INIT_DONE)
    {
        return;
    }

    embed_u8 inner[PROTOCORE_IKE_MSG_MAX];
    embed_word idn = ike_id_build(inner, EMBED_SIZEOF(inner), IKE_PL_AUTH, IkeV.id.id_type, idi_data, idi_len);
    if (idn == 0)
    {
        return;
    }
    // RestOfInitIDPayload is the ID payload minus its generic header (sec 2.15).
    const embed_u8 *idi_body = inner + PROTOCORE_IKE_PAYLOAD_HDR_LEN;
    embed_word idi_body_len = idn - PROTOCORE_IKE_PAYLOAD_HDR_LEN;
    embed_u8 auth[PROTOCORE_IKE_AUTH_LEN];
    ike_auth_psk(hs->sa.work, psk, IkeV.auth.psk_len, hs->init_msg, hs->init_msg_len, hs->peer_nonce,
                 hs->peer_nonce_len, hs->sa.keys.sk_pi, hs->sa.keys.sk_p_len, idi_body, idi_body_len, auth);
    embed_word an =
        ike_auth_build(inner + idn, EMBED_SIZEOF(inner) - idn, IKE_PL_NONE, IKE_AUTH_PSK, auth, EMBED_SIZEOF(auth));
    if (an == 0)
    {
        return;
    }

    embed_word n =
        ike_auth_msg_build(IkeV.out.buf, IkeV.out.cap, hs->sa.init_spi, hs->sa.resp_spi, 1, EMBED_FALSE, IKE_PL_IDI,
                           inner, idn + an, hs->sa.keys.sk_ei, hs->sa.keys.sk_ei + PROTOCORE_IKE_AEAD_KEY_LEN, iv);
    if (n == 0)
    {
        return;
    }
    hs->state = IKE_ST_AUTH_SENT;
    IkeV.n = n;
}

// The responder's AUTH covers RealMessage2 | NonceIData | prf(SK_pr, RestOfRespIDPayload) (sec 2.15).
void protocore_ike_initiator_on_auth_psk(const embed_u8 *work)
{
    (void)work;
    IkeHandshake *hs = IkeV.sess.hs;
    const embed_u8 *resp = IkeV.wire.msg;
    embed_word resp_len = IkeV.wire.len;
    const embed_u8 *psk = IkeV.auth.psk;
    IkeV.ok = EMBED_FALSE;
    if (!hs || !resp || !psk || hs->state != IKE_ST_AUTH_SENT)
    {
        return;
    }
    if (resp_len == 0 || resp_len > PROTOCORE_IKE_MSG_MAX)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }

    // An open decrypts in place. Thus the call copies the received message first. SK_er carries the traffic from the
    // responder to the initiator (sec 2.14).
    embed_u8 buf[PROTOCORE_IKE_MSG_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = resp, .bytes = resp_len);
    IkeInnerRef opened;
    const embed_u8 *idr_body = EMBED_NULL;
    const embed_u8 *authdata = EMBED_NULL;
    embed_word idr_body_len = 0;
    embed_word authdata_len = 0;
    if (!ike_auth_msg_open(buf, resp_len, hs->sa.keys.sk_er, hs->sa.keys.sk_er + PROTOCORE_IKE_AEAD_KEY_LEN, &opened) ||
        !ike_find_id_auth(opened.first_inner_type, opened.inner, opened.inner_len, IKE_PL_IDR, &idr_body, &idr_body_len,
                          &authdata, &authdata_len))
    {
        hs->state = IKE_ST_FAILED;
        return;
    }

    embed_u8 expect[PROTOCORE_IKE_AUTH_LEN];
    ike_auth_psk(hs->sa.work, psk, IkeV.auth.psk_len, hs->resp_msg, hs->resp_msg_len, hs->our_nonce, hs->our_nonce_len,
                 hs->sa.keys.sk_pr, hs->sa.keys.sk_p_len, idr_body, idr_body_len, expect);
    if (!span.eq(expect, authdata, PROTOCORE_IKE_AUTH_LEN))
    {
        hs->state = IKE_ST_FAILED;
        return;
    }

    hs->state = IKE_ST_ESTABLISHED;
    IkeV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The responder's driver (RFC 7296 sec 1.2)
// ---------------------------------------------------------------------------

// The fields of the handshake keep the same sense in each role. The request is init_msg, as RealMessage1. Our response
// is resp_msg, as RealMessage2. Nr is our_nonce, and Ni is peer_nonce.
void protocore_ike_responder_on_sa_init(const embed_u8 *work)
{
    (void)work;
    IkeHandshake *hs = IkeV.sess.hs;
    const embed_u8 *req = IkeV.wire.msg;
    embed_word req_len = IkeV.wire.len;
    const embed_u8 *our_spi = IkeV.sess.our_spi;
    const embed_u8 *our_dh_priv = IkeV.ke.our_priv;
    const embed_u8 *our_dh_pub = IkeV.ke.our_pub;
    const embed_u8 *our_nonce = IkeV.sess.our_nonce;
    embed_word nonce_len = IkeV.sess.our_nonce_len;
    const IkeSuite *suite = IkeV.keymat.suite;
    IkeV.n = 0;
    if (!hs || !req || !our_spi || !our_dh_priv || !our_dh_pub || !our_nonce || !suite || !IkeV.prop.transforms ||
        IkeV.prop.num_transforms == 0)
    {
        return;
    }
    if (nonce_len == 0 || nonce_len > PROTOCORE_IKE_NONCE_MAX || req_len > PROTOCORE_IKE_MSG_MAX)
    {
        return;
    }

    IkeSaInitMsg m;
    if (!ike_sa_init_parse(req, req_len, &m))
    {
        return;
    }
    // A request has the R flag clear and must offer the group we accept (sec 3.4).
    if (m.is_response || m.dh_group != suite->dh || m.nonce_len == 0 || m.nonce_len > PROTOCORE_IKE_NONCE_MAX)
    {
        return;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = hs, .val = 0, .bytes = EMBED_SIZEOF(*hs));
    hs->sa.is_initiator = EMBED_FALSE;
    hs->sa.suite = *suite;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->sa.init_spi, .src = m.init_spi,
               .bytes = PROTOCORE_IKE_SPI_LEN); // the initiator's SPI, echoed
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->sa.resp_spi, .src = our_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->our_dh_priv, .src = our_dh_priv, .bytes = PROTOCORE_IKE_X25519_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->our_nonce, .src = our_nonce, .bytes = nonce_len);
    hs->our_nonce_len = (embed_u16)nonce_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->peer_nonce, .src = m.nonce, .bytes = m.nonce_len);
    hs->peer_nonce_len = (embed_u16)m.nonce_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->init_msg, .src = req, .bytes = req_len);
    hs->init_msg_len = (embed_u16)req_len;

    embed_word n = ike_sa_init_build(IkeV.out.buf, IkeV.out.cap, m.init_spi, our_spi, 0, EMBED_TRUE, 1,
                                     IkeV.prop.transforms, IkeV.prop.num_transforms, suite->dh, our_dh_pub,
                                     PROTOCORE_IKE_X25519_LEN, our_nonce, nonce_len);
    if (n == 0 || n > PROTOCORE_IKE_MSG_MAX)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->resp_msg, .src = IkeV.out.buf, .bytes = n);
    hs->resp_msg_len = (embed_u16)n;

    // For the responder Ni is the peer's and Nr is ours.
    if (!ike_sa_keys_from_init(&hs->sa, our_dh_priv, PROTOCORE_IKE_X25519_LEN, m.ke_data, m.ke_len, hs->peer_nonce,
                               hs->peer_nonce_len, hs->our_nonce, hs->our_nonce_len))
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    hs->state = IKE_ST_SA_INIT_DONE;
    IkeV.n = n;
}

// Verify SK{ IDi, AUTH } keyed by SK_ei, then emit SK{ IDr, AUTH } keyed by SK_er (sec 2.14, 2.15).
void protocore_ike_responder_on_auth_psk(const embed_u8 *work)
{
    (void)work;
    IkeHandshake *hs = IkeV.sess.hs;
    const embed_u8 *req = IkeV.wire.msg;
    embed_word req_len = IkeV.wire.len;
    const embed_u8 *psk = IkeV.auth.psk;
    embed_word psk_len = IkeV.auth.psk_len;
    const embed_u8 *idr_data = IkeV.pl.data;
    embed_word idr_len = IkeV.pl.data_len;
    const embed_u8 *iv = IkeV.sk.iv;
    IkeV.n = 0;
    if (!hs || !req || !psk || !idr_data || !iv || !IkeV.out.buf)
    {
        return;
    }
    if (hs->state != IKE_ST_SA_INIT_DONE || hs->sa.is_initiator)
    {
        return;
    }
    if (req_len == 0 || req_len > PROTOCORE_IKE_MSG_MAX)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }

    embed_u8 buf[PROTOCORE_IKE_MSG_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = req, .bytes = req_len);
    IkeInnerRef opened;
    const embed_u8 *idi_body = EMBED_NULL;
    const embed_u8 *authdata = EMBED_NULL;
    embed_word idi_body_len = 0;
    embed_word authdata_len = 0;
    if (!ike_auth_msg_open(buf, req_len, hs->sa.keys.sk_ei, hs->sa.keys.sk_ei + PROTOCORE_IKE_AEAD_KEY_LEN, &opened) ||
        !ike_find_id_auth(opened.first_inner_type, opened.inner, opened.inner_len, IKE_PL_IDI, &idi_body, &idi_body_len,
                          &authdata, &authdata_len))
    {
        hs->state = IKE_ST_FAILED;
        return;
    }

    // The initiator's AUTH covers RealMessage1 | NonceRData | prf(SK_pi, RestOfInitIDPayload).
    embed_u8 expect[PROTOCORE_IKE_AUTH_LEN];
    ike_auth_psk(hs->sa.work, psk, psk_len, hs->init_msg, hs->init_msg_len, hs->our_nonce, hs->our_nonce_len,
                 hs->sa.keys.sk_pi, hs->sa.keys.sk_p_len, idi_body, idi_body_len, expect);
    if (!span.eq(expect, authdata, PROTOCORE_IKE_AUTH_LEN))
    {
        hs->state = IKE_ST_FAILED;
        return;
    }

    // Ours covers RealMessage2 | NonceIData | prf(SK_pr, RestOfRespIDPayload).
    embed_u8 rinner[PROTOCORE_IKE_MSG_MAX];
    embed_word ridn = ike_id_build(rinner, EMBED_SIZEOF(rinner), IKE_PL_AUTH, IkeV.id.id_type, idr_data, idr_len);
    if (ridn == 0)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    embed_u8 rauth[PROTOCORE_IKE_AUTH_LEN];
    ike_auth_psk(hs->sa.work, psk, psk_len, hs->resp_msg, hs->resp_msg_len, hs->peer_nonce, hs->peer_nonce_len,
                 hs->sa.keys.sk_pr, hs->sa.keys.sk_p_len, rinner + PROTOCORE_IKE_PAYLOAD_HDR_LEN,
                 ridn - PROTOCORE_IKE_PAYLOAD_HDR_LEN, rauth);
    embed_word ran = ike_auth_build(rinner + ridn, EMBED_SIZEOF(rinner) - ridn, IKE_PL_NONE, IKE_AUTH_PSK, rauth,
                                    EMBED_SIZEOF(rauth));
    if (ran == 0)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    embed_word n =
        ike_auth_msg_build(IkeV.out.buf, IkeV.out.cap, hs->sa.init_spi, hs->sa.resp_spi, 1, EMBED_TRUE, IKE_PL_IDR,
                           rinner, ridn + ran, hs->sa.keys.sk_er, hs->sa.keys.sk_er + PROTOCORE_IKE_AEAD_KEY_LEN, iv);
    if (n == 0)
    {
        hs->state = IKE_ST_FAILED;
        return;
    }
    hs->state = IKE_ST_ESTABLISHED;
    IkeV.n = n;
}

// ---------------------------------------------------------------------------
// Exchanges over an established SA (RFC 7296 sec 1.3, sec 1.4)
// ---------------------------------------------------------------------------

// Our egress key is SK_ei when we are the original initiator and SK_er otherwise (sec 2.14). The I
// flag follows that role and the R flag follows the message (sec 3.1).
static embed_word ike_sk_send_build(const IkeSa *sa, embed_bool is_response, embed_u32 msg_id, IkeExchange exchange,
                                    IkePayloadType first_inner_type, const embed_u8 *inner, embed_word inner_len,
                                    const embed_u8 *iv, embed_u8 *out, embed_word out_cap)
{
    if (!sa || !iv || !out)
    {
        return 0;
    }
    const embed_u8 *key = sa->is_initiator ? sa->keys.sk_ei : sa->keys.sk_er;
    embed_u8 flags = (embed_u8)((sa->is_initiator ? PROTOCORE_IKE_FLAG_INITIATOR : 0) |
                                (is_response ? PROTOCORE_IKE_FLAG_RESPONSE : 0));
    return ike_sk_message_build(out, out_cap, sa->init_spi, sa->resp_spi, msg_id, exchange, flags, first_inner_type,
                                inner, inner_len, key, key + PROTOCORE_IKE_AEAD_KEY_LEN, iv);
}

// An INFORMATIONAL request with an empty Encrypted payload is a liveness check (sec 1.4).
void protocore_ike_informational_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_sk_send_build(IkeV.sess.sa, IkeV.msg.is_response, IkeV.msg.message_id, IKE_INFORMATIONAL,
                               IkeV.msg.first_inner_type, IkeV.msg.inner, IkeV.msg.inner_len, IkeV.sk.iv, IkeV.out.buf,
                               IkeV.out.cap);
}

void protocore_ike_create_child_sa_build(const embed_u8 *work)
{
    (void)work;
    IkeV.n = ike_sk_send_build(IkeV.sess.sa, IkeV.msg.is_response, IkeV.msg.message_id, IKE_CREATE_CHILD_SA,
                               IkeV.msg.first_inner_type, IkeV.msg.inner, IkeV.msg.inner_len, IkeV.sk.iv, IkeV.out.buf,
                               IkeV.out.cap);
}

// The ingress key is the peer's egress key: SK_er when the peer is the responder, SK_ei otherwise.
void protocore_ike_informational_open(const embed_u8 *work)
{
    (void)work;
    const IkeSa *sa = IkeV.sess.sa;
    IkeV.ok = EMBED_FALSE;
    if (!sa)
    {
        return;
    }
    const embed_u8 *key = sa->is_initiator ? sa->keys.sk_er : sa->keys.sk_ei;
    IkeV.ok = ike_auth_msg_open(IkeV.sk.msg, IkeV.sk.msg_len, key, key + PROTOCORE_IKE_AEAD_KEY_LEN, &IkeV.opened);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
IkeVars IkeV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IKEV2
