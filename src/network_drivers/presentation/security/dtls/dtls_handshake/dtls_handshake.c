// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dtls_handshake.c
 * @brief DTLS 1.3 handshake framing and reliability (RFC 9147 §5, §7). See dtls_handshake.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_DTLS

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_handshake/dtls_handshake.h"

#include "src/common.h" // span.eq: the compare in constant time
#include "src/sha256.h" // sha256: HMAC-SHA-256

static void put_u64(embed_u8 *p, embed_u64 v)
{
    for (int i = 0; i < 8; i++)
    {
        p[i] = (embed_u8)(v >> (8 * (7 - i)));
    }
}

static embed_u64 get_u64(const embed_u8 *p)
{
    embed_u64 v = 0;
    for (int i = 0; i < 8; i++)
    {
        v = (v << 8) | p[i];
    }
    return v;
}

// Merge the received byte range [lo, hi) into the reassembler's sorted, disjoint interval list,
// absorbing any overlapping or adjacent intervals. Returns -1 if there is no room to insert a new
// disjoint interval (the fragmentation is too scattered for the bounded list).
static int reasm_merge(DtlsHsReasm *r, embed_u32 lo, embed_u32 hi)
{
    embed_u8 n = r->range_count;
    embed_u8 i = 0;
    while (i < n)
    {
        // Disjoint (a gap on either side): keep and advance. Touching (hi == lo) merges so the
        // completion check can collapse contiguous fragments into a single [0, length) interval.
        if (r->range_hi[i] < lo || r->range_lo[i] > hi)
        {
            i++;
            continue;
        }
        if (r->range_lo[i] < lo)
        {
            lo = r->range_lo[i];
        }
        if (r->range_hi[i] > hi)
        {
            hi = r->range_hi[i];
        }
        for (embed_u8 j = i; j + 1 < n; j++) // remove interval i; re-check the one shifted into its slot
        {
            r->range_lo[j] = r->range_lo[j + 1];
            r->range_hi[j] = r->range_hi[j + 1];
        }
        n--;
    }
    if (n >= PROTOCORE_DTLS_HS_REASM_MAX_RANGES)
    {
        return -1;
    }
    embed_u8 k = n; // insert [lo, hi) keeping the list sorted by lo
    while (k > 0 && r->range_lo[k - 1] > lo)
    {
        r->range_lo[k] = r->range_lo[k - 1];
        r->range_hi[k] = r->range_hi[k - 1];
        k--;
    }
    r->range_lo[k] = lo;
    r->range_hi[k] = hi;
    r->range_count = (embed_u8)(n + 1);
    return 0;
}

// ---------------------------------------------------------------------------
// Handshake message header (RFC 9147 §5.2)
// ---------------------------------------------------------------------------

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_dtls_handshake_header_parse(const embed_u8 *work, const embed_u8 *p, embed_word len,
                                                 DtlsHsHeader *out)
{
    embed_word n = 0;
    (void)work;

    if (len < PROTOCORE_DTLS_HS_HDR_LEN)
    {
        return 0;
    }
    out->msg_type = p[0];
    out->length = ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | p[3];
    out->msg_seq = (embed_u16)(((embed_u16)p[4] << 8) | p[5]);
    out->frag_offset = ((embed_u32)p[6] << 16) | ((embed_u32)p[7] << 8) | p[8];
    out->frag_length = ((embed_u32)p[9] << 16) | ((embed_u32)p[10] << 8) | p[11];
    if (out->frag_offset + out->frag_length > out->length)
    {
        n = 0; // fragment falls outside the declared message
        return n;
    }
    if (PROTOCORE_DTLS_HS_HDR_LEN + out->frag_length > len)
    {
        n = 0; // fragment bytes truncated
        return n;
    }
    out->fragment = p + PROTOCORE_DTLS_HS_HDR_LEN;
    return PROTOCORE_DTLS_HS_HDR_LEN + out->frag_length;
}

embed_word protocore_dtls_handshake_frag_build(const embed_u8 *work, embed_u8 msg_type, embed_u16 msg_seq,
                                               embed_u32 full_len, embed_u32 frag_offset, const embed_u8 *frag,
                                               embed_u32 frag_len, embed_u8 *out, embed_word out_cap)
{
    embed_word n = 0;
    (void)work;

    if (full_len > 0xFFFFFF || frag_offset > 0xFFFFFF || frag_len > 0xFFFFFF)
    {
        n = 0; // uint24 fields
        return n;
    }
    if (frag_offset + frag_len > full_len)
    {
        return 0;
    }
    embed_word total = PROTOCORE_DTLS_HS_HDR_LEN + frag_len;
    if (total > out_cap)
    {
        return 0;
    }
    out[0] = msg_type;
    out[1] = (embed_u8)(full_len >> 16);
    out[2] = (embed_u8)(full_len >> 8);
    out[3] = (embed_u8)full_len;
    out[4] = (embed_u8)(msg_seq >> 8);
    out[5] = (embed_u8)msg_seq;
    out[6] = (embed_u8)(frag_offset >> 16);
    out[7] = (embed_u8)(frag_offset >> 8);
    out[8] = (embed_u8)frag_offset;
    out[9] = (embed_u8)(frag_len >> 16);
    out[10] = (embed_u8)(frag_len >> 8);
    out[11] = (embed_u8)frag_len;
    if (frag_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + PROTOCORE_DTLS_HS_HDR_LEN, .src = frag, .bytes = frag_len);
    }
    return total;
}

// ---------------------------------------------------------------------------
// Message reassembly (RFC 9147 §5.4)
// ---------------------------------------------------------------------------

void protocore_dtls_handshake_reasm_init(const embed_u8 *work, DtlsHsReasm *r, embed_u16 msg_seq, embed_u8 *buf,
                                         embed_word buf_cap)
{
    (void)work;

    r->active = EMBED_FALSE;
    r->have_len = EMBED_FALSE;
    r->msg_type = 0;
    r->msg_seq = msg_seq;
    r->length = 0;
    r->buf = buf;
    r->buf_cap = buf_cap;
    r->range_count = 0;
}

int protocore_dtls_handshake_reasm_add(const embed_u8 *work, DtlsHsReasm *r, const DtlsHsHeader *frag)
{
    int n = 0;
    (void)work;

    if (frag->msg_seq != r->msg_seq)
    {
        n = 0; // a different message; the state machine decides what to do with it
        return n;
    }
    if (!r->have_len)
    {
        if (frag->length > r->buf_cap)
        {
            n = -1; // message will not fit the reassembly buffer
            return n;
        }
        r->length = frag->length;
        r->msg_type = frag->msg_type;
        r->have_len = EMBED_TRUE;
        r->active = EMBED_TRUE;
    }
    else if (frag->length != r->length)
    {
        n = -1; // fragments of one message must agree on its total length
        return n;
    }
    embed_u32 lo = frag->frag_offset;
    embed_u32 hi = frag->frag_offset + frag->frag_length;
    if (hi > r->length)
    {
        return -1;
    }
    if (r->length == 0)
    {
        n = 1; // empty body: complete as soon as the header is seen
        return n;
    }
    if (frag->frag_length == 0)
    {
        n = 0; // empty fragment of a non-empty message contributes nothing
        return n;
    }
    // sec 5.5: "Senders MUST NOT change handshake message bytes upon retransmission. Receivers MAY
    // check that retransmitted bytes are identical and SHOULD abort the handshake with an
    // illegal_parameter alert if the value of a byte changes." Every byte this fragment shares with
    // one already held is compared before the copy overwrites it.
    for (embed_u8 i = 0; i < r->range_count; i++)
    {
        embed_u32 ov_lo = r->range_lo[i];
        if (lo > ov_lo)
        {
            ov_lo = lo;
        }
        embed_u32 ov_hi = r->range_hi[i];
        if (hi < ov_hi)
        {
            ov_hi = hi;
        }
        if (ov_lo < ov_hi && EMBED_CALL(memor.cmp, MemoriaCfg, .src = r->buf + ov_lo,
                                        .other = frag->fragment + (ov_lo - lo), .bytes = ov_hi - ov_lo) != 0)
        {
            return -1;
        }
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r->buf + lo, .src = frag->fragment, .bytes = frag->frag_length);
    if (reasm_merge(r, lo, hi) < 0)
    {
        return -1;
    }
    if (r->range_count == 1 && r->range_lo[0] == 0 && r->range_hi[0] >= r->length)
    {
        return 1;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// ACK message (RFC 9147 §7)
// ---------------------------------------------------------------------------

embed_word protocore_dtls_handshake_ack_build(const embed_u8 *work, const DtlsRecordNumber *nums, embed_word count,
                                              embed_u8 *out, embed_word out_cap)
{
    (void)work;

    embed_word list_len = count * 16;
    if (list_len > 0xFFFF)
    {
        return 0;
    }
    embed_word total = 2 + list_len;
    if (total > out_cap)
    {
        return 0;
    }
    out[0] = (embed_u8)(list_len >> 8);
    out[1] = (embed_u8)list_len;
    embed_word o = 2;
    for (embed_word i = 0; i < count; i++)
    {
        put_u64(out + o, nums[i].epoch);
        put_u64(out + o + 8, nums[i].seq);
        o += 16;
    }
    return total;
}

embed_bool protocore_dtls_handshake_ack_parse(const embed_u8 *work, const embed_u8 *body, embed_word len,
                                              DtlsRecordNumber *out, embed_word out_cap, embed_word *out_count)
{
    (void)work;

    if (len < 2)
    {
        return EMBED_FALSE;
    }
    embed_word list_len = ((embed_word)body[0] << 8) | body[1];
    if (list_len % 16 != 0 || 2 + list_len != len)
    {
        return EMBED_FALSE;
    }
    embed_word n = list_len / 16;
    if (n > out_cap)
    {
        return EMBED_FALSE;
    }
    embed_word o = 2;
    for (embed_word i = 0; i < n; i++)
    {
        out[i].epoch = get_u64(body + o);
        out[i].seq = get_u64(body + o + 8);
        o += 16;
    }
    *out_count = n;
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// HelloRetryRequest cookie (RFC 9147 §5.1)
// ---------------------------------------------------------------------------

embed_word protocore_dtls_handshake_cookie_make(const embed_u8 *work, embed_u8 *mac_work,
                                                const embed_u8 *protocore_hmac_key, embed_u64 timestamp,
                                                const embed_u8 *payload, embed_word payload_len,
                                                const embed_u8 *client_addr, embed_word addr_len, embed_u8 *out,
                                                embed_word out_cap)
{
    (void)work;

    if (payload_len > 0xFFFF)
    {
        return 0;
    }
    embed_word body = 1 + 8 + 2 + payload_len; // version || timestamp || payload_len || payload
    embed_word total = body + IDEMIP_SHA256_LEN;
    if (total > out_cap || total > PROTOCORE_DTLS_COOKIE_MAX)
    {
        return 0;
    }
    out[0] = 1; // cookie format version
    put_u64(out + 1, timestamp);
    out[9] = (embed_u8)(payload_len >> 8);
    out[10] = (embed_u8)payload_len;
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 11, .src = payload, .bytes = payload_len);
    }
    // MAC covers version || timestamp || client_addr || payload_len || payload: the address is
    // authenticated (so a cookie cannot be replayed from another peer) without being stored.
    sha256.hmac_begin(mac_work, protocore_hmac_key, 32u);
    sha256.take(mac_work, out, 9);
    sha256.take(mac_work, client_addr, addr_len);
    sha256.take(mac_work, out + 9, 2 + payload_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + body, .at = sha256.hmac_finish(mac_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    return total;
}

embed_bool protocore_dtls_handshake_cookie_verify(const embed_u8 *work, embed_u8 *mac_work,
                                                  const embed_u8 *protocore_hmac_key, embed_u64 now, embed_u64 max_age,
                                                  const embed_u8 *client_addr, embed_word addr_len,
                                                  const embed_u8 *cookie, embed_word cookie_len, embed_u8 *payload_out,
                                                  embed_word payload_cap, embed_word *payload_len_out)
{
    embed_bool ok = EMBED_FALSE;
    (void)work;

    if (cookie_len < 1 + 8 + 2 + IDEMIP_SHA256_LEN || cookie[0] != 1)
    {
        return EMBED_FALSE;
    }
    embed_word payload_len = ((embed_word)cookie[9] << 8) | cookie[10];
    embed_word body = 1 + 8 + 2 + payload_len;
    if (body + IDEMIP_SHA256_LEN != cookie_len) // exact-length: bounds payload before it is read
    {
        return EMBED_FALSE;
    }
    if (payload_len > payload_cap)
    {
        return EMBED_FALSE;
    }
    sha256.hmac_begin(mac_work, protocore_hmac_key, 32u);
    sha256.take(mac_work, cookie, 9);
    sha256.take(mac_work, client_addr, addr_len);
    sha256.take(mac_work, cookie + 9, 2 + payload_len);
    if (!span.eq(sha256.hmac_finish(mac_work), cookie + body, IDEMIP_SHA256_LEN))
    {
        return EMBED_FALSE;
    }
    if (max_age != 0)
    {
        embed_u64 ts = get_u64(cookie + 1);
        if (ts > now || now - ts > max_age)
        {
            ok = EMBED_FALSE; // future-dated or stale
            return ok;
        }
    }
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = payload_out, .src = cookie + 11, .bytes = payload_len);
    }
    *payload_len_out = payload_len;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_DTLS
