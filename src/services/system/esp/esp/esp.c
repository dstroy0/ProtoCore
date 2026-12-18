// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp.c
 * @brief ESP (RFC 4303) packet transform with AES-256-GCM (RFC 4106) - see esp.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_IKEV2

#include "memoria_operor/memoria_operor.h"
#include "services/system/esp/esp/esp.h"

#include "crypto/aead/aesgcm/aesgcm.h"
#include "server/core/worker/worker.h" // the per-call GCM context borrow

static void put32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static uint32_t get32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void esp_nonce(uint8_t nonce[PROTOCORE_AESGCM_IV_LEN], const uint8_t *salt, const uint8_t *iv)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce, .src = salt, .bytes = PROTOCORE_ESP_SALT_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce + PROTOCORE_ESP_SALT_LEN, .src = iv, .bytes = PROTOCORE_ESP_IV_LEN);
}
// Bytes the ESP header + IV occupy before the ciphertext (also the AAD length = SPI|Seq).
#define PROTOCORE_ESP_CT_OFF (PROTOCORE_ESP_HDR_LEN + PROTOCORE_ESP_IV_LEN)

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

size_t protocore_esp_gcm_encapsulate(const uint8_t *work, uint32_t spi, uint32_t seq, const uint8_t *key,
                                     const uint8_t *salt, const uint8_t *iv, uint8_t next_header,
                                     const uint8_t *payload, size_t payload_len, uint8_t *out, size_t out_cap)
{
    (void)work;

    if (!key || !salt || !iv || !out || (payload_len && !payload))
    {
        return 0;
    }

    // Plaintext = Payload | Padding | Pad Length | Next Header, padded so Pad Length + Next Header (the
    // 2-octet trailer) land on a 4-octet boundary (RFC 4303 §2.4).
    size_t padn = (4 - (payload_len + 2) % 4) % 4;
    size_t pt_len = payload_len + padn + 2;
    size_t total = PROTOCORE_ESP_CT_OFF + pt_len + PROTOCORE_ESP_ICV_LEN;
    if (out_cap < total)
    {
        return 0;
    }

    put32be(out, spi);
    put32be(out + 4, seq);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + PROTOCORE_ESP_HDR_LEN, .src = iv, .bytes = PROTOCORE_ESP_IV_LEN);

    uint8_t *pt = out + PROTOCORE_ESP_CT_OFF;
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pt, .src = payload, .bytes = payload_len);
    }
    for (size_t i = 0; i < padn; i++)
    {
        pt[payload_len + i] = (uint8_t)(i + 1); // RFC 4303 monotonic padding 1, 2, 3 ...
    }
    pt[payload_len + padn] = (uint8_t)padn;   // Pad Length
    pt[payload_len + padn + 1] = next_header; // Next Header

    // Encrypt in place: AAD = SPI | Seq (the first 8 octets), plaintext -> ciphertext || ICV at PROTOCORE_ESP_CT_OFF.
    uint8_t nonce[PROTOCORE_AESGCM_IV_LEN];
    esp_nonce(nonce, salt, iv);
    // The context comes from the secure pool for this one call. The cost is the lifecycle of about 9,200 cycles that
    // aesgcm.h gives. A full pool, a key that does not load or a seal that fails gives 0, with no plaintext in @p out.
    embed_bool ok = EMBED_FALSE;
    uint8_t *const gcm =
        (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AESGCM_BORROW, protocore_secure_owner());
    if (gcm != NULL)
    {
        AesGcmV.key_args.key = key;
        AesGcm.key_init(gcm);
        ok = AesGcmV.ok;
        if (ok)
        {
            AesGcmV.seal_args.nonce = nonce;
            AesGcmV.seal_args.aad = out;
            AesGcmV.seal_args.aad_len = PROTOCORE_ESP_HDR_LEN;
            AesGcmV.seal_args.pt = pt;
            AesGcmV.seal_args.pt_len = pt_len;
            AesGcmV.seal_args.ct_out = pt;
            AesGcmV.seal_args.tag_out = pt + pt_len;
            AesGcm.seal(gcm);
            ok = AesGcmV.ok;
        }
        AesGcm.key_wipe(gcm);
        protocore_secure_guard()->buf_release(gcm, protocore_secure_owner());
    }
    if (!ok)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = total);
        return 0;
    }
    return total;
}

embed_bool protocore_esp_gcm_decapsulate(const uint8_t *work, const uint8_t *key, const uint8_t *salt, uint8_t *packet,
                                         size_t len, uint32_t *spi_out, uint32_t *seq_out, uint8_t *next_header_out,
                                         const uint8_t **payload_out, size_t *payload_len_out)
{
    (void)work;

    if (!key || !salt || !packet || !payload_out || !payload_len_out)
    {
        return EMBED_FALSE;
    }
    // Minimum: header + IV + at least the 2-octet trailer (Pad Length + Next Header) + ICV.
    if (len < PROTOCORE_ESP_CT_OFF + 2 + PROTOCORE_ESP_ICV_LEN)
    {
        return EMBED_FALSE;
    }

    const uint8_t *iv = packet + PROTOCORE_ESP_HDR_LEN;
    uint8_t *ct = packet + PROTOCORE_ESP_CT_OFF;
    size_t ct_len = len - PROTOCORE_ESP_CT_OFF - PROTOCORE_ESP_ICV_LEN;
    const uint8_t *tag = ct + ct_len;

    uint8_t nonce[PROTOCORE_AESGCM_IV_LEN];
    esp_nonce(nonce, salt, iv);
    // The context comes from the secure pool for this one call. A full pool, a key that does not load or a tag that
    // does not match leaves ok FALSE.
    embed_bool ok = EMBED_FALSE;
    uint8_t *const gcm =
        (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(PROTOCORE_AESGCM_BORROW, protocore_secure_owner());
    if (gcm != NULL)
    {
        AesGcmV.key_args.key = key;
        AesGcm.key_init(gcm);
        ok = AesGcmV.ok;
        if (ok)
        {
            AesGcmV.open_args.nonce = nonce;
            AesGcmV.open_args.aad = packet; // AAD = SPI | Seq
            AesGcmV.open_args.aad_len = PROTOCORE_ESP_HDR_LEN;
            AesGcmV.open_args.ct = ct;
            AesGcmV.open_args.ct_len = ct_len;
            AesGcmV.open_args.tag = tag;
            AesGcmV.open_args.out = ct;
            AesGcm.open(gcm);
            ok = AesGcmV.ok;
        }
        AesGcm.key_wipe(gcm);
        protocore_secure_guard()->buf_release(gcm, protocore_secure_owner());
    }
    if (!ok)
    {
        return EMBED_FALSE;
    }

    // Trailer: the last octet is Next Header, the one before it is Pad Length.
    uint8_t next_header = ct[ct_len - 1];
    uint8_t pad_len = ct[ct_len - 2];
    if ((size_t)pad_len + 2 > ct_len) // padding + trailer cannot exceed the plaintext
    {
        return EMBED_FALSE;
    }

    if (spi_out)
    {
        *spi_out = get32be(packet);
    }
    if (seq_out)
    {
        *seq_out = get32be(packet + 4);
    }
    if (next_header_out)
    {
        *next_header_out = next_header;
    }
    *payload_out = ct;
    *payload_len_out = ct_len - 2 - pad_len;
    return EMBED_TRUE;
}

// ── ESP anti-replay window (RFC 4303 §3.4.3) ───────────────────────────────────────────────────

void protocore_esp_replay_init(const uint8_t *work, EspReplay *r)
{
    (void)work;

    if (!r)
    {
        return;
    }
    r->highest = 0;
    r->bitmap = 0;
    r->seen_any = EMBED_FALSE;
}

embed_bool protocore_esp_replay_check(const uint8_t *work, EspReplay *r, uint32_t seq)
{
    (void)work;

    if (!r || seq == 0) // sequence 0 is never valid (ESP counts from 1)
    {
        return EMBED_FALSE;
    }

    if (!r->seen_any)
    {
        r->highest = seq;
        r->bitmap = 1; // bit 0 = this (the new highest)
        r->seen_any = EMBED_TRUE;
        return EMBED_TRUE;
    }

    if (seq > r->highest)
    {
        // A new highest: slide the window up, then mark the new top bit. A jump >= the window clears it.
        uint32_t shift = seq - r->highest;
        r->bitmap = (shift >= PROTOCORE_ESP_REPLAY_WINDOW) ? 0u : (r->bitmap << shift);
        r->bitmap |= 1u;
        r->highest = seq;
        return EMBED_TRUE;
    }

    uint32_t offset = r->highest - seq;
    if (offset >= PROTOCORE_ESP_REPLAY_WINDOW) // left of the window -> too old
    {
        return EMBED_FALSE;
    }
    uint64_t bit_mask = (uint64_t)1 << offset;
    if (r->bitmap & bit_mask) // already accepted -> replay
    {
        return EMBED_FALSE;
    }
    r->bitmap |= bit_mask;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_IKEV2
