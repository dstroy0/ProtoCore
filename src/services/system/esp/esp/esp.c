// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp.c
 * @brief ESP (RFC 4303) packet transform with AES-256-GCM (RFC 4106) - see esp.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_IKEV2

#include "memoria_operor/memoria_operor.h"
#include "services/system/esp/esp/esp.h"

#include "server/core/worker/worker.h" // the per-call GCM context borrow
#include "src/crypto/aead/aes_gcm.h"   // aes_gcm: the AEAD of the records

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
static void esp_nonce(uint8_t nonce[IDEMIP_AEAD_NONCE_LEN], const uint8_t *salt, const uint8_t *iv)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce, .src = salt, .bytes = PROTOCORE_ESP_SALT_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce + PROTOCORE_ESP_SALT_LEN, .src = iv, .bytes = PROTOCORE_ESP_IV_LEN);
}
// Bytes the ESP header + IV occupy before the ciphertext (also the AAD length = SPI|Seq).
#define PROTOCORE_ESP_CT_OFF (PROTOCORE_ESP_HDR_LEN + PROTOCORE_ESP_IV_LEN)

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_esp_gcm_encapsulate(const uint8_t *work, uint32_t spi, uint32_t seq, const uint8_t *key,
                                         const uint8_t *salt, const uint8_t *iv, uint8_t next_header,
                                         const uint8_t *payload, embed_word payload_len, uint8_t *out,
                                         embed_word out_cap)
{
    (void)work;

    if (!key || !salt || !iv || !out || (payload_len && !payload))
    {
        return 0;
    }

    // Plaintext = Payload | Padding | Pad Length | Next Header, padded so Pad Length + Next Header (the
    // 2-octet trailer) land on a 4-octet boundary (RFC 4303 §2.4).
    embed_word padn = (4 - (payload_len + 2) % 4) % 4;
    embed_word pt_len = payload_len + padn + 2;
    embed_word total = PROTOCORE_ESP_CT_OFF + pt_len + PROTOCORE_ESP_ICV_LEN;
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
    for (embed_word i = 0; i < padn; i++)
    {
        pt[payload_len + i] = (uint8_t)(i + 1); // RFC 4303 monotonic padding 1, 2, 3 ...
    }
    pt[payload_len + padn] = (uint8_t)padn;   // Pad Length
    pt[payload_len + padn + 1] = next_header; // Next Header

    // Encrypt in place: AAD = SPI | Seq (the first 8 octets), plaintext -> ciphertext || ICV at PROTOCORE_ESP_CT_OFF.
    uint8_t nonce[IDEMIP_AEAD_NONCE_LEN];
    esp_nonce(nonce, salt, iv);
    // The context comes from the secure pool for this one call. A full pool, a key that does not load or a seal that
    // fails gives 0, with no plaintext in @p out.
    embed_bool ok = EMBED_FALSE;
    uint8_t *const gcm =
        (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES, protocore_secure_owner());
    if (gcm != NULL)
    {
        ok = (embed_bool)(key != NULL && aes_gcm.key(gcm, key, IDEMIP_AES256_KEY_LEN));
        if (ok)
        {
            ok = aes_gcm.seal(gcm,
                              &(AeadRecord){.nonce = nonce,
                                            .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                            .aad = out,
                                            .aad_len = PROTOCORE_ESP_HDR_LEN,
                                            .in = pt,
                                            .len = pt_len,
                                            .out = pt},
                              pt + pt_len);
        }
        mmgr_buf_zero(gcm, IDEMIP_AES_GCM_WORK_BYTES);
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
                                         embed_word len, uint32_t *spi_out, uint32_t *seq_out, uint8_t *next_header_out,
                                         const uint8_t **payload_out, embed_word *payload_len_out)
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
    embed_word ct_len = len - PROTOCORE_ESP_CT_OFF - PROTOCORE_ESP_ICV_LEN;
    const uint8_t *tag = ct + ct_len;

    uint8_t nonce[IDEMIP_AEAD_NONCE_LEN];
    esp_nonce(nonce, salt, iv);
    // The context comes from the secure pool for this one call. A full pool, a key that does not load or a tag that
    // does not match leaves ok FALSE.
    embed_bool ok = EMBED_FALSE;
    uint8_t *const gcm =
        (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES, protocore_secure_owner());
    if (gcm != NULL)
    {
        ok = (embed_bool)(key != NULL && aes_gcm.key(gcm, key, IDEMIP_AES256_KEY_LEN));
        if (ok)
        {
            ok = aes_gcm.open(gcm,
                              &(AeadRecord){.nonce = nonce,
                                            .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                            .aad = packet,
                                            .aad_len = PROTOCORE_ESP_HDR_LEN,
                                            .in = ct,
                                            .len = ct_len,
                                            .out = ct},
                              tag);
        }
        mmgr_buf_zero(gcm, IDEMIP_AES_GCM_WORK_BYTES);
        protocore_secure_guard()->buf_release(gcm, protocore_secure_owner());
    }
    if (!ok)
    {
        return EMBED_FALSE;
    }

    // Trailer: the last octet is Next Header, the one before it is Pad Length.
    uint8_t next_header = ct[ct_len - 1];
    uint8_t pad_len = ct[ct_len - 2];
    if ((embed_word)pad_len + 2 > ct_len) // padding + trailer cannot exceed the plaintext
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
