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

static void put32be(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)v;
}
static embed_u32 get32be(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}
static void esp_nonce(embed_u8 nonce[IDEMIP_AEAD_NONCE_LEN], const embed_u8 *salt, const embed_u8 *iv)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce, .src = salt, .bytes = PROTOCORE_ESP_SALT_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce + PROTOCORE_ESP_SALT_LEN, .src = iv, .bytes = PROTOCORE_ESP_IV_LEN);
}
// Bytes the ESP header + IV occupy before the ciphertext (also the AAD length = SPI|Seq).
#define PROTOCORE_ESP_CT_OFF (PROTOCORE_ESP_HDR_LEN + PROTOCORE_ESP_IV_LEN)

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_esp_gcm_encapsulate(const embed_u8 *work, embed_u32 spi, embed_u32 seq, const embed_u8 *key,
                                         const embed_u8 *salt, const embed_u8 *iv, embed_u8 next_header,
                                         const embed_u8 *payload, embed_word payload_len, embed_u8 *out,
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

    embed_u8 *pt = out + PROTOCORE_ESP_CT_OFF;
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pt, .src = payload, .bytes = payload_len);
    }
    for (embed_word i = 0; i < padn; i++)
    {
        pt[payload_len + i] = (embed_u8)(i + 1); // RFC 4303 monotonic padding 1, 2, 3 ...
    }
    pt[payload_len + padn] = (embed_u8)padn;  // Pad Length
    pt[payload_len + padn + 1] = next_header; // Next Header

    // Encrypt in place: AAD = SPI | Seq (the first 8 octets), plaintext -> ciphertext || ICV at PROTOCORE_ESP_CT_OFF.
    embed_u8 nonce[IDEMIP_AEAD_NONCE_LEN];
    esp_nonce(nonce, salt, iv);
    // The context comes from the secure pool for this one call. A full pool, a key that does not load or a seal that
    // fails gives 0, with no plaintext in @p out.
    embed_bool ok = EMBED_FALSE;
    embed_u8 *const gcm =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES, protocore_secure_owner());
    if (gcm != EMBED_NULL)
    {
        ok = (embed_bool)(key != EMBED_NULL && aes_gcm.key(gcm, key, IDEMIP_AES256_KEY_LEN));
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

embed_bool protocore_esp_gcm_decapsulate(const embed_u8 *work, const embed_u8 *key, const embed_u8 *salt,
                                         embed_u8 *packet, embed_word len, embed_u32 *spi_out, embed_u32 *seq_out,
                                         embed_u8 *next_header_out, const embed_u8 **payload_out,
                                         embed_word *payload_len_out)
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

    const embed_u8 *iv = packet + PROTOCORE_ESP_HDR_LEN;
    embed_u8 *ct = packet + PROTOCORE_ESP_CT_OFF;
    embed_word ct_len = len - PROTOCORE_ESP_CT_OFF - PROTOCORE_ESP_ICV_LEN;
    const embed_u8 *tag = ct + ct_len;

    embed_u8 nonce[IDEMIP_AEAD_NONCE_LEN];
    esp_nonce(nonce, salt, iv);
    // The context comes from the secure pool for this one call. A full pool, a key that does not load or a tag that
    // does not match leaves ok FALSE.
    embed_bool ok = EMBED_FALSE;
    embed_u8 *const gcm =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES_GCM_WORK_BYTES, protocore_secure_owner());
    if (gcm != EMBED_NULL)
    {
        ok = (embed_bool)(key != EMBED_NULL && aes_gcm.key(gcm, key, IDEMIP_AES256_KEY_LEN));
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
    embed_u8 next_header = ct[ct_len - 1];
    embed_u8 pad_len = ct[ct_len - 2];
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

void protocore_esp_replay_init(const embed_u8 *work, EspReplay *r)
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

embed_bool protocore_esp_replay_check(const embed_u8 *work, EspReplay *r, embed_u32 seq)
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
        embed_u32 shift = seq - r->highest;
        r->bitmap = (shift >= PROTOCORE_ESP_REPLAY_WINDOW) ? 0u : (r->bitmap << shift);
        r->bitmap |= 1u;
        r->highest = seq;
        return EMBED_TRUE;
    }

    embed_u32 offset = r->highest - seq;
    if (offset >= PROTOCORE_ESP_REPLAY_WINDOW) // left of the window -> too old
    {
        return EMBED_FALSE;
    }
    embed_u64 bit_mask = (embed_u64)1 << offset;
    if (r->bitmap & bit_mask) // already accepted -> replay
    {
        return EMBED_FALSE;
    }
    r->bitmap |= bit_mask;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_IKEV2
