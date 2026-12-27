// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dtls_record.c
 * @brief DTLS 1.3 record layer (RFC 9147 §4). See dtls_record.h.
 */

#include "protocore_config.h" // the entry point: the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_DTLS

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_record/dtls_record.h"

#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "server/core/worker/worker.h" // the secure pool: header-protection key schedule
#include "src/crypto/aead/aes_gcm.h"   // aes_gcm: the AEAD of the records

// The secure-pool term that this file declares against PROTOCORE_SECURE_ARENA_SIZE. The key derivation takes the
// AES-128 key, the sequence number key and the working set of HKDF from the temporary end. It releases all three
// before it returns.
EMBED_STATIC_ASSERT(PROTOCORE_SECURE_WORK_DTLS_RECORD >=
                        2u * (embed_word)IDEMIP_AES128_KEY_LEN + (embed_word)IDEMIP_HKDF_WORK_BYTES,
                    "PROTOCORE_SECURE_WORK_DTLS_RECORD must cover the two keys and the HKDF bytes of one key "
                    "derivation: raise it in protocore_config.h");

// Unified-header first-byte fixed pattern and flag bits (RFC 9147 §4, Figure 3): 0 0 1 C S L E E.
static const uint8_t DTLS_UH_FIXED = 0x20; // 001x xxxx
static const uint8_t DTLS_UH_FIXED_MASK = 0xE0;
static const uint8_t DTLS_UH_CID = 0x10;    // C: connection id present
static const uint8_t DTLS_UH_SEQ16 = 0x08;  // S: 16-bit (vs 8-bit) sequence number
static const uint8_t DTLS_UH_LENGTH = 0x04; // L: length present
static const uint8_t DTLS_UH_EPOCH_MASK = 0x03;

// Build the AEAD nonce: the 64-bit sequence number, right-aligned in the 12-byte IV, XOR the IV
// (RFC 9147 §4.2.2 / RFC 8446 §5.3; the epoch is NOT mixed in). Same construction as QUIC.
static void build_nonce(const uint8_t iv[12], uint64_t seq, uint8_t nonce[12])
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonce, .src = iv, .bytes = 12);
    for (int i = 0; i < 8; i++)
    {
        nonce[11 - i] ^= (uint8_t)(seq >> (8 * i));
    }
}

// Reconstruct the full sequence number from its truncated on-wire bits (RFC 9147 §4.2.2, using the
// RFC 9000 Appendix A.3 packet-number decoding: the candidate closest to `expected`).
static uint64_t seq_decode(uint64_t expected, uint64_t truncated, unsigned bits)
{
    if (bits == 0 || bits >= 64)
    {
        return truncated;
    }
    uint64_t win = (uint64_t)1 << bits;
    uint64_t hwin = win >> 1;
    uint64_t window_mask = win - 1;
    uint64_t candidate = (expected & ~window_mask) | (truncated & window_mask);
    if (candidate + hwin <= expected && candidate + win > candidate)
    {
        return candidate + win;
    }
    if (candidate > expected + hwin && candidate >= win)
    {
        return candidate - win;
    }
    return candidate;
}

// HKDF-Expand-Label of a traffic secret under the "dtls13" prefix (RFC 9147 §5.9), into out.
static void expand_label(const uint8_t *work, uint8_t *scratch, const uint8_t *secret, const char *label, uint8_t *out,
                         embed_word out_len)
{
    Tls13KsV.bind.kdf = &DTLS13_KDF;
    Tls13KsV.bind.is384 = EMBED_FALSE; // the record keys of a TLS_AES_128_GCM_SHA256 connection
    Tls13KsV.derive_args.work = scratch;
    Tls13KsV.derive_args.secret = secret;
    Tls13KsV.derive_args.label = label;
    Tls13KsV.derive_args.out = out;
    Tls13KsV.derive_args.out_len = out_len;
    Tls13Ks.expand_label(work);
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_dtls_record_keys_derive(const uint8_t *work, DtlsRecordKeys *out, DtlsCipher cipher, uint16_t epoch,
                                       const uint8_t *secret)
{
    out->cipher = cipher;
    out->epoch = epoch;
    // AEAD_AES_128_GCM: 16-byte key, 12-byte IV, 16-byte sequence-number key. The DTLS 1.3 variant
    // carries the "dtls13" HKDF-Expand-Label prefix (RFC 9147 §4.2.3 / §5.9).
    // The key becomes a keyed context here and the raw bytes are wiped; nothing downstream wants them.
    // The borrow wipes on release, on every exit path.
    mmgr_span k = EMBED_CALL(spat.from, SpatiumCfg,
                             .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_AES128_KEY_LEN,
                                                                                             protocore_secure_owner()),
                             .cap = IDEMIP_AES128_KEY_LEN);
    mmgr_span ws = EMBED_CALL(spat.from, SpatiumCfg,
                              .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_HKDF_WORK_BYTES,
                                                                                              protocore_secure_owner()),
                              .cap = IDEMIP_HKDF_WORK_BYTES);
    mmgr_span snk = EMBED_CALL(spat.from, SpatiumCfg,
                               .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(
                                   IDEMIP_AES128_KEY_LEN, protocore_secure_owner()),
                               .cap = IDEMIP_AES128_KEY_LEN);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = k) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = ws) ||
        !EMBED_CALL(spat.ok, SpatiumCfg, .span = snk))
    {
        protocore_secure_guard()->buf_release(snk.buf, protocore_secure_owner());
        protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
        protocore_secure_guard()->buf_release(k.buf, protocore_secure_owner());
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out->iv, .bytes = sizeof(out->iv), .val = 0);
        return; // unkeyed: every protect/unprotect over these keys refuses
    }
    expand_label(work, ws.buf, secret, "key", k.buf, IDEMIP_AES128_KEY_LEN);
    (void)aes_gcm.key(out->gcm, k.buf, IDEMIP_AES128_KEY_LEN); // the key length is right
    expand_label(work, ws.buf, secret, "iv", out->iv, sizeof(out->iv));
    expand_label(work, ws.buf, secret, "sn", snk.buf, IDEMIP_AES128_KEY_LEN);
    (void)aes.key(out->sequence_key, snk.buf, IDEMIP_AES128_KEY_LEN); // the key length is right
    protocore_secure_guard()->buf_release(snk.buf, protocore_secure_owner());
    protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
    protocore_secure_guard()->buf_release(k.buf, protocore_secure_owner());
}

// ---------------------------------------------------------------------------
// DTLSPlaintext
// ---------------------------------------------------------------------------

embed_word protocore_dtls_record_plaintext_build(const uint8_t *work, uint8_t content_type, uint16_t epoch,
                                                 uint64_t seq, const uint8_t *fragment, embed_word frag_len,
                                                 uint8_t *out, embed_word out_cap)
{
    (void)work;

    embed_word total = PROTOCORE_DTLS_PLAINTEXT_HDR_LEN + frag_len;
    if (total > out_cap || frag_len > 0xFFFF)
    {
        return 0;
    }
    out[0] = content_type;
    out[1] = (uint8_t)(PROTOCORE_DTLS_LEGACY_VERSION >> 8);
    out[2] = (uint8_t)PROTOCORE_DTLS_LEGACY_VERSION;
    out[3] = (uint8_t)(epoch >> 8);
    out[4] = (uint8_t)epoch;
    out[5] = (uint8_t)(seq >> 40); // 48-bit sequence number, big-endian
    out[6] = (uint8_t)(seq >> 32);
    out[7] = (uint8_t)(seq >> 24);
    out[8] = (uint8_t)(seq >> 16);
    out[9] = (uint8_t)(seq >> 8);
    out[10] = (uint8_t)seq;
    out[11] = (uint8_t)(frag_len >> 8);
    out[12] = (uint8_t)frag_len;
    if (frag_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + PROTOCORE_DTLS_PLAINTEXT_HDR_LEN, .src = fragment,
                   .bytes = frag_len);
    }
    return total;
}

embed_word protocore_dtls_record_plaintext_parse(const uint8_t *work, const uint8_t *rec, embed_word rec_len,
                                                 DtlsPlaintext *out)
{
    (void)work;

    if (rec_len < PROTOCORE_DTLS_PLAINTEXT_HDR_LEN)
    {
        return 0;
    }
    // sec 4: legacy_record_version is {254,253} on every record but an initial ClientHello, where
    // {254,255} is also allowed for compatibility, and it "MUST be ignored for all purposes". A
    // receiver that reads it turns a legal ClientHello away.
    out->content_type = rec[0];
    out->epoch = (uint16_t)(((uint16_t)rec[3] << 8) | rec[4]);
    out->seq = ((uint64_t)rec[5] << 40) | ((uint64_t)rec[6] << 32) | ((uint64_t)rec[7] << 24) |
               ((uint64_t)rec[8] << 16) | ((uint64_t)rec[9] << 8) | (uint64_t)rec[10];
    embed_word length = ((embed_word)rec[11] << 8) | rec[12];
    if (PROTOCORE_DTLS_PLAINTEXT_HDR_LEN + length > rec_len)
    {
        return 0;
    }
    out->fragment = rec + PROTOCORE_DTLS_PLAINTEXT_HDR_LEN;
    out->frag_len = length;
    return PROTOCORE_DTLS_PLAINTEXT_HDR_LEN + length;
}

// ---------------------------------------------------------------------------
// DTLSCiphertext
// ---------------------------------------------------------------------------

embed_word protocore_dtls_record_protect(const uint8_t *work, DtlsRecordKeys *keys, uint64_t seq, uint8_t content_type,
                                         const uint8_t *plaintext, embed_word pt_len, uint8_t *out, embed_word out_cap,
                                         const uint8_t *cid, embed_word cid_len)
{
    (void)work;

    if (keys->cipher != DTLS_CIPHER_AES_128_GCM_SHA256)
    {
        return 0;
    }
    if (cid_len > PROTOCORE_DTLS_CID_MAX || (cid_len && !cid))
    {
        return 0;
    }
    // Unified header: [C] connection id, S=1 (16-bit seq), L=1 (length). hdr = byte0 || [cid] || seq16 ||
    // length16. The CID (RFC 9146 / RFC 9147 §9) sits between the first byte and the sequence number.
    const embed_word hdr_len = 1 + cid_len + 2 + 2;
    embed_word inner_len = pt_len + 1;                       // DTLSInnerPlaintext = plaintext || content_type
    embed_word enc_len = inner_len + PROTOCORE_DTLS_TAG_LEN; // AEAD ciphertext || tag
    embed_word total = hdr_len + enc_len;
    if (total > out_cap)
    {
        return 0;
    }

    uint8_t flags = (uint8_t)(DTLS_UH_FIXED | DTLS_UH_SEQ16 | DTLS_UH_LENGTH | (keys->epoch & DTLS_UH_EPOCH_MASK));
    if (cid_len)
    {
        flags |= DTLS_UH_CID;
    }
    out[0] = flags;
    if (cid_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1, .src = cid, .bytes = cid_len);
    }
    embed_word seq_off = 1 + cid_len;
    out[seq_off] = (uint8_t)(seq >> 8); // plaintext sequence number (this header form is the AEAD AAD)
    out[seq_off + 1] = (uint8_t)seq;
    out[seq_off + 2] = (uint8_t)(enc_len >> 8);
    out[seq_off + 3] = (uint8_t)enc_len;

    // Assemble the inner plaintext where it will be sealed (seal permits out == pt).
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + hdr_len, .src = plaintext, .bytes = pt_len);
    out[hdr_len + pt_len] = content_type;

    uint8_t nonce[12];
    build_nonce(keys->iv, seq, nonce);
    // AAD = the whole unified header (including any connection id) carrying the plaintext sequence
    // number (before §4.2.3 encryption).
    if (!aes_gcm.seal(keys->gcm,
                      &(AeadRecord){.nonce = nonce,
                                    .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                    .aad = out,
                                    .aad_len = hdr_len,
                                    .in = out + hdr_len,
                                    .len = inner_len,
                                    .out = out + hdr_len},
                      out + hdr_len + inner_len))
    {
        return 0;
    }

    // Encrypt the sequence number (RFC 9147 §4.2.3): mask = AES-ECB(sn_key, ciphertext[0..15]).
    // enc_len = inner_len + 16 >= 17. Thus the 16-byte sample is always available.
    // The key material holds the expanded sequence number key.
    uint8_t protection_mask[16];
    aes.encrypt(keys->sequence_key, out + hdr_len, protection_mask, 1u);
    out[seq_off] ^= protection_mask[0];
    out[seq_off + 1] ^= protection_mask[1];
    return total;
}

embed_bool protocore_dtls_record_unprotect(const uint8_t *work, DtlsRecordKeys *keys, uint64_t next_seq,
                                           const uint8_t *rec, embed_word rec_len, uint8_t *out, embed_word out_cap,
                                           DtlsCiphertext *info, const uint8_t *expected_cid,
                                           embed_word expected_cid_len)
{
    embed_bool ok = EMBED_FALSE;
    (void)work;

    if (keys->cipher != DTLS_CIPHER_AES_128_GCM_SHA256 || rec_len < 1)
    {
        return EMBED_FALSE;
    }
    if (expected_cid_len > PROTOCORE_DTLS_CID_MAX)
    {
        return EMBED_FALSE;
    }
    uint8_t b0 = rec[0];
    if ((b0 & DTLS_UH_FIXED_MASK) != DTLS_UH_FIXED)
    {
        ok = EMBED_FALSE; // top 3 bits must be 001
        return ok;
    }
    if ((b0 & DTLS_UH_EPOCH_MASK) != (keys->epoch & DTLS_UH_EPOCH_MASK))
    {
        ok = EMBED_FALSE; // wrong epoch keys for this record
        return ok;
    }

    embed_word off = 1;
    if (b0 & DTLS_UH_CID)
    {
        // A connection-id record: a CID must have been negotiated for this direction, and it must be
        // ours (the CID is not length-prefixed on the wire - its length is known only from negotiation).
        if (expected_cid_len == 0 || off + expected_cid_len > rec_len ||
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = rec + off, .other = expected_cid, .bytes = expected_cid_len) != 0)
        {
            return EMBED_FALSE;
        }
        off += expected_cid_len;
    }
    else if (expected_cid_len != 0)
    {
        ok = EMBED_FALSE; // a CID was negotiated for this direction but the record carries none
        return ok;
    }

    embed_word seq_len = (b0 & DTLS_UH_SEQ16) ? 2 : 1;
    if (off + seq_len > rec_len)
    {
        return EMBED_FALSE;
    }
    embed_word seq_off = off;
    off += seq_len;

    embed_word enc_len;
    if (b0 & DTLS_UH_LENGTH)
    {
        if (off + 2 > rec_len)
        {
            return EMBED_FALSE;
        }
        enc_len = ((embed_word)rec[off] << 8) | rec[off + 1];
        off += 2;
    }
    else
    {
        enc_len = rec_len - off; // to end of datagram
    }
    if (off + enc_len > rec_len || enc_len < 16 || enc_len < PROTOCORE_DTLS_TAG_LEN + 1)
    {
        ok = EMBED_FALSE; // need >= 16 bytes for the SN sample and >= tag + one inner byte
        return ok;
    }

    const uint8_t *enc = rec + off;
    embed_word hdr_len = off; // unified header length (including any connection id)

    // Copy the header so we can write the decrypted sequence number into the AEAD AAD form.
    uint8_t hdr[1 + PROTOCORE_DTLS_CID_MAX + 4];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hdr, .src = rec, .bytes = hdr_len);

    // Decrypt the sequence number (RFC 9147 §4.2.3).
    // The key material holds the expanded sequence number key.
    uint8_t protection_mask[16];
    aes.encrypt(keys->sequence_key, enc, protection_mask, 1u);
    uint64_t trunc = 0;
    for (embed_word i = 0; i < seq_len; i++)
    {
        hdr[seq_off + i] ^= protection_mask[i];
        trunc = (trunc << 8) | hdr[seq_off + i];
    }
    uint64_t full_seq = seq_decode(next_seq, trunc, (unsigned)(seq_len * 8));

    // Reject a record too short to hold a tag BEFORE subtracting. enc_len comes off the wire, and the
    // detached-tag api no longer range-checks a combined length on the caller's behalf. Thus this would
    // otherwise wrap to a huge embed_word. The `> out_cap` test below happens to catch the wrapped value,
    // but that is an accident of a downstream comparison, not a check.
    if (enc_len < PROTOCORE_DTLS_TAG_LEN)
    {
        return EMBED_FALSE;
    }
    embed_word inner_len = enc_len - PROTOCORE_DTLS_TAG_LEN; // == the ciphertext length the AEAD wants
    if (inner_len > out_cap)
    {
        return EMBED_FALSE;
    }

    uint8_t nonce[12];
    build_nonce(keys->iv, full_seq, nonce);
    const embed_word pt_len = inner_len;
    if (!aes_gcm.open(keys->gcm,
                      &(AeadRecord){.nonce = nonce,
                                    .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                    .aad = hdr,
                                    .aad_len = hdr_len,
                                    .in = enc,
                                    .len = pt_len,
                                    .out = out},
                      enc + pt_len))
    {
        return EMBED_FALSE;
    }

    // Strip zero padding: the last non-zero byte of the inner plaintext is the content type (RFC 8446 §5.2).
    embed_word n = inner_len;
    while (n > 0 && out[n - 1] == 0)
    {
        n--;
    }
    if (n == 0)
    {
        ok = EMBED_FALSE; // no content type -> invalid record
        return ok;
    }
    info->content_type = out[n - 1];
    info->pt_len = n - 1;
    info->seq = full_seq;
    info->epoch = keys->epoch;
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Anti-replay sliding window (RFC 9147 §4.5.1)
// ---------------------------------------------------------------------------

void protocore_dtls_record_replay_init(const uint8_t *work, DtlsReplayWindow *w)
{
    (void)work;

    w->highest = 0;
    w->bitmap = 0;
    w->seeded = EMBED_FALSE;
}

embed_bool protocore_dtls_record_replay_check(const uint8_t *work, const DtlsReplayWindow *w, uint64_t seq)
{
    embed_bool ok = EMBED_FALSE;
    (void)work;

    if (!w->seeded || seq > w->highest)
    {
        ok = EMBED_TRUE; // first record, or ahead of the window
        return ok;
    }
    uint64_t diff = w->highest - seq;
    if (diff >= 64)
    {
        ok = EMBED_FALSE; // older than the window
        return ok;
    }
    ok = ((w->bitmap >> diff) & 1u) == 0; // set bit => already seen (replay)
    return ok;
}

void protocore_dtls_record_replay_mark(const uint8_t *work, DtlsReplayWindow *w, uint64_t seq)
{
    (void)work;

    if (!w->seeded)
    {
        w->seeded = EMBED_TRUE;
        w->highest = seq;
        w->bitmap = 1; // bit 0 = highest
        return;
    }
    if (seq > w->highest)
    {
        uint64_t shift = seq - w->highest;
        w->bitmap = (shift >= 64) ? 1u : ((w->bitmap << shift) | 1u);
        w->highest = seq;
        return;
    }
    uint64_t diff = w->highest - seq;
    if (diff < 64)
    {
        w->bitmap |= ((uint64_t)1 << diff);
    }
}

#endif // PROTOCORE_ENABLE_DTLS
