// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file record.c
 * @brief TLS 1.3 record layer over a reliable stream (RFC 8446 sec 5). See record.h.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_TLS

#include "network_drivers/tls/record/record.h"

#include "crypto/aead/aes128gcm/aes128gcm.h" // Aes128Gcm - the 0x1301 record AEAD
#include "crypto/aead/aesgcm/aesgcm.h"       // AesGcm - the 0x1302 record AEAD
#include "memoria_operor/memoria_operor.h"   // memor.cpy / memor.set
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "server/core/worker/worker.h" // the secure pool: key/iv material during derivation

/**
 * @brief The record layer's calls - what TlsRecordNs points at.
 *
 * @var TlsRecordInternal::ns  the handle a caller sets a call's members on
 */

// Build the AEAD nonce: the 64-bit record number, right-aligned in the 12-byte write IV, XOR the IV
// (RFC 8446 sec 5.3). The high 4 bytes of the IV stay as they are. QUIC and DTLS use the same
// construction. Thus those three record layers agree on the shape, and differ only in the counter.
static void build_nonce(TlsRecordKeys *keys)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = keys->nonce, .src = keys->iv, .bytes = PROTOCORE_TLS_RECORD_IV_LEN);
    for (int i = 0; i < 8; i++)
    {
        keys->nonce[PROTOCORE_TLS_RECORD_IV_LEN - 1 - i] ^= (uint8_t)(keys->seq >> (8 * i));
    }
}

// The two record suites, and the four places where they differ: the key length, the keyed context, the
// seal and the open. All other parts of a record are the same for both: the header, the nonce, the
// padding and the inner type. Thus only this code reads the suite.
EMBED_STATIC_ASSERT(PROTOCORE_AES128GCM_BORROW <= PROTOCORE_TLS_RECORD_AEAD_BORROW &&
                        PROTOCORE_AESGCM_BORROW <= PROTOCORE_TLS_RECORD_AEAD_BORROW,
                    "PROTOCORE_TLS_RECORD_AEAD_BORROW must cover both record AEAD contexts - raise it in "
                    "protocore_config.h");
EMBED_STATIC_ASSERT(PROTOCORE_AES128GCM_IV_LEN == PROTOCORE_TLS_RECORD_IV_LEN &&
                        PROTOCORE_AESGCM_IV_LEN == PROTOCORE_TLS_RECORD_IV_LEN,
                    "both record AEADs must take the same 12-octet nonce the sec 5.3 construction builds");
EMBED_STATIC_ASSERT(PROTOCORE_AES128GCM_TAG_LEN == PROTOCORE_AESGCM_TAG_LEN,
                    "both record AEADs must produce the same tag length the record body is sized on");
// The secure-pool term that this file declares against PROTOCORE_SECURE_ARENA_SIZE. The key derivation takes the key of
// the suite and the work bytes of HKDF-SHA384 from the temporary end, and releases both before it returns.
EMBED_STATIC_ASSERT(
    PROTOCORE_SECURE_WORK_TLS_RECORD >= (PROTOCORE_AESGCM_KEY_LEN > PROTOCORE_AES128GCM_KEY_LEN
                                             ? (size_t)PROTOCORE_AESGCM_KEY_LEN
                                             : (size_t)PROTOCORE_AES128GCM_KEY_LEN) +
                                            (size_t)PROTOCORE_HKDF_SHA384_BORROW,
    "PROTOCORE_SECURE_WORK_TLS_RECORD must cover the key and the HKDF-SHA384 bytes of one key derivation: "
    "raise it in protocore_config.h");

// Whether the suite's key schedule and transcript run on SHA-384 (RFC 8446 sec 7.1).
embed_bool protocore_tls_cipher_is384(TlsCipher c)
{
    return c == TLS_CIPHER_AES_256_GCM_SHA384 ? EMBED_TRUE : EMBED_FALSE;
}

// The suite's IANA CipherSuite code point (RFC 8446 sec B.4).
uint16_t protocore_tls_cipher_code(TlsCipher c)
{
    return c == TLS_CIPHER_AES_256_GCM_SHA384 ? (uint16_t)PROTOCORE_TLS_SUITE_AES_256_GCM_SHA384
                                              : (uint16_t)PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
}

// The AEAD key length the suite expands out of the traffic secret (RFC 8446 sec 7.3).
static size_t cipher_key_len(TlsCipher c)
{
    return c == TLS_CIPHER_AES_256_GCM_SHA384 ? (size_t)PROTOCORE_AESGCM_KEY_LEN : (size_t)PROTOCORE_AES128GCM_KEY_LEN;
}

// Bind the key into the suite's context; the outcome is whether the arm accepted it.
static embed_bool aead_key_init(TlsCipher c, uint8_t *ctx, const uint8_t *key)
{
    if (c == TLS_CIPHER_AES_256_GCM_SHA384)
    {
        AesGcmV.key_args.key = key;
        AesGcm.key_init(ctx);
        return AesGcmV.ok;
    }
    Aes128GcmV.key_args.key = key;
    Aes128Gcm.key_init(ctx);
    return Aes128GcmV.ok;
}

static void aead_key_wipe(TlsCipher c, uint8_t *ctx)
{
    if (c == TLS_CIPHER_AES_256_GCM_SHA384)
    {
        AesGcm.key_wipe(ctx);
        return;
    }
    Aes128Gcm.key_wipe(ctx);
}

// Open ct_len octets into out under the bound key; false when the tag does not check.
static embed_bool aead_open(TlsRecordKeys *keys, const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len,
                            const uint8_t *tag, uint8_t *out)
{
    if (keys->cipher == TLS_CIPHER_AES_256_GCM_SHA384)
    {
        AesGcmV.open_args.nonce = keys->nonce;
        AesGcmV.open_args.aad = aad;
        AesGcmV.open_args.aad_len = aad_len;
        AesGcmV.open_args.ct = ct;
        AesGcmV.open_args.ct_len = ct_len;
        AesGcmV.open_args.tag = tag;
        AesGcmV.open_args.out = out;
        AesGcm.open(keys->gcm);
        return AesGcmV.ok;
    }
    Aes128GcmV.open_args.nonce = keys->nonce;
    Aes128GcmV.open_args.aad = aad;
    Aes128GcmV.open_args.aad_len = aad_len;
    Aes128GcmV.open_args.ct = ct;
    Aes128GcmV.open_args.ct_len = ct_len;
    Aes128GcmV.open_args.tag = tag;
    Aes128GcmV.open_args.out = out;
    Aes128Gcm.open(keys->gcm);
    return Aes128GcmV.ok;
}

// Seal pt_len octets in place under the bound key, tag detached.
static embed_bool aead_seal(TlsRecordKeys *keys, const uint8_t *aad, size_t aad_len, uint8_t *pt, size_t pt_len,
                            uint8_t *tag_out)
{
    if (keys->cipher == TLS_CIPHER_AES_256_GCM_SHA384)
    {
        AesGcmV.seal_args.nonce = keys->nonce;
        AesGcmV.seal_args.aad = aad;
        AesGcmV.seal_args.aad_len = aad_len;
        AesGcmV.seal_args.pt = pt;
        AesGcmV.seal_args.pt_len = pt_len;
        AesGcmV.seal_args.ct_out = pt;
        AesGcmV.seal_args.tag_out = tag_out;
        AesGcm.seal(keys->gcm);
        return AesGcmV.ok;
    }
    Aes128GcmV.seal_args.nonce = keys->nonce;
    Aes128GcmV.seal_args.aad = aad;
    Aes128GcmV.seal_args.aad_len = aad_len;
    Aes128GcmV.seal_args.pt = pt;
    Aes128GcmV.seal_args.pt_len = pt_len;
    Aes128GcmV.seal_args.ct_out = pt;
    Aes128GcmV.seal_args.tag_out = tag_out;
    Aes128Gcm.seal(keys->gcm);
    return Aes128GcmV.ok;
}

// Write the 5-byte record header: type, legacy_record_version, and the body length.
static void hdr_write(uint8_t *out, uint8_t content_type, size_t body_len)
{
    out[0] = content_type;
    out[1] = (uint8_t)(PROTOCORE_TLS_LEGACY_VERSION >> 8);
    out[2] = (uint8_t)PROTOCORE_TLS_LEGACY_VERSION;
    out[3] = (uint8_t)(body_len >> 8);
    out[4] = (uint8_t)body_len;
}

// HKDF-Expand-Label of the traffic secret under the "tls13 " prefix, into out.
static void expand_label(const uint8_t *work, TlsCipher cipher, uint8_t *scratch, const uint8_t *secret,
                         const char *label, uint8_t *out, size_t out_len)
{
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.is384 = protocore_tls_cipher_is384(cipher);
    Tls13KsV.derive_args.work = scratch;
    Tls13KsV.derive_args.secret = secret;
    Tls13KsV.derive_args.label = label;
    Tls13KsV.derive_args.out = out;
    Tls13KsV.derive_args.out_len = out_len;
    Tls13Ks.expand_label(work);
}

void protocore_tls_record_keys_derive(const uint8_t *work)
{
    TlsRecordKeys *out = TlsRecordV.key.keys;
    out->cipher = TlsRecordV.key.cipher;
    out->seq = 0;
    out->ready = EMBED_FALSE;

    // The key of the suite and a 12-byte IV. Each is an HKDF-Expand-Label of the traffic secret under
    // the "tls13 " prefix (RFC 8446 sec 7.3). The key is 16 octets for AEAD_AES_128_GCM, and 32 for
    // AEAD_AES_256_GCM. The key is a temporary borrow, and the code wipes it.
    //
    // After that, the AEAD needs only the expanded schedule. Thus no raw key stays resident. The HKDF bytes have the
    // size of the wider suite, because the schedule of a SHA-384 connection runs HKDF-SHA384.
    const size_t key_len = cipher_key_len(out->cipher);
    mmgr_span k =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(key_len, protocore_secure_owner()),
                   .cap = key_len);
    mmgr_span ws = EMBED_CALL(spat.from, SpatiumCfg,
                              .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(
                                  PROTOCORE_HKDF_SHA384_BORROW, protocore_secure_owner()),
                              .cap = PROTOCORE_HKDF_SHA384_BORROW);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = k) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = ws))
    {
        protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
        protocore_secure_guard()->buf_release(k.buf, protocore_secure_owner());
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out->iv, .bytes = sizeof(out->iv), .val = 0);
        return; // no key material: every protect/unprotect below fails closed on the unkeyed context
    }
    expand_label(work, out->cipher, ws.buf, TlsRecordV.key.secret, "key", k.buf, key_len);
    expand_label(work, out->cipher, ws.buf, TlsRecordV.key.secret, "iv", out->iv, sizeof(out->iv));
    // The arm may refuse the key; without a keyed context every record operation must refuse too.
    out->ready = aead_key_init(out->cipher, out->gcm, k.buf);
    protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
    protocore_secure_guard()->buf_release(k.buf, protocore_secure_owner());
}

void protocore_tls_record_keys_wipe(const uint8_t *work)
{
    (void)work;
    TlsRecordKeys *keys = TlsRecordV.key.keys;
    aead_key_wipe(keys->cipher, keys->gcm);
    mmgr_buf_zero(keys->iv, sizeof(keys->iv));
    mmgr_buf_zero(keys->nonce, sizeof(keys->nonce));
    keys->ready = EMBED_FALSE;
    keys->seq = 0;
}

// ---------------------------------------------------------------------------
// TLSPlaintext (RFC 8446 sec 5.1): unencrypted record
// ---------------------------------------------------------------------------

void protocore_tls_record_plaintext_build(const uint8_t *work)
{
    (void)work;
    const size_t frag_len = TlsRecordV.plain.frag_len;
    uint8_t *out = TlsRecordV.out_args.out;
    const size_t total = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + frag_len;
    TlsRecordV.n = 0;
    if (total > TlsRecordV.out_args.out_cap || frag_len > PROTOCORE_TLS_MAX_PLAINTEXT)
    {
        return;
    }
    hdr_write(out, TlsRecordV.content_type, frag_len);
    if (frag_len != 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + PROTOCORE_TLS_PLAINTEXT_HDR_LEN,
                   .src = TlsRecordV.plain.fragment, .bytes = frag_len);
    }
    TlsRecordV.n = total;
}

void protocore_tls_record_plaintext_parse(const uint8_t *work)
{
    (void)work;
    const uint8_t *rec = TlsRecordV.sealed.rec;
    const size_t rec_len = TlsRecordV.sealed.rec_len;
    TlsRecordV.n = 0;
    if (rec_len < PROTOCORE_TLS_PLAINTEXT_HDR_LEN)
    {
        return;
    }
    const size_t length = ((size_t)rec[3] << 8) | rec[4];
    if (PROTOCORE_TLS_PLAINTEXT_HDR_LEN + length > rec_len)
    {
        return; // truncated: the stream has not delivered the whole record yet
    }
    // The parse does not check legacy_record_version. RFC 8446 sec 5.1 requires receivers to ignore
    // it, and a real ClientHello arrives with 0x0301.
    TlsRecordV.plain.view->content_type = rec[0];
    TlsRecordV.plain.view->fragment = rec + PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    TlsRecordV.plain.view->frag_len = length;
    TlsRecordV.n = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + length;
}

// ---------------------------------------------------------------------------
// TLSCiphertext (RFC 8446 sec 5.2): AEAD-protected record
// ---------------------------------------------------------------------------

void protocore_tls_record_protect(const uint8_t *work)
{
    (void)work;
    TlsRecordKeys *keys = TlsRecordV.key.keys;
    const uint8_t content_type = TlsRecordV.content_type;
    const uint8_t *pt = TlsRecordV.sealed.pt;
    const size_t pt_len = TlsRecordV.sealed.pt_len;
    uint8_t *out = TlsRecordV.out_args.out;

    TlsRecordV.n = 0;
    if (!keys->ready || pt_len > PROTOCORE_TLS_MAX_PLAINTEXT)
    {
        return;
    }
    // RFC 8446 sec 5.4: a Handshake or Alert record never carries a zero-length
    // TLSInnerPlaintext.content. Application data may, and is how a sender pads the stream.
    if (pt_len == 0 && (content_type == PROTOCORE_TLS_CT_HANDSHAKE || content_type == PROTOCORE_TLS_CT_ALERT))
    {
        return;
    }
    // TLSInnerPlaintext is content || content_type. The AEAD adds the tag. The seal adds no padding.
    const size_t inner_len = pt_len + 1;
    const size_t body_len = inner_len + PROTOCORE_TLS_TAG_LEN;
    const size_t total = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + body_len;
    if (total > TlsRecordV.out_args.out_cap)
    {
        return;
    }

    // The header carries application_data(23) for every real type, and the length of the sealed body.
    // It is the associated data. Thus the code writes it before the seal reads it.
    hdr_write(out, PROTOCORE_TLS_CT_APPLICATION_DATA, body_len);

    // Put the inner plaintext where the seal reads it (the seal permits out == pt).
    if (pt_len != 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + PROTOCORE_TLS_PLAINTEXT_HDR_LEN, .src = pt, .bytes = pt_len);
    }
    out[PROTOCORE_TLS_PLAINTEXT_HDR_LEN + pt_len] = content_type;

    build_nonce(keys);
    aead_seal(keys, out, PROTOCORE_TLS_PLAINTEXT_HDR_LEN, out + PROTOCORE_TLS_PLAINTEXT_HDR_LEN, inner_len,
              out + PROTOCORE_TLS_PLAINTEXT_HDR_LEN + inner_len);
    keys->seq++;
    TlsRecordV.n = total;
}

void protocore_tls_record_unprotect(const uint8_t *work)
{
    (void)work;
    TlsRecordKeys *keys = TlsRecordV.key.keys;
    const uint8_t *rec = TlsRecordV.sealed.rec;
    const size_t rec_len = TlsRecordV.sealed.rec_len;
    uint8_t *out = TlsRecordV.out_args.out;
    TlsCiphertext *out_info = TlsRecordV.sealed.info;

    TlsRecordV.ok = EMBED_FALSE;
    if (!keys->ready || rec_len < PROTOCORE_TLS_PLAINTEXT_HDR_LEN)
    {
        return;
    }
    const size_t body_len = ((size_t)rec[3] << 8) | rec[4];
    if (PROTOCORE_TLS_PLAINTEXT_HDR_LEN + body_len > rec_len || body_len <= PROTOCORE_TLS_TAG_LEN)
    {
        return;
    }
    const size_t inner_len = body_len - PROTOCORE_TLS_TAG_LEN;
    if (inner_len > TlsRecordV.out_args.out_cap || inner_len > PROTOCORE_TLS_MAX_PLAINTEXT + 1)
    {
        return;
    }

    build_nonce(keys);
    const uint8_t *ct = rec + PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    if (!aead_open(keys, rec, PROTOCORE_TLS_PLAINTEXT_HDR_LEN, ct, inner_len, ct + inner_len, out))
    {
        return; // seq does not advance: a forged record must not desynchronize the count
    }

    // The real content type is the last non-zero byte; everything after it is padding (sec 5.2). An
    // all-zero inner plaintext names no type and is a fatal unexpected_message (sec 5.4).
    size_t n = inner_len;
    while (n != 0 && out[n - 1] == 0)
    {
        n--;
    }
    if (n == 0)
    {
        return;
    }
    out_info->content_type = out[n - 1];
    out_info->pt_len = n - 1;
    // Sec 5.4, the same rule on receipt: a zero-length Handshake or Alert record is fatal. The sequence
    // number does not move on for a record that ends the connection.
    if (out_info->pt_len == 0 &&
        (out_info->content_type == PROTOCORE_TLS_CT_HANDSHAKE || out_info->content_type == PROTOCORE_TLS_CT_ALERT))
    {
        return;
    }
    keys->seq++;
    TlsRecordV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
TlsRecordVars TlsRecordV;

#endif // PROTOCORE_ENABLE_TLS
