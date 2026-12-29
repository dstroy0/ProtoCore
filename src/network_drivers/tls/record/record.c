// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

#include "memoria_operor/memoria_operor.h" // memor.cpy / memor.set
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "server/core/worker/worker.h" // the secure pool: key/iv material during derivation
#include "src/crypto/aead/aes_gcm.h"   // aes_gcm: the AEAD of the two suites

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
        keys->nonce[PROTOCORE_TLS_RECORD_IV_LEN - 1 - i] ^= (embed_u8)(keys->seq >> (8 * i));
    }
}

// The two record suites differ in the hash and in the length of the AEAD key. All other parts of a record are the same
// for both: the header, the nonce, the padding and the inner type.
EMBED_STATIC_ASSERT(IDEMIP_AEAD_NONCE_LEN == PROTOCORE_TLS_RECORD_IV_LEN,
                    "the record AEAD must take the 12-octet nonce that the sec 5.3 construction builds");
// The secure-pool term that this file declares against PROTOCORE_SECURE_ARENA_SIZE. The key derivation takes the key of
// the suite and the working set of HKDF from the temporary end, and releases both before it returns.
EMBED_STATIC_ASSERT(PROTOCORE_SECURE_WORK_TLS_RECORD >=
                        (embed_word)IDEMIP_AES256_KEY_LEN + (embed_word)IDEMIP_HKDF_WORK_BYTES,
                    "PROTOCORE_SECURE_WORK_TLS_RECORD must cover the key and the HKDF bytes of one key derivation: "
                    "raise it in protocore_config.h");

// Whether the suite's key schedule and transcript run on SHA-384 (RFC 8446 sec 7.1).
embed_bool protocore_tls_cipher_is384(TlsCipher c)
{
    return c == TLS_CIPHER_AES_256_GCM_SHA384 ? EMBED_TRUE : EMBED_FALSE;
}

// The suite's IANA CipherSuite code point (RFC 8446 sec B.4).
embed_u16 protocore_tls_cipher_code(TlsCipher c)
{
    return c == TLS_CIPHER_AES_256_GCM_SHA384 ? (embed_u16)PROTOCORE_TLS_SUITE_AES_256_GCM_SHA384
                                              : (embed_u16)PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
}

// The AEAD key length the suite expands out of the traffic secret (RFC 8446 sec 7.3).
static embed_word cipher_key_len(TlsCipher c)
{
    return c == TLS_CIPHER_AES_256_GCM_SHA384 ? (embed_word)IDEMIP_AES256_KEY_LEN : (embed_word)IDEMIP_AES128_KEY_LEN;
}

// The operands of one record: @p len octets at @p in, whose associated data is the header at @p header.
static AeadRecord aead_record(const TlsRecordKeys *keys, const embed_u8 *header, const embed_u8 *in, embed_word len,
                              embed_u8 *out)
{
    const AeadRecord record = {.nonce = keys->nonce,
                               .nonce_len = PROTOCORE_TLS_RECORD_IV_LEN,
                               .aad = header,
                               .aad_len = PROTOCORE_TLS_PLAINTEXT_HDR_LEN,
                               .in = in,
                               .len = len,
                               .out = out};
    return record;
}

// Write the 5-byte record header: type, legacy_record_version, and the body length.
static void hdr_write(embed_u8 *out, embed_u8 content_type, embed_word body_len)
{
    out[0] = content_type;
    out[1] = (embed_u8)(PROTOCORE_TLS_LEGACY_VERSION >> 8);
    out[2] = (embed_u8)PROTOCORE_TLS_LEGACY_VERSION;
    out[3] = (embed_u8)(body_len >> 8);
    out[4] = (embed_u8)body_len;
}

// HKDF-Expand-Label of the traffic secret under the "tls13 " prefix, into out.
static void expand_label(const embed_u8 *work, TlsCipher cipher, embed_u8 *scratch, const embed_u8 *secret,
                         const char *label, embed_u8 *out, embed_word out_len)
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

void protocore_tls_record_keys_derive(const embed_u8 *work)
{
    TlsRecordKeys *out = TlsRecordV.key.keys;
    out->cipher = TlsRecordV.key.cipher;
    out->seq = 0;
    out->ready = EMBED_FALSE;

    // The key of the suite and a 12-byte IV. Each is an HKDF-Expand-Label of the traffic secret under
    // the "tls13 " prefix (RFC 8446 sec 7.3). The key is 16 octets for AEAD_AES_128_GCM, and 32 for
    // AEAD_AES_256_GCM. The key is a temporary borrow, and the code wipes it.
    //
    // After that, the AEAD needs only the expanded schedule. Thus no raw key stays resident. The working set of
    // HKDF fits the two suites.
    const embed_word key_len = cipher_key_len(out->cipher);
    mmgr_span k =
        EMBED_CALL(spat.from, SpatiumCfg,
                   .buf = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(key_len, protocore_secure_owner()),
                   .cap = key_len);
    mmgr_span ws = EMBED_CALL(spat.from, SpatiumCfg,
                              .buf = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(
                                  IDEMIP_HKDF_WORK_BYTES, protocore_secure_owner()),
                              .cap = IDEMIP_HKDF_WORK_BYTES);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = k) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = ws))
    {
        protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
        protocore_secure_guard()->buf_release(k.buf, protocore_secure_owner());
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out->iv, .bytes = EMBED_SIZEOF(out->iv), .val = 0);
        return; // no key material: every protect/unprotect below fails closed on the unkeyed context
    }
    expand_label(work, out->cipher, ws.buf, TlsRecordV.key.secret, "key", k.buf, key_len);
    expand_label(work, out->cipher, ws.buf, TlsRecordV.key.secret, "iv", out->iv, EMBED_SIZEOF(out->iv));
    // With no keyed context, each record operation refuses.
    out->ready = aes_gcm.key(out->gcm, k.buf, key_len);
    protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
    protocore_secure_guard()->buf_release(k.buf, protocore_secure_owner());
}

void protocore_tls_record_keys_wipe(const embed_u8 *work)
{
    (void)work;
    TlsRecordKeys *keys = TlsRecordV.key.keys;
    mmgr_buf_zero(keys->gcm, IDEMIP_AES_GCM_WORK_BYTES);
    mmgr_buf_zero(keys->iv, EMBED_SIZEOF(keys->iv));
    mmgr_buf_zero(keys->nonce, EMBED_SIZEOF(keys->nonce));
    keys->ready = EMBED_FALSE;
    keys->seq = 0;
}

// ---------------------------------------------------------------------------
// TLSPlaintext (RFC 8446 sec 5.1): unencrypted record
// ---------------------------------------------------------------------------

void protocore_tls_record_plaintext_build(const embed_u8 *work)
{
    (void)work;
    const embed_word frag_len = TlsRecordV.plain.frag_len;
    embed_u8 *out = TlsRecordV.out_args.out;
    const embed_word total = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + frag_len;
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

void protocore_tls_record_plaintext_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *rec = TlsRecordV.sealed.rec;
    const embed_word rec_len = TlsRecordV.sealed.rec_len;
    TlsRecordV.n = 0;
    if (rec_len < PROTOCORE_TLS_PLAINTEXT_HDR_LEN)
    {
        return;
    }
    const embed_word length = ((embed_word)rec[3] << 8) | rec[4];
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

void protocore_tls_record_protect(const embed_u8 *work)
{
    (void)work;
    TlsRecordKeys *keys = TlsRecordV.key.keys;
    const embed_u8 content_type = TlsRecordV.content_type;
    const embed_u8 *pt = TlsRecordV.sealed.pt;
    const embed_word pt_len = TlsRecordV.sealed.pt_len;
    embed_u8 *out = TlsRecordV.out_args.out;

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
    const embed_word inner_len = pt_len + 1;
    const embed_word body_len = inner_len + PROTOCORE_TLS_TAG_LEN;
    const embed_word total = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + body_len;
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
    embed_u8 *const body = out + PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    const AeadRecord record = aead_record(keys, out, body, inner_len, body);
    if (!aes_gcm.seal(keys->gcm, &record, body + inner_len))
    {
        return;
    }
    keys->seq++;
    TlsRecordV.n = total;
}

void protocore_tls_record_unprotect(const embed_u8 *work)
{
    (void)work;
    TlsRecordKeys *keys = TlsRecordV.key.keys;
    const embed_u8 *rec = TlsRecordV.sealed.rec;
    const embed_word rec_len = TlsRecordV.sealed.rec_len;
    embed_u8 *out = TlsRecordV.out_args.out;
    TlsCiphertext *out_info = TlsRecordV.sealed.info;

    TlsRecordV.ok = EMBED_FALSE;
    TlsRecordV.alert = TLS_ALERT_BAD_RECORD_MAC; // sec 5.2
    if (!keys->ready || rec_len < PROTOCORE_TLS_PLAINTEXT_HDR_LEN)
    {
        return;
    }
    const embed_word body_len = ((embed_word)rec[3] << 8) | rec[4];
    if (PROTOCORE_TLS_PLAINTEXT_HDR_LEN + body_len > rec_len || body_len <= PROTOCORE_TLS_TAG_LEN)
    {
        return;
    }
    const embed_word inner_len = body_len - PROTOCORE_TLS_TAG_LEN;
    if (inner_len > TlsRecordV.out_args.out_cap || inner_len > PROTOCORE_TLS_MAX_PLAINTEXT + 1)
    {
        TlsRecordV.alert = TLS_ALERT_RECORD_OVERFLOW; // sec 6.2
        return;
    }

    build_nonce(keys);
    const embed_u8 *ct = rec + PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    const AeadRecord record = aead_record(keys, rec, ct, inner_len, out);
    if (!aes_gcm.open(keys->gcm, &record, ct + inner_len))
    {
        return; // seq does not advance: a forged record must not desynchronize the count
    }

    // The real content type is the last non-zero byte; everything after it is padding (sec 5.2). An
    // all-zero inner plaintext names no type and is a fatal unexpected_message (sec 5.4).
    TlsRecordV.alert = TLS_ALERT_UNEXPECTED_MESSAGE;
    embed_word n = inner_len;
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
