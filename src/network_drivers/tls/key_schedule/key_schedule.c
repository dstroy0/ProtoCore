// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file key_schedule.c
 * @brief TLS 1.3 key schedule (RFC 8446 sec 7.1). See key_schedule.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)

#include "network_drivers/tls/key_schedule/key_schedule.h"

#include "src/crypto/hash/sha512.h" // sha512: SHA-384 and HMAC-SHA-384
#include "src/crypto/kdf/hkdf.h"    // hkdf: Extract, Expand and Expand-Label
#include "src/sha256.h"             // sha256: SHA-256 and HMAC-SHA-256

EMBED_BEGIN_DECLS

// RFC 8446 sec 7.1 ("tls13 ") and RFC 9147 sec 5.9 ("dtls13") HKDF-Expand-Label prefixes.
const Tls13Kdf TLS13_KDF = {"tls13 "};
const Tls13Kdf DTLS13_KDF = {"dtls13"};

/**
 * @brief The schedule's calls - what Tls13KsNs points at.
 *
 * @var Tls13KsInternal::ns  the handle a caller sets a call's members on
 */

// The places of the suite hash: the digest of HKDF, the empty-transcript digest, the Finished MAC and the
// transcript. The steps below run through these. Thus the shape of the schedule has no branch on the hash.

// Hash.length for the bound suite (RFC 8446 sec 7.1).
static embed_word hash_len(embed_bool is384)
{
    return is384 ? (embed_word)TLS13_SECRET_SHA384 : (embed_word)TLS13_SECRET_SHA256;
}

// HKDF-Expand-Label(secret, label, context, out_len) under the prefix of kdf and the bound hash. A term of the operands
// that is out of its range gives zeros, and thus no peer has the key.
static void expand_context(const Tls13Kdf *kdf, embed_bool is384, embed_u8 *work, const embed_u8 *secret,
                           const char *label, const embed_u8 *context, embed_word context_length, embed_u8 *out,
                           embed_word out_len)
{
    const HkdfLabel terms = {.secret = secret,
                             .prefix = kdf->label_prefix,
                             .label = label,
                             .context = context,
                             .context_len = context_length};
    const embed_bool derived = hkdf.expand_label(work, hash_len(is384), &terms, out, out_len);

    // The region lives as long as the connection, and it holds terms of the secret after the call
    mmgr_buf_zero(work, IDEMIP_HKDF_WORK_BYTES);
    if (!derived)
    {
        mmgr_buf_zero(out, out_len);
    }
}

// HKDF-Expand-Label with an empty context.
static void expand(const Tls13Kdf *kdf, embed_bool is384, embed_u8 *work, const embed_u8 *secret, const char *label,
                   embed_u8 *out, embed_word out_len)
{
    expand_context(kdf, is384, work, secret, label, EMBED_NULL, 0u, out, out_len);
}

// HKDF-Expand-Label(secret, label, context, L) for a context of any length, L bytes out.
static void derive_context(const Tls13Kdf *kdf, embed_bool is384, embed_u8 *work, const embed_u8 *secret,
                           const char *label, const embed_u8 *context, embed_word context_length, embed_u8 *out)
{
    expand_context(kdf, is384, work, secret, label, context, context_length, out, hash_len(is384));
}

// Derive-Secret(secret, label, Messages) = HKDF-Expand-Label(secret, label, Hash(Messages), L).
static void derive(const Tls13Kdf *kdf, embed_bool is384, embed_u8 *work, const embed_u8 *secret, const char *label,
                   const embed_u8 *transcript_hash, embed_u8 *out)
{
    derive_context(kdf, is384, work, secret, label, transcript_hash, hash_len(is384), out);
}

// HKDF-Extract(salt, ikm) under the bound hash. The two digests are the ones that HKDF has, thus it has no refusal.
static void extract(embed_bool is384, embed_u8 *work, const embed_u8 *salt, embed_word salt_len, const embed_u8 *ikm,
                    embed_word ikm_len, embed_u8 *prk)
{
    (void)hkdf.extract(work, hash_len(is384), salt, salt_len, ikm, ikm_len, prk);
    mmgr_buf_zero(work, IDEMIP_HKDF_WORK_BYTES);
}

// Transcript-Hash("") under the bound hash, the context the "derived" steps take.
static void empty_hash(embed_bool is384, embed_u8 *work, embed_u8 *out)
{
    if (is384)
    {
        sha512.begin384(work);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha512.finish(work),
                   .size = (embed_word)TLS13_SECRET_SHA384);
        return;
    }
    sha256.begin(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha256.finish(work),
               .size = (embed_word)TLS13_SECRET_SHA256);
}

// HMAC(finished_key, transcript_hash) under the bound hash (RFC 8446 sec 4.4.4).
static void finished_hmac(embed_bool is384, embed_u8 *work, const embed_u8 *key, const embed_u8 *data, embed_u8 *out)
{
    const embed_word len = hash_len(is384);
    if (is384)
    {
        sha512.hmac_begin384(work, key, len);
        sha512.take(work, data, len);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha512.hmac_finish(work), .size = len);
        return;
    }
    sha256.hmac_begin(work, key, len);
    sha256.take(work, data, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha256.hmac_finish(work), .size = len);
}

void protocore_tls13_ks_expand_label(const embed_u8 *work)
{
    (void)work;
    expand(Tls13KsV.bind.kdf, Tls13KsV.bind.is384, Tls13KsV.derive_args.work, Tls13KsV.derive_args.secret,
           Tls13KsV.derive_args.label, Tls13KsV.derive_args.out, Tls13KsV.derive_args.out_len);
}

void protocore_tls13_ks_derive_secret(const embed_u8 *work)
{
    (void)work;
    embed_word context_length = hash_len(Tls13KsV.bind.is384);
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    if (Tls13KsV.derive_args.p_context_length != EMBED_NULL)
    {
        context_length = *Tls13KsV.derive_args.p_context_length;
    }
    Tls13KsV.derive_args.p_context_length = EMBED_NULL;
#endif
    derive_context(Tls13KsV.bind.kdf, Tls13KsV.bind.is384, Tls13KsV.derive_args.work, Tls13KsV.derive_args.secret,
                   Tls13KsV.derive_args.label, Tls13KsV.derive_args.transcript_hash, context_length,
                   Tls13KsV.derive_args.out);
}

void protocore_tls13_ks_early(const embed_u8 *work)
{
    (void)work;
    Tls13KeySchedule *ks = Tls13KsV.bind.ks;
    ks->kdf = Tls13KsV.bind.kdf;
    ks->s = Tls13KsV.bind.s;
    ks->is384 = Tls13KsV.bind.is384;
    ks->len = hash_len(ks->is384);
    Tls13KsV.len = ks->len;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // The step reads the PSK and clears it before any return. Thus no later schedule extracts it.
    const embed_u8 *const psk = Tls13KsV.psk;
    Tls13KsV.psk = EMBED_NULL;
#endif
    if (ks->s == EMBED_NULL)
    {
        Tls13KsV.ok = EMBED_FALSE;
        return;
    }
    const embed_u8 *ikm = ks->s + TLS13_KS_ZEROS;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    if (psk != EMBED_NULL)
    {
        ikm = psk;
    }
#endif
    // Early Secret = HKDF-Extract(salt=0, IKM=PSK), and with no PSK the IKM is 0^Hash.length. HMAC
    // zero-pads a short/absent key. Thus an empty salt and a run of Hash.length zero bytes reproduce the
    // RFC 8448 early secret exactly.
    extract(ks->is384, ks->s + TLS13_KS_WORK, EMBED_NULL, 0, ikm, ks->len, ks->s + TLS13_KS_EARLY);
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // The binder key is Derive-Secret(early, "res binder", "") (RFC 8446 sec 4.2.11.2), and thus it takes
    // the hash of an empty transcript.
    empty_hash(ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_EMPTY_HASH);
#endif
    Tls13KsV.ok = EMBED_TRUE;
}

void protocore_tls13_ks_handshake(const embed_u8 *work)
{
    (void)work;
    Tls13KeySchedule *ks = Tls13KsV.bind.ks;
    if (ks->s == EMBED_NULL)
    {
        return;
    }
    const embed_u8 *ch_sh_hash = Tls13KsV.step.ch_sh_hash;
    // Handshake Secret = HKDF-Extract(Derive-Secret(Early, "derived", ""), (EC)DHE).
    empty_hash(ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_EMPTY_HASH);
    derive(ks->kdf, ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_EARLY, "derived", ks->s + TLS13_KS_EMPTY_HASH,
           ks->s + TLS13_KS_DERIVED);
    extract(ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_DERIVED, ks->len, Tls13KsV.step.ecdhe,
            Tls13KsV.step.ecdhe_len, ks->s + TLS13_KS_HANDSHAKE);

    derive(ks->kdf, ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_HANDSHAKE, "c hs traffic", ch_sh_hash,
           ks->s + TLS13_KS_CLIENT_HS);
    derive(ks->kdf, ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_HANDSHAKE, "s hs traffic", ch_sh_hash,
           ks->s + TLS13_KS_SERVER_HS);
}

void protocore_tls13_ks_master(const embed_u8 *work)
{
    (void)work;
    Tls13KeySchedule *ks = Tls13KsV.bind.ks;
    if (ks->s == EMBED_NULL)
    {
        return;
    }
    const embed_u8 *ch_sfin_hash = Tls13KsV.step.ch_sfin_hash;
    // Master Secret = HKDF-Extract(Derive-Secret(Handshake, "derived", ""), 0^Hash.length).
    empty_hash(ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_EMPTY_HASH);
    derive(ks->kdf, ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_HANDSHAKE, "derived",
           ks->s + TLS13_KS_EMPTY_HASH, ks->s + TLS13_KS_DERIVED);
    extract(ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_DERIVED, ks->len, ks->s + TLS13_KS_ZEROS, ks->len,
            ks->s + TLS13_KS_MASTER);

    derive(ks->kdf, ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_MASTER, "c ap traffic", ch_sfin_hash,
           ks->s + TLS13_KS_CLIENT_AP);
    derive(ks->kdf, ks->is384, ks->s + TLS13_KS_WORK, ks->s + TLS13_KS_MASTER, "s ap traffic", ch_sfin_hash,
           ks->s + TLS13_KS_SERVER_AP);
}

void protocore_tls13_ks_finished_mac(const embed_u8 *work)
{
    (void)work;
    Tls13KeySchedule *ks = Tls13KsV.bind.ks;
    if (ks->s == EMBED_NULL)
    {
        return;
    }
    // finished_key = HKDF-Expand-Label(base_secret, "finished", "", L); verify_data = HMAC(fk, Hash).
    embed_u8 *fk = ks->s + TLS13_KS_FINISHED_KEY;
    expand(ks->kdf, ks->is384, ks->s + TLS13_KS_WORK, Tls13KsV.finished_args.base_secret, "finished", fk, ks->len);
    finished_hmac(ks->is384, ks->s + TLS13_KS_WORK, fk, Tls13KsV.finished_args.transcript_hash,
                  Tls13KsV.finished_args.out);
}

// RFC 8446 sec 4.4.1: the Transcript-Hash runs under the same suite hash as the schedule. Thus it
// dispatches on the bound flag and not on a hash the caller names.

void protocore_tls13_ks_transcript_init(embed_u8 *work)
{
    if (Tls13KsV.bind.ks->is384)
    {
        sha512.begin384(work);
        return;
    }
    sha256.begin(work);
}

void protocore_tls13_ks_transcript_update(embed_u8 *work)
{
    if (Tls13KsV.bind.ks->is384)
    {
        sha512.take(work, Tls13KsV.transcript_args.data, Tls13KsV.transcript_args.len);
        return;
    }
    sha256.take(work, Tls13KsV.transcript_args.data, Tls13KsV.transcript_args.len);
}

// The finish entry leaves the running hash as it is. Thus the context continues to take messages.
void protocore_tls13_ks_transcript_peek(embed_u8 *work)
{
    if (Tls13KsV.bind.ks->is384)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = Tls13KsV.transcript_args.out, .at = sha512.finish(work),
                   .size = (embed_word)TLS13_SECRET_SHA384);
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = Tls13KsV.transcript_args.out, .at = sha256.finish(work),
               .size = (embed_word)TLS13_SECRET_SHA256);
}

/** @brief The operands and the outcome. */
Tls13KsVars Tls13KsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS
