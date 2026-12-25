// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file x509_verify.c
 * @brief One link of a certification path. See x509_verify.h.
 */

#include "protocore_config.h" // the entry point: the gate below

#if PROTOCORE_ENABLE_X509 || PROTOCORE_ENABLE_TLS

#include "crypto/x509/x509_verify/x509_verify.h"

#include "crypto/asymmetric/ecdsa/ecdsa.h"     // Ecdsa.verify: P-256 over the TBS
#include "crypto/asymmetric/ed25519/ed25519.h" // Ed25519.verify: likewise
#include "crypto/asymmetric/rsa/rsa.h"         // Rsa.verify: PKCS#1 v1.5 over the TBS
#include "memoria_operor/memoria_operor.h"     // memor.cmp / memor.set
#include "server/core/worker/worker.h"         // the persistent end a verification's bytes come from
#include "shared/der/der.h"                    // the reader the key and the signature are decoded with

EMBED_BEGIN_DECLS

/**
 * @brief What a signature check needs a place to put, before the algorithm sees it.
 *
 * An RSA modulus and exponent arrive as INTEGERs of whatever width they were encoded at, and the
 * verifier takes fixed fields. Thus each is left-padded into one here. Nothing outlives the call.
 */
typedef struct
{
    uint8_t n[PROTOCORE_RSA_KEY_BYTES]; ///< the modulus, left-padded to the width the verifier takes
    uint8_t e[4];                       ///< the public exponent, likewise
} X509VerifyCtx;

// The caller's borrow, split: this context first, then the region the algorithm works in. RSA sizes
// the second - a verification runs over the modulus - and the ECDSA and Ed25519 paths use a
// fraction of it. One pointer arrives and every region is that pointer plus a compile-time offset,
// so the assert below proves the span covers them before anything runs.
#define X509_VERIFY_OFF_CTX 0u
#define X509_VERIFY_OFF_ALG ((size_t)sizeof(X509VerifyCtx))
EMBED_STATIC_ASSERT(X509_VERIFY_OFF_ALG + PROTOCORE_RSA_BORROW <= PROTOCORE_X509_VERIFY_BORROW,
                    "PROTOCORE_X509_VERIFY_BORROW is short of the context and an RSA verification - raise it in"
                    " protocore_config.h, which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    X509_VERIFY_OFF_CTX % _Alignof(X509VerifyCtx) == 0,
    "X509_VERIFY_OFF_CTX is not a multiple of alignof(X509VerifyCtx) - X509_VERIFY_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define X509_VERIFY_CTX(w)                                                                                             \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const X509VerifyCtx *)(const void *)((w) + X509_VERIFY_OFF_CTX),                             \
        default: (X509VerifyCtx *)(void *)((w) + X509_VERIFY_OFF_CTX))
#define X509_VERIFY_ALG(w) ((w) + X509_VERIFY_OFF_ALG)

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_X509_VERIFY_BORROW persistent bytes
} X509VerifyOwnCtx;
static X509VerifyOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(x509_verify_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_X509_VERIFY_BORROW));
LocusCarcerum(x509_verify_span_site, MMGR_MINIMUM_SECURITY(x509_verify_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_x509_verify_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&x509_verify_span_site.x509_verify_span_cells,
                                                             PROTOCORE_X509_VERIFY_BORROW);
    }
    return s_own.span;
}

// Report a verdict and the reason for it. Thus a caller that fails knows which condition it was.
static void verdict(protocore_x509_status st)
{
    X509VerifyV.status = st;
    X509VerifyV.ok = (st == PROTOCORE_X509_OK);
}

// ---------------------------------------------------------------------------
// The two shapes a public key and a signature arrive in
// ---------------------------------------------------------------------------

// RFC 8017 A.1.1: RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
//
// The modulus is left-padded into a fixed PROTOCORE_RSA_KEY_BYTES field because that is what the
// verifier takes, and the exponent into four octets. A modulus wider than the field is a key this
// build cannot verify and not one to truncate.
static embed_bool rsa_key_split(const uint8_t *der, size_t len, uint8_t *n_out, uint8_t *e_out)
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = 0;
    Der.enter(protocore_x509_verify_span()); // into RSAPublicKey, landing on modulus
    if (!DerV.ok || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
    {
        return EMBED_FALSE;
    }
    const uint8_t *m = DerV.tlv.content;
    size_t mlen = DerV.tlv.len;
    const size_t after_mod = DerV.tlv.next;
    // X.690 sec 8.3.2: the leading zero is there to keep the modulus positive, and is not part of it.
    if (mlen > 0u && m[0] == 0x00u)
    {
        m++;
        mlen--;
    }
    if (mlen == 0u || mlen > PROTOCORE_RSA_KEY_BYTES)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = n_out, .val = 0, .bytes = PROTOCORE_RSA_KEY_BYTES);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = n_out + (PROTOCORE_RSA_KEY_BYTES - mlen), .src = m, .bytes = mlen);

    DerV.read_args.pos = after_mod;
    Der.read(protocore_x509_verify_span());
    if (!DerV.ok || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
    {
        return EMBED_FALSE;
    }
    const uint8_t *e = DerV.tlv.content;
    size_t elen = DerV.tlv.len;
    if (elen > 0u && e[0] == 0x00u)
    {
        e++;
        elen--;
    }
    if (elen == 0u || elen > 4u)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = e_out, .val = 0, .bytes = 4u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e_out + (4u - elen), .src = e, .bytes = elen);
    return EMBED_TRUE;
}

// RFC 3279 sec 2.2.3: an ECDSA signature is SEQUENCE { r INTEGER, s INTEGER }, and the verifier
// takes r || s as two fixed 32-octet big-endian fields. Each is left-padded into its half.
static embed_bool ecdsa_sig_split(const uint8_t *der, size_t len, uint8_t out[PROTOCORE_ECDSA_P256_SIG_LEN])
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = 0;
    Der.enter(protocore_x509_verify_span()); // into the SEQUENCE, landing on r
    if (!DerV.ok || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = PROTOCORE_ECDSA_P256_SIG_LEN);

    for (size_t half = 0; half < 2u; half++)
    {
        if (half == 1u)
        {
            Der.read(protocore_x509_verify_span());
            if (!DerV.ok || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
            {
                return EMBED_FALSE;
            }
        }
        const uint8_t *v = DerV.tlv.content;
        size_t vlen = DerV.tlv.len;
        if (vlen > 0u && v[0] == 0x00u)
        {
            v++;
            vlen--;
        }
        if (vlen == 0u || vlen > 32u)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + half * 32u + (32u - vlen), .src = v, .bytes = vlen);
        if (half == 0u)
        {
            DerV.read_args.pos = DerV.tlv.next;
        }
    }
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The checks
// ---------------------------------------------------------------------------

// One signature check: @p msg under the key a certificate carries, in @p alg. A certificate's TBS
// under its issuer's key and a TLS CertificateVerify under a leaf's key are the same operation. Thus
// the algorithm dispatch is written once and both entries below reach it.
static void verify_under(const X509Cert *signer, protocore_x509_sig_alg alg, const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len, uint8_t *work)
{
    switch (alg)
    {
    case PROTOCORE_X509_SIG_ED25519:
        // RFC 8410 sec 6: the key is 32 raw octets and the signature 64.
        if (signer->key_alg != PROTOCORE_X509_KEY_ED25519 || signer->key.len != 32u || sig_len != 64u)
        {
            verdict(PROTOCORE_X509_ERR_KEY_MALFORMED);
            return;
        }
        embed_bool ed25519_ok = Ed25519.verify(X509_VERIFY_ALG(work), signer->key.p, msg, msg_len, sig);
        verdict(ed25519_ok ? PROTOCORE_X509_OK : PROTOCORE_X509_ERR_BAD_SIGNATURE);
        return;

    case PROTOCORE_X509_SIG_ECDSA_SHA256: {
        if (signer->key_alg != PROTOCORE_X509_KEY_EC_P256 || signer->key.len != PROTOCORE_ECDSA_P256_PUB_LEN)
        {
            verdict(PROTOCORE_X509_ERR_KEY_MALFORMED);
            return;
        }
        uint8_t rs[PROTOCORE_ECDSA_P256_SIG_LEN];
        if (!ecdsa_sig_split(sig, sig_len, rs))
        {
            verdict(PROTOCORE_X509_ERR_SIG_MALFORMED);
            return;
        }
        embed_bool ecdsa_ok = Ecdsa.verify(X509_VERIFY_ALG(work), signer->key.p, msg, msg_len, rs);
        verdict(ecdsa_ok ? PROTOCORE_X509_OK : PROTOCORE_X509_ERR_BAD_SIGNATURE);
        return;
    }

    case PROTOCORE_X509_SIG_RSA_SHA256:
    case PROTOCORE_X509_SIG_RSA_SHA512:
    case PROTOCORE_X509_SIG_RSA_PSS: {
        if (signer->key_alg != PROTOCORE_X509_KEY_RSA)
        {
            verdict(PROTOCORE_X509_ERR_KEY_MALFORMED);
            return;
        }
        uint8_t *n = X509_VERIFY_CTX(work)->n;
        uint8_t *e = X509_VERIFY_CTX(work)->e;
        if (!rsa_key_split(signer->key.p, signer->key.len, n, e))
        {
            verdict(PROTOCORE_X509_ERR_KEY_MALFORMED);
            return;
        }
        if (sig_len != PROTOCORE_RSA_KEY_BYTES)
        {
            verdict(PROTOCORE_X509_ERR_SIG_MALFORMED);
            return;
        }
        RsaV.verify_args.n = n;
        RsaV.verify_args.e = e;
        RsaV.verify_args.msg = msg;
        RsaV.verify_args.msg_len = msg_len;
        RsaV.verify_args.sig = sig;
        RsaV.verify_args.sig_len = sig_len;
        RsaV.verify_args.hash = (alg == PROTOCORE_X509_SIG_RSA_SHA512) ? PROTOCORE_RSA_HASH_SHA512
                                : (alg == PROTOCORE_X509_SIG_RSA_PSS)  ? PROTOCORE_RSA_HASH_PSS_SHA256
                                                                       : PROTOCORE_RSA_HASH_SHA256;
        Rsa.verify(X509_VERIFY_ALG(work));
        verdict(RsaV.ok ? PROTOCORE_X509_OK : PROTOCORE_X509_ERR_BAD_SIGNATURE);
        return;
    }

    default:
        // An algorithm this build does not verify is refused and not verified under one it
        // does. RSA-PSS and the SHA-384 variants land here until their paths exist.
        verdict(PROTOCORE_X509_ERR_ALG_UNSUPPORTED);
        return;
    }
}

void protocore_x509_verify_signature(uint8_t *work)
{
    const X509Cert *cert = X509VerifyV.link_args.cert;
    const X509Cert *issuer = X509VerifyV.link_args.issuer;
    if (cert == NULL || issuer == NULL || cert->tbs.p == NULL || cert->sig.p == NULL || issuer->key.p == NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    verify_under(issuer, cert->sig_alg, cert->tbs.p, cert->tbs.len, cert->sig.p, cert->sig.len, work);
}

void protocore_x509_verify_message(uint8_t *work)
{
    const X509Cert *signer = X509VerifyV.message_args.signer;
    const uint8_t *msg = X509VerifyV.message_args.msg;
    const uint8_t *sig = X509VerifyV.message_args.sig;
    if (signer == NULL || signer->key.p == NULL || msg == NULL || sig == NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    verify_under(signer, X509VerifyV.message_args.alg, msg, X509VerifyV.message_args.msg_len, sig,
                 X509VerifyV.message_args.sig_len, work);
}

void protocore_x509_verify_validity(const uint8_t *work)
{
    (void)work;
    const X509Cert *cert = X509VerifyV.time_args.cert;
    if (cert == NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    // RFC 5280 sec 6.1.3 (a)(2): the period includes the current time. Both ends are inclusive
    // (sec 4.1.2.5 makes them the first and last instant the certificate is valid).
    const uint64_t now = X509VerifyV.time_args.now;
    if (now < cert->not_before)
    {
        verdict(PROTOCORE_X509_ERR_NOT_YET_VALID);
        return;
    }
    if (now > cert->not_after)
    {
        verdict(PROTOCORE_X509_ERR_EXPIRED);
        return;
    }
    verdict(PROTOCORE_X509_OK);
}

void protocore_x509_verify_may_sign(const uint8_t *work)
{
    (void)work;
    const X509Cert *issuer = X509VerifyV.issuer_args.issuer;
    if (issuer == NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    // sec 6.1.4 (k): basicConstraints present and cA TRUE. A v1 or v2 certificate carries no
    // extensions at all, and sec 6.1.4 (k) allows rejecting those outright, which is what this
    // does: an issuer that does not say it is a CA is not treated as one.
    if (!issuer->has_bc || !issuer->is_ca)
    {
        verdict(PROTOCORE_X509_ERR_NOT_A_CA);
        return;
    }
    // sec 6.1.4 (n): if keyUsage is present, keyCertSign must be set. Absent, it constrains nothing.
    if (issuer->has_ku && (issuer->key_usage & PROTOCORE_X509_KU_KEY_CERT_SIGN) == 0u)
    {
        verdict(PROTOCORE_X509_ERR_NO_CERT_SIGN);
        return;
    }
    // sec 6.1.4 (m): pathLenConstraint is how many non-self-issued certificates may follow this one
    // in the path. depth is how many are below it. Thus a constraint under that does not reach.
    if (issuer->has_path_len && issuer->path_len < X509VerifyV.issuer_args.depth)
    {
        verdict(PROTOCORE_X509_ERR_PATH_LEN);
        return;
    }
    verdict(PROTOCORE_X509_OK);
}

void protocore_x509_verify_tls_server(const uint8_t *work)
{
    (void)work;
    const X509Cert *const cert = X509VerifyV.link_args.cert;
    if (cert == NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    // RFC 8446 sec 4.4.2.2: the key signs the CertificateVerify. Thus a keyUsage has digitalSignature.
    if (cert->has_ku && (cert->key_usage & PROTOCORE_X509_KU_DIGITAL_SIGNATURE) == 0u)
    {
        verdict(PROTOCORE_X509_ERR_NO_DIGITAL_SIGNATURE);
        return;
    }
    // RFC 5280 sec 4.2.1.12: the certificate is only for the purposes that extKeyUsage has.
    if (cert->has_eku && (cert->ext_key_usage & (PROTOCORE_X509_EKU_SERVER_AUTH | PROTOCORE_X509_EKU_ANY)) == 0u)
    {
        verdict(PROTOCORE_X509_ERR_PURPOSE);
        return;
    }
    verdict(PROTOCORE_X509_OK);
}

void protocore_x509_verify_link(uint8_t *work)
{
    const X509Cert *cert = X509VerifyV.link_args.cert;
    const X509Cert *issuer = X509VerifyV.link_args.issuer;
    if (cert == NULL || issuer == NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }

    // sec 6.1.3 (a)(4): the issuer name is the subject of the certificate above. Both are kept as
    // they were encoded. Thus this is the byte comparison the rule asks for.
    if (cert->issuer.len == 0u || cert->issuer.len != issuer->subject.len ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = cert->issuer.p, .other = issuer->subject.p,
                   .bytes = cert->issuer.len) != 0)
    {
        verdict(PROTOCORE_X509_ERR_ISSUER_NAME);
        return;
    }

    protocore_x509_verify_validity(work);
    if (!X509VerifyV.ok)
    {
        return;
    }
    protocore_x509_verify_may_sign(work);
    if (!X509VerifyV.ok)
    {
        return;
    }
    protocore_x509_verify_signature(work);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
X509VerifyVars X509VerifyV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_X509 || PROTOCORE_ENABLE_TLS
