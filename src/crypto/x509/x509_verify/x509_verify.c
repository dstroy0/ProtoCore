// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file x509_verify.c
 * @brief One link of a certification path. See x509_verify.h.
 */

#include "protocore_config.h" // the entry point: the gate below

#if PROTOCORE_ENABLE_X509 || PROTOCORE_ENABLE_TLS

#include "crypto/x509/x509_verify/x509_verify.h"
#if PROTOCORE_ENABLE_X509
#include "crypto/x509/x509/x509.h" // X509.parse: the certificates between the two ends of a path
#include "endian/endian.h"         // magna_extremitas.rd: the lengths of a CertificateEntry
#endif

#include "memoria_operor/memoria_operor.h" // memor.cmp / memor.set
#include "server/core/worker/worker.h"     // the persistent end a verification's bytes come from
#include "shared/der/der.h"                // the reader the key and the signature are decoded with
#include "shared/octets/octets.h"
#include "src/crypto/asymmetric/ecdsa_p256.h" // ecdsa_p256.verify: P-256 over the TBS
#include "src/crypto/asymmetric/ed25519.h"    // ed25519.verify: likewise
#include "src/crypto/asymmetric/rsa.h"        // rsa.pkcs1_verify and rsa.pss_verify over the TBS

EMBED_BEGIN_DECLS

// The caller's borrow is the working set of one algorithm. Its size is that of the widest one.
EMBED_STATIC_ASSERT(IDEMIP_RSA_VERIFY_BYTES <= PROTOCORE_X509_VERIFY_BORROW &&
                        IDEMIP_ECDSA_P256_WORK_BYTES <= PROTOCORE_X509_VERIFY_BORROW &&
                        IDEMIP_ED25519_WORK_BYTES <= PROTOCORE_X509_VERIFY_BORROW,
                    "PROTOCORE_X509_VERIFY_BORROW is short of an algorithm - raise it in feature_en_error.h");

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_X509_VERIFY_BORROW persistent bytes
} X509VerifyOwnCtx;
static X509VerifyOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(x509_verify_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_X509_VERIFY_BORROW));
LocusCarcerum(x509_verify_span_site, MMGR_MINIMUM_SECURITY(x509_verify_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_x509_verify_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&x509_verify_span_site.x509_verify_span_cells,
                                                                PROTOCORE_X509_VERIFY_BORROW);
    }
    return s_own.borrow;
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
// The key has the two numbers where the certificate has them, each without its sign octet. The module of RSA refuses a
// modulus of a size that it does not have, and an exponent out of its range.
static embed_bool rsa_key_split(const embed_u8 *der, embed_word len, RsaKey *key)
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = 0;
    Der.enter(protocore_x509_verify_span()); // into RSAPublicKey, landing on modulus
    if (!DerV.ok || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *m = DerV.tlv.content;
    embed_word mlen = DerV.tlv.len;
    const embed_word after_mod = DerV.tlv.next;
    // X.690 sec 8.3.2: the leading zero is there to keep the modulus positive, and is not part of it.
    if (mlen > 0u && m[0] == 0x00u)
    {
        m++;
        mlen--;
    }
    if (mlen < IDEMIP_RSA_LEN_MIN || mlen > IDEMIP_RSA_LEN_MAX)
    {
        return EMBED_FALSE;
    }

    DerV.read_args.pos = after_mod;
    Der.read(protocore_x509_verify_span());
    if (!DerV.ok || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *e = DerV.tlv.content;
    embed_word elen = DerV.tlv.len;
    if (elen > 0u && e[0] == 0x00u)
    {
        e++;
        elen--;
    }
    if (elen == 0u || elen > mlen)
    {
        return EMBED_FALSE;
    }
    *key = (RsaKey){.modulus = m, .modulus_len = mlen, .exponent = e, .exponent_len = elen};
    return EMBED_TRUE;
}

// RFC 3279 sec 2.2.3: an ECDSA signature is SEQUENCE { r INTEGER, s INTEGER }, and the verifier
// takes r || s as two fixed 32-octet big-endian fields. Each is left-padded into its half.
static embed_bool ecdsa_sig_split(const embed_u8 *der, embed_word len, embed_u8 out[IDEMIP_ECDSA_P256_SIG_LEN])
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = 0;
    Der.enter(protocore_x509_verify_span()); // into the SEQUENCE, landing on r
    if (!DerV.ok || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = IDEMIP_ECDSA_P256_SIG_LEN);

    for (embed_word half = 0; half < 2u; half++)
    {
        if (half == 1u)
        {
            Der.read(protocore_x509_verify_span());
            if (!DerV.ok || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
            {
                return EMBED_FALSE;
            }
        }
        const embed_u8 *v = DerV.tlv.content;
        embed_word vlen = DerV.tlv.len;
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
static void verify_under(const X509Cert *signer, protocore_x509_sig_alg alg, const embed_u8 *msg, embed_word msg_len,
                         const embed_u8 *sig, embed_word sig_len, embed_u8 *work)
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
        embed_bool ed25519_ok = ed25519.verify(work, signer->key.p, msg, msg_len, sig);
        verdict(ed25519_ok ? PROTOCORE_X509_OK : PROTOCORE_X509_ERR_BAD_SIGNATURE);
        return;

    case PROTOCORE_X509_SIG_ECDSA_SHA256: {
        if (signer->key_alg != PROTOCORE_X509_KEY_EC_P256 || signer->key.len != IDEMIP_ECDSA_P256_PUBLIC_LEN)
        {
            verdict(PROTOCORE_X509_ERR_KEY_MALFORMED);
            return;
        }
        embed_u8 rs[IDEMIP_ECDSA_P256_SIG_LEN];
        if (!ecdsa_sig_split(sig, sig_len, rs))
        {
            verdict(PROTOCORE_X509_ERR_SIG_MALFORMED);
            return;
        }
        embed_bool ecdsa_ok = ecdsa_p256.verify(work, signer->key.p, msg, msg_len, rs);
        verdict(ecdsa_ok ? PROTOCORE_X509_OK : PROTOCORE_X509_ERR_BAD_SIGNATURE);
        return;
    }

    case PROTOCORE_X509_SIG_RSA_SHA256:
    case PROTOCORE_X509_SIG_RSA_SHA384:
    case PROTOCORE_X509_SIG_RSA_SHA512:
    case PROTOCORE_X509_SIG_RSA_PSS: {
        if (signer->key_alg != PROTOCORE_X509_KEY_RSA)
        {
            verdict(PROTOCORE_X509_ERR_KEY_MALFORMED);
            return;
        }
        RsaKey key;
        if (!rsa_key_split(signer->key.p, signer->key.len, &key))
        {
            verdict(PROTOCORE_X509_ERR_KEY_MALFORMED);
            return;
        }
        // RFC 8017 sec 8.2.2 step 1 and sec 8.1.2 step 1: a signature has the octets of the modulus
        if (sig_len != key.modulus_len)
        {
            verdict(PROTOCORE_X509_ERR_SIG_MALFORMED);
            return;
        }
        embed_word digest = IDEMIP_SHA256_LEN;
        digest = alg == PROTOCORE_X509_SIG_RSA_SHA384 ? IDEMIP_SHA384_LEN : digest;
        digest = alg == PROTOCORE_X509_SIG_RSA_SHA512 ? IDEMIP_SHA512_LEN : digest;
        const RsaMessage message = {.text = msg, .len = msg_len, .digest = digest};
        const embed_bool rsa_ok = alg == PROTOCORE_X509_SIG_RSA_PSS
                                      ? rsa.pss_verify(work, &key, &message, sig, sig_len)
                                      : rsa.pkcs1_verify(work, &key, &message, sig, sig_len);
        verdict(rsa_ok ? PROTOCORE_X509_OK : PROTOCORE_X509_ERR_BAD_SIGNATURE);
        return;
    }

    default:
        // This build does not verify the algorithm. Thus it refuses the signature, and tries no other algorithm.
        verdict(PROTOCORE_X509_ERR_ALG_UNSUPPORTED);
        return;
    }
}

void protocore_x509_verify_signature(embed_u8 *work)
{
    const X509Cert *cert = X509VerifyV.link_args.cert;
    const X509Cert *issuer = X509VerifyV.link_args.issuer;
    if (cert == EMBED_NULL || issuer == EMBED_NULL || cert->tbs.p == EMBED_NULL || cert->sig.p == EMBED_NULL ||
        issuer->key.p == EMBED_NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    verify_under(issuer, cert->sig_alg, cert->tbs.p, cert->tbs.len, cert->sig.p, cert->sig.len, work);
}

void protocore_x509_verify_message(embed_u8 *work)
{
    const X509Cert *signer = X509VerifyV.message_args.signer;
    const embed_u8 *msg = X509VerifyV.message_args.msg;
    const embed_u8 *sig = X509VerifyV.message_args.sig;
    if (signer == EMBED_NULL || signer->key.p == EMBED_NULL || msg == EMBED_NULL || sig == EMBED_NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    verify_under(signer, X509VerifyV.message_args.alg, msg, X509VerifyV.message_args.msg_len, sig,
                 X509VerifyV.message_args.sig_len, work);
}

void protocore_x509_verify_validity(const embed_u8 *work)
{
    (void)work;
    const X509Cert *cert = X509VerifyV.time_args.cert;
    if (cert == EMBED_NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    // RFC 5280 sec 6.1.3 (a)(2): the period includes the current time. Both ends are inclusive
    // (sec 4.1.2.5 makes them the first and last instant the certificate is valid).
    const embed_u64 now = X509VerifyV.time_args.now;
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

void protocore_x509_verify_may_sign(const embed_u8 *work)
{
    (void)work;
    const X509Cert *issuer = X509VerifyV.issuer_args.issuer;
    if (issuer == EMBED_NULL)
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

void protocore_x509_verify_tls_server(const embed_u8 *work)
{
    (void)work;
    const X509Cert *const cert = X509VerifyV.link_args.cert;
    if (cert == EMBED_NULL)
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

// Both names have the encoding that their certificate has. Thus this is a compare of octets (sec 7.1).
static embed_bool name_eq(const X509Bytes *name, const X509Bytes *other)
{
    return (embed_bool)(name->len != 0u && name->len == other->len &&
                        protocore_octets_eq(name->p, other->p, name->len));
}

void protocore_x509_verify_link(embed_u8 *work)
{
    const X509Cert *cert = X509VerifyV.link_args.cert;
    const X509Cert *issuer = X509VerifyV.link_args.issuer;
    if (cert == EMBED_NULL || issuer == EMBED_NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }

    // sec 6.1.3 (a)(4): the issuer name is the subject of the certificate above.
    if (!name_eq(&cert->issuer, &issuer->subject))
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

#if PROTOCORE_ENABLE_X509
// ---------------------------------------------------------------------------
// The path from a certificate to the anchor (sec 6.1)
// ---------------------------------------------------------------------------

// The octets around the certificate of a CertificateEntry: a length of 3 ahead of it, and one of 2 behind it.
#define PATH_ENTRY_HEAD 3u
#define PATH_ENTRY_TAIL 2u

// One search. A certificate view is large, and thus it is here and not on the stack of the worker.
typedef struct
{
    X509Cert top;                           ///< the last certificate on the path, when @c count is not 0
    X509Cert issuer;                        ///< the certificate that the search tries above it
    embed_word at[PROTOCORE_X509_PATH_MAX]; ///< where each certificate on the path is in the list
    embed_word count;                       ///< how many are on the path
    embed_word checks;                      ///< how many links the search checked
    embed_u32 below;                        ///< the certificates on the path that are not self-issued (sec 6.1.4 (l))
    protocore_x509_status why;              ///< why the search fails, and never PROTOCORE_X509_OK
} X509PathCtx;
static X509PathCtx s_path;

// The CertificateEntry at @p at in the list: its certificate, and where the next entry starts. False at the end of the
// list, and for an entry that goes past that end.
static embed_bool path_entry(const X509PathArgs *args, embed_word at, X509Bytes *der, embed_word *next)
{
    const embed_word left = args->list_len - at;
    if (left < PATH_ENTRY_HEAD + PATH_ENTRY_TAIL)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *const entry = args->list + at;
    // Explicit cast narrows the value, which has 24 bits
    const embed_word length =
        (embed_word)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = entry, .width = MMGR_ENDIAN_24);
    if (length > left - PATH_ENTRY_HEAD - PATH_ENTRY_TAIL)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *const tail = entry + PATH_ENTRY_HEAD + length;
    // Explicit cast narrows the value, which has 16 bits
    const embed_word extensions =
        (embed_word)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = tail, .width = MMGR_ENDIAN_16);
    if (extensions > left - PATH_ENTRY_HEAD - PATH_ENTRY_TAIL - length)
    {
        return EMBED_FALSE;
    }
    *der = (X509Bytes){.p = entry + PATH_ENTRY_HEAD, .len = length};
    *next = at + PATH_ENTRY_HEAD + length + PATH_ENTRY_TAIL + extensions;
    return EMBED_TRUE;
}

// Read the certificate at @p der into @p cert.
static embed_bool path_read(const embed_u8 *work, const X509Bytes *der, X509Cert *cert)
{
    X509V.parse_args.der = der->p;
    X509V.parse_args.len = der->len;
    X509.parse(work);
    *cert = X509V.cert;
    return X509V.ok;
}

// The entry at @p at is on the path. Sec 6.1: "A certificate MUST NOT appear more than once in a prospective
// certification path."
static embed_bool path_has(embed_word at)
{
    for (embed_word k = 0u; k < s_path.count; k++)
    {
        if (s_path.at[k] == at)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The link from @p cert to @p issuer holds. The names come first, because a signature check is slow.
static embed_bool path_link(embed_u8 *work, const X509PathArgs *args, const X509Cert *cert, const X509Cert *issuer)
{
    if (!name_eq(&cert->issuer, &issuer->subject))
    {
        return EMBED_FALSE;
    }
    if (s_path.checks == PROTOCORE_X509_PATH_CHECKS)
    {
        s_path.why = PROTOCORE_X509_ERR_PATH_CHECKS;
        return EMBED_FALSE;
    }
    s_path.checks++;
    X509VerifyV.link_args = (X509LinkArgs){.cert = cert, .issuer = issuer};
    X509VerifyV.time_args = (X509TimeArgs){.cert = cert, .now = args->now};
    X509VerifyV.issuer_args = (X509IssuerArgs){.issuer = issuer, .depth = s_path.below};
    protocore_x509_verify_link(work);
    // The first link that fails gives the reason. A link that holds is no reason, because the path can still end.
    if (!X509VerifyV.ok && s_path.why == PROTOCORE_X509_ERR_ISSUER_NAME)
    {
        s_path.why = X509VerifyV.status;
    }
    return X509VerifyV.ok;
}

// Put one more certificate on the path: the first of the list from @p from that signed @p cert.
static embed_bool path_extend(embed_u8 *work, const X509PathArgs *args, const X509Cert *cert, embed_word from)
{
    if (s_path.count == PROTOCORE_X509_PATH_MAX)
    {
        return EMBED_FALSE;
    }
    X509Bytes der = {0};
    embed_word next = 0u;
    embed_word following = from;
    while (path_entry(args, following, &der, &next))
    {
        const embed_word at = following;
        following = next;
        if (path_has(at) || !path_read(work, &der, &s_path.issuer) || !path_link(work, args, cert, &s_path.issuer))
        {
            continue;
        }
        s_path.at[s_path.count] = at;
        s_path.count++;
        s_path.top = s_path.issuer;
        s_path.below += name_eq(&s_path.top.issuer, &s_path.top.subject) ? 0u : 1u;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// Take the last certificate off the path. The result is where the search for another one goes on in the list.
static embed_word path_retreat(const embed_u8 *work, const X509PathArgs *args)
{
    X509Bytes der = {0};
    embed_word next = 0u;
    s_path.below -= name_eq(&s_path.top.issuer, &s_path.top.subject) ? 0u : 1u;
    s_path.count--;
    // Each entry on the path read well one time. Thus it does so again.
    if (s_path.count != 0u)
    {
        (void)path_entry(args, s_path.at[s_path.count - 1u], &der, &next);
        (void)path_read(work, &der, &s_path.top);
    }
    (void)path_entry(args, s_path.at[s_path.count], &der, &next);
    return next;
}

// RFC 8446 sec 4.4.2: "all implementations SHOULD be prepared to handle potentially extraneous certificates and
// arbitrary orderings from any TLS version, with the exception of the end-entity certificate which MUST be first."
//
// The search goes up from the certificate, one link at a time. After each link it tries the anchor. A certificate that
// goes no further comes off the path, and the search tries the next one of the list. Each link takes one of the
// PROTOCORE_X509_PATH_CHECKS, thus the search ends.
void protocore_x509_verify_path(embed_u8 *work)
{
    const X509PathArgs args = X509VerifyV.path_args;
    if (args.cert == EMBED_NULL || args.anchor == EMBED_NULL)
    {
        verdict(PROTOCORE_X509_ERR_ARGS);
        return;
    }
    s_path.count = 0u;
    s_path.checks = 0u;
    s_path.below = 0u;
    s_path.why = PROTOCORE_X509_ERR_ISSUER_NAME;
    embed_word from = 0u;
    for (;;)
    {
        const X509Cert *const last = s_path.count == 0u ? args.cert : &s_path.top;
        if (from == 0u && path_link(work, &args, last, args.anchor))
        {
            verdict(PROTOCORE_X509_OK);
            return;
        }
        if (path_extend(work, &args, last, from))
        {
            from = 0u;
            continue;
        }
        if (s_path.count == 0u)
        {
            verdict(s_path.why);
            return;
        }
        from = path_retreat(work, &args);
    }
}
#endif // PROTOCORE_ENABLE_X509

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
X509VerifyVars X509VerifyV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_X509 || PROTOCORE_ENABLE_TLS
