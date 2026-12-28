// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file x509.c
 * @brief RFC 5280 certificates in the DER of the caller. See x509.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_X509

#include "crypto/x509/x509/x509.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.diff: compares two names
#include "config/mmgr_config.h"                  // MMGR_CARCER_MAX: the read bound of a host name with no length
#include "memoria_operor/memoria_operor.h"       // memor.set: clears the view
#include "shared/der/der.h"                      // Der: the one reader

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The object identifiers this profile knows, each as its encoded content octets
// ---------------------------------------------------------------------------

// RFC 8017 A.1: pkcs-1 is 1.2.840.113549.1.1, and each algorithm is a leaf under it.
static const embed_u8 OID_RSA_ENCRYPTION[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01}; // {pkcs-1 1}
static const embed_u8 OID_RSASSA_PSS[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A};     // {pkcs-1 10}
static const embed_u8 OID_RSA_SHA256[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};     // {pkcs-1 11}
static const embed_u8 OID_RSA_SHA384[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C};     // {pkcs-1 12}
static const embed_u8 OID_RSA_SHA512[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D};     // {pkcs-1 13}

// RFC 5480 sec 2.1.1: id-ecPublicKey 1.2.840.10045.2.1, secp256r1 1.2.840.10045.3.1.7,
// ecdsa-with-SHA256 1.2.840.10045.4.3.2, ecdsa-with-SHA384 ...4.3.3.
static const embed_u8 OID_EC_PUBLIC_KEY[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
static const embed_u8 OID_SECP256R1[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
static const embed_u8 OID_ECDSA_SHA256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
static const embed_u8 OID_ECDSA_SHA384[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03};

// RFC 8410 sec 3: id-Ed25519 1.3.101.112, used as both a key and a signature algorithm.
static const embed_u8 OID_ED25519[] = {0x2B, 0x65, 0x70};

// RFC 5280 sec 4.2.1: id-ce is 2.5.29, and each extension is a leaf under it.
static const embed_u8 OID_KEY_USAGE[] = {0x55, 0x1D, 0x0F};         // { id-ce 15 }
static const embed_u8 OID_SUBJECT_ALT_NAME[] = {0x55, 0x1D, 0x11};  // { id-ce 17 }
static const embed_u8 OID_BASIC_CONSTRAINTS[] = {0x55, 0x1D, 0x13}; // { id-ce 19 }
static const embed_u8 OID_NAME_CONSTRAINTS[] = {0x55, 0x1D, 0x1E};  // { id-ce 30 }
static const embed_u8 OID_EXT_KEY_USAGE[] = {0x55, 0x1D, 0x25};     // { id-ce 37 }

// RFC 5280 sec 4.2.1.12: anyExtendedKeyUsage is { id-ce 37 0 }, and id-kp-serverAuth is 1.3.6.1.5.5.7.3.1.
static const embed_u8 OID_ANY_EXT_KEY_USAGE[] = {0x55, 0x1D, 0x25, 0x00};
static const embed_u8 OID_KP_SERVER_AUTH[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};

// ---------------------------------------------------------------------------
// Reading, one field at a time
// ---------------------------------------------------------------------------

// One value at @p pos in @p der. The reader is stateless. Thus every step names its own bytes.
//
// @p len is the end of the value that holds this one, and the reader refuses a value that goes past it.
static embed_bool at(const embed_u8 *work, const embed_u8 *der, embed_word len, embed_word pos)
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = pos;
    Der.read(work);
    return DerV.ok;
}

// Whether the OID value at @p pos is @p oid.
static embed_bool oid_is(const embed_u8 *work, const embed_u8 *der, embed_word len, embed_word pos, const embed_u8 *oid,
                         embed_word oid_len)
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = pos;
    DerV.oid_args.oid = oid;
    DerV.oid_args.oid_len = oid_len;
    Der.oid_eq(work);
    return DerV.ok;
}

// The AlgorithmIdentifier at @p pos as one of the signature algorithms this profile verifies
// (RFC 5280 sec 4.1.1.2). An algorithm that this build cannot check reads as UNKNOWN. Thus a caller refuses it, and
// does not verify under the wrong scheme.
static protocore_x509_sig_alg sig_alg_at(const embed_u8 *work, const embed_u8 *der, embed_word len, embed_word pos)
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = pos;
    Der.enter(work); // AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters }
    if (!DerV.ok)
    {
        return PROTOCORE_X509_SIG_UNKNOWN;
    }
    // enter leaves the position on the first value inside, the OID.
    const embed_word alg = DerV.read_args.pos;
    if (oid_is(work, der, len, alg, OID_RSA_SHA256, EMBED_SIZEOF(OID_RSA_SHA256)))
    {
        return PROTOCORE_X509_SIG_RSA_SHA256;
    }
    if (oid_is(work, der, len, alg, OID_RSA_SHA384, EMBED_SIZEOF(OID_RSA_SHA384)))
    {
        return PROTOCORE_X509_SIG_RSA_SHA384;
    }
    if (oid_is(work, der, len, alg, OID_RSA_SHA512, EMBED_SIZEOF(OID_RSA_SHA512)))
    {
        return PROTOCORE_X509_SIG_RSA_SHA512;
    }
    if (oid_is(work, der, len, alg, OID_RSASSA_PSS, EMBED_SIZEOF(OID_RSASSA_PSS)))
    {
        return PROTOCORE_X509_SIG_RSA_PSS;
    }
    if (oid_is(work, der, len, alg, OID_ECDSA_SHA256, EMBED_SIZEOF(OID_ECDSA_SHA256)))
    {
        return PROTOCORE_X509_SIG_ECDSA_SHA256;
    }
    if (oid_is(work, der, len, alg, OID_ECDSA_SHA384, EMBED_SIZEOF(OID_ECDSA_SHA384)))
    {
        return PROTOCORE_X509_SIG_ECDSA_SHA384;
    }
    if (oid_is(work, der, len, alg, OID_ED25519, EMBED_SIZEOF(OID_ED25519)))
    {
        return PROTOCORE_X509_SIG_ED25519;
    }
    return PROTOCORE_X509_SIG_UNKNOWN;
}

// SubjectPublicKeyInfo (sec 4.1.2.7): the algorithm, and the key octets under it. @p end is the end of the
// TBSCertificate.
static embed_bool spki_read(const embed_u8 *work, const embed_u8 *der, embed_word end, embed_word pos, X509Cert *out)
{
    if (!at(work, der, end, pos) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    out->spki.p = der + pos;
    out->spki.len = DerV.tlv.next - pos;
    const embed_word spki_end = DerV.tlv.next;

    // AlgorithmIdentifier first, and its OBJECT IDENTIFIER first in it.
    if (!at(work, der, spki_end, (embed_word)(DerV.tlv.content - der)) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    const embed_word alg_end = DerV.tlv.next;
    const embed_word alg_oid = (embed_word)(DerV.tlv.content - der);
    if (!at(work, der, alg_end, alg_oid))
    {
        return EMBED_FALSE;
    }
    const embed_word params = DerV.tlv.next;

    // The parse cleared the view. Thus a key that none of these names stays PROTOCORE_X509_KEY_UNKNOWN.
    if (oid_is(work, der, alg_end, alg_oid, OID_ED25519, EMBED_SIZEOF(OID_ED25519)))
    {
        out->key_alg = PROTOCORE_X509_KEY_ED25519;
    }
    else if (oid_is(work, der, alg_end, alg_oid, OID_RSA_ENCRYPTION, EMBED_SIZEOF(OID_RSA_ENCRYPTION)))
    {
        out->key_alg = PROTOCORE_X509_KEY_RSA;
    }
    // RFC 5480 sec 2.1.1: for id-ecPublicKey the parameters name the curve. This build has one curve, and a key on
    // another one is of no use to it.
    else if (oid_is(work, der, alg_end, alg_oid, OID_EC_PUBLIC_KEY, EMBED_SIZEOF(OID_EC_PUBLIC_KEY)) &&
             oid_is(work, der, alg_end, params, OID_SECP256R1, EMBED_SIZEOF(OID_SECP256R1)))
    {
        out->key_alg = PROTOCORE_X509_KEY_EC_P256;
    }

    // subjectPublicKey BIT STRING.
    DerV.read_args.buf = der;
    DerV.read_args.len = spki_end;
    DerV.read_args.pos = alg_end;
    Der.bitstring(work);
    if (!DerV.ok || DerV.tlv.next != spki_end)
    {
        return EMBED_FALSE;
    }
    out->key.p = DerV.tlv.content;
    out->key.len = DerV.tlv.len;
    return EMBED_TRUE;
}

// The BOOLEAN that the reader took last, in @p out. X.690 sec 11.1: in DER, TRUE is all ones. Each other value but zero
// is a second encoding, and the call gives false for it.
static embed_bool boolean_read(embed_bool *out)
{
    if (DerV.tlv.len != 1u || (DerV.tlv.content[0] != 0x00u && DerV.tlv.content[0] != 0xFFu))
    {
        return EMBED_FALSE;
    }
    *out = (embed_bool)(DerV.tlv.content[0] == 0xFFu);
    return EMBED_TRUE;
}

// sec 4.2.1.9: BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLen INTEGER OPTIONAL }. The value takes
// all octets from @p pos to @p end.
static embed_bool basic_constraints_read(const embed_u8 *work, const embed_u8 *der, embed_word end, embed_word pos,
                                         X509Cert *out)
{
    out->has_bc = EMBED_TRUE;
    if (!at(work, der, end, pos) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE || DerV.tlv.next != end)
    {
        return EMBED_FALSE;
    }
    embed_word q = (embed_word)(DerV.tlv.content - der);
    if (at(work, der, end, q) && DerV.tlv.tag == PROTOCORE_DER_BOOLEAN)
    {
        if (!boolean_read(&out->is_ca))
        {
            return EMBED_FALSE;
        }
        q = DerV.tlv.next;
    }
    if (q < end)
    {
        DerV.read_args.buf = der;
        DerV.read_args.len = end;
        DerV.read_args.pos = q;
        Der.uint(work);
        if (!DerV.ok || DerV.u64 > 0xFFFFFFFFu || DerV.tlv.next != end)
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows the value, which the test holds at 32 bits
        out->path_len = (embed_u32)DerV.u64;
        out->has_path_len = EMBED_TRUE;
    }
    return EMBED_TRUE;
}

// sec 4.2.1.3: KeyUsage ::= BIT STRING, bit 0 the most significant of the first octet.
static embed_bool key_usage_read(const embed_u8 *work, const embed_u8 *der, embed_word end, embed_word pos,
                                 X509Cert *out)
{
    out->has_ku = EMBED_TRUE;
    if (!at(work, der, end, pos) || DerV.tlv.tag != PROTOCORE_DER_BIT_STRING || DerV.tlv.next != end ||
        DerV.tlv.len < 2u || DerV.tlv.content[0] > 7u)
    {
        return EMBED_FALSE;
    }
    embed_u16 bits = 0;
    for (embed_word i = 1; i < DerV.tlv.len && i <= 2u; i++)
    {
        for (embed_u8 b = 0; b < 8u; b++)
        {
            const embed_word index = (i - 1u) * 8u + b;
            // Explicit casts keep one bit, and move it to an index below 16
            const embed_u16 bit = (embed_u16)((DerV.tlv.content[i] >> (7u - b)) & 1u);
            bits |= (embed_u16)(bit << index);
        }
    }
    out->key_usage = bits;
    return EMBED_TRUE;
}

// sec 4.2.1.12: ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId, and a KeyPurposeId is an OBJECT
// IDENTIFIER.
static embed_bool ext_key_usage_read(const embed_u8 *work, const embed_u8 *der, embed_word end, embed_word pos,
                                     X509Cert *out)
{
    out->has_eku = EMBED_TRUE;
    if (!at(work, der, end, pos) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE || DerV.tlv.next != end ||
        DerV.tlv.len == 0u)
    {
        return EMBED_FALSE;
    }
    embed_u8 purposes = 0u;
    embed_word q = (embed_word)(DerV.tlv.content - der);
    while (q < end)
    {
        if (!at(work, der, end, q) || DerV.tlv.tag != PROTOCORE_DER_OID)
        {
            return EMBED_FALSE;
        }
        const embed_word next = DerV.tlv.next;
        if (oid_is(work, der, end, q, OID_KP_SERVER_AUTH, EMBED_SIZEOF(OID_KP_SERVER_AUTH)))
        {
            purposes |= PROTOCORE_X509_EKU_SERVER_AUTH;
        }
        else if (oid_is(work, der, end, q, OID_ANY_EXT_KEY_USAGE, EMBED_SIZEOF(OID_ANY_EXT_KEY_USAGE)))
        {
            purposes |= PROTOCORE_X509_EKU_ANY;
        }
        q = next;
    }
    out->ext_key_usage = purposes;
    return EMBED_TRUE;
}

// One Extension (sec 4.2): { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }, from @p pos to
// @p end.
//
// Sec 4.2 has two rules for each extension. A certificate MUST NOT have one more than once. A system MUST reject a
// certificate with a critical extension that it does not recognize.
static embed_bool extension_read(const embed_u8 *work, const embed_u8 *der, embed_word end, embed_word pos,
                                 X509Cert *out)
{
    const embed_word oid_pos = pos;
    if (!at(work, der, end, oid_pos) || DerV.tlv.tag != PROTOCORE_DER_OID)
    {
        return EMBED_FALSE;
    }
    embed_word p = DerV.tlv.next;

    embed_bool critical = EMBED_FALSE;
    if (at(work, der, end, p) && DerV.tlv.tag == PROTOCORE_DER_BOOLEAN)
    {
        if (!boolean_read(&critical))
        {
            return EMBED_FALSE;
        }
        p = DerV.tlv.next;
    }

    if (!at(work, der, end, p) || DerV.tlv.tag != PROTOCORE_DER_OCTET_STRING || DerV.tlv.next != end)
    {
        return EMBED_FALSE;
    }
    const X509Bytes value = {.p = DerV.tlv.content, .len = DerV.tlv.len};
    const embed_word val_pos = (embed_word)(value.p - der);

    if (oid_is(work, der, end, oid_pos, OID_BASIC_CONSTRAINTS, EMBED_SIZEOF(OID_BASIC_CONSTRAINTS)))
    {
        return (embed_bool)(!out->has_bc && basic_constraints_read(work, der, end, val_pos, out));
    }
    if (oid_is(work, der, end, oid_pos, OID_KEY_USAGE, EMBED_SIZEOF(OID_KEY_USAGE)))
    {
        return (embed_bool)(!out->has_ku && key_usage_read(work, der, end, val_pos, out));
    }
    if (oid_is(work, der, end, oid_pos, OID_EXT_KEY_USAGE, EMBED_SIZEOF(OID_EXT_KEY_USAGE)))
    {
        return (embed_bool)(!out->has_eku && ext_key_usage_read(work, der, end, val_pos, out));
    }
    if (oid_is(work, der, end, oid_pos, OID_SUBJECT_ALT_NAME, EMBED_SIZEOF(OID_SUBJECT_ALT_NAME)))
    {
        // sec 4.2.1.6: the value is a GeneralNames SEQUENCE. Kept whole and walked by a match.
        const embed_bool first = (embed_bool)(out->san.p == EMBED_NULL);
        out->san = value;
        return first;
    }
    // sec 4.2.1.10: a CA gives a limit to the names below it. This profile does not compare names with such a limit.
    // Thus it refuses the certificate, and a mark that is not critical does not change that.
    if (oid_is(work, der, end, oid_pos, OID_NAME_CONSTRAINTS, EMBED_SIZEOF(OID_NAME_CONSTRAINTS)))
    {
        return EMBED_FALSE;
    }
    return (embed_bool)!critical;
}

// Reads extensions [3] EXPLICIT Extensions, where Extensions is a SEQUENCE OF Extension. DerV holds the TLV of the [3]
// on entry. False when its content is not one SEQUENCE, or when an extension does not parse.
static embed_bool extensions_read(const embed_u8 *work, const embed_u8 *der, X509Cert *c)
{
    const embed_word end = DerV.tlv.next;
    if (!at(work, der, end, (embed_word)(DerV.tlv.content - der)) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE ||
        DerV.tlv.next != end)
    {
        return EMBED_FALSE;
    }
    embed_word e = (embed_word)(DerV.tlv.content - der);
    while (e < end)
    {
        if (!at(work, der, end, e) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
        {
            return EMBED_FALSE;
        }
        const embed_word next = DerV.tlv.next;
        if (!extension_read(work, der, next, (embed_word)(DerV.tlv.content - der), c))
        {
            return EMBED_FALSE;
        }
        e = next;
    }
    return EMBED_TRUE;
}

void protocore_x509_parse(const embed_u8 *work)
{
    (void)work;
    X509V.ok = EMBED_FALSE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &X509V.cert, .val = 0, .bytes = EMBED_SIZEOF(X509V.cert));

    const embed_u8 *der = X509V.parse_args.der;
    const embed_word len = X509V.parse_args.len;
    if (der == EMBED_NULL || len == 0u)
    {
        return;
    }
    X509Cert *c = &X509V.cert;

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue } (sec 4.1)
    if (!at(work, der, len, 0) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    const embed_word cert_end = DerV.tlv.next;
    embed_word p = (embed_word)(DerV.tlv.content - der);

    // tbsCertificate: the view has all of it, because the signature covers it (sec 4.1.1.2).
    if (!at(work, der, cert_end, p) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    c->tbs.p = der + p;
    c->tbs.len = DerV.tlv.next - p;
    const embed_word tbs_end = DerV.tlv.next;
    embed_word t = (embed_word)(DerV.tlv.content - der);

    // version [0] EXPLICIT Version DEFAULT v1 (sec 4.1.2.1). Absent means v1, which the cleared view has.
    if (!at(work, der, tbs_end, t))
    {
        return;
    }
    if (DerV.tlv.tag == PROTOCORE_DER_CONTEXT_CONSTRUCTED(0))
    {
        const embed_word after = DerV.tlv.next;
        DerV.read_args.buf = der;
        DerV.read_args.len = after;
        DerV.read_args.pos = (embed_word)(DerV.tlv.content - der);
        Der.uint(work);
        if (!DerV.ok || DerV.u64 > 2u || DerV.tlv.next != after)
        {
            return;
        }
        // Explicit cast narrows the value, which the test holds at 2
        c->version = (embed_u8)DerV.u64;
        t = after;
    }

    // serialNumber (sec 4.1.2.2): up to 20 octets. Thus the view has its octets, and not a number.
    if (!at(work, der, tbs_end, t) || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
    {
        return;
    }
    c->serial.p = DerV.tlv.content;
    c->serial.len = DerV.tlv.len;
    t = DerV.tlv.next;

    // signature: the algorithm inside the TBS. sec 4.1.1.2 has it equal to the outer one, below.
    const embed_word tbs_alg = t;
    if (!at(work, der, tbs_end, tbs_alg) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    t = DerV.tlv.next;
    const embed_word tbs_alg_len = t - tbs_alg;

    // issuer Name: kept encoded, because a chain matches it against a subject byte for byte.
    if (!at(work, der, tbs_end, t) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    c->issuer.p = der + t;
    c->issuer.len = DerV.tlv.next - t;
    t = DerV.tlv.next;

    // validity ::= SEQUENCE { notBefore Time, notAfter Time } (sec 4.1.2.5)
    if (!at(work, der, tbs_end, t) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    const embed_word val_end = DerV.tlv.next;
    DerV.read_args.buf = der;
    DerV.read_args.len = val_end;
    DerV.read_args.pos = (embed_word)(DerV.tlv.content - der);
    Der.time(work);
    if (!DerV.ok)
    {
        return;
    }
    c->not_before = DerV.u64;
    DerV.read_args.pos = DerV.tlv.next;
    Der.time(work);
    if (!DerV.ok || DerV.tlv.next != val_end)
    {
        return;
    }
    c->not_after = DerV.u64;
    t = val_end;

    // subject Name, likewise kept encoded.
    if (!at(work, der, tbs_end, t) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    c->subject.p = der + t;
    c->subject.len = DerV.tlv.next - t;
    t = DerV.tlv.next;

    if (!spki_read(work, der, tbs_end, t, c))
    {
        return;
    }
    t += c->spki.len;

    // The optional fields at the end: issuerUniqueID [1], subjectUniqueID [2], extensions [3].
    while (t < tbs_end)
    {
        if (!at(work, der, tbs_end, t))
        {
            return;
        }
        const embed_word next = DerV.tlv.next;
        if (DerV.tlv.tag == PROTOCORE_DER_CONTEXT_CONSTRUCTED(3) && !extensions_read(work, der, c))
        {
            return;
        }
        t = next;
    }

    // signatureAlgorithm, then signatureValue. sec 4.1.1.2: the two algorithm fields MUST hold the same identifier.
    // They differ where an attacker put a signed body under another scheme. The compare takes the octets. Thus two
    // algorithms that this profile does not know differ too.
    if (!at(work, der, cert_end, tbs_end) || DerV.tlv.next - tbs_end != tbs_alg_len ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = der + tbs_end, .other = der + tbs_alg, .bytes = tbs_alg_len) != 0)
    {
        return;
    }
    const embed_word sig_pos = DerV.tlv.next;
    c->sig_alg = sig_alg_at(work, der, cert_end, tbs_end);
    DerV.read_args.buf = der;
    DerV.read_args.len = cert_end;
    DerV.read_args.pos = sig_pos;
    Der.bitstring(work);
    if (!DerV.ok || DerV.tlv.next != cert_end)
    {
        return;
    }
    c->sig.p = DerV.tlv.content;
    c->sig.len = DerV.tlv.len;

    X509V.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// RFC 9525 sec 6: does this certificate speak for the name asked for
// ---------------------------------------------------------------------------

// One presented dNSName against the reference name, with no regard to case (sec 6.3). Both can lack a terminator.
//
// A wildcard is the complete left-most label of the presented name, and it stands for one complete label of the
// reference. An asterisk at another place is no wildcard, and matches no host name. The name past the wildcard has two
// labels or more here, because "*.com" matches each name of a registry.
static embed_bool dns_match(const embed_u8 *pres, embed_word pn, const char *ref, embed_word rn)
{
    // Explicit cast reads the octets of the name as characters
    const char *name = (const char *)pres;
    embed_word name_len = pn;
    const char *host = ref;
    embed_word host_len = rn;
    if (pn > 2u && pres[0] == '*' && pres[1] == '.')
    {
        const char *const dot = EMBED_CALL(memor.chr, MemoriaCfg, .src = ref, .bytes = rn, .val = '.');
        if (dot == EMBED_NULL || dot == ref ||
            EMBED_CALL(memor.chr, MemoriaCfg, .src = pres + 2u, .bytes = pn - 2u, .val = '.') == EMBED_NULL)
        {
            return EMBED_FALSE;
        }
        name++;
        name_len--;
        host = dot;
        host_len = (embed_word)(ref + rn - dot);
    }
    return (embed_bool)(name_len == host_len && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = name, .other = host,
                                                           .cap = host_len, .ci = EMBED_TRUE) == host_len);
}

// The octets of the host name with no dot at its end, or 0 for no name. A dot at the end names the same host, and the
// names of a certificate never have one.
static embed_word host_length(const char *host, embed_word stated)
{
    if (host == EMBED_NULL)
    {
        return 0u;
    }
    embed_word length = stated;
    if (length == 0u)
    {
        length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = host, .cap = MMGR_CARCER_MAX);
    }
    return (length > 0u && host[length - 1u] == '.') ? length - 1u : length;
}

// One GeneralName against what the caller asked for: dNSName is [2] IA5String, and iPAddress is [7] OCTET STRING
// (RFC 5280 sec 4.2.1.6).
//
// RFC 9110 sec 4.3.5: "A reference identity of type IP-ID matches if the address is identical to an iPAddress value of
// the subjectAltName extension of the certificate." The length of the address tells its version.
static embed_bool general_name_match(const X509MatchArgs *asked, embed_word host_len)
{
    if (asked->address != EMBED_NULL)
    {
        return (embed_bool)(DerV.tlv.tag == PROTOCORE_DER_CONTEXT(7) && DerV.tlv.len == asked->address_len &&
                            EMBED_CALL(memor.cmp, MemoriaCfg, .src = DerV.tlv.content, .other = asked->address,
                                       .bytes = asked->address_len) == 0);
    }
    return (embed_bool)(DerV.tlv.tag == PROTOCORE_DER_CONTEXT(2) &&
                        dns_match(DerV.tlv.content, DerV.tlv.len, asked->host, host_len));
}

void protocore_x509_name_match(const embed_u8 *work)
{
    (void)work;
    X509V.ok = EMBED_FALSE;

    const X509MatchArgs asked = X509V.match_args;
    const X509Cert *const c = asked.cert;
    const embed_word host_len = asked.address != EMBED_NULL ? 0u : host_length(asked.host, asked.host_len);
    // RFC 9525 sec 2: the common name of the subject is not a host name. Thus a certificate with no subjectAltName
    // speaks for no name at all.
    if (c == EMBED_NULL || c->san.len == 0u || (asked.address == EMBED_NULL && host_len == 0u))
    {
        return;
    }

    // GeneralNames ::= SEQUENCE OF GeneralName (sec 4.2.1.6).
    const embed_u8 *der = c->san.p;
    const embed_word len = c->san.len;
    if (!at(work, der, len, 0) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    const embed_word end = DerV.tlv.next;
    embed_word p = (embed_word)(DerV.tlv.content - der);
    while (p < end)
    {
        if (!at(work, der, len, p))
        {
            return;
        }
        if (general_name_match(&asked, host_len))
        {
            X509V.ok = EMBED_TRUE;
            return;
        }
        p = DerV.tlv.next;
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
X509Vars X509V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_X509
