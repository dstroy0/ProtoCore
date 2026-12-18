// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file x509.c
 * @brief RFC 5280 certificates, read out of the caller's DER. See x509.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_X509

#include "crypto/x509/x509/x509.h"

#include "memoria_operor/memoria_operor.h" // memor.set: the view is cleared before a parse fills it
#include "shared/der/der.h"                // Der: the one reader

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The object identifiers this profile knows, each as its encoded content octets
// ---------------------------------------------------------------------------

// RFC 8017 A.1: pkcs-1 is 1.2.840.113549.1.1, and each algorithm is a leaf under it.
static const uint8_t OID_RSA_ENCRYPTION[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01}; // {pkcs-1 1}
static const uint8_t OID_RSASSA_PSS[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A};     // {pkcs-1 10}
static const uint8_t OID_RSA_SHA256[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};     // {pkcs-1 11}
static const uint8_t OID_RSA_SHA384[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C};     // {pkcs-1 12}
static const uint8_t OID_RSA_SHA512[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D};     // {pkcs-1 13}

// RFC 5480 sec 2.1.1: id-ecPublicKey 1.2.840.10045.2.1, secp256r1 1.2.840.10045.3.1.7,
// ecdsa-with-SHA256 1.2.840.10045.4.3.2, ecdsa-with-SHA384 ...4.3.3.
static const uint8_t OID_EC_PUBLIC_KEY[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01};
static const uint8_t OID_SECP256R1[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
static const uint8_t OID_ECDSA_SHA256[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
static const uint8_t OID_ECDSA_SHA384[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03};

// RFC 8410 sec 3: id-Ed25519 1.3.101.112, used as both a key and a signature algorithm.
static const uint8_t OID_ED25519[] = {0x2B, 0x65, 0x70};

// RFC 5280 sec 4.2.1: id-ce is 2.5.29, and each extension is a leaf under it.
static const uint8_t OID_KEY_USAGE[] = {0x55, 0x1D, 0x0F};         // { id-ce 15 }
static const uint8_t OID_SUBJECT_ALT_NAME[] = {0x55, 0x1D, 0x11};  // { id-ce 17 }
static const uint8_t OID_BASIC_CONSTRAINTS[] = {0x55, 0x1D, 0x13}; // { id-ce 19 }

// ---------------------------------------------------------------------------
// Reading, one field at a time
// ---------------------------------------------------------------------------

// One value at @p pos in @p der. The reader is stateless. Thus every step names its own bytes.
static embed_bool at(const uint8_t *work, const uint8_t *der, size_t len, size_t pos)
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = pos;
    Der.read(work);
    return DerV.ok;
}

// Whether the OID value at @p pos is @p oid.
static embed_bool oid_is(const uint8_t *work, const uint8_t *der, size_t len, size_t pos, const uint8_t *oid,
                         size_t oid_len)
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
// (RFC 5280 sec 4.1.1.2). An algorithm this build cannot check reads as UNKNOWN and not as
// something close to it. Thus a caller refuses and not verifying under the wrong scheme.
static protocore_x509_sig_alg sig_alg_at(const uint8_t *work, const uint8_t *der, size_t len, size_t pos)
{
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = pos;
    Der.enter(work); // AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters }
    if (!DerV.ok)
    {
        return PROTOCORE_X509_SIG_UNKNOWN;
    }
    // enter leaves the position on the value it stepped to. Thus the OID is named by that and not
    // by backing up over its header - which would assume the header's width.
    const size_t alg = DerV.read_args.pos;
    if (oid_is(work, der, len, alg, OID_RSA_SHA256, sizeof(OID_RSA_SHA256)))
    {
        return PROTOCORE_X509_SIG_RSA_SHA256;
    }
    if (oid_is(work, der, len, alg, OID_RSA_SHA384, sizeof(OID_RSA_SHA384)))
    {
        return PROTOCORE_X509_SIG_RSA_SHA384;
    }
    if (oid_is(work, der, len, alg, OID_RSA_SHA512, sizeof(OID_RSA_SHA512)))
    {
        return PROTOCORE_X509_SIG_RSA_SHA512;
    }
    if (oid_is(work, der, len, alg, OID_RSASSA_PSS, sizeof(OID_RSASSA_PSS)))
    {
        return PROTOCORE_X509_SIG_RSA_PSS;
    }
    if (oid_is(work, der, len, alg, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256)))
    {
        return PROTOCORE_X509_SIG_ECDSA_SHA256;
    }
    if (oid_is(work, der, len, alg, OID_ECDSA_SHA384, sizeof(OID_ECDSA_SHA384)))
    {
        return PROTOCORE_X509_SIG_ECDSA_SHA384;
    }
    if (oid_is(work, der, len, alg, OID_ED25519, sizeof(OID_ED25519)))
    {
        return PROTOCORE_X509_SIG_ED25519;
    }
    return PROTOCORE_X509_SIG_UNKNOWN;
}

// SubjectPublicKeyInfo (sec 4.1.2.7): the algorithm, and the key octets under it.
static embed_bool spki_read(const uint8_t *work, const uint8_t *der, size_t len, size_t pos, X509Cert *out)
{
    if (!at(work, der, len, pos))
    {
        return EMBED_FALSE;
    }
    out->spki.p = der + pos;
    out->spki.len = DerV.tlv.next - pos;
    const size_t inner = (size_t)(DerV.tlv.content - der);

    // AlgorithmIdentifier first.
    if (!at(work, der, len, inner))
    {
        return EMBED_FALSE;
    }
    const size_t alg_seq = inner;
    const size_t after_alg = DerV.tlv.next;
    const size_t alg_oid = (size_t)(DerV.tlv.content - der);

    if (oid_is(work, der, len, alg_oid, OID_ED25519, sizeof(OID_ED25519)))
    {
        out->key_alg = PROTOCORE_X509_KEY_ED25519;
    }
    else if (oid_is(work, der, len, alg_oid, OID_RSA_ENCRYPTION, sizeof(OID_RSA_ENCRYPTION)))
    {
        out->key_alg = PROTOCORE_X509_KEY_RSA;
    }
    else if (oid_is(work, der, len, alg_oid, OID_EC_PUBLIC_KEY, sizeof(OID_EC_PUBLIC_KEY)))
    {
        // RFC 5480 sec 2.1.1: for id-ecPublicKey the parameters name the curve, and a key on a
        // curve this build does not implement is not an EC key it can use.
        if (!at(work, der, len, alg_oid))
        {
            return EMBED_FALSE;
        }
        const size_t params = DerV.tlv.next;
        out->key_alg =
            (params < alg_seq + out->spki.len && oid_is(work, der, len, params, OID_SECP256R1, sizeof(OID_SECP256R1)))
                ? PROTOCORE_X509_KEY_EC_P256
                : PROTOCORE_X509_KEY_UNKNOWN;
    }
    else
    {
        out->key_alg = PROTOCORE_X509_KEY_UNKNOWN;
    }

    // subjectPublicKey BIT STRING.
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = after_alg;
    Der.bitstring(work);
    if (!DerV.ok)
    {
        return EMBED_FALSE;
    }
    out->key.p = DerV.tlv.content;
    out->key.len = DerV.tlv.len;
    return EMBED_TRUE;
}

// One Extension (sec 4.2): { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }.
static embed_bool extension_read(const uint8_t *work, const uint8_t *der, size_t len, size_t pos, X509Cert *out)
{
    if (!at(work, der, len, pos))
    {
        return EMBED_FALSE;
    }
    const size_t end = DerV.tlv.next;
    size_t p = (size_t)(DerV.tlv.content - der);

    if (!at(work, der, len, p))
    {
        return EMBED_FALSE;
    }
    const size_t oid_pos = p;
    p = DerV.tlv.next;

    // critical is DEFAULT FALSE. Thus it is present only when TRUE (X.690 sec 11.5).
    if (p < end && at(work, der, len, p) && DerV.tlv.tag == PROTOCORE_DER_BOOLEAN)
    {
        p = DerV.tlv.next;
    }

    if (!at(work, der, len, p) || DerV.tlv.tag != PROTOCORE_DER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    const uint8_t *val = DerV.tlv.content;
    const size_t val_len = DerV.tlv.len;
    const size_t val_pos = (size_t)(val - der);

    if (oid_is(work, der, len, oid_pos, OID_BASIC_CONSTRAINTS, sizeof(OID_BASIC_CONSTRAINTS)))
    {
        // sec 4.2.1.9: BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLen INTEGER OPTIONAL }
        out->has_bc = EMBED_TRUE;
        if (!at(work, der, len, val_pos) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
        {
            return EMBED_FALSE;
        }
        const size_t bc_end = DerV.tlv.next;
        size_t q = (size_t)(DerV.tlv.content - der);
        if (q < bc_end && at(work, der, len, q) && DerV.tlv.tag == PROTOCORE_DER_BOOLEAN)
        {
            // X.690 sec 11.1: in DER, TRUE is all ones. Any other non-zero is a second encoding.
            if (DerV.tlv.len != 1u || (DerV.tlv.content[0] != 0x00u && DerV.tlv.content[0] != 0xFFu))
            {
                return EMBED_FALSE;
            }
            out->is_ca = (DerV.tlv.content[0] == 0xFFu);
            q = DerV.tlv.next;
        }
        if (q < bc_end)
        {
            DerV.read_args.buf = der;
            DerV.read_args.len = len;
            DerV.read_args.pos = q;
            Der.uint(work);
            if (!DerV.ok || DerV.u64 > 0xFFFFFFFFULL)
            {
                return EMBED_FALSE;
            }
            out->path_len = (uint32_t)DerV.u64;
            out->has_path_len = EMBED_TRUE;
        }
    }
    else if (oid_is(work, der, len, oid_pos, OID_KEY_USAGE, sizeof(OID_KEY_USAGE)))
    {
        // sec 4.2.1.3: KeyUsage ::= BIT STRING, bit 0 the most significant of the first octet.
        out->has_ku = EMBED_TRUE;
        if (!at(work, der, len, val_pos) || DerV.tlv.tag != PROTOCORE_DER_BIT_STRING || DerV.tlv.len < 2u)
        {
            return EMBED_FALSE;
        }
        const uint8_t unused = DerV.tlv.content[0];
        if (unused > 7u)
        {
            return EMBED_FALSE;
        }
        uint16_t bits = 0;
        for (size_t i = 1; i < DerV.tlv.len && i <= 2u; i++)
        {
            for (uint8_t b = 0; b < 8u; b++)
            {
                const size_t index = (i - 1u) * 8u + b;
                const uint16_t bit = (uint16_t)((DerV.tlv.content[i] >> (7u - b)) & 1u);
                bits |= (uint16_t)(bit << index);
            }
        }
        out->key_usage = bits;
    }
    else if (oid_is(work, der, len, oid_pos, OID_SUBJECT_ALT_NAME, sizeof(OID_SUBJECT_ALT_NAME)))
    {
        // sec 4.2.1.6: the value is a GeneralNames SEQUENCE. Kept whole and walked by a match.
        out->san.p = val;
        out->san.len = val_len;
    }
    return EMBED_TRUE;
}

// Reads extensions [3] EXPLICIT Extensions, where Extensions is a SEQUENCE OF Extension. DerV holds the TLV of the [3]
// on entry. False when its content is not a SEQUENCE, or when an extension does not parse.
static embed_bool extensions_read(const uint8_t *work, const uint8_t *der, size_t len, X509Cert *c)
{
    if (!at(work, der, len, (size_t)(DerV.tlv.content - der)) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    const size_t ext_end = DerV.tlv.next;
    size_t e = (size_t)(DerV.tlv.content - der);
    while (e < ext_end)
    {
        if (!extension_read(work, der, len, e, c) || !at(work, der, len, e))
        {
            return EMBED_FALSE;
        }
        e = DerV.tlv.next;
    }
    return EMBED_TRUE;
}

void protocore_x509_parse(const uint8_t *work)
{
    (void)work;
    X509V.ok = EMBED_FALSE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &X509V.cert, .val = 0, .bytes = sizeof(X509V.cert));

    const uint8_t *der = X509V.parse_args.der;
    const size_t len = X509V.parse_args.len;
    if (der == NULL || len == 0u)
    {
        return;
    }
    X509Cert *c = &X509V.cert;

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue } (sec 4.1)
    if (!at(work, der, len, 0) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    const size_t cert_end = DerV.tlv.next;
    size_t p = (size_t)(DerV.tlv.content - der);

    // tbsCertificate: kept whole, because that is what the signature covers (sec 4.1.1.2).
    if (!at(work, der, len, p) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    c->tbs.p = der + p;
    c->tbs.len = DerV.tlv.next - p;
    const size_t tbs_end = DerV.tlv.next;
    size_t t = (size_t)(DerV.tlv.content - der);

    // version [0] EXPLICIT Version DEFAULT v1 (sec 4.1.2.1)
    if (!at(work, der, len, t))
    {
        return;
    }
    if (DerV.tlv.tag == PROTOCORE_DER_CONTEXT_CONSTRUCTED(0))
    {
        const size_t after = DerV.tlv.next;
        DerV.read_args.buf = der;
        DerV.read_args.len = len;
        DerV.read_args.pos = (size_t)(DerV.tlv.content - der);
        Der.uint(work);
        if (!DerV.ok || DerV.u64 > 2u)
        {
            return;
        }
        c->version = (uint8_t)DerV.u64;
        t = after;
    }
    else
    {
        c->version = 0; // absent means v1
    }

    // serialNumber (sec 4.1.2.2): up to 20 octets. Thus it is kept as it was encoded and not
    // read into a number.
    if (!at(work, der, len, t) || DerV.tlv.tag != PROTOCORE_DER_INTEGER)
    {
        return;
    }
    c->serial.p = DerV.tlv.content;
    c->serial.len = DerV.tlv.len;
    t = DerV.tlv.next;

    // signature: the algorithm inside the TBS. sec 4.1.1.2 requires it to equal the outer one, and
    // the caller compares them - a mismatch is a signature substitution.
    const protocore_x509_sig_alg tbs_sig = sig_alg_at(work, der, len, t);
    if (!at(work, der, len, t))
    {
        return;
    }
    t = DerV.tlv.next;

    // issuer Name: kept encoded, because a chain matches it against a subject byte for byte.
    if (!at(work, der, len, t) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    c->issuer.p = der + t;
    c->issuer.len = DerV.tlv.next - t;
    t = DerV.tlv.next;

    // validity ::= SEQUENCE { notBefore Time, notAfter Time } (sec 4.1.2.5)
    if (!at(work, der, len, t) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    const size_t val_end = DerV.tlv.next;
    size_t v = (size_t)(DerV.tlv.content - der);
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = v;
    Der.time(work);
    if (!DerV.ok)
    {
        return;
    }
    c->not_before = DerV.u64;
    v = DerV.tlv.next;
    DerV.read_args.pos = v;
    Der.time(work);
    if (!DerV.ok)
    {
        return;
    }
    c->not_after = DerV.u64;
    t = val_end;

    // subject Name, likewise kept encoded.
    if (!at(work, der, len, t) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    c->subject.p = der + t;
    c->subject.len = DerV.tlv.next - t;
    t = DerV.tlv.next;

    if (!spki_read(work, der, len, t, c))
    {
        return;
    }
    if (!at(work, der, len, t))
    {
        return;
    }
    t = DerV.tlv.next;

    // The optional trailing fields: issuerUniqueID [1], subjectUniqueID [2], extensions [3].
    while (t < tbs_end)
    {
        if (!at(work, der, len, t))
        {
            return;
        }
        const uint8_t tag = DerV.tlv.tag;
        const size_t next = DerV.tlv.next;
        if (tag == PROTOCORE_DER_CONTEXT_CONSTRUCTED(3) && !extensions_read(work, der, len, c))
        {
            return;
        }
        t = next;
    }

    // signatureAlgorithm, then signatureValue.
    const protocore_x509_sig_alg outer = sig_alg_at(work, der, len, tbs_end);
    if (!at(work, der, len, tbs_end))
    {
        return;
    }
    // sec 4.1.1.2: the two MUST hold the same algorithm. They differ only when someone re-wrapped a
    // signed body under a scheme it was not signed with.
    if (outer != tbs_sig)
    {
        return;
    }
    c->sig_alg = outer;
    const size_t sig_pos = DerV.tlv.next;
    if (sig_pos >= cert_end)
    {
        return;
    }
    DerV.read_args.buf = der;
    DerV.read_args.len = len;
    DerV.read_args.pos = sig_pos;
    Der.bitstring(work);
    if (!DerV.ok)
    {
        return;
    }
    c->sig.p = DerV.tlv.content;
    c->sig.len = DerV.tlv.len;

    X509V.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// RFC 6125 sec 6.4: does this certificate speak for the name asked for
// ---------------------------------------------------------------------------

static uint8_t lower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

// One presented dNSName against the reference name, case-insensitively (sec 6.4.1), with the
// wildcard rules of sec 6.4.3.
static embed_bool dns_match(const uint8_t *pres, size_t pn, const char *ref, size_t rn)
{
    if (pn == 0u || rn == 0u)
    {
        return EMBED_FALSE;
    }
    // A presented name is a domain name. An embedded NUL is an attempt to end it early for a
    // consumer that reads it as a C string.
    for (size_t i = 0; i < pn; i++)
    {
        if (pres[i] == 0u)
        {
            return EMBED_FALSE;
        }
    }

    size_t star = pn;
    for (size_t i = 0; i < pn; i++)
    {
        if (pres[i] == '*')
        {
            if (star != pn)
            {
                return EMBED_FALSE; // more than one wildcard is not a form this matches
            }
            star = i;
        }
    }

    if (star == pn) // no wildcard: an exact, case-insensitive comparison
    {
        if (pn != rn)
        {
            return EMBED_FALSE;
        }
        for (size_t i = 0; i < pn; i++)
        {
            if (lower(pres[i]) != lower((uint8_t)ref[i]))
            {
                return EMBED_FALSE;
            }
        }
        return EMBED_TRUE;
    }

    // sec 6.4.3 rule 1: the wildcard is in the left-most label and nowhere else.
    size_t first_dot = pn;
    for (size_t i = 0; i < pn; i++)
    {
        if (pres[i] == '.')
        {
            first_dot = i;
            break;
        }
    }
    if (star > first_dot)
    {
        return EMBED_FALSE; // bar.*.example.net
    }
    if (first_dot == pn)
    {
        return EMBED_FALSE; // a wildcard with no domain under it matches everything; refuse it
    }
    // A wildcard must leave at least two labels behind it, or *.com would match every .com name.
    size_t dots = 0;
    for (size_t i = first_dot; i < pn; i++)
    {
        if (pres[i] == '.')
        {
            dots++;
        }
    }
    if (dots < 2u)
    {
        return EMBED_FALSE;
    }

    // sec 6.4.3 rule 2: the wildcard label matches exactly one label of the reference name. Thus the
    // reference's left-most label is compared against the presented one and the rests must be equal.
    size_t ref_dot = rn;
    for (size_t i = 0; i < rn; i++)
    {
        if (ref[i] == '.')
        {
            ref_dot = i;
            break;
        }
    }
    if (ref_dot == rn)
    {
        return EMBED_FALSE; // the reference has no label under it to match the domain part
    }
    const size_t pres_rest = pn - first_dot;
    const size_t ref_rest = rn - ref_dot;
    if (pres_rest != ref_rest)
    {
        return EMBED_FALSE;
    }
    for (size_t i = 0; i < pres_rest; i++)
    {
        if (lower(pres[first_dot + i]) != lower((uint8_t)ref[ref_dot + i]))
        {
            return EMBED_FALSE;
        }
    }

    // sec 6.4.3 rule 3: the wildcard may be part of the label. Thus the text either side of it must
    // bracket the reference's left-most label.
    const size_t pre_len = star;
    const size_t post_len = first_dot - star - 1u;
    if (pre_len + post_len > ref_dot)
    {
        return EMBED_FALSE;
    }
    for (size_t i = 0; i < pre_len; i++)
    {
        if (lower(pres[i]) != lower((uint8_t)ref[i]))
        {
            return EMBED_FALSE;
        }
    }
    for (size_t i = 0; i < post_len; i++)
    {
        if (lower(pres[star + 1u + i]) != lower((uint8_t)ref[ref_dot - post_len + i]))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

void protocore_x509_name_match(const uint8_t *work)
{
    (void)work;
    X509V.ok = EMBED_FALSE;

    const X509Cert *c = X509V.match_args.cert;
    const char *host = X509V.match_args.host;
    if (c == NULL || host == NULL)
    {
        return;
    }
    size_t rn = X509V.match_args.host_len;
    if (rn == 0u)
    {
        while (host[rn] != '\0')
        {
            rn++;
        }
    }
    if (rn == 0u)
    {
        return;
    }
    // A trailing dot is the same name; the presented identifiers never carry one.
    if (host[rn - 1u] == '.')
    {
        rn--;
    }

    // RFC 6125 sec 6.4.4: with a DNS-ID present the common name MUST NOT be consulted, and this
    // reads only DNS-IDs - so a certificate with no subjectAltName speaks for no name at all.
    if (c->san.p == NULL || c->san.len == 0u)
    {
        return;
    }

    // GeneralNames ::= SEQUENCE OF GeneralName; dNSName is [2] IA5String (sec 4.2.1.6).
    const uint8_t *der = c->san.p;
    const size_t len = c->san.len;
    if (!at(work, der, len, 0) || DerV.tlv.tag != PROTOCORE_DER_SEQUENCE)
    {
        return;
    }
    const size_t end = DerV.tlv.next;
    size_t p = (size_t)(DerV.tlv.content - der);
    while (p < end)
    {
        if (!at(work, der, len, p))
        {
            return;
        }
        if (DerV.tlv.tag == PROTOCORE_DER_CONTEXT(2) && dns_match(DerV.tlv.content, DerV.tlv.len, host, rn))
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
