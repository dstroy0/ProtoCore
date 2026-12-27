// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A certificate out of its parts (RFC 5280 sec 4.1). x509_fixture.h has the certificates of OpenSSL, and each of them
// is a good one. A case here replaces one part, and the rest of the certificate stays good.

#ifndef PROTOCORE_TEST_X509_BUILD_H
#define PROTOCORE_TEST_X509_BUILD_H

#include "crypto/x509/x509_types/x509_types.h"
#include "memoria_operor/memoria_operor.h"

/** @brief The octets of the largest certificate that a case builds. */
#define X509_BUILD_MAX 768u

/** @brief The parts of a certificate, in their order. The first eight are the TBSCertificate. */
enum
{
    X509_PART_VERSION,
    X509_PART_SERIAL,
    X509_PART_TBS_ALG,
    X509_PART_ISSUER,
    X509_PART_VALIDITY,
    X509_PART_SUBJECT,
    X509_PART_SPKI,
    X509_PART_TAIL, ///< the unique identifiers and the extensions
    X509_PART_ALG,
    X509_PART_SIG,
    X509_PARTS
};

/** @brief The parts of one certificate. A part with no octets is not in the certificate. */
typedef struct
{
    X509Bytes part[X509_PARTS];
} X509Parts;

/** @brief The octets of an array, as one part. */
#define X509_BYTES(array_) ((X509Bytes){.p = (array_), .len = EMBED_SIZEOF(array_)})

static const embed_u8 X509_BUILD_V3[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
static const embed_u8 X509_BUILD_SERIAL[] = {0x02, 0x01, 0x05};
static const embed_u8 X509_BUILD_ED25519[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
// CN=A
static const embed_u8 X509_BUILD_NAME[] = {0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06,
                                           0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 'A'};
// 2026-01-01 to 2036-01-01
static const embed_u8 X509_BUILD_VALIDITY[] = {0x30, 0x1E, 0x17, 0x0D, '2', '6', '0',  '1',  '0', '1', '0',
                                               '0',  '0',  '0',  '0',  '0', 'Z', 0x17, 0x0D, '3', '6', '0',
                                               '1',  '0',  '1',  '0',  '0', '0', '0',  '0',  '0', 'Z'};
static const embed_u8 X509_BUILD_SPKI[44] = {0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B,
                                             0x65, 0x70, 0x03, 0x21, 0x00, 0x11};
static const embed_u8 X509_BUILD_SIG[] = {0x03, 0x02, 0x00, 0xAA};

/** @brief The parts of a v3 certificate with an Ed25519 key and no extension. */
static inline X509Parts x509_parts(void)
{
    const X509Parts parts = {.part = {
                                 [X509_PART_VERSION] = X509_BYTES(X509_BUILD_V3),
                                 [X509_PART_SERIAL] = X509_BYTES(X509_BUILD_SERIAL),
                                 [X509_PART_TBS_ALG] = X509_BYTES(X509_BUILD_ED25519),
                                 [X509_PART_ISSUER] = X509_BYTES(X509_BUILD_NAME),
                                 [X509_PART_VALIDITY] = X509_BYTES(X509_BUILD_VALIDITY),
                                 [X509_PART_SUBJECT] = X509_BYTES(X509_BUILD_NAME),
                                 [X509_PART_SPKI] = X509_BYTES(X509_BUILD_SPKI),
                                 [X509_PART_ALG] = X509_BYTES(X509_BUILD_ED25519),
                                 [X509_PART_SIG] = X509_BYTES(X509_BUILD_SIG),
                             }};
    return parts;
}

/**
 * @brief Write one DER value (X.690 sec 8.1): the tag, the length in its shortest form, and the content.
 * @param out     where the value goes. The content can lie in it already, at any place
 * @param tag     the identifier octet
 * @param content the content octets
 * @param len     the count of them, below 65536
 * @return the octets of the value
 */
static inline embed_word x509_put(embed_u8 *out, embed_u8 tag, const embed_u8 *content, embed_word len)
{
    embed_word head = 2u;
    head = (len >= 0x80u) ? 3u : head;
    head = (len >= 0x100u) ? 4u : head;
    if (len > 0u)
    {
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = out + head, .src = content, .bytes = len);
    }
    out[0] = tag;
    // Explicit casts take the length one octet at a time. The long form gives the count of its octets first.
    out[1] = (head == 2u) ? (embed_u8)len : (embed_u8)(0x80u | (head - 2u));
    if (head == 3u)
    {
        out[2] = (embed_u8)len;
    }
    if (head == 4u)
    {
        out[2] = (embed_u8)(len >> 8);
        out[3] = (embed_u8)len;
    }
    return head + len;
}

// The parts from @p first to the one before @p last, one after the other. The count of the octets.
static inline embed_word x509_join(embed_u8 *out, const X509Parts *parts, embed_word first, embed_word last)
{
    embed_word used = 0u;
    for (embed_word k = first; k < last; k++)
    {
        if (parts->part[k].len > 0u)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + used, .src = parts->part[k].p, .bytes = parts->part[k].len);
            used += parts->part[k].len;
        }
    }
    return used;
}

/** @brief Write the TBSCertificate of @p parts, which a signature covers. The count of its octets. */
static inline embed_word x509_tbs(embed_u8 *out, const X509Parts *parts)
{
    const embed_word used = x509_join(out, parts, X509_PART_VERSION, X509_PART_ALG);
    return x509_put(out, 0x30u, out, used);
}

/** @brief Write the certificate of @p parts to @p out, X509_BUILD_MAX octets. The count of its octets. */
static inline embed_word x509_build(embed_u8 *out, const X509Parts *parts)
{
    embed_word used = x509_tbs(out, parts);
    used += x509_join(out + used, parts, X509_PART_ALG, X509_PARTS);
    return x509_put(out, 0x30u, out, used);
}

/**
 * @brief Write one extension (sec 4.2) of the arc id-ce, 2.5.29.
 * @param out      where it goes
 * @param leaf     the last number of its OID
 * @param critical the extension is critical
 * @param value    the DER value that extnValue holds
 * @param len      the octets of the value
 * @return the octets of the extension
 */
static inline embed_word x509_extension(embed_u8 *out, embed_u8 leaf, embed_bool critical, const embed_u8 *value,
                                        embed_word len)
{
    static const embed_u8 CRITICAL[3] = {0x01, 0x01, 0xFF};
    const embed_u8 oid[5] = {0x06, 0x03, 0x55, 0x1D, leaf};
    embed_word used = EMBED_SIZEOF(oid);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = oid, .bytes = EMBED_SIZEOF(oid));
    if (critical)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + used, .src = CRITICAL, .bytes = EMBED_SIZEOF(CRITICAL));
        used += EMBED_SIZEOF(CRITICAL);
    }
    used += x509_put(out + used, 0x04u, value, len);
    return x509_put(out, 0x30u, out, used);
}

/** @brief Write the extensions field (sec 4.1.2.9) around the @p len octets of extensions at @p list. */
static inline embed_word x509_extensions(embed_u8 *out, const embed_u8 *list, embed_word len)
{
    const embed_word used = x509_put(out, 0x30u, list, len);
    return x509_put(out, 0xA3u, out, used);
}

#endif // PROTOCORE_TEST_X509_BUILD_H
