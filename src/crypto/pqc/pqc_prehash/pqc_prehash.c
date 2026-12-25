// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pqc_prehash.c
 * @brief OID || PH(M) for HashML-DSA and HashSLH-DSA. See pqc_prehash.h.
 *
 * One arm. Each hash runs through its own module in the borrow of the caller. The OID of each hash is
 * 2.16.840.1.101.3.4.2.x (NIST CSOR), and its DER encoding differs in the last octet only.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_PQC_PREHASH

#include "crypto/hash/sha256/sha256.h"
#include "crypto/hash/sha3/sha3.h"
#include "crypto/hash/sha384/sha384.h"
#include "crypto/hash/sha512/sha512.h"
#include "crypto/pqc/pqc_prehash/pqc_prehash.h"
#include "memoria_operor/memoria_operor.h"

EMBED_STATIC_ASSERT(PROTOCORE_SHA256_BORROW <= PROTOCORE_PQC_PREHASH_BORROW &&
                        PROTOCORE_SHA384_BORROW <= PROTOCORE_PQC_PREHASH_BORROW &&
                        PROTOCORE_SHA512_BORROW <= PROTOCORE_PQC_PREHASH_BORROW &&
                        PROTOCORE_SHA3_BORROW <= PROTOCORE_PQC_PREHASH_BORROW,
                    "PROTOCORE_PQC_PREHASH_BORROW is short of a hash borrow - raise it in feature_en_error.h");

// The last octet of the OID, the digest length, and the strength of each hash. The strength is the lower of the
// collision and the second preimage strengths, in bits (SP 800-107 sec 4.1 and 5, FIPS 202 Table 4).
typedef struct
{
    uint8_t oid_last;
    uint8_t digest_len;
    uint16_t strength;
} PqcPrehashRow;

static const PqcPrehashRow PQC_PREHASH_ROWS[PROTOCORE_PQC_HASH_COUNT] = {
    {0x00u, 0u, 0u},    {0x04u, 28u, 112u}, {0x01u, 32u, 128u}, {0x02u, 48u, 192u}, {0x03u, 64u, 256u},
    {0x05u, 28u, 112u}, {0x06u, 32u, 128u}, {0x07u, 28u, 112u}, {0x08u, 32u, 128u}, {0x09u, 48u, 192u},
    {0x0Au, 64u, 256u}, {0x0Bu, 32u, 128u}, {0x0Cu, 64u, 256u},
};

uint16_t protocore_pqc_prehash_strength(uint8_t hash)
{
    if (hash >= PROTOCORE_PQC_HASH_COUNT)
    {
        return 0u;
    }
    return PQC_PREHASH_ROWS[hash].strength;
}

// The DER encoding of 2.16.840.1.101.3.4.2, with the tag and the length of the whole OID.
static const uint8_t PQC_PREHASH_OID_HEAD[PROTOCORE_PQC_PREHASH_OID_LEN - 1u] = {0x06u, 0x09u, 0x60u, 0x86u, 0x48u,
                                                                                 0x01u, 0x65u, 0x03u, 0x04u, 0x02u};

// One SHA-3 digest or SHAKE output of @p len octets through the Sha3 namespace.
static void pqc_prehash_sha3(uint8_t *work, uint8_t hash, const uint8_t *msg, size_t msg_len, uint8_t *digest,
                             size_t len)
{
    Sha3V.digest_args.out = digest;
    Sha3V.digest_args.in = msg;
    Sha3V.digest_args.inlen = msg_len;
    Sha3V.xof_args.out = digest;
    Sha3V.xof_args.outlen = len;
    Sha3V.xof_args.in = msg;
    Sha3V.xof_args.inlen = msg_len;
    switch (hash)
    {
    case PROTOCORE_PQC_HASH_SHA3_224:
        Sha3.sha3_224(work);
        break;
    case PROTOCORE_PQC_HASH_SHA3_256:
        Sha3.sha3_256(work);
        break;
    case PROTOCORE_PQC_HASH_SHA3_384:
        Sha3.sha3_384(work);
        break;
    case PROTOCORE_PQC_HASH_SHA3_512:
        Sha3.sha3_512(work);
        break;
    case PROTOCORE_PQC_HASH_SHAKE128:
        Sha3.shake128(work);
        break;
    default:
        Sha3.shake256(work);
        break;
    }
}

embed_bool protocore_pqc_prehash(uint8_t *work, uint8_t hash, const uint8_t *msg, size_t msg_len, uint8_t *out,
                                 size_t *out_len)
{
    if (!work || !out || !out_len || (!msg && msg_len > 0u) || hash == PROTOCORE_PQC_HASH_NONE ||
        hash >= PROTOCORE_PQC_HASH_COUNT)
    {
        return EMBED_FALSE;
    }
    const PqcPrehashRow *const row = &PQC_PREHASH_ROWS[hash];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = PQC_PREHASH_OID_HEAD, .bytes = sizeof(PQC_PREHASH_OID_HEAD));
    out[PROTOCORE_PQC_PREHASH_OID_LEN - 1u] = row->oid_last;
    uint8_t *const digest = out + PROTOCORE_PQC_PREHASH_OID_LEN;
    embed_bool ok = EMBED_TRUE;
    switch (hash)
    {
    case PROTOCORE_PQC_HASH_SHA2_224:
        ok = protocore_sha224_hash(work, msg, msg_len, digest);
        break;
    case PROTOCORE_PQC_HASH_SHA2_256:
        ok = protocore_sha256_hash(work, msg, msg_len, digest);
        break;
    case PROTOCORE_PQC_HASH_SHA2_384:
        ok = protocore_sha384_hash(work, msg, msg_len, digest);
        break;
    case PROTOCORE_PQC_HASH_SHA2_512:
        ok = protocore_sha512_hash(work, msg, msg_len, digest);
        break;
    case PROTOCORE_PQC_HASH_SHA2_512_224:
        ok = protocore_sha512_224_hash(work, msg, msg_len, digest);
        break;
    case PROTOCORE_PQC_HASH_SHA2_512_256:
        ok = protocore_sha512_256_hash(work, msg, msg_len, digest);
        break;
    default:
        pqc_prehash_sha3(work, hash, msg, msg_len, digest, row->digest_len);
        break;
    }
    *out_len = PROTOCORE_PQC_PREHASH_OID_LEN + row->digest_len;
    return ok;
}

#endif // PROTOCORE_ENABLE_PQC_PREHASH
