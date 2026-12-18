// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SHA512_H
#define PROTOCORE_SHA512_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file sha512.h
 * @brief SHA-512, SHA-512/224 and SHA-512/256 (FIPS 180-4) - streaming and one-shot digest.
 *
 * The shared SHA-512 primitive for the whole library (SSH Ed25519 / kex hashing, PQC, SMB 3.1.1
 * preauth integrity). The entries below are one surface over both arms: a part with a hashing
 * peripheral compresses on it, a part without runs the FIPS 180-4 rounds. Mirrors the sha256
 * structure.
 *
 * SHA-512/224 and SHA-512/256 have their own seeds and a digest of 28 or 32 bytes. They use the same rounds, borrow
 * and update. Thus each starts with its own init entry, takes data through @ref Sha512Ns::update, and ends with its
 * own final entry.
 *
 * @ref Sha512Ns::final leaves the running digest where it was: the padded blocks compress into a copy
 * of the state. Thus the hash keeps taking data afterwards. That is what lets SSH read the exchange
 * hash at every stage the key exchange asks for without snapshotting anything.
 *
 * @c work is PROTOCORE_SHA512_BORROW secure bytes the CALLER took, at an address it knows. It is not held past the
 * call. Thus nothing here aliases it. The caller releases it, and the pool wipes on release; this module neither takes
 * it, holds it, releases it, nor wipes it. The borrow IS the digest. Thus two running hashes are two borrows and never
 * collide.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief SHA-512 digest length in bytes. */
#define PROTOCORE_SHA512_DIGEST_LEN 64

/** @brief SHA-512/224 digest length in bytes. */
#define PROTOCORE_SHA512_224_DIGEST_LEN 28

/** @brief SHA-512/256 digest length in bytes. */
#define PROTOCORE_SHA512_256_DIGEST_LEN 32

/** @brief SHA-512 block size in bytes. */
#define PROTOCORE_SHA512_BLOCK_LEN 128

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*init)(uint8_t *);
    embed_bool (*update)(uint8_t *, const uint8_t *, size_t);
    embed_bool (*final)(uint8_t *, uint8_t *);
    embed_bool (*hash)(uint8_t *, const uint8_t *, size_t, uint8_t *);
    embed_bool (*sha512_224_init)(uint8_t *);
    embed_bool (*sha512_224_final)(uint8_t *, uint8_t *);
    embed_bool (*sha512_224_hash)(uint8_t *, const uint8_t *, size_t, uint8_t *);
    embed_bool (*sha512_256_init)(uint8_t *);
    embed_bool (*sha512_256_final)(uint8_t *, uint8_t *);
    embed_bool (*sha512_256_hash)(uint8_t *, const uint8_t *, size_t, uint8_t *);
} Sha512Ns;
PROTOCORE_NS_LAYOUT(Sha512Ns, init, update, final, hash, sha512_224_init, sha512_224_final, sha512_224_hash,
                    sha512_256_init, sha512_256_final, sha512_256_hash);

/**
 * @brief Start a digest.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_init(uint8_t *work);
/**
 * @brief Feed the running digest a chunk.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param data the bytes
 * @param len how many
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_update(uint8_t *work, const uint8_t *data, size_t len);
/**
 * @brief Pad, compress the last block, write the 64 bytes out.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out PROTOCORE_SHA512_DIGEST_LEN bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_final(uint8_t *work, uint8_t *out);
/**
 * @brief Init, update and final in one call, for a message already whole.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param data the message
 * @param len its length
 * @param out PROTOCORE_SHA512_DIGEST_LEN bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_hash(uint8_t *work, const uint8_t *data, size_t len, uint8_t *out);
/**
 * @brief Start a SHA-512/224 digest. @ref Sha512Ns::update feeds it.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_224_init(uint8_t *work);
/**
 * @brief Pad, compress the last block, write the 28 bytes of SHA-512/224 out.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out PROTOCORE_SHA512_224_DIGEST_LEN bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_224_final(uint8_t *work, uint8_t *out);
/**
 * @brief SHA-512/224 init, update and final in one call, for a message already whole.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param data the message
 * @param len its length
 * @param out PROTOCORE_SHA512_224_DIGEST_LEN bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_224_hash(uint8_t *work, const uint8_t *data, size_t len, uint8_t *out);
/**
 * @brief Start a SHA-512/256 digest. @ref Sha512Ns::update feeds it.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_256_init(uint8_t *work);
/**
 * @brief Pad, compress the last block, write the 32 bytes of SHA-512/256 out.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out PROTOCORE_SHA512_256_DIGEST_LEN bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_256_final(uint8_t *work, uint8_t *out);
/**
 * @brief SHA-512/256 init, update and final in one call, for a message already whole.
 * @param work PROTOCORE_SHA512_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param data the message
 * @param len its length
 * @param out PROTOCORE_SHA512_256_DIGEST_LEN bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha512_256_hash(uint8_t *work, const uint8_t *data, size_t len, uint8_t *out);

/** @brief Module namespace. */
PROTOCORE_NS Sha512Ns Sha512 PROTOCORE_UNUSED = {.init = protocore_sha512_init,
                                                 .update = protocore_sha512_update,
                                                 .final = protocore_sha512_final,
                                                 .hash = protocore_sha512_hash,
                                                 .sha512_224_init = protocore_sha512_224_init,
                                                 .sha512_224_final = protocore_sha512_224_final,
                                                 .sha512_224_hash = protocore_sha512_224_hash,
                                                 .sha512_256_init = protocore_sha512_256_init,
                                                 .sha512_256_final = protocore_sha512_256_final,
                                                 .sha512_256_hash = protocore_sha512_256_hash};

EMBED_END_DECLS

#endif // PROTOCORE_SHA512_H
