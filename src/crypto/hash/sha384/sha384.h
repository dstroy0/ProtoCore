// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SHA384_H
#define PROTOCORE_SHA384_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file sha384.h
 * @brief SHA-384 (FIPS 180-4) - streaming and one-shot digest.
 *
 * The SHA-384 primitive: the TLS 1.3 SHA-384 cipher suites hash their transcript and run their key
 * schedule on it. The entries below are one surface over both arms: a part with a hashing peripheral
 * compresses on it, a part without runs the FIPS 180-4 rounds. Mirrors the sha512 structure at the
 * SHA-384 seed and digest length.
 *
 * @ref Sha384Ns::final leaves the running digest where it was: the padded blocks compress into a copy
 * of the state. Thus the hash keeps taking data afterwards. That is what lets a TLS transcript be read
 * at every stage the handshake asks for without snapshotting anything.
 *
 * @c work is PROTOCORE_SHA384_BORROW secure bytes the CALLER took, at an address it knows. It is not held past the
 * call. Thus nothing here aliases it. The caller releases it, and the pool wipes on release; this module neither takes
 * it, holds it, releases it, nor wipes it. The borrow IS the digest. Thus two running hashes are two borrows and never
 * collide.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief SHA-384 digest length in bytes. */
#define PROTOCORE_SHA384_DIGEST_LEN 48

/** @brief SHA-384 block size in bytes. */
#define PROTOCORE_SHA384_BLOCK_LEN 128

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*init)(uint8_t *);
    embed_bool (*update)(uint8_t *, const uint8_t *, size_t);
    embed_bool (*final)(uint8_t *, uint8_t *);
    embed_bool (*hash)(uint8_t *, const uint8_t *, size_t, uint8_t *);
} Sha384Ns;
PROTOCORE_NS_LAYOUT(Sha384Ns, init, update, final, hash);

/**
 * @brief Start a digest.
 * @param work PROTOCORE_SHA384_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha384_init(uint8_t *work);
/**
 * @brief Feed the running digest a chunk.
 * @param work PROTOCORE_SHA384_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param data the bytes
 * @param len how many
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha384_update(uint8_t *work, const uint8_t *data, size_t len);
/**
 * @brief Pad, compress the last block, write the 48 bytes out.
 * @param work PROTOCORE_SHA384_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out PROTOCORE_SHA384_DIGEST_LEN bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha384_final(uint8_t *work, uint8_t *out);
/**
 * @brief Init, update and final in one call, for a message already whole.
 * @param work PROTOCORE_SHA384_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param data the message
 * @param len its length
 * @param out PROTOCORE_SHA384_DIGEST_LEN bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_sha384_hash(uint8_t *work, const uint8_t *data, size_t len, uint8_t *out);

/** @brief Module namespace. */
PROTOCORE_NS Sha384Ns Sha384 PROTOCORE_UNUSED = {.init = protocore_sha384_init,
                                                 .update = protocore_sha384_update,
                                                 .final = protocore_sha384_final,
                                                 .hash = protocore_sha384_hash};

EMBED_END_DECLS

#endif // PROTOCORE_SHA384_H
