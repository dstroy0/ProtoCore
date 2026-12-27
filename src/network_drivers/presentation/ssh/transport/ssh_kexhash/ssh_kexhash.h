// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh_kexhash.h
 * @brief One key-exchange digest that dispatches SHA-256 or SHA-512 by the negotiated method.
 *
 * RFC 4253 sec 8 ties the exchange hash H (and the sec 7.2 key derivation) to the hash of the KEX
 * method. The `-sha256` methods (curve25519-sha256, ecdh-sha2-nistp256, dh-group14-sha256,
 * mlkem768x25519-sha256) use SHA-256. The `-sha512` methods (sntrup761x25519-sha512@openssh.com)
 * use SHA-512. The exchange hash and the KDF run through this one namespace, and no hash site has a
 * fork. Thus a new KEX with a different hash is a one-line change, and not a new code path.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SSH_KEXHASH_H
#define PROTOCORE_SSH_KEXHASH_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/** @brief Longest exchange hash / session_id the two KEX hashes produce (SHA-512). */
#define SSH_KEXHASH_MAX_LEN 64

// PROTOCORE_SSH_KEXHASH_BORROW - the bytes one digest runs out of - has its value in
// protocore_config.h, which adds it to the secure arena. A caller takes them once and passes the pointer to every call.

/** @brief Which of the two KEX hashes the negotiated method binds a digest to. */
typedef struct
{
    embed_bool is512; ///< true for a -sha512 method, false for a -sha256 one
} SshKexHashInitArgs;

/** @brief The bytes absorbed. */
typedef struct
{
    const embed_u8 *data; ///< the bytes
    embed_word len;       ///< how many
} SshKexHashUpdateArgs;

/** @brief Where the digest lands. */
typedef struct
{
    embed_u8 *out; ///< SSH_KEXHASH_MAX_LEN bytes; the bound hash writes its own length
} SshKexHashFinalArgs;

/**
 * @brief The SSH key-exchange digest (RFC 4253 sec 8), bound to the KEX method's hash.
 *
 * A caller sets the members that a call takes, and calls it through ::SshKexHash with the bytes that
 * it runs out of. The caller then reads the outcome off the same handle. This module alone sets the layout of those
 * bytes, and this file never names it.
 *
 * @code{.c}
 *   SshKexHash.init_args.is512 = is512;
 *   SshKexHash.init(work);
 *   SshKexHash.update_args.data = v_c;
 *   SshKexHash.update_args.len = v_c_len;
 *   SshKexHash.update(work);
 *   SshKexHash.final_args.out = H;
 *   SshKexHash.final(work);
 *   // SshKexHash.len is 32 or 64, the length written
 * @endcode
 *
 * @var SshKexHashVars::init_args
 *                                   which of the two KEX hashes the negotiated method binds this to
 * @var SshKexHashVars::update_args
 *                                   the bytes absorbed
 * @var SshKexHashVars::final_args
 *                                   where the digest lands
 * @var SshKexHashVars::ok
 *                                   a call's true/false outcome; false on a null pointer
 * @var SshKexHashVars::len
 *                                   the bound hash's digest length, 32 or 64, from @ref SshKexHashNs::init
 * @var SshKexHashNs::init
 *                                 bind the digest to the negotiated method's hash and start it
 * @var SshKexHashNs::update
 *                                 absorb the staged bytes
 * @var SshKexHashNs::final
 *                                 write @ref SshKexHashVars::len octets of digest
 *
 * @c work is PROTOCORE_SSH_KEXHASH_BORROW secure bytes that the CALLER took, at an address it knows.
 * No call keeps it after it returns. Thus nothing here aliases it. The caller releases it, and the
 * pool wipes on release. This module does not take, keep, release or wipe it.
 *
 * The exchange hash and every key that the sec 7.2 chain derives go through those bytes. Thus they
 * die with the release, and not on the stack. Two digests are two borrows and never collide.
 *
 * No storage member and no context: a caller sets operands and reads @ref SshKexHashVars::ok, and that
 * is all the surface there is.
 */
typedef struct
{
    SshKexHashInitArgs init_args;
    SshKexHashUpdateArgs update_args;
    SshKexHashFinalArgs final_args;
    embed_bool ok;
    embed_word len;
} SshKexHashVars;

/** @brief The operands and the outcome. */
extern SshKexHashVars SshKexHashV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(embed_u8 *work);
    void (*const update)(embed_u8 *work);
    void (*const final)(embed_u8 *work);
} SshKexHashNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SshKexHashV, or a region of the borrow at a fixed offset.
void protocore_ssh_kex_hash_init(embed_u8 *work);
void protocore_ssh_kex_hash_update(embed_u8 *work);
void protocore_ssh_kex_hash_final(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshKexHash.init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshKexHashNs SshKexHash __attribute__((unused)) = {
    .init = protocore_ssh_kex_hash_init,
    .update = protocore_ssh_kex_hash_update,
    .final = protocore_ssh_kex_hash_final,
};

EMBED_END_DECLS

#endif // PROTOCORE_SSH_KEXHASH_H
