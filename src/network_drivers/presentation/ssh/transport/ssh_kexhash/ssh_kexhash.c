// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh_kexhash.c
 * @brief The SSH key-exchange digest (see ssh_kexhash.h).
 *
 * One context and one set of entries. The selected method picks the hash namespace that each entry
 * drives. That choice is the only difference between the two.
 *
 * The context belongs to this file. Fixed offsets divide the borrow of the module into two parts.
 * The first part is the region where the bound hash runs. The second part is an octet that names
 * that hash.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SSH

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/transport/ssh_kexhash/ssh_kexhash.h"
#include "src/crypto/hash/sha512.h"
#include "src/sha256.h"

EMBED_BEGIN_DECLS

// The one definition of SshKexHashCtx - private to this TU. It sits at KEXHASH_OFF_CTX in the
// caller's borrow. Thus its size never leaves this file and no consumer can name it.
//
// It holds only what the code cannot derive: the hash that the selected method bound to this digest.
// The regions are at fixed offsets in the borrow of the caller. Thus a macro computes them from the
// pointer, and the context does not store them.
typedef struct
{
    embed_bool is512; ///< which hash the last init bound
} SshKexHashCtx;

// The caller's borrow, split: the region the bound hash runs in, then the selection. SHA-512 is the
// wider of the two. Thus its borrow is the region and a SHA-256 digest leaves the tail unused. The hash
// takes the front so its own alignment is the borrow's.
#define KEXHASH_OFF_HASH 0u
#define KEXHASH_OFF_CTX (KEXHASH_OFF_HASH + IDEMIP_SHA512_WORK_BYTES)
EMBED_STATIC_ASSERT(KEXHASH_OFF_CTX + EMBED_SIZEOF(SshKexHashCtx) <= PROTOCORE_SSH_KEXHASH_BORROW,
                    "PROTOCORE_SSH_KEXHASH_BORROW is short of the SHA-512 region and the selection - raise it "
                    "in protocore_config.h, which derives PROTOCORE_SECURE_ARENA_SIZE from it");
EMBED_STATIC_ASSERT(IDEMIP_SHA256_STREAM_BYTES <= IDEMIP_SHA512_WORK_BYTES,
                    "the SHA-256 arm runs in the SHA-512 region, so it must be the narrower of the two");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    KEXHASH_OFF_CTX % EMBED_ALIGNOF(SshKexHashCtx) == 0,
    "KEXHASH_OFF_CTX is not a multiple of alignof(SshKexHashCtx) - KEXHASH_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define KEXHASH_HASH(w) ((w) + KEXHASH_OFF_HASH)
#define KEXHASH_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SshKexHashCtx *)(const void *)((w) + KEXHASH_OFF_CTX),                                \
        default: (SshKexHashCtx *)(void *)((w) + KEXHASH_OFF_CTX))

// --- the entries -----------------------------------------------------------

void protocore_ssh_kex_hash_init(embed_u8 *work)
{
    SshKexHashV.ok = EMBED_FALSE;
    SshKexHashV.len = 0;
    SshKexHashCtx *ctx = KEXHASH_CTX(work);
    ctx->is512 = SshKexHashV.init_args.is512;
    if (ctx->is512)
    {
        sha512.begin(KEXHASH_HASH(work));
        SshKexHashV.len = IDEMIP_SHA512_LEN;
    }
    else
    {
        sha256.begin(KEXHASH_HASH(work));
        SshKexHashV.len = IDEMIP_SHA256_LEN;
    }
    SshKexHashV.ok = EMBED_TRUE;
}

void protocore_ssh_kex_hash_update(embed_u8 *work)
{
    SshKexHashV.ok = EMBED_FALSE;
    const SshKexHashCtx *ctx = KEXHASH_CTX(work);
    if (ctx->is512)
    {
        sha512.take(KEXHASH_HASH(work), SshKexHashV.update_args.data, SshKexHashV.update_args.len);
    }
    else
    {
        sha256.take(KEXHASH_HASH(work), SshKexHashV.update_args.data, SshKexHashV.update_args.len);
    }
    SshKexHashV.ok = EMBED_TRUE;
}

void protocore_ssh_kex_hash_final(embed_u8 *work)
{
    SshKexHashV.ok = EMBED_FALSE;
    if (!SshKexHashV.final_args.out)
    {
        return;
    }
    const SshKexHashCtx *ctx = KEXHASH_CTX(work);
    if (ctx->is512)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SshKexHashV.final_args.out, .src = sha512.finish(KEXHASH_HASH(work)),
                   .bytes = IDEMIP_SHA512_LEN);
        SshKexHashV.len = IDEMIP_SHA512_LEN;
    }
    else
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SshKexHashV.final_args.out, .src = sha256.finish(KEXHASH_HASH(work)),
                   .bytes = IDEMIP_SHA256_LEN);
        SshKexHashV.len = IDEMIP_SHA256_LEN;
    }
    SshKexHashV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
SshKexHashVars SshKexHashV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH
