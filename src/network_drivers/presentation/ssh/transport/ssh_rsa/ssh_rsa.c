// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh_rsa.c
 * @brief SSH RSA host-key layer: NVS/fixture host key, host-key signing, "ssh-rsa" blob (see ssh_rsa.h).
 *
 * The RSASSA-PKCS1-v1.5 math lives in crypto/rsa; this file owns the SSH host key and calls into it.
 * The accelerated arm of that math is the RSA/MPI HAL under test/core_setup/hal. Thus this file names no arm.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_SSH_RSA

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"
#include "ports/nvs.h" // the load reads the host key from non-volatile storage
#include "server/core/worker/worker.h"
#include "src/crypto/asymmetric/rsa.h" // rsa: the signer

EMBED_BEGIN_DECLS

// Public host key (BSS - no secret material).
SshRsaPubKey ssh_host_pubkey;

// The private exponent, borrowed from the secure pool. n and e are public and live in
// ssh_host_pubkey. Only d is secret. Thus only d comes from here. No mark and no release walks the
// persistent end. Thus the key stays for the life of the program.
typedef struct
{
    mmgr_span d;      ///< private exponent, PROTOCORE_RSA_KEY_BYTES big-endian
    embed_bool ready; ///< d holds a parsed key
} SshRsaCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_RSA_OFF_CTX 0u
EMBED_STATIC_ASSERT(SSH_RSA_OFF_CTX + EMBED_SIZEOF(SshRsaCtx) <= PROTOCORE_SSH_RSA_BORROW,
                    "PROTOCORE_SSH_RSA_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(SSH_RSA_OFF_CTX % EMBED_ALIGNOF(SshRsaCtx) == 0,
                    "SSH_RSA_OFF_CTX is not a multiple of alignof(SshRsaCtx) - SSH_RSA_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSH_RSA_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SshRsaCtx *)(const void *)((w) + SSH_RSA_OFF_CTX),                                    \
        default: (SshRsaCtx *)(void *)((w) + SSH_RSA_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SSH_RSA_BORROW persistent bytes
} SshRsaOwnCtx;
static SshRsaOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_rsa_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_RSA_BORROW));
LocusCarcerum(ssh_rsa_span_site, MMGR_MAXIMUM_SECURITY(ssh_rsa_span_cells));

// The cellblock of the secure texts, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_rsa_text_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_RSA_KEY_BYTES));
LocusCarcerum(ssh_rsa_text_site, MMGR_MAXIMUM_SECURITY(ssh_rsa_text_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ssh_rsa_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_secure_persist_from(&ssh_rsa_span_site.ssh_rsa_span_cells, PROTOCORE_SSH_RSA_BORROW);
    }
    return s_own.borrow;
}

_Static_assert(PROTOCORE_RSA_KEY_BYTES + SSH_RSA_KEY_DER_MAX <= PROTOCORE_WORK_SSH_HOST_KEY,
               "PROTOCORE_WORK_SSH_HOST_KEY must cover the private exponent and the DER walked over it");

// Step over the DER element at *off. Writes the value's offset and length, and advances *off past
// the element. False if the header or the value runs past len.
static embed_bool der_step(const embed_u8 *der, embed_word len, embed_word *off, embed_word *val, embed_word *val_len)
{
    embed_word p = *off;
    if (p + 2 > len)
    {
        return EMBED_FALSE;
    }
    p += 1; // tag
    embed_word n = der[p];
    p += 1;
    if ((n & 0x80u) != 0)
    {
        // Long form: the low 7 bits count the length bytes that follow, big-endian.
        embed_word k = n & 0x7Fu;
        if (k == 0 || k > 4 || p + k > len)
        {
            return EMBED_FALSE;
        }
        n = 0;
        while (k != 0)
        {
            n = (n << 8) | der[p];
            p += 1;
            k -= 1;
        }
    }
    // Compare with the bytes left, and not with p + n. The sum wraps where embed_word is 32 bits wide,
    // because a 4-byte length can reach the top of the range.
    if (n > len - p)
    {
        return EMBED_FALSE;
    }
    *val = p;
    *val_len = n;
    *off = p + n;
    return EMBED_TRUE;
}

// Enter the DER element at *off: the value becomes the region, and the walk steps over the header.
static embed_bool der_enter(const embed_u8 *der, embed_word len, embed_word *off, embed_word *end)
{
    embed_word val = 0;
    embed_word val_len = 0;
    if (!der_step(der, len, off, &val, &val_len))
    {
        return EMBED_FALSE;
    }
    *off = val;
    *end = val + val_len;
    return EMBED_TRUE;
}

// Copy the DER INTEGER at *off into a width-byte big-endian field, left-padded with zeros. The copy
// drops a leading sign byte. A magnitude wider than the field fails.
static embed_bool der_int(const embed_u8 *der, embed_word len, embed_word *off, embed_u8 *out, embed_word width)
{
    embed_word val = 0;
    embed_word val_len = 0;
    if (!der_step(der, len, off, &val, &val_len))
    {
        return EMBED_FALSE;
    }
    const embed_word zeros = EMBED_CALL(memor.run, MemoriaCfg, .src = der + val, .bytes = val_len, .val = 0u);
    val += zeros;
    val_len -= zeros;
    if (val_len > width)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .bytes = width - val_len, .val = 0);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + width - val_len, .src = der + val, .bytes = val_len);
    return EMBED_TRUE;
}

/** @brief DER tag for a constructed SEQUENCE. */
#define SSH_RSA_DER_SEQUENCE 0x30

// Read n, e and d out of an RSA private key, in either shape the key file comes in.
//
// PKCS#1 RSAPrivateKey is SEQUENCE { INTEGER version, n, e, d, p, q, dp, dq, qinv }. PKCS#8 wraps
// it: SEQUENCE { INTEGER version, SEQUENCE algorithm, OCTET STRING privateKey }, the privateKey
// holding that same RSAPrivateKey. After the outer SEQUENCE and its version, the next element
// tells the two apart. A SEQUENCE is the AlgorithmIdentifier of PKCS#8. An INTEGER is the modulus
// of PKCS#1.
// The CRT factors after d go unread.
static embed_bool rsa_key_parse(const embed_u8 *der, embed_word len, embed_u8 *d)
{
    embed_word off = 0;
    embed_word end = 0;
    embed_word skip = 0;
    embed_word skip_len = 0;
    if (!der_enter(der, len, &off, &end))
    {
        return EMBED_FALSE;
    }
    if (!der_step(der, end, &off, &skip, &skip_len)) // version
    {
        return EMBED_FALSE;
    }
    if (off < end && der[off] == SSH_RSA_DER_SEQUENCE)
    {
        if (!der_step(der, end, &off, &skip, &skip_len)) // AlgorithmIdentifier
        {
            return EMBED_FALSE;
        }
        if (!der_enter(der, end, &off, &end)) // privateKey
        {
            return EMBED_FALSE;
        }
        if (!der_enter(der, end, &off, &end)) // the RSAPrivateKey inside it
        {
            return EMBED_FALSE;
        }
        if (!der_step(der, end, &off, &skip, &skip_len)) // its version
        {
            return EMBED_FALSE;
        }
    }
    return der_int(der, end, &off, ssh_host_pubkey.n, PROTOCORE_RSA_KEY_BYTES) &&
           der_int(der, end, &off, ssh_host_pubkey.e_bytes, EMBED_SIZEOF(ssh_host_pubkey.e_bytes)) &&
           der_int(der, end, &off, d, PROTOCORE_RSA_KEY_BYTES);
}

void protocore_ssh_rsa_load_pubkey(embed_u8 *work)
{
    if (!EMBED_CALL(spat.has_storage, SpatiumCfg, .span = SSH_RSA_CTX(work)->d))
    {
        SSH_RSA_CTX(work)->d = EMBED_CALL(spat.from, SpatiumCfg,
                                          .buf = (embed_u8 *)protocore_secure_persist_from(
                                              &ssh_rsa_text_site.ssh_rsa_text_cells, PROTOCORE_RSA_KEY_BYTES),
                                          .cap = PROTOCORE_RSA_KEY_BYTES);
    }
    if (!EMBED_CALL(spat.has_storage, SpatiumCfg, .span = SSH_RSA_CTX(work)->d))
    {
        SshRsaV.n = -1;
        return;
    }
    SSH_RSA_CTX(work)->ready = EMBED_FALSE;
    ssh_host_pubkey.loaded = EMBED_FALSE;

    // The DER is a working set: borrowed for this call, wiped by the release on every path out.
    mmgr_span der = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(SSH_RSA_KEY_DER_MAX, protocore_secure_owner()),
        .cap = SSH_RSA_KEY_DER_MAX);
    if (!EMBED_CALL(spat.has_storage, SpatiumCfg, .span = der))
    {
        SshRsaV.n = -1;
        return;
    }
    const embed_word der_len =
        protocore_nvs_get_blob(PROTOCORE_SSH_HOST_KEY_NS, PROTOCORE_SSH_HOST_KEY_ITEM, der.buf, der.cap);
    if (der_len != 0 && rsa_key_parse(der.buf, der_len, SSH_RSA_CTX(work)->d.buf))
    {
        SSH_RSA_CTX(work)->ready = EMBED_TRUE;
        ssh_host_pubkey.loaded = EMBED_TRUE;
    }
    protocore_secure_guard()->buf_release(der.buf, protocore_secure_owner());
    if (!SSH_RSA_CTX(work)->ready)
    {
        SshRsaV.n = -1;
        return;
    }
    SshRsaV.n = 0;
}

void protocore_ssh_rsa_sign(embed_u8 *work)
{
    const embed_u8 *msg = SshRsaV.sign_args.msg;
    embed_word msg_len = SshRsaV.sign_args.msg_len;
    embed_word hash = SshRsaV.sign_args.hash;
    embed_u8 *sig = SshRsaV.sign_args.sig;

    // Use the key that the startup parsed. Load it here if the sketch did not. The load sits inside
    // the guard. As the right operand of `&&`, it must not run when the key has its parse.
    if (!SSH_RSA_CTX(work)->ready)
    {
        SshRsa.load_pubkey(work);
        if (SshRsaV.n != 0)
        {
            SshRsaV.n = -1;
            return;
        }
    }
    embed_u8 *const cell =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_RSA_SIGN_BYTES, protocore_secure_owner());
    if (cell == EMBED_NULL)
    {
        SshRsaV.n = -1;
        return;
    }
    const RsaKey key = {.modulus = ssh_host_pubkey.n,
                        .modulus_len = PROTOCORE_RSA_KEY_BYTES,
                        .exponent = SSH_RSA_CTX(work)->d.buf,
                        .exponent_len = PROTOCORE_RSA_KEY_BYTES};
    const RsaMessage message = {.text = msg, .len = msg_len, .digest = hash};
    const embed_bool made = rsa.pkcs1_sign(cell, &key, &message, sig);
    protocore_secure_guard()->buf_release(cell, protocore_secure_owner());
    if (!made)
    {
        SshRsaV.n = -1;
        return;
    }
    SshRsaV.n = 0;
}

// ---------------------------------------------------------------------------
// "ssh-rsa" public-key blob serialization (both backends)
// ---------------------------------------------------------------------------

// Write a 4-byte big-endian uint32 to p and advance p by 4.
static embed_u8 *put_u32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)(v);
    return p + 4;
}

// Write an SSH mpint (4-byte length + optional 0x00 prefix + data). data is big-endian, data_len bytes.
static embed_u8 *put_mpint(embed_u8 *p, const embed_u8 *data, embed_word data_len)
{
    const embed_word off = EMBED_CALL(memor.run, MemoriaCfg, .src = data, .bytes = data_len, .val = 0u);
    const embed_u8 *src = data + off;
    embed_word src_len = data_len - off;
    embed_bool need_pad = (src_len > 0) && (src[0] & 0x80u);
    embed_u32 mpint_len = (embed_u32)src_len + (need_pad ? 1u : 0u);
    p = put_u32(p, mpint_len);
    if (need_pad)
    {
        *p++ = 0x00;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p, .src = src, .bytes = src_len);
    return p + src_len;
}

void protocore_ssh_rsa_encode_pubkey(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = SshRsaV.encode_pubkey_args.out;
    embed_word *out_len = SshRsaV.encode_pubkey_args.out_len;
    embed_word out_cap = SshRsaV.encode_pubkey_args.out_cap;

    if (!ssh_host_pubkey.loaded)
    {
        SshRsaV.n = -1;
        return;
    }
    if (out_cap < SSH_RSA_PUBKEY_BLOB_MAX)
    {
        SshRsaV.n = -1;
        return;
    }

    const char *alg = SSH_RSA_PUBKEY_ALG; // "ssh-rsa" (RFC 8332 §3)
    embed_word alg_len = SSH_RSA_PUBKEY_ALG_LEN;

    embed_u8 *p = out;
    p = put_u32(p, (embed_u32)alg_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p, .src = alg, .bytes = alg_len);
    p += alg_len;
    p = put_mpint(p, ssh_host_pubkey.e_bytes, EMBED_SIZEOF(ssh_host_pubkey.e_bytes));
    p = put_mpint(p, ssh_host_pubkey.n, PROTOCORE_RSA_KEY_BYTES);

    *out_len = (embed_word)(p - out);
    SshRsaV.n = 0;
}
/** @brief The operands and the outcome. */
SshRsaVars SshRsaV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH_RSA
