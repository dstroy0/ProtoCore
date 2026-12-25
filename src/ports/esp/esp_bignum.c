// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_bignum.c
 * @brief DH-2048 modexp on the Espressif RSA accelerator, by register.
 *
 * The bignum backend for a die where esp_answers.h states PROTOCORE_HAS_HW_BIGNUM 1. The HAL drives the block by its
 * own register map. The core names none of this and calls bn_expmod_group14().
 *
 * The newer block runs the whole modexp on its MODEXP, with its constant-time option on and its search option off.
 * The classic block has a Montgomery multiply. On it the modexp is a ladder over that multiply: each exponent bit
 * costs one square and one multiply, a mask selects the result, and each multiply ends with a masked subtract. Both
 * arms take a time that does not depend on the DH private exponent.
 */

#include "config/platform/platform.h" // PROTOCORE_HAS_HW_BIGNUM
#include "crypto/asymmetric/bignum/bignum.h"
#include "memoria_operor/memoria_operor.h"
#include "ports/esp/esp_crypto_hal.h" // protocore_rsa_modexp
#include "server/core/worker/worker.h"
#include "spatium/spatium.h"

#if PROTOCORE_HAS_HW_BIGNUM && PROTOCORE_ENABLE_BIGNUM && !PROTOCORE_HOST

#ifndef PROTOCORE_RSA_HW
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_HAS_HW_BIGNUM is 1 on a die whose RSA block esp_crypto_hal.h does not drive. Set PROTOCORE_HAS_HW_BIGNUM 0 for the constant-time software backend."
#endif

EMBED_BEGIN_DECLS

// The Montgomery constants the accelerator's MODEXP takes, for the one modulus this backend runs against. They are
// functions of group14_p alone. Thus one owned instance holds them for the process.
typedef struct
{
    protocore_bignum rr; ///< R^2 mod p, R = 2^2048
    uint32_t mprime;     ///< -p^-1 mod 2^32
    embed_bool ready;    ///< whether the two above hold their values
} EspBignumCtx;
static EspBignumCtx s_bn = {0};

// The working set one modexp borrows. The base, the accumulator and the product all carry the DH shared secret. Thus
// they live in the pool the caller releases and wipes, and not on the stack.
typedef struct
{
    protocore_bignum b;       ///< the base, canonical; on the classic arm, the base in the Montgomery domain
    protocore_bignum acc;     ///< the result
    protocore_bignum product; ///< on the classic arm, acc * base at each bit, which a mask keeps or drops
} BnExpmodEsp;

// Worst-case bytes this backend borrows in one modexp. PROTOCORE_SECURE_ARENA_SIZE is derived from declarations like
// this one; the static_assert below is what proves it.
EMBED_STATIC_ASSERT(
    sizeof(BnExpmodEsp) <= PROTOCORE_WORK_BIGNUM_HW,
    "BnExpmodEsp outgrew PROTOCORE_WORK_BIGNUM_HW - raise it; PROTOCORE_SECURE_ARENA_SIZE derives from it");

// a -= p over the group's limbs.
static void sub_p(uint32_t *a)
{
    uint64_t borrow = 0;
    for (int i = 0; i < PROTOCORE_BN_LIMBS; i++)
    {
        const uint64_t v = (uint64_t)a[i] - group14_p.d[i] - borrow;
        a[i] = (uint32_t)v;
        borrow = (v >> 32) & 1u;
    }
}

// m' = -p^-1 mod 2^32 by Newton, and R^2 mod p by 2048 conditional doublings from R mod p. p's top bit is set. Thus
// R mod p is 2^2048 - p, which the wrap of a borrow subtraction from zero leaves. Every value here is a function of
// the public p alone.
static void bn_init(void)
{
    if (s_bn.ready)
    {
        return;
    }
    const uint32_t p0 = group14_p.d[0];
    uint32_t inv = p0;
    for (int i = 0; i < 5; i++)
    {
        inv *= 2u - p0 * inv;
    }
    s_bn.mprime = 0u - inv;

    uint64_t borrow = 0;
    for (int i = 0; i < PROTOCORE_BN_LIMBS; i++)
    {
        const uint64_t v = (uint64_t)0 - group14_p.d[i] - borrow;
        s_bn.rr.d[i] = (uint32_t)v;
        borrow = (v >> 32) & 1u;
    }
    for (int k = 0; k < 2048; k++)
    {
        uint32_t carry = 0;
        for (int i = 0; i < PROTOCORE_BN_LIMBS; i++)
        {
            const uint32_t nc = s_bn.rr.d[i] >> 31;
            s_bn.rr.d[i] = (s_bn.rr.d[i] << 1) | carry;
            carry = nc;
        }
        if (carry || bn_cmp_raw(s_bn.rr.d, group14_p.d, PROTOCORE_BN_LIMBS) >= 0)
        {
            sub_p(s_bn.rr.d);
        }
    }
    s_bn.ready = EMBED_TRUE;
}

#ifdef PROTOCORE_RSA_CLASSIC
// One Montgomery multiply on the classic block, reduced below p by a masked subtract.
static void bn_montmul_classic(uint32_t *z, const uint32_t *x, const uint32_t *y)
{
    protocore_rsa_montmul(z, x, y, group14_p.d, s_bn.mprime, PROTOCORE_BN_LIMBS);
    (void)bn_csub_ct(z, group14_p.d, 0u, PROTOCORE_BN_LIMBS);
}

// w->acc = w->b ^ exp mod p over all 2048 exponent bits, MSB first, on the classic block's Montgomery multiply. The
// ladder runs in the Montgomery domain: base * R is the base there, and R mod p is one there.
static void bn_ladder_classic(BnExpmodEsp *w, const protocore_bignum *exp)
{
    bn_montmul_classic(w->b.d, w->b.d, s_bn.rr.d); // base * R^2 * R^-1 = base * R
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w->product.d, .bytes = sizeof(w->product.d), .val = 0);
    w->product.d[0] = 1u;
    bn_montmul_classic(w->acc.d, w->product.d, s_bn.rr.d); // 1 * R^2 * R^-1 = R
    for (int limb = PROTOCORE_BN_LIMBS - 1; limb >= 0; limb--)
    {
        for (int bit = 31; bit >= 0; bit--)
        {
            bn_montmul_classic(w->acc.d, w->acc.d, w->acc.d);
            bn_montmul_classic(w->product.d, w->acc.d, w->b.d);
            bn_select_ct(w->acc.d, w->product.d, (exp->d[limb] >> bit) & 1u, PROTOCORE_BN_LIMBS);
        }
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w->product.d, .bytes = sizeof(w->product.d), .val = 0);
    w->product.d[0] = 1u;
    bn_montmul_classic(w->acc.d, w->acc.d, w->product.d); // acc * 1 * R^-1 leaves the Montgomery domain
}
#endif

void bn_expmod_group14(protocore_bignum *out, const protocore_bignum *base, const protocore_bignum *exp)
{
    bn_init();

    mmgr_span ws = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(sizeof(BnExpmodEsp), protocore_secure_owner()),
        .cap = sizeof(BnExpmodEsp));
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = ws))
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .bytes = sizeof(*out),
                   .val = 0); // pool exhausted: a zero result fails every downstream check
        return;
    }
    BnExpmodEsp *w = (BnExpmodEsp *)(ws.buf);

    // The MODEXP takes a canonical base. p is above 2^2047 and the base is a 2048-bit public value. Thus one masked
    // subtract canonicalizes any input this can be handed.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->b.d, .src = base->d, .bytes = sizeof(w->b.d));
    (void)bn_csub_ct(w->b.d, group14_p.d, 0u, PROTOCORE_BN_LIMBS);

    protocore_rsa_hw_acquire();
#ifdef PROTOCORE_RSA_CLASSIC
    bn_ladder_classic(w, exp);
#else
    protocore_rsa_modexp(w->acc.d, w->b.d, exp->d, group14_p.d, s_bn.mprime, s_bn.rr.d, PROTOCORE_BN_LIMBS);
#endif
    protocore_rsa_hw_release();

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->d, .src = w->acc.d, .bytes = sizeof(out->d));
    protocore_secure_guard()->buf_release(ws.buf, protocore_secure_owner());
}

EMBED_END_DECLS

#endif // PROTOCORE_HAS_HW_BIGNUM && PROTOCORE_ENABLE_BIGNUM && !PROTOCORE_HOST
