// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file csrf.c
 * @brief Stateless HMAC-signed CSRF token - implementation. See csrf.h.
 *
 * The context is this file's. The module's own borrow is split by offset into the secret and the
 * nonce counter, then the region the nested HMAC-SHA256 runs out of. The secret is key material the
 * caller keeps for the life of the program. Thus those bytes are the span it took once and not
 * storage declared here.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_CSRF

#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h" // the one frame engine
#include "server/core/worker/worker.h"     // the persistent end the secret is taken from
#include "server/security/csrf/csrf.h"
#include "shared/hex/hex.h"
#include "src/common.h" // span.eq: the compare in constant time
#include "src/sha256.h" // sha256: HMAC-SHA-256

EMBED_BEGIN_DECLS

// nonce-hex "." signature-hex
static const mmgr_field CSRF_TOKEN[] = {MMGR_STR, {MMGR_FK_LIT, 0, 1, "."}, MMGR_STR, MMGR_END};

// The one definition, private to this TU. It sits at CSRF_OFF_CTX in the caller's borrow. Thus its
// size never leaves this file and no consumer can name it.
//
// Only what is not derivable: the secret, its length, and the monotonic nonce counter. The region
// the nested HMAC runs out of lives at a fixed offset. Thus a macro computes it from the pointer.
typedef struct
{
    embed_u8 secret[32];
    embed_word secret_len;
    embed_u64 counter;
} CsrfCtx;

// The caller's borrow, split: the context, then the region the nested HMAC-SHA256 runs out of. That
// one is driven through its own namespace. Thus this borrow carries a region for it and not
// naming any term of it.
#define CSRF_OFF_CTX 0u
#define CSRF_OFF_MAC (CSRF_OFF_CTX + EMBED_SIZEOF(CsrfCtx))
EMBED_STATIC_ASSERT(CSRF_OFF_MAC % IDEMIP_ALIGN == 0u, "the working set of the MAC must start on a word");
EMBED_STATIC_ASSERT(CSRF_OFF_MAC + IDEMIP_SHA256_STREAM_BYTES <= PROTOCORE_CSRF_BORROW,
                    "PROTOCORE_CSRF_BORROW is short of the secret, the counter and the nested HMAC borrow - raise "
                    "it in protocore_config.h, which derives PROTOCORE_SECURE_ARENA_SIZE from it");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(CSRF_OFF_CTX % EMBED_ALIGNOF(CsrfCtx) == 0,
                    "CSRF_OFF_CTX is not a multiple of alignof(CsrfCtx) - CSRF_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define CSRF_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const CsrfCtx *)(const void *)((w) + CSRF_OFF_CTX),                                         \
        default: (CsrfCtx *)(void *)((w) + CSRF_OFF_CTX))
#define CSRF_MAC(w) ((w) + CSRF_OFF_MAC)

// Lowercase hex of @p n bytes at @p in, plus a NUL, into @p out.
static void hex_of(const embed_u8 *in, embed_u32 n, char *out)
{
    HexV.args.upper = EMBED_FALSE;
    HexV.io.in = in;
    HexV.io.n = n;
    HexV.io.out = out;
    Hex.encode(protocore_csrf_span());
}

// Hex of the truncated HMAC-SHA256(secret, nonce) into sig_hex (2*CSRF_SIG_BYTES + 1).
static void sign_nonce(embed_u8 *work, const embed_u8 *nonce, embed_word nlen, char *sig_hex)
{
    const CsrfCtx *c = CSRF_CTX(work);
    sha256.hmac_begin(CSRF_MAC(work), c->secret, c->secret_len);
    sha256.take(CSRF_MAC(work), nonce, nlen);
    hex_of(sha256.hmac_finish(CSRF_MAC(work)), CSRF_SIG_BYTES, sig_hex); // truncate the MAC to CSRF_SIG_BYTES
}

// --- the program's shared issuer, beside the namespace not on it ------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself.
// A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_CSRF_BORROW persistent bytes
} CsrfOwnCtx;
static CsrfOwnCtx s_csrf;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(csrf_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_CSRF_BORROW));
LocusCarcerum(csrf_span_site, MMGR_MAXIMUM_SECURITY(csrf_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow. It is flat, as
// bn_expmod_group14 is flat beside BignumNs. Thus the namespace keeps the one shape every module has
// - args in, ok out, every entry over the caller's bytes - and storage stays off it.
embed_u8 *protocore_csrf_span(void)
{
    if (s_csrf.borrow == EMBED_NULL)
    {
        s_csrf.borrow =
            (embed_u8 *)protocore_secure_persist_from(&csrf_span_site.csrf_span_cells, PROTOCORE_CSRF_BORROW);
    }
    return s_csrf.borrow;
}

// --- the entries -----------------------------------------------------------

void protocore_csrf_set_secret(embed_u8 *work)
{
    CsrfV.ok = EMBED_FALSE;
    CsrfCtx *c = CSRF_CTX(work);
    const embed_u8 *secret = CsrfV.secret_args.secret;
    if (!secret)
    {
        c->secret_len = 0;
        CsrfV.ok = EMBED_TRUE;
        return;
    }
    const embed_word len = CsrfV.secret_args.len;
    c->secret_len = len > EMBED_SIZEOF(c->secret) ? EMBED_SIZEOF(c->secret) : len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->secret, .src = secret, .bytes = c->secret_len);
    CsrfV.ok = EMBED_TRUE;
}

void protocore_csrf_issue(embed_u8 *work)
{
    CsrfV.ok = EMBED_FALSE;
    CsrfV.n = 0;
    if (!CsrfV.issue_args.out || CsrfV.issue_args.cap < CSRF_TOKEN_BUF)
    {
        return;
    }
    CsrfCtx *c = CSRF_CTX(work);
    if (c->secret_len == 0)
    {
        return;
    }

    embed_u8 nonce[CSRF_NONCE_BYTES];
    embed_u64 n = ++c->counter;
    for (embed_word i = 0; i < CSRF_NONCE_BYTES; i++)
    {
        nonce[i] = (embed_u8)(n >> (8 * i));
    }

    char nhex[CSRF_NONCE_BYTES * 2 + 1];
    char shex[CSRF_SIG_BYTES * 2 + 1];
    hex_of(nonce, CSRF_NONCE_BYTES, nhex);
    sign_nonce(work, nonce, CSRF_NONCE_BYTES, shex);

    // The frame's contract is this entry's contract: the length written, or 0 and out emptied.
    CsrfV.n = EMBED_CALL(numer.build, NumerosCfg, .out = CsrfV.issue_args.out, .cap = CsrfV.issue_args.cap,
                         .spec = CSRF_TOKEN, .vals = (const mmgr_fval[]){MMGR_VSTR(nhex), MMGR_VSTR(shex)}, .nvals = 2);
    CsrfV.ok = (CsrfV.n > 0);
}

void protocore_csrf_verify(embed_u8 *work)
{
    CsrfV.ok = EMBED_FALSE;
    CsrfV.valid = EMBED_FALSE;
    const char *token = CsrfV.verify_args.token;
    if (!token)
    {
        return;
    }
    const CsrfCtx *c = CSRF_CTX(work);
    if (c->secret_len == 0)
    {
        return;
    }

    const char *dot = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = token,
                                 .cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = token, .cap = 0xFFFF) + 1u,
                                 .other = ".", .other_cap = EMBED_SIZEOF("."), .ci = EMBED_FALSE);
    if (!dot)
    {
        return;
    }

    embed_word nhexlen = (embed_word)(dot - token);
    if (nhexlen != CSRF_NONCE_BYTES * 2)
    {
        return;
    }

    embed_u8 nonce[CSRF_NONCE_BYTES];
    HexV.io.text = token;
    HexV.io.n = (embed_u32)nhexlen;
    HexV.io.bytes = nonce;
    HexV.io.cap = (embed_u32)EMBED_SIZEOF(nonce);
    Hex.decode(work);
    if (HexV.i32 != CSRF_NONCE_BYTES)
    {
        return;
    }

    const char *sig = dot + 1;
    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sig, .cap = CSRF_SIG_BYTES * 2 + 1) != CSRF_SIG_BYTES * 2)
    {
        return;
    }

    char expect[CSRF_SIG_BYTES * 2 + 1];
    sign_nonce(work, nonce, CSRF_NONCE_BYTES, expect);
    CsrfV.valid =
        span.eq((const embed_u8 *)sig, (const embed_u8 *)expect, CSRF_SIG_BYTES * 2); // the octets of the texts
    CsrfV.ok = EMBED_TRUE;
}

void protocore_csrf_reset(embed_u8 *work)
{
    CsrfV.ok = EMBED_FALSE;
    CsrfCtx *c = CSRF_CTX(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = c->secret, .val = 0, .bytes = EMBED_SIZEOF(c->secret));
    c->secret_len = 0;
    c->counter = 0;
    CsrfV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
CsrfVars CsrfV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CSRF
