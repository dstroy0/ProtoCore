// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file guardrails.c
 * @brief Heap/stack guardrail evaluator + JSON (pure) and the live sampler. See guardrails.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_GUARDRAILS

#include "server/core/guardrails/guardrails.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

/** @brief The guardrails' compile-time storage: the breach callback, for the length of a build. */
struct GuardrailsStorage
{
    protocore_breach_fn cb;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define GUARDRAILS_OFF_CTX 0u
static_assert(GUARDRAILS_OFF_CTX + sizeof(struct GuardrailsStorage) <= PROTOCORE_GUARDRAILS_BORROW,
              "PROTOCORE_GUARDRAILS_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define GUARDRAILS_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct GuardrailsStorage *)(const void *)((w) + GUARDRAILS_OFF_CTX),                   \
        default: (struct GuardrailsStorage *)(void *)((w) + GUARDRAILS_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_GUARDRAILS_BORROW persistent bytes
} GuardrailsOwnCtx;
static GuardrailsOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(guardrails_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_GUARDRAILS_BORROW));
LocusCarcerum(guardrails_span_site, MMGR_MINIMUM_SECURITY(guardrails_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_guardrails_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&guardrails_span_site.guardrails_span_cells,
                                                             PROTOCORE_GUARDRAILS_BORROW);
    }
    return s_own.span;
}

void protocore_guardrails_eval(const uint8_t *work)
{
    (void)work;
    const protocore_health *h = GuardrailsV.health;
    const uint32_t heap_min = GuardrailsV.floors.heap_min;
    const uint32_t frag_min_block = GuardrailsV.floors.frag_min_block;
    const uint32_t stack_min = GuardrailsV.floors.stack_min;

    uint8_t b = PROTOCORE_BREACH_NONE;
    if (!h)
    {
        GuardrailsV.breaches = b;
        return;
    }
    if (h->free_heap < heap_min)
    {
        b |= PROTOCORE_BREACH_HEAP;
    }
    if (h->largest_free_block < frag_min_block)
    {
        b |= PROTOCORE_BREACH_FRAG;
    }
    if (h->stack_free < stack_min)
    {
        b |= PROTOCORE_BREACH_STACK;
    }
    GuardrailsV.breaches = b;
}

void protocore_guardrails_json(const uint8_t *work)
{
    (void)work;
    const protocore_health *h = GuardrailsV.health;
    char *out = GuardrailsV.out.out;
    const size_t cap = GuardrailsV.out.cap;

    GuardrailsV.n = 0;
    if (!out || cap == 0)
    {
        return;
    }
    out[0] = '\0';
    if (!h)
    {
        return;
    }
    size_t sb_out = 0;
    sb_out =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "{\"free_heap\":");
    sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (uint32_t)((unsigned)h->free_heap));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out,
                        .text = ",\"min_free_heap\":");
    sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (uint32_t)((unsigned)h->min_free_heap));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out,
                        .text = ",\"largest_free_block\":");
    sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (uint32_t)((unsigned)h->largest_free_block));
    sb_out =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = ",\"stack_free\":");
    sb_out = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (uint32_t)((unsigned)h->stack_free));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "}");
    const int w = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
    // w < 0 is unreachable: this format is all %u (unsigned) with literal text, no
    // multibyte/wide-character conversion, which is the only way snprintf goes negative.
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .cap = cap, .at = sb_out))
    {
        out[0] = '\0';
        return;
    }
    GuardrailsV.n = w;
}

void protocore_guardrails_sample(const uint8_t *work)
{
    (void)work;
    protocore_health *h = GuardrailsV.health;
    if (!h)
    {
        return;
    }
#if PROTOCORE_HAS_VENDOR_HEAP_INFO
    h->free_heap = protocore_platform_heap_free();
    h->min_free_heap = protocore_platform_heap_min_free();
    h->largest_free_block = protocore_platform_heap_max_alloc();
    h->stack_free = protocore_platform_stack_free();
#else
    const protocore_health blank = {0};
    *h = blank;
#endif
}

void protocore_guardrails_begin(uint8_t *work)
{
    GUARDRAILS_CTX(work)->cb = GuardrailsV.cb;
}

void protocore_guardrails_check(uint8_t *work)
{
    protocore_health h;
    GuardrailsV.health = &h;
    protocore_guardrails_sample(work);
    GuardrailsV.health = &h;
    GuardrailsV.floors.heap_min = PROTOCORE_GUARDRAIL_HEAP_MIN;
    GuardrailsV.floors.frag_min_block = PROTOCORE_GUARDRAIL_FRAG_MIN_BLOCK;
    GuardrailsV.floors.stack_min = PROTOCORE_GUARDRAIL_STACK_MIN;
    protocore_guardrails_eval(work);
    if (GuardrailsV.breaches != PROTOCORE_BREACH_NONE && GUARDRAILS_CTX(work)->cb)
    {
        GUARDRAILS_CTX(work)->cb(GuardrailsV.breaches, &h);
    }
    GuardrailsV.health = NULL;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
GuardrailsVars GuardrailsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GUARDRAILS
