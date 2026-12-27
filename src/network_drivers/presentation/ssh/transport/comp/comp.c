// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file comp.c
 * @brief RFC 4253 sec 6.2: the per-direction compression state and its reset.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SSH_ZLIB

#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/comp/comp.h"

#include "network_drivers/presentation/ssh/transport/inflate/inflate.h"
#include "network_drivers/presentation/ssh/transport/zlib/zlib.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

// Per-connection compression state (large buffers -> PSRAM; the flags are trivial).
typedef struct
{
    SshDeflate z;                            ///< streaming compressor (bound to the buffers below).
    embed_u8 work[SSH_ZLIB_WORK_SIZE];       ///< history + input work buffer.
    embed_u16 head[SSH_ZLIB_HASH_SIZE];      ///< hash bucket heads.
    embed_u16 prev[SSH_ZLIB_WORK_SIZE];      ///< hash chain (absolute-position indexed).
    embed_u16 ll_code[288];                  ///< fixed lit/length Huffman codes.
    embed_u8 ll_len[288];                    ///< their bit lengths.
    embed_u16 d_code[30];                    ///< fixed distance Huffman codes.
    embed_u8 d_len[30];                      ///< their bit lengths.
    SshInflate inf;                          ///< streaming decompressor (bound to inf_window below).
    embed_u8 inf_window[SSH_INFLATE_WINDOW]; ///< 32 KB context-takeover window for c2s inflate.
    embed_u8 inf_text[SSH_RFC_MAX_PAYLOAD];  ///< the last inbound payload after its decompression.
    SshCompAlg s2c_alg;                      ///< negotiated server-to-client algorithm.
    embed_bool s2c_active;                   ///< true once the s2c (deflate) stream started.
    SshCompAlg c2s_alg;                      ///< negotiated client-to-server algorithm.
    embed_bool c2s_active;                   ///< true once the c2s (inflate) stream started.
    embed_bool authed; ///< true after SSH_MSG_USERAUTH_SUCCESS, which lets the delayed method run.
} SshCompState;

// All SSH compression state, owned by one instance (internal linkage): the per-connection
// deflate stream table. One named owner, unreachable from any other translation unit.
typedef struct
{
    SshCompState comp[MAX_SSH_CONNS];
} SshCompCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define COMP_OFF_CTX 0u
EMBED_STATIC_ASSERT(COMP_OFF_CTX + EMBED_SIZEOF(SshCompCtx) <= PROTOCORE_SSH_COMP_BORROW,
                    "PROTOCORE_SSH_COMP_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(COMP_OFF_CTX % EMBED_ALIGNOF(SshCompCtx) == 0,
                    "COMP_OFF_CTX is not a multiple of alignof(SshCompCtx) - COMP_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define COMP_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SshCompCtx *)(const void *)((w) + COMP_OFF_CTX),                                      \
        default: (SshCompCtx *)(void *)((w) + COMP_OFF_CTX))

// The one owned instance, private to this TU: the pointer to the bytes taken for the table.
static embed_u8 *s_span;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE_AT(PROTOCORE_SSH_ZLIB_IN_PSRAM, ssh_comp_span_cells,
                          PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_COMP_BORROW));
LocusCarcerum(ssh_comp_span_site, MMGR_MINIMUM_SECURITY(ssh_comp_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow. The transport and the
// server both drive one connection's compressor. Thus the bytes are the module's and not either caller's, and they are
// persistent because the streams take context over from packet to packet. Plaintext: session data, no key material.
embed_u8 *protocore_ssh_comp_span(void)
{
    if (s_span == EMBED_NULL)
    {
        s_span = (embed_u8 *)protocore_plain_persist_from(&ssh_comp_span_site.ssh_comp_span_cells,
                                                          PROTOCORE_SSH_COMP_BORROW);
    }
    return s_span;
}

static void start_s2c(SshCompState *c)
{
    Zlib.init(protocore_ssh_comp_span(), &c->z, c->work, c->head, c->prev, c->ll_code, c->ll_len, c->d_code, c->d_len);
    c->s2c_active = EMBED_TRUE;
}

static void start_c2s(SshCompState *c)
{
    SshInflaterV.init_args.z = &c->inf;
    SshInflaterV.init_args.window = c->inf_window;
    SshInflater.init(protocore_ssh_comp_span());
    c->c2s_active = EMBED_TRUE;
}

// If @p alg compresses from the next SSH_MSG_NEWKEYS on. The delayed method waits for the login.
static embed_bool runs_after_newkeys(const SshCompState *c, SshCompAlg alg)
{
    return (embed_bool)(alg == SSH_COMP_ZLIB || (alg == SSH_COMP_ZLIB_DELAYED && c->authed));
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_comp_reset(embed_u8 *work, embed_u8 i)
{

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    SshCompState *c = &COMP_CTX(work)->comp[i];
    c->s2c_alg = SSH_COMP_NONE;
    c->s2c_active = EMBED_FALSE;
    c->c2s_alg = SSH_COMP_NONE;
    c->c2s_active = EMBED_FALSE;
    c->authed = EMBED_FALSE;
    // These three regions have the plaintext of the session
    mmgr_buf_zero(c->work, EMBED_SIZEOF(c->work));
    mmgr_buf_zero(c->inf_window, EMBED_SIZEOF(c->inf_window));
    mmgr_buf_zero(c->inf_text, EMBED_SIZEOF(c->inf_text));
}

void protocore_comp_set_s2c(embed_u8 *work, embed_u8 i, SshCompAlg alg)
{

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    COMP_CTX(work)->comp[i].s2c_alg = alg;
}

void protocore_comp_set_c2s(embed_u8 *work, embed_u8 i, SshCompAlg alg)
{

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    COMP_CTX(work)->comp[i].c2s_alg = alg;
}

// "zlib" (non-delayed) starts both directions at NEWKEYS; "zlib@openssh.com" waits for auth success.
void protocore_comp_newkeys_sent(embed_u8 *work, embed_u8 i)
{

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    // RFC 4253 sec 6.2: "The compression context is initialized after each key exchange". Thus a re-exchange
    // starts both streams again, and does not keep the previous LZ77 window.
    SshCompState *c = &COMP_CTX(work)->comp[i];
    c->s2c_active = EMBED_FALSE; // a key re-exchange can also select "none"
    if (runs_after_newkeys(c, c->s2c_alg))
    {
        start_s2c(c);
    }
}

void protocore_comp_newkeys_received(embed_u8 *work, embed_u8 i)
{

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    SshCompState *c = &COMP_CTX(work)->comp[i];
    c->c2s_active = EMBED_FALSE; // a key re-exchange can also select "none"
    if (runs_after_newkeys(c, c->c2s_alg))
    {
        start_c2s(c);
    }
}

void protocore_comp_on_auth_success(embed_u8 *work, embed_u8 i)
{

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    SshCompState *c = &COMP_CTX(work)->comp[i];
    c->authed = EMBED_TRUE;
    if (c->s2c_alg == SSH_COMP_ZLIB_DELAYED && !c->s2c_active)
    {
        start_s2c(c);
    }
    if (c->c2s_alg == SSH_COMP_ZLIB_DELAYED && !c->c2s_active)
    {
        start_c2s(c);
    }
}

embed_bool protocore_comp_s2c_active(embed_u8 *work, embed_u8 i)
{

    return i < MAX_SSH_CONNS && COMP_CTX(work)->comp[i].s2c_active;
}

int protocore_comp_s2c(embed_u8 *work, embed_u8 i, const embed_u8 *src, embed_word src_len, embed_u8 *dst,
                       embed_word dst_cap, embed_word *out_len)
{
    if (i >= MAX_SSH_CONNS || !COMP_CTX(work)->comp[i].s2c_active)
    {
        return -1;
    }
    int zlib_n = Zlib.packet(work, &COMP_CTX(work)->comp[i].z, src, src_len, dst, dst_cap, out_len);
    return zlib_n;
}

embed_bool protocore_comp_c2s_active(embed_u8 *work, embed_u8 i)
{

    return i < MAX_SSH_CONNS && COMP_CTX(work)->comp[i].c2s_active;
}

int protocore_comp_c2s(embed_u8 *work, embed_u8 i, const embed_u8 *src, embed_word src_len, embed_u8 **text,
                       embed_word *text_len)
{
    if (i >= MAX_SSH_CONNS || !COMP_CTX(work)->comp[i].c2s_active)
    {
        return -1;
    }
    SshInflaterV.packet_args.z = &COMP_CTX(work)->comp[i].inf;
    SshInflaterV.packet_args.src = src;
    SshInflaterV.packet_args.src_len = src_len;
    *text = COMP_CTX(work)->comp[i].inf_text;
    SshInflaterV.packet_args.dst = *text;
    SshInflaterV.packet_args.dst_cap = SSH_RFC_MAX_PAYLOAD;
    SshInflaterV.packet_args.out_len = text_len;
    SshInflater.packet(work);
    return SshInflaterV.n;
}

#endif // PROTOCORE_ENABLE_SSH_ZLIB
