// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dnc_stream.c
 * @brief DNC drip-feed engine (see dnc_stream.h). Frames a program with the dnc codec and paces it
 *        against reverse-channel XON/XOFF over a send/recv seam.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DNC

#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/dnc/dnc_stream/dnc_stream.h"

EMBED_BEGIN_DECLS

// Drain the reverse-channel bytes into the flow state, without a wait. Give false on a recv error.
static embed_bool flow_drain(DncFlow *flow, DncRecvFn recv, void *ctx)
{
    embed_u8 tmp[16];
    int r = recv(ctx, tmp, EMBED_SIZEOF(tmp));
    if (r < 0)
    {
        return EMBED_FALSE;
    }
    for (int i = 0; i < r; i++)
    {
        protocore_dnc_flow_feed(flow, tmp[i]);
    }
    return EMBED_TRUE;
}

// Send @p n bytes after the XOFF check: update flow, and while paused poll recv for the XON.
static embed_bool emit(DncFlow *flow, DncSendFn send, DncRecvFn recv, void *ctx, const embed_u8 *data, embed_word n)
{
    if (!flow_drain(flow, recv, ctx))
    {
        return EMBED_FALSE;
    }
    embed_u32 polls = 0;
    while (!protocore_dnc_flow_can_send(flow))
    {
        if (++polls > PROTOCORE_DNC_XOFF_MAX_POLLS)
        {
            return EMBED_FALSE; // XOFF never cleared
        }
        if (!flow_drain(flow, recv, ctx))
        {
            return EMBED_FALSE;
        }
    }
    return send(ctx, data, n) == (int)n;
}

// Emit @p count NUL runout bytes (the leader or the trailer) in chunks, under flow control.
static embed_bool emit_runout(DncFlow *flow, DncSendFn send, DncRecvFn recv, void *ctx, embed_u16 count)
{
    embed_u8 zeros[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = zeros, .val = 0, .bytes = EMBED_SIZEOF(zeros));
    while (count)
    {
        embed_u16 chunk = count < EMBED_SIZEOF(zeros) ? count : (embed_u16)EMBED_SIZEOF(zeros);
        if (!emit(flow, send, recv, ctx, zeros, chunk))
        {
            return EMBED_FALSE;
        }
        count -= chunk;
    }
    return EMBED_TRUE;
}

DncStreamResult dnc_stream(const DncCfg *cfg, const char *program, embed_word prog_len, DncSendFn send, DncRecvFn recv,
                           void *ctx)
{
    if (!cfg || !send || !recv || (prog_len && !program))
    {
        return DNC_STREAM_ERR_ARG;
    }

    DncFlow flow;
    protocore_dnc_flow_init(&flow);
    embed_u8 buf[PROTOCORE_DNC_LINE_MAX + 8];

    // leader runout
    if (cfg->leader_len && !emit_runout(&flow, send, recv, ctx, cfg->leader_len))
    {
        return DNC_STREAM_ERR_IO;
    }

    // program-start marker
    // A marker is at most three bytes: '%' or EOR, then CR and LF. The assert holds buf above that. Thus
    // the encode of the marker cannot fail.
    EMBED_STATIC_ASSERT(PROTOCORE_DNC_LINE_MAX + 8u >= 3u, "the DNC line buffer must hold a program marker");
    embed_word n = protocore_dnc_encode_marker(cfg, buf, EMBED_SIZEOF(buf));
    if (!emit(&flow, send, recv, ctx, buf, n))
    {
        return DNC_STREAM_ERR_IO;
    }

    // one block per source line
    embed_word i = 0;
    while (i < prog_len)
    {
        embed_word j = i;
        while (j < prog_len && program[j] != '\n')
        {
            j++;
        }
        embed_word line_len = j - i;
        if (line_len && program[i + line_len - 1] == '\r')
        {
            line_len--; // strip the CR at the end of a CRLF line
        }
        n = protocore_dnc_encode_block(cfg, program + i, line_len, buf, EMBED_SIZEOF(buf));
        if (n == 0)
        {
            return DNC_STREAM_ERR_ENCODE; // untranslatable char or over-long block - fail closed
        }
        if (!emit(&flow, send, recv, ctx, buf, n))
        {
            return DNC_STREAM_ERR_IO;
        }
        i = j + 1; // skip the LF
    }

    // program-end marker (byte-identical to the start marker)
    n = protocore_dnc_encode_marker(cfg, buf, EMBED_SIZEOF(buf));
    if (!emit(&flow, send, recv, ctx, buf, n))
    {
        return DNC_STREAM_ERR_IO;
    }

    // trailer runout
    if (cfg->leader_len && !emit_runout(&flow, send, recv, ctx, cfg->leader_len))
    {
        return DNC_STREAM_ERR_IO;
    }

    return DNC_STREAM_OK;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DNC
