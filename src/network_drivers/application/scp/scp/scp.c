// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file scp.c
 * @brief SCP (RCP) protocol wire codec - implementation. See scp.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SSH_SCP

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/scp/scp/scp.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

// Apply one scp flag token (e.g. "-t", "-rf"): -t selects the sink role, -f the source. The parse
// accepts and ignores the other letters (-v/-r/-p/-d and combinations).
static void apply_scp_flags(const char *tok, embed_word tlen, ScpMode *mode)
{
    for (embed_word k = 1; k < tlen; k++)
    {
        if (tok[k] == 't')
        {
            *mode = SCP_MODE_SINK;
        }
        else if (tok[k] == 'f')
        {
            *mode = SCP_MODE_SOURCE;
        }
    }
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

ScpMode protocore_scp_parse_cmd(const embed_u8 *work, const char *cmd, embed_word cmd_len, char *path_out,
                                embed_word path_cap)
{
    (void)work;

    if (!cmd || !path_out || path_cap == 0)
    {
        return SCP_MODE_INVALID;
    }
    ScpMode mode = SCP_MODE_INVALID;
    const char *last_tok = EMBED_NULL; // the last non-flag token is the target path
    embed_word last_len = 0;
    embed_word i = 0;
    while (i < cmd_len)
    {
        while (i < cmd_len && cmd[i] == ' ')
        {
            i++;
        }
        if (i >= cmd_len)
        {
            break;
        }
        embed_word start = i;
        while (i < cmd_len && cmd[i] != ' ')
        {
            i++;
        }
        embed_word tlen = i - start;
        if (tlen >= 2 && cmd[start] == '-')
        {
            apply_scp_flags(cmd + start, tlen, &mode);
        }
        else
        {
            last_tok = cmd + start; // "scp" then the path; the last one wins
            last_len = tlen;
        }
    }
    // The scan above sets last_tok and last_len only after it steps over the spaces and checks i < cmd_len.
    // It then moves at least one byte before the token ends. Thus a recorded token is never empty.
    if (mode == SCP_MODE_INVALID || !last_tok || last_len >= path_cap)
    {
        return SCP_MODE_INVALID;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path_out, .src = last_tok, .bytes = last_len);
    path_out[last_len] = '\0';
    return mode;
}

embed_bool protocore_scp_parse_cline(const embed_u8 *work, const char *line, embed_word len, embed_u32 *mode_out,
                                     embed_u64 *size_out, char *name_out, embed_word name_cap)
{
    (void)work;

    if (!line || len < 1 || line[0] != 'C') // only plain file records (not D/E directory records)
    {
        return EMBED_FALSE;
    }
    embed_word i = 1;

    embed_u32 mode = 0;
    embed_word mode_start = i;
    while (i < len && line[i] >= '0' && line[i] <= '7')
    {
        mode = mode * 8 + (embed_u32)(line[i] - '0');
        i++;
    }
    if (i == mode_start || i >= len || line[i] != ' ')
    {
        return EMBED_FALSE;
    }
    i++;

    embed_u64 size = 0;
    embed_word ss = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
    {
        size = size * 10 + (embed_u64)(line[i] - '0');
        i++;
    }
    if (i == ss || i >= len || line[i] != ' ')
    {
        return EMBED_FALSE;
    }
    i++;

    embed_word ns = i;
    while (i < len && line[i] != '\n' && line[i] != '\0')
    {
        i++;
    }
    embed_word nlen = i - ns;
    if (nlen == 0 || nlen >= name_cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name_out, .src = line + ns, .bytes = nlen);
    name_out[nlen] = '\0';

    if (mode_out)
    {
        *mode_out = mode;
    }
    if (size_out)
    {
        *size_out = size;
    }
    return EMBED_TRUE;
}

embed_word protocore_scp_build_cline(const embed_u8 *work, embed_u32 mode, embed_u64 size, const char *name, char *out,
                                     embed_word cap)
{
    (void)work;

    embed_word sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "C");
    sb_out = EMBED_CALL(verba_numerus.uint, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u64)((unsigned)(mode & 07777)), .base = 8, .min = 4);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u64)((unsigned long long)size));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = name);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "\n");
    // The line always has at least "C0000 0 \n". finish gives 0 only for a line that does not fit, and the length
    // below cap otherwise. Thus the return is the length, or 0 for a refusal.
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
}

#endif // PROTOCORE_ENABLE_SSH_SCP
