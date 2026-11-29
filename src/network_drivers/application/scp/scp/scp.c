// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file scp.c
 * @brief SCP (RCP) protocol wire codec - implementation. See scp.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SSH_SCP

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/scp/scp/scp.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

// Apply one scp flag token (e.g. "-t", "-rf"): -t selects the sink role, -f the source. Other letters
// (-v/-r/-p/-d and combinations) are accepted and ignored.
static void apply_scp_flags(const char *tok, size_t tlen, ScpMode *mode)
{
    for (size_t k = 1; k < tlen; k++)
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

ScpMode protocore_scp_parse_cmd(const uint8_t *work, const char *cmd, size_t cmd_len, char *path_out, size_t path_cap)
{
    (void)work;

    if (!cmd || !path_out || path_cap == 0)
    {
        return SCP_MODE_INVALID;
    }
    ScpMode mode = SCP_MODE_INVALID;
    const char *last_tok = NULL; // the last non-flag token is the target path
    size_t last_len = 0;
    size_t i = 0;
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
        size_t start = i;
        while (i < cmd_len && cmd[i] != ' ')
        {
            i++;
        }
        size_t tlen = i - start;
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
    // The last_len == 0 arm below can never be true. Thus this line is branch-excluded. The scan above
    // only assigns last_tok/last_len after skipping spaces and confirming i < cmd_len, then advances
    // at least one byte before the token ends - so a recorded token is always >= 1 byte long. The
    // other three conditions here are covered.
    if (mode == SCP_MODE_INVALID || !last_tok || last_len == 0 || last_len >= path_cap)
    {
        return SCP_MODE_INVALID;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path_out, .src = last_tok, .bytes = last_len);
    path_out[last_len] = '\0';
    return mode;
}

embed_bool protocore_scp_parse_cline(const uint8_t *work, const char *line, size_t len, uint32_t *mode_out,
                                     uint64_t *size_out, char *name_out, size_t name_cap)
{
    (void)work;

    if (!line || len < 1 || line[0] != 'C') // only plain file records (not D/E directory records)
    {
        return EMBED_FALSE;
    }
    size_t i = 1;

    uint32_t mode = 0;
    size_t ms = i;
    while (i < len && line[i] >= '0' && line[i] <= '7')
    {
        mode = mode * 8 + (uint32_t)(line[i] - '0');
        i++;
    }
    if (i == ms || i >= len || line[i] != ' ')
    {
        return EMBED_FALSE;
    }
    i++;

    uint64_t size = 0;
    size_t ss = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
    {
        size = size * 10 + (uint64_t)(line[i] - '0');
        i++;
    }
    if (i == ss || i >= len || line[i] != ' ')
    {
        return EMBED_FALSE;
    }
    i++;

    size_t ns = i;
    while (i < len && line[i] != '\n' && line[i] != '\0')
    {
        i++;
    }
    size_t nlen = i - ns;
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

size_t protocore_scp_build_cline(const uint8_t *work, uint32_t mode, uint64_t size, const char *name, char *out,
                                 size_t cap)
{
    (void)work;

    size_t sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "C");
    sb_out = EMBED_CALL(verba_numerus.uint, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (uint64_t)((unsigned)(mode & 07777)), .base = 8, .min = 4);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (uint64_t)((unsigned long long)size));
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = name);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = "\n");
    int n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
    // The n <= 0 arm can never be true. Thus this line is branch-excluded: snprintf returns the length
    // it WOULD have written (never negative here - no encoding can fail on this format), and that
    // format always emits at least "C0000 0 \n". Only the truncation arm is reachable, and it is
    // covered. The guard stays as defense against a non-conforming libc.
    if (n <= 0 || (size_t)n >= cap)
    {
        return 0;
    }
    return (size_t)n;
}

#endif // PROTOCORE_ENABLE_SSH_SCP
