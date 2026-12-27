// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sigfox.c
 * @brief Sigfox modem AT-command codec - implementation.
 *
 * `AT$SF=<hex>` sends one uplink; the modem replies "OK" on success or "ERROR". The payload
 * goes into the command as hex, uppercase, two nibbles per byte.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SIGFOX

#include "cellularum_laboro/cellularum_laboro.h" // cellul.has: the search for "ERROR" and "OK" in a reply
#include "services/radio/sigfox/sigfox.h"

static char hex_nibble(embed_u8 v)
{
    return (char)(v < 10 ? '0' + v : 'A' + (v - 10));
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_u16 protocore_sigfox_build_uplink(const embed_u8 *work, const embed_u8 *payload, embed_u8 len, char *out,
                                        embed_u16 cap)
{
    (void)work;

    if (!out || !payload || len == 0 || len > PROTOCORE_SIGFOX_MAX_PAYLOAD)
    {
        return 0;
    }
    // "AT$SF=" (6) + 2*len hex + "\r\n" (2) + NUL (1)
    embed_u16 need = (embed_u16)(6 + 2 * len + 2 + 1);
    if (need > cap)
    {
        return 0;
    }
    const char *pfx = "AT$SF=";
    embed_u16 p = 0;
    for (const char *s = pfx; *s; s++)
    {
        out[p++] = *s;
    }
    for (embed_u8 i = 0; i < len; i++)
    {
        out[p++] = hex_nibble((embed_u8)(payload[i] >> 4));
        out[p++] = hex_nibble((embed_u8)(payload[i] & 0x0F));
    }
    out[p++] = '\r';
    out[p++] = '\n';
    out[p] = '\0';
    return p;
}

protocore_sigfox_result protocore_sigfox_parse_response(const embed_u8 *work, const char *buf, embed_u16 len)
{
    (void)work;

    if (!buf || len == 0)
    {
        return SIGFOX_PENDING;
    }
    if (EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = buf, .cap = len, .other = "ERROR",
                   .other_cap = EMBED_SIZEOF("ERROR"), .ci = EMBED_FALSE))
    {
        return SIGFOX_ERROR;
    }
    if (EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = buf, .cap = len, .other = "OK", .other_cap = EMBED_SIZEOF("OK"),
                   .ci = EMBED_FALSE))
    {
        return SIGFOX_OK;
    }
    return SIGFOX_PENDING;
}

#endif // PROTOCORE_ENABLE_SIGFOX
