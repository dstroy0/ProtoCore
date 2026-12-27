// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file lsv2.c
 * @brief Heidenhain LSV/2 telegram codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_LSV2

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/lsv2/lsv2.h"

EMBED_BEGIN_DECLS

// Write the fixed 8-byte header (big-endian payload length + 4-char mnemonic) once the payload is in
// place, and return the total telegram length. Callers guarantee the buffer holds header + payload.
static embed_word finalize(embed_u8 *buf, const char *mnemonic, embed_word payload_len)
{
    buf[0] = (embed_u8)(payload_len >> 24);
    buf[1] = (embed_u8)(payload_len >> 16);
    buf[2] = (embed_u8)(payload_len >> 8);
    buf[3] = (embed_u8)(payload_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 4, .src = mnemonic, .bytes = PROTOCORE_LSV2_MNEMONIC_LEN);
    return PROTOCORE_LSV2_HEADER_LEN + payload_len;
}

// Append @p src with its NUL at @p *pos. A text that does not fit in @p cap changes nothing and gives false.
static embed_bool append_cstr_nul(embed_u8 *buf, embed_word cap, embed_word *pos, const char *src)
{
    const embed_word room = cap - *pos;
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = room);
    if (n >= room)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + *pos, .src = src, .bytes = n);
    buf[*pos + n] = 0x00;
    *pos += n + 1u;
    return EMBED_TRUE;
}

embed_word protocore_lsv2_build(embed_u8 *buf, embed_word cap, const char *mnemonic, const embed_u8 *payload,
                                embed_word payload_len)
{
    if (!buf || !mnemonic || cap < PROTOCORE_LSV2_HEADER_LEN)
    {
        return 0;
    }
    if (payload_len && !payload)
    {
        return 0;
    }
    if ((embed_u64)payload_len > 0xFFFFFFFFULL) // the length field is 32-bit
    {
        return 0;
    }
    if (payload_len > cap - PROTOCORE_LSV2_HEADER_LEN)
    {
        return 0;
    }
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + PROTOCORE_LSV2_HEADER_LEN, .src = payload, .bytes = payload_len);
    }
    return finalize(buf, mnemonic, payload_len);
}

embed_bool protocore_lsv2_parse(const embed_u8 *buf, embed_word len, Lsv2Telegram *out, embed_word *consumed)
{
    if (!out)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out->mnemonic, .val = 0, .bytes = PROTOCORE_LSV2_MNEMONIC_LEN);
    out->payload = EMBED_NULL;
    out->payload_len = 0;

    if (!buf || len < PROTOCORE_LSV2_HEADER_LEN)
    {
        return EMBED_FALSE;
    }

    embed_u32 plen =
        ((embed_u32)buf[0] << 24) | ((embed_u32)buf[1] << 16) | ((embed_u32)buf[2] << 8) | (embed_u32)buf[3];
    // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    if (plen > len - (embed_word)PROTOCORE_LSV2_HEADER_LEN)
    {
        return EMBED_FALSE; // incomplete - caller accumulates more
    }
    const embed_word total = (embed_word)PROTOCORE_LSV2_HEADER_LEN + plen;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->mnemonic, .src = buf + 4, .bytes = PROTOCORE_LSV2_MNEMONIC_LEN);
    out->payload = plen ? buf + PROTOCORE_LSV2_HEADER_LEN : EMBED_NULL;
    out->payload_len = plen;
    if (consumed)
    {
        *consumed = total;
    }
    return EMBED_TRUE;
}

embed_bool protocore_lsv2_is(const Lsv2Telegram *t, const char *mnemonic4)
{
    return t && mnemonic4 &&
           EMBED_CALL(memor.cmp, MemoriaCfg, .src = t->mnemonic, .other = mnemonic4,
                      .bytes = PROTOCORE_LSV2_MNEMONIC_LEN) == 0;
}

embed_word protocore_lsv2_build_login(embed_u8 *buf, embed_word cap, const char *login, const char *password)
{
    if (!buf || !login || cap < PROTOCORE_LSV2_HEADER_LEN)
    {
        return 0;
    }
    embed_word pos = PROTOCORE_LSV2_HEADER_LEN;
    if (!append_cstr_nul(buf, cap, &pos, login))
    {
        return 0;
    }
    if (password && !append_cstr_nul(buf, cap, &pos, password))
    {
        return 0;
    }
    return finalize(buf, PROTOCORE_LSV2_CMD_LOGIN, pos - PROTOCORE_LSV2_HEADER_LEN);
}

embed_word protocore_lsv2_build_logout(embed_u8 *buf, embed_word cap, const char *login)
{
    if (!buf || cap < PROTOCORE_LSV2_HEADER_LEN)
    {
        return 0;
    }
    embed_word pos = PROTOCORE_LSV2_HEADER_LEN;
    if (login && *login != '\0' && !append_cstr_nul(buf, cap, &pos, login))
    {
        return 0;
    }
    return finalize(buf, PROTOCORE_LSV2_CMD_LOGOUT, pos - PROTOCORE_LSV2_HEADER_LEN);
}

embed_word protocore_lsv2_build_filename(embed_u8 *buf, embed_word cap, const char *mnemonic, const char *filename)
{
    if (!buf || !mnemonic || !filename || cap < PROTOCORE_LSV2_HEADER_LEN)
    {
        return 0;
    }
    embed_word pos = PROTOCORE_LSV2_HEADER_LEN;
    if (!append_cstr_nul(buf, cap, &pos, filename))
    {
        return 0;
    }
    return finalize(buf, mnemonic, pos - PROTOCORE_LSV2_HEADER_LEN);
}

embed_word protocore_lsv2_build_run_info(embed_u8 *buf, embed_word cap, embed_u16 info_code)
{
    if (!buf || cap < PROTOCORE_LSV2_HEADER_LEN + 2)
    {
        return 0;
    }
    buf[PROTOCORE_LSV2_HEADER_LEN] = (embed_u8)(info_code >> 8);
    buf[PROTOCORE_LSV2_HEADER_LEN + 1] = (embed_u8)(info_code);
    return finalize(buf, PROTOCORE_LSV2_CMD_RUN_INFO, 2);
}

embed_bool protocore_lsv2_is_ok(const Lsv2Telegram *t)
{
    return protocore_lsv2_is(t, PROTOCORE_LSV2_RSP_OK);
}

embed_bool protocore_lsv2_is_error(const Lsv2Telegram *t)
{
    return protocore_lsv2_is(t, PROTOCORE_LSV2_RSP_ERROR) || protocore_lsv2_is(t, PROTOCORE_LSV2_RSP_XFER_ERR);
}

embed_bool protocore_lsv2_error(const Lsv2Telegram *t, embed_u8 *err_class, embed_u8 *err_code)
{
    if (!protocore_lsv2_is_error(t) || t->payload_len != 2 || !t->payload)
    {
        return EMBED_FALSE;
    }
    if (err_class)
    {
        *err_class = t->payload[0];
    }
    if (err_code)
    {
        *err_code = t->payload[1];
    }
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LSV2
