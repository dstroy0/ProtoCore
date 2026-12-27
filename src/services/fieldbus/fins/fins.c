// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file fins.c
 * @brief Omron FINS command/response builder + parser (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FINS

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/fins/fins.h"

EMBED_BEGIN_DECLS

static embed_word write_header(embed_u8 *buf, const FinsHeader *h)
{
    buf[0] = h->icf;
    buf[1] = h->rsv;
    buf[2] = h->gct;
    buf[3] = h->dna;
    buf[4] = h->da1;
    buf[5] = h->da2;
    buf[6] = h->sna;
    buf[7] = h->sa1;
    buf[8] = h->sa2;
    buf[9] = h->sid;
    return FINS_HEADER_SIZE;
}

static void read_header(const embed_u8 *buf, FinsHeader *h)
{
    h->icf = buf[0];
    h->rsv = buf[1];
    h->gct = buf[2];
    h->dna = buf[3];
    h->da1 = buf[4];
    h->da2 = buf[5];
    h->sna = buf[6];
    h->sa1 = buf[7];
    h->sa2 = buf[8];
    h->sid = buf[9];
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_fins_build_command(const embed_u8 *work);

void protocore_fins_build_command(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = FinsV.build_command_args.buf;
    embed_word cap = FinsV.build_command_args.cap;
    const FinsHeader *h = FinsV.build_command_args.h;
    embed_u8 mrc = FinsV.build_command_args.mrc;
    embed_u8 src = FinsV.build_command_args.src;
    const embed_u8 *params = FinsV.build_command_args.params;
    embed_word params_len = FinsV.build_command_args.params_len;

    if (!buf || !h || (params_len && !params))
    {
        FinsV.n = 0;
        return;
    }
    embed_word total = FINS_HEADER_SIZE + 2 + params_len;
    if (total > cap)
    {
        FinsV.n = 0;
        return;
    }
    embed_word p = write_header(buf, h);
    buf[p++] = mrc;
    buf[p++] = src;
    if (params_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = params, .bytes = params_len);
        p += params_len;
    }
    FinsV.n = p;
}

void protocore_fins_build_memory_area_read(const embed_u8 *work)
{
    embed_u8 *buf = FinsV.build_memory_area_read_args.buf;
    embed_word cap = FinsV.build_memory_area_read_args.cap;
    const FinsHeader *h = FinsV.build_memory_area_read_args.h;
    embed_u8 area = FinsV.build_memory_area_read_args.area;
    embed_u16 address = FinsV.build_memory_area_read_args.address;
    embed_u8 bit = FinsV.build_memory_area_read_args.bit;
    embed_u16 count = FinsV.build_memory_area_read_args.count;

    embed_u8 params[6];
    params[0] = area;
    params[1] = (embed_u8)(address >> 8);
    params[2] = (embed_u8)(address & 0xFF);
    params[3] = bit;
    params[4] = (embed_u8)(count >> 8);
    params[5] = (embed_u8)(count & 0xFF);
    FinsV.build_command_args.buf = buf;
    FinsV.build_command_args.cap = cap;
    FinsV.build_command_args.h = h;
    FinsV.build_command_args.mrc = FINS_MRC_MEMORY_AREA;
    FinsV.build_command_args.src = FINS_SRC_MEMORY_AREA_READ;
    FinsV.build_command_args.params = params;
    FinsV.build_command_args.params_len = EMBED_SIZEOF(params);
    protocore_fins_build_command(work);
    FinsV.build_command_args.params = EMBED_NULL;
}

void protocore_fins_build_memory_area_write(const embed_u8 *work)
{
    embed_u8 *buf = FinsV.build_memory_area_write_args.buf;
    embed_word cap = FinsV.build_memory_area_write_args.cap;
    const FinsHeader *h = FinsV.build_memory_area_write_args.h;
    embed_u8 area = FinsV.build_memory_area_write_args.area;
    embed_u16 address = FinsV.build_memory_area_write_args.address;
    embed_u8 bit = FinsV.build_memory_area_write_args.bit;
    embed_u16 count = FinsV.build_memory_area_write_args.count;
    const embed_u8 *data = FinsV.build_memory_area_write_args.data;
    embed_word data_len = FinsV.build_memory_area_write_args.data_len;

    if (data_len && !data)
    {
        FinsV.n = 0;
        return;
    }
    embed_u8 prefix[6];
    prefix[0] = area;
    prefix[1] = (embed_u8)(address >> 8);
    prefix[2] = (embed_u8)(address & 0xFF);
    prefix[3] = bit;
    prefix[4] = (embed_u8)(count >> 8);
    prefix[5] = (embed_u8)(count & 0xFF);
    // The command builder lays down header + MRC + SRC + the 6-octet prefix; the write data follows it.
    FinsV.build_command_args.buf = buf;
    FinsV.build_command_args.cap = cap;
    FinsV.build_command_args.h = h;
    FinsV.build_command_args.mrc = FINS_MRC_MEMORY_AREA;
    FinsV.build_command_args.src = FINS_SRC_MEMORY_AREA_WRITE;
    FinsV.build_command_args.params = prefix;
    FinsV.build_command_args.params_len = EMBED_SIZEOF(prefix);
    protocore_fins_build_command(work);
    FinsV.build_command_args.params = EMBED_NULL;
    embed_word n = FinsV.n;
    if (!n)
    {
        FinsV.n = 0; // header + prefix did not fit
        return;
    }
    if (data_len)
    {
        if (n + data_len > cap)
        {
            FinsV.n = 0; // the write data does not fit
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + n, .src = data, .bytes = data_len);
    }
    FinsV.n = n + data_len;
}

void protocore_fins_build_run(const embed_u8 *work)
{
    embed_u8 *buf = FinsV.build_run_args.buf;
    embed_word cap = FinsV.build_run_args.cap;
    const FinsHeader *h = FinsV.build_run_args.h;
    FinsRunMode mode = FinsV.build_run_args.mode;

    embed_u8 params[3];
    params[0] = 0xFF;           // program number 0xFFFF (all programs)
    params[1] = 0xFF;           //
    params[2] = (embed_u8)mode; // wire byte: 0x02 MONITOR / 0x04 RUN
    FinsV.build_command_args.buf = buf;
    FinsV.build_command_args.cap = cap;
    FinsV.build_command_args.h = h;
    FinsV.build_command_args.mrc = FINS_MRC_OPERATING_MODE;
    FinsV.build_command_args.src = FINS_SRC_RUN;
    FinsV.build_command_args.params = params;
    FinsV.build_command_args.params_len = EMBED_SIZEOF(params);
    protocore_fins_build_command(work);
    FinsV.build_command_args.params = EMBED_NULL;
}

void protocore_fins_build_stop(const embed_u8 *work)
{
    embed_u8 *buf = FinsV.build_stop_args.buf;
    embed_word cap = FinsV.build_stop_args.cap;
    const FinsHeader *h = FinsV.build_stop_args.h;

    FinsV.build_command_args.buf = buf;
    FinsV.build_command_args.cap = cap;
    FinsV.build_command_args.h = h;
    FinsV.build_command_args.mrc = FINS_MRC_OPERATING_MODE;
    FinsV.build_command_args.src = FINS_SRC_STOP;
    FinsV.build_command_args.params = EMBED_NULL;
    FinsV.build_command_args.params_len = 0;
    protocore_fins_build_command(work);
}

void protocore_fins_parse_command(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = FinsV.parse_command_args.buf;
    embed_word len = FinsV.parse_command_args.len;
    FinsCommand *out = FinsV.parse_command_args.out;

    if (!buf || !out || len < FINS_HEADER_SIZE + 2)
    {
        FinsV.ok = EMBED_FALSE;
        return;
    }
    read_header(buf, &out->header);
    out->mrc = buf[FINS_HEADER_SIZE];
    out->src = buf[FINS_HEADER_SIZE + 1];
    out->params = buf + FINS_HEADER_SIZE + 2;
    out->params_len = len - (FINS_HEADER_SIZE + 2);
    FinsV.ok = EMBED_TRUE;
}

void protocore_fins_parse_response(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = FinsV.parse_response_args.buf;
    embed_word len = FinsV.parse_response_args.len;
    FinsResponse *out = FinsV.parse_response_args.out;

    if (!buf || !out || len < FINS_HEADER_SIZE + 4) // header + MRC + SRC + MRES + SRES
    {
        FinsV.ok = EMBED_FALSE;
        return;
    }
    read_header(buf, &out->header);
    out->mrc = buf[FINS_HEADER_SIZE];
    out->src = buf[FINS_HEADER_SIZE + 1];
    out->mres = buf[FINS_HEADER_SIZE + 2];
    out->sres = buf[FINS_HEADER_SIZE + 3];
    out->data = buf + FINS_HEADER_SIZE + 4;
    out->data_len = len - (FINS_HEADER_SIZE + 4);
    FinsV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
FinsVars FinsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FINS
