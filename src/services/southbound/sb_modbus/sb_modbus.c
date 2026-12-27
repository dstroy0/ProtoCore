// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sb_modbus.c
 * @brief Modbus-master southbound driver adapter (see sb_modbus.h).
 */

#include "services/southbound/sb_modbus/sb_modbus.h"

#if PROTOCORE_ENABLE_SOUTHBOUND && PROTOCORE_ENABLE_MODBUS_MASTER

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/modbus/modbus_master/modbus_master.h"

static embed_u8 modbus_master_work[16]; // the borrow an entry takes; ModbusMaster never reads it

EMBED_BEGIN_DECLS

// The octets of an ADU: the MBAP header has seven, the unit is its last one, and the function comes behind it. A reply
// has one more octet at least.
#define SB_MODBUS_DATA 8u

// Send one request and take its reply into @p resp. A slave repeats the transaction id, the unit and the function of
// the request. Thus a late reply to an earlier request is not the reply to this one, and the call refuses it. The
// result is the length of the reply, the error of the transport, or SB_ERR_ARG.
static int sb_modbus_exchange(protocore_sb_modbus_ctx *c, const embed_u8 *req, embed_word req_len, embed_u8 *resp,
                              embed_word cap)
{
    const int pn = c->txn(c->io, req, req_len, resp, cap);
    if (pn < 0)
    {
        return pn;
    }
    // The cast widens a count that is not negative
    if ((embed_word)pn > cap || !ModbusMaster.response_matches(modbus_master_work, req, resp, (embed_word)pn))
    {
        return SB_ERR_ARG;
    }
    return pn;
}

// Read @p n registers from @p first in one request, and put them into @p out. The single read and the block read use
// it. The result is @p n or the error of the transport. It is PROTOCORE_SB_MODBUS_EXCEPTION for an exception reply. It
// is SB_ERR_ARG for an argument or a reply that is not valid.
static int sb_modbus_read_span(protocore_sb_modbus_ctx *c, embed_u32 first, embed_i32 *out, embed_word n)
{
    // A register address has 16 bits, and one request reads 125 registers at most.
    if (n == 0 || n > 125 || first > 0xFFFFu || first + n > 0x10000u)
    {
        return SB_ERR_ARG;
    }

    embed_u8 req[12];
    const embed_word rn = ModbusMaster.build_read(modbus_master_work, (embed_u8)c->fc, c->txid++, c->unit,
                                                  (embed_u16)first, (embed_u16)n, req, EMBED_SIZEOF(req));
    if (rn == 0)
    {
        return SB_ERR_ARG;
    }

    embed_u8 resp[MODBUS_ADU_MAX];
    const int pn = sb_modbus_exchange(c, req, rn, resp, EMBED_SIZEOF(resp));
    if (pn < 0)
    {
        return pn;
    }

    embed_u16 regs[125];
    embed_u8 ex = 0;
    const int got = ModbusMaster.parse_response(modbus_master_work, resp, (embed_word)pn, regs, n, &ex);
    c->last_exception = ex;
    if (ex)
    {
        return PROTOCORE_SB_MODBUS_EXCEPTION;
    }
    if (got < 0 || resp[SB_MODBUS_DATA] != 2u * n) // the byte count of the reply: two octets for each register
    {
        return SB_ERR_ARG;
    }
    for (embed_word i = 0; i < n; i++)
    {
        out[i] = (embed_i32)regs[i];
    }
    return (int)n; // 125 at most
}

static int sb_modbus_read(void *vctx, embed_u32 point, embed_i32 *value_out)
{
    const int got = sb_modbus_read_span((protocore_sb_modbus_ctx *)vctx, point, value_out, 1);
    return got < 0 ? got : SB_OK;
}

static int sb_modbus_read_block(void *vctx, embed_u32 first, embed_i32 *out, embed_word n)
{
    return sb_modbus_read_span((protocore_sb_modbus_ctx *)vctx, first, out, n);
}

// Send one write request and read its reply. The single write and the block write use it. The result is the count of
// registers or the error of the transport. It is PROTOCORE_SB_MODBUS_EXCEPTION for an exception reply. It is
// SB_ERR_ARG for a reply that is not valid.
static int sb_modbus_write_txn(protocore_sb_modbus_ctx *c, const embed_u8 *req, embed_word req_len)
{
    embed_u8 resp[MODBUS_ADU_MAX];
    const int pn = sb_modbus_exchange(c, req, req_len, resp, EMBED_SIZEOF(resp));
    if (pn < 0)
    {
        return pn;
    }
    embed_u8 ex = 0;
    const int w = ModbusMaster.parse_write_response(modbus_master_work, resp, (embed_word)pn, EMBED_NULL, &ex);
    c->last_exception = ex;
    if (ex)
    {
        return PROTOCORE_SB_MODBUS_EXCEPTION;
    }
    // The reply repeats the address, and the value or the count.
    if (w < 0 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = resp + SB_MODBUS_DATA, .other = req + SB_MODBUS_DATA,
                            .bytes = 4u) != 0)
    {
        return SB_ERR_ARG;
    }
    return w;
}

static int sb_modbus_write(void *vctx, embed_u32 point, embed_i32 value)
{
    protocore_sb_modbus_ctx *c = (protocore_sb_modbus_ctx *)vctx;
    if (point > 0xFFFFu || value < 0 || value > 0xFFFF) // a Modbus register is a 16-bit address / value
    {
        return SB_ERR_ARG;
    }
    embed_u8 req[12]; // the length of each single write
    const embed_word rn = ModbusMaster.build_write_single(modbus_master_work, c->txid++, c->unit, (embed_u16)point,
                                                          (embed_u16)value, req, EMBED_SIZEOF(req));
    const int w = sb_modbus_write_txn(c, req, rn);
    return w < 0 ? w : SB_OK;
}

static int sb_modbus_write_block(void *vctx, embed_u32 first, const embed_i32 *in, embed_word n)
{
    protocore_sb_modbus_ctx *c = (protocore_sb_modbus_ctx *)vctx;
    // FC 0x10 writes 123 registers per request at most, and the addresses have 16 bits.
    if (n == 0 || n > 123 || first > 0xFFFFu || first + n > 0x10000u)
    {
        return SB_ERR_ARG;
    }
    embed_u16 vals[123];
    for (embed_word i = 0; i < n; i++)
    {
        if (in[i] < 0 || in[i] > 0xFFFF)
        {
            return SB_ERR_ARG;
        }
        vals[i] = (embed_u16)in[i];
    }
    embed_u8 req[13 + 2 * 123]; // the length of the largest block write
    const embed_word rn = ModbusMaster.build_write_multiple(modbus_master_work, c->txid++, c->unit, (embed_u16)first,
                                                            vals, (embed_u16)n, req, EMBED_SIZEOF(req));
    return sb_modbus_write_txn(c, req, rn); // the count written, or a negative code
}

// Fill a caller-owned instance from the transport seam and the slave it addresses.
void protocore_sb_modbus_init(const embed_u8 *work)
{
    (void)work;
    protocore_sb_modbus_ctx *c = SbModbusV.ctx;
    if (!c || !SbModbusV.txn)
    {
        SbModbusV.i32 = SB_ERR_ARG;
        return;
    }
    if (SbModbusV.fc != MODBUS_FC_READ_HOLDING_REGS && SbModbusV.fc != MODBUS_FC_READ_INPUT_REGS)
    {
        SbModbusV.i32 = SB_ERR_ARG;
        return;
    }
    c->txn = SbModbusV.txn;
    c->io = SbModbusV.io;
    c->fc = SbModbusV.fc;
    c->unit = SbModbusV.unit;
    c->txid = 0;
    c->last_exception = 0;
    SbModbusV.i32 = SB_OK;
}

// Bind the vtable the southbound registry dispatches through to one instance.
void protocore_sb_modbus_driver(const embed_u8 *work)
{
    (void)work;
    protocore_sb_modbus_ctx *c = SbModbusV.ctx;
    SouthboundDriver *drv_out = SbModbusV.drv_out;
    if (!drv_out || !SbModbusV.name || !c || !c->txn)
    {
        SbModbusV.i32 = SB_ERR_ARG;
        return;
    }
    // Modbus has a write for a holding register, and none for an input register. Thus a driver of input registers has
    // no write and no write_block, and the framework then gives SB_ERR_UNSUPPORTED.
    embed_bool writable = (c->fc == MODBUS_FC_READ_HOLDING_REGS);
    drv_out->name = SbModbusV.name;
    drv_out->read = &sb_modbus_read;
    drv_out->write = writable ? &sb_modbus_write : EMBED_NULL;
    drv_out->read_block = &sb_modbus_read_block;
    drv_out->write_block = writable ? &sb_modbus_write_block : EMBED_NULL;
    drv_out->ctx = c;
    SbModbusV.i32 = SB_OK;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SbModbusVars SbModbusV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SOUTHBOUND && PROTOCORE_ENABLE_MODBUS_MASTER
