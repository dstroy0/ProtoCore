// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sb_modbus.c
 * @brief Modbus-master southbound driver adapter (see sb_modbus.h).
 */

#include "services/southbound/sb_modbus/sb_modbus.h"

#if PROTOCORE_ENABLE_SOUTHBOUND && PROTOCORE_ENABLE_MODBUS_MASTER

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/modbus/modbus_master/modbus_master.h"

static uint8_t modbus_master_work[16]; // the borrow an entry takes; ModbusMaster never reads it

EMBED_BEGIN_DECLS

// The octets of an ADU: the MBAP header has seven, the unit is its last one, and the function comes behind it. A reply
// has one more octet at least.
#define SB_MODBUS_UNIT 6u
#define SB_MODBUS_FUNCTION 7u
#define SB_MODBUS_DATA 8u

// Send one request and take its reply into @p resp. A slave repeats the transaction id, the unit and the function of
// the request. Thus a late reply to an earlier request is not the reply to this one, and the call refuses it. The
// result is the length of the reply, the error of the transport, or SB_ERR_ARG.
static int sb_modbus_exchange(protocore_sb_modbus_ctx *c, const uint8_t *req, size_t req_len, uint8_t *resp, size_t cap)
{
    const int pn = c->txn(c->io, req, req_len, resp, cap);
    if (pn < 0)
    {
        return pn;
    }
    // The cast widens a count that is not negative
    if ((size_t)pn <= SB_MODBUS_DATA || (size_t)pn > cap ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = resp, .other = req, .bytes = sizeof(c->txid)) != 0 ||
        resp[SB_MODBUS_UNIT] != req[SB_MODBUS_UNIT] || (resp[SB_MODBUS_FUNCTION] & 0x7Fu) != req[SB_MODBUS_FUNCTION])
    {
        return SB_ERR_ARG;
    }
    return pn;
}

// Read @p n registers from @p first in one request, and put them into @p out. The single read and the block read use
// it. The result is @p n or the error of the transport. It is PROTOCORE_SB_MODBUS_EXCEPTION for an exception reply. It
// is SB_ERR_ARG for an argument or a reply that is not valid.
static int sb_modbus_read_span(protocore_sb_modbus_ctx *c, uint32_t first, int32_t *out, size_t n)
{
    // A register address has 16 bits, and one request reads 125 registers at most.
    if (n == 0 || n > 125 || first > 0xFFFFu || first + n > 0x10000u)
    {
        return SB_ERR_ARG;
    }

    uint8_t req[12];
    const size_t rn = ModbusMaster.build_read(modbus_master_work, (uint8_t)c->fc, c->txid++, c->unit, (uint16_t)first,
                                              (uint16_t)n, req, sizeof(req));
    if (rn == 0)
    {
        return SB_ERR_ARG;
    }

    uint8_t resp[MODBUS_ADU_MAX];
    const int pn = sb_modbus_exchange(c, req, rn, resp, sizeof(resp));
    if (pn < 0)
    {
        return pn;
    }

    uint16_t regs[125];
    uint8_t ex = 0;
    const int got = ModbusMaster.parse_response(modbus_master_work, resp, (size_t)pn, regs, n, &ex);
    c->last_exception = ex;
    if (ex)
    {
        return PROTOCORE_SB_MODBUS_EXCEPTION;
    }
    if (got < 0 || resp[SB_MODBUS_DATA] != 2u * n) // the byte count of the reply: two octets for each register
    {
        return SB_ERR_ARG;
    }
    for (size_t i = 0; i < n; i++)
    {
        out[i] = (int32_t)regs[i];
    }
    return (int)n; // 125 at most
}

static int sb_modbus_read(void *vctx, uint32_t point, int32_t *value_out)
{
    const int got = sb_modbus_read_span((protocore_sb_modbus_ctx *)vctx, point, value_out, 1);
    return got < 0 ? got : SB_OK;
}

static int sb_modbus_read_block(void *vctx, uint32_t first, int32_t *out, size_t n)
{
    return sb_modbus_read_span((protocore_sb_modbus_ctx *)vctx, first, out, n);
}

// Send one write request and read its reply. The single write and the block write use it. The result is the count of
// registers or the error of the transport. It is PROTOCORE_SB_MODBUS_EXCEPTION for an exception reply. It is
// SB_ERR_ARG for a reply that is not valid.
static int sb_modbus_write_txn(protocore_sb_modbus_ctx *c, const uint8_t *req, size_t req_len)
{
    uint8_t resp[MODBUS_ADU_MAX];
    const int pn = sb_modbus_exchange(c, req, req_len, resp, sizeof(resp));
    if (pn < 0)
    {
        return pn;
    }
    uint8_t ex = 0;
    const int w = ModbusMaster.parse_write_response(modbus_master_work, resp, (size_t)pn, NULL, &ex);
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

static int sb_modbus_write(void *vctx, uint32_t point, int32_t value)
{
    protocore_sb_modbus_ctx *c = (protocore_sb_modbus_ctx *)vctx;
    if (point > 0xFFFFu || value < 0 || value > 0xFFFF) // a Modbus register is a 16-bit address / value
    {
        return SB_ERR_ARG;
    }
    uint8_t req[12]; // the length of each single write
    const size_t rn = ModbusMaster.build_write_single(modbus_master_work, c->txid++, c->unit, (uint16_t)point,
                                                      (uint16_t)value, req, sizeof(req));
    const int w = sb_modbus_write_txn(c, req, rn);
    return w < 0 ? w : SB_OK;
}

static int sb_modbus_write_block(void *vctx, uint32_t first, const int32_t *in, size_t n)
{
    protocore_sb_modbus_ctx *c = (protocore_sb_modbus_ctx *)vctx;
    // FC 0x10 writes 123 registers per request at most, and the addresses have 16 bits.
    if (n == 0 || n > 123 || first > 0xFFFFu || first + n > 0x10000u)
    {
        return SB_ERR_ARG;
    }
    uint16_t vals[123];
    for (size_t i = 0; i < n; i++)
    {
        if (in[i] < 0 || in[i] > 0xFFFF)
        {
            return SB_ERR_ARG;
        }
        vals[i] = (uint16_t)in[i];
    }
    uint8_t req[13 + 2 * 123]; // the length of the largest block write
    const size_t rn = ModbusMaster.build_write_multiple(modbus_master_work, c->txid++, c->unit, (uint16_t)first, vals,
                                                        (uint16_t)n, req, sizeof(req));
    return sb_modbus_write_txn(c, req, rn); // the count written, or a negative code
}

// Fill a caller-owned instance from the transport seam and the slave it addresses.
void protocore_sb_modbus_init(const uint8_t *work)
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
void protocore_sb_modbus_driver(const uint8_t *work)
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
    drv_out->write = writable ? &sb_modbus_write : NULL;
    drv_out->read_block = &sb_modbus_read_block;
    drv_out->write_block = writable ? &sb_modbus_write_block : NULL;
    drv_out->ctx = c;
    SbModbusV.i32 = SB_OK;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SbModbusVars SbModbusV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SOUTHBOUND && PROTOCORE_ENABLE_MODBUS_MASTER
