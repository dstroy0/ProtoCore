// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file modbus.c
 * @brief Modbus TCP slave: data model, MBAP/PDU codec, and the TCP transport.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MODBUS

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "services/fieldbus/modbus/modbus/modbus.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_MODBUS

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Data model (all BSS - no heap)
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/transport/tcp/conn_io/conn_io.h"   // the frames of a connection
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the accepted connection
#include "network_drivers/transport/tcp/tcp.h"
#include "server/core/proto_handler/proto_handler.h"
#endif

typedef struct
{
    embed_u8 coils[(PROTOCORE_MODBUS_COILS + 7) / 8];
    embed_u8 discrete[(PROTOCORE_MODBUS_DISCRETE_INPUTS + 7) / 8];
    embed_u16 holding[PROTOCORE_MODBUS_HOLDING_REGS];
    embed_u16 input[PROTOCORE_MODBUS_INPUT_REGS];
    ModbusWriteCb write_cb;
    embed_u8 adu[MODBUS_ADU_MAX];  ///< the TCP request that the receive path frames out of the ring
    embed_u8 resp[MODBUS_ADU_MAX]; ///< the TCP response to that request
} ModbusCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define MODBUS_OFF_CTX 0u
// A request waits in the receive ring until it is whole, and the ring holds RX_BUF_SIZE - 1 octets.
EMBED_STATIC_ASSERT(MODBUS_ADU_MAX < RX_BUF_SIZE, "RX_BUF_SIZE must hold a Modbus request - raise RX_BUF_SIZE");
EMBED_STATIC_ASSERT(MODBUS_OFF_CTX + EMBED_SIZEOF(ModbusCtx) <= PROTOCORE_MODBUS_BORROW,
                    "PROTOCORE_MODBUS_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(MODBUS_OFF_CTX % EMBED_ALIGNOF(ModbusCtx) == 0,
                    "MODBUS_OFF_CTX is not a multiple of alignof(ModbusCtx) - MODBUS_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define MODBUS_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const ModbusCtx *)(const void *)((w) + MODBUS_OFF_CTX),                                     \
        default: (ModbusCtx *)(void *)((w) + MODBUS_OFF_CTX))

static embed_bool bit_get(const embed_u8 *a, embed_u16 i)
{
    return (a[i >> 3] >> (i & 7)) & 1u;
}
static void bit_set(embed_u8 *a, embed_u16 i, embed_bool v)
{
    if (v)
    {
        a[i >> 3] |= (embed_u8)(1u << (i & 7));
    }
    else
    {
        a[i >> 3] &= (embed_u8) ~(1u << (i & 7));
    }
}

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_MODBUS_BORROW persistent bytes
} ModbusOwnCtx;
static ModbusOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(modbus_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MODBUS_BORROW));
LocusCarcerum(modbus_span_site, MMGR_MINIMUM_SECURITY(modbus_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_modbus_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&modbus_span_site.modbus_span_cells, PROTOCORE_MODBUS_BORROW);
    }
    return s_own.borrow;
}

void protocore_modbus_process_adu(embed_u8 *work);

void protocore_modbus_server_init(embed_u8 *work)
{

    EMBED_CALL(memor.set, MemoriaCfg, .dst = MODBUS_CTX(work)->coils, .val = 0,
               .bytes = EMBED_SIZEOF(MODBUS_CTX(work)->coils));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = MODBUS_CTX(work)->discrete, .val = 0,
               .bytes = EMBED_SIZEOF(MODBUS_CTX(work)->discrete));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = MODBUS_CTX(work)->holding, .val = 0,
               .bytes = EMBED_SIZEOF(MODBUS_CTX(work)->holding));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = MODBUS_CTX(work)->input, .val = 0,
               .bytes = EMBED_SIZEOF(MODBUS_CTX(work)->input));
    MODBUS_CTX(work)->write_cb = EMBED_NULL;
}

void protocore_modbus_on_write(embed_u8 *work)
{
    ModbusWriteCb cb = ModbusV.on_write_args.cb;

    MODBUS_CTX(work)->write_cb = cb;
}

void protocore_modbus_get_coil(embed_u8 *work)
{
    embed_u16 addr = ModbusV.get_coil_args.addr;

    ModbusV.ok = EMBED_FALSE; // a coil past the table reads as off
    if (addr < PROTOCORE_MODBUS_COILS)
    {
        ModbusV.ok = bit_get(MODBUS_CTX(work)->coils, addr);
    }
}
void protocore_modbus_set_coil(embed_u8 *work)
{
    embed_u16 addr = ModbusV.set_coil_args.addr;
    embed_bool on = ModbusV.set_coil_args.on;

    if (addr < PROTOCORE_MODBUS_COILS)
    {
        bit_set(MODBUS_CTX(work)->coils, addr, on);
    }
}
void protocore_modbus_get_discrete_input(embed_u8 *work)
{
    embed_u16 addr = ModbusV.get_discrete_input_args.addr;

    ModbusV.ok = EMBED_FALSE; // an input past the table reads as off
    if (addr < PROTOCORE_MODBUS_DISCRETE_INPUTS)
    {
        ModbusV.ok = bit_get(MODBUS_CTX(work)->discrete, addr);
    }
}
void protocore_modbus_set_discrete_input(embed_u8 *work)
{
    embed_u16 addr = ModbusV.set_discrete_input_args.addr;
    embed_bool on = ModbusV.set_discrete_input_args.on;

    if (addr < PROTOCORE_MODBUS_DISCRETE_INPUTS)
    {
        bit_set(MODBUS_CTX(work)->discrete, addr, on);
    }
}
void protocore_modbus_get_holding_reg(embed_u8 *work)
{
    embed_u16 addr = ModbusV.get_holding_reg_args.addr;

    ModbusV.value = 0; // a register past the table reads as zero
    if (addr < PROTOCORE_MODBUS_HOLDING_REGS)
    {
        ModbusV.value = MODBUS_CTX(work)->holding[addr];
    }
}
void protocore_modbus_set_holding_reg(embed_u8 *work)
{
    embed_u16 addr = ModbusV.set_holding_reg_args.addr;
    embed_u16 value = ModbusV.set_holding_reg_args.value;

    if (addr < PROTOCORE_MODBUS_HOLDING_REGS)
    {
        MODBUS_CTX(work)->holding[addr] = value;
    }
}
void protocore_modbus_get_input_reg(embed_u8 *work)
{
    embed_u16 addr = ModbusV.get_input_reg_args.addr;

    ModbusV.value = 0; // a register past the table reads as zero
    if (addr < PROTOCORE_MODBUS_INPUT_REGS)
    {
        ModbusV.value = MODBUS_CTX(work)->input[addr];
    }
}
void protocore_modbus_set_input_reg(embed_u8 *work)
{
    embed_u16 addr = ModbusV.set_input_reg_args.addr;
    embed_u16 value = ModbusV.set_input_reg_args.value;

    if (addr < PROTOCORE_MODBUS_INPUT_REGS)
    {
        MODBUS_CTX(work)->input[addr] = value;
    }
}

// ---------------------------------------------------------------------------
// PDU codec (host-testable)
// ---------------------------------------------------------------------------

static embed_u16 rd16(const embed_u8 *p)
{
    return (embed_u16)((p[0] << 8) | p[1]);
}
static void wr16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)(v & 0xFF);
}

// Build an exception PDU (fc|0x80, code). Always 2 bytes.
static embed_word pdu_exception(ModbusFunction fc, ModbusException code, embed_u8 *out)
{
    out[0] = (embed_u8)((embed_u8)fc | 0x80);
    out[1] = (embed_u8)code;
    return 2;
}

// Process one PDU (function code + data) against the data model. Returns the
// response PDU length, or 0 if it cannot fit (caller treats 0 as "send nothing").
// A request whose response does not fit in @p out_cap changes no state.
static embed_word protocore_modbus_process_pdu(embed_u8 *work, const embed_u8 *pdu, embed_word pdu_len, embed_u8 *out,
                                               embed_word out_cap)
{
    // Both callers give at least one PDU byte. The TCP path refuses len < 2 before pdu_len = len - 1, and the RTU
    // path refuses req_len < 4 before pdu_len = req_len - 3. This guard holds the contract for each caller.
    if (pdu_len < 1)
    {
        return 0;
    }
    // The shortest response is an exception of 2 bytes. A smaller buffer holds no response.
    if (out_cap < 2)
    {
        return 0;
    }
    ModbusFunction fc = (ModbusFunction)(pdu[0]);

    // Each function code checks the length of its request, and the range of its address and quantity. The reply is the
    // data or a Modbus exception PDU.
    switch (fc)
    {
    // FC1/FC2: read up to 2000 single-bit coils / discrete inputs, packed 8 per byte.
    case MODBUS_FC_READ_COILS:
    case MODBUS_FC_READ_DISCRETE_INPUTS: {
        if (pdu_len < 5)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        embed_u16 start = rd16(pdu + 1);
        embed_u16 qty = rd16(pdu + 3);
        embed_u16 limit = PROTOCORE_MODBUS_DISCRETE_INPUTS;
        const embed_u8 *src = MODBUS_CTX(work)->discrete;
        if (fc == MODBUS_FC_READ_COILS)
        {
            limit = PROTOCORE_MODBUS_COILS;
            src = MODBUS_CTX(work)->coils;
        }
        if (qty < 1 || qty > 2000)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        if ((embed_u32)start + qty > limit)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_ADDRESS, out);
        }
        embed_u8 bytes = (embed_u8)((qty + 7) / 8);
        if ((embed_word)2 + bytes > out_cap)
        {
            return 0;
        }
        out[0] = (embed_u8)fc;
        out[1] = bytes;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out + 2, .val = 0, .bytes = bytes);
        for (embed_u16 i = 0; i < qty; i++)
        {
            if (bit_get(src, (embed_u16)(start + i)))
            {
                out[2 + (i >> 3)] |= (embed_u8)(1u << (i & 7));
            }
        }
        return (embed_word)2 + bytes;
    }

    // FC3/FC4: read up to 125 16-bit holding / input registers, big-endian.
    case MODBUS_FC_READ_HOLDING_REGS:
    case MODBUS_FC_READ_INPUT_REGS: {
        if (pdu_len < 5)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        embed_u16 start = rd16(pdu + 1);
        embed_u16 qty = rd16(pdu + 3);
        embed_u16 limit = PROTOCORE_MODBUS_INPUT_REGS;
        const embed_u16 *src = MODBUS_CTX(work)->input;
        if (fc == MODBUS_FC_READ_HOLDING_REGS)
        {
            limit = PROTOCORE_MODBUS_HOLDING_REGS;
            src = MODBUS_CTX(work)->holding;
        }
        if (qty < 1 || qty > 125)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        if ((embed_u32)start + qty > limit)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_ADDRESS, out);
        }
        embed_u8 bytes = (embed_u8)(qty * 2);
        if ((embed_word)2 + bytes > out_cap)
        {
            return 0;
        }
        out[0] = (embed_u8)fc;
        out[1] = bytes;
        for (embed_u16 i = 0; i < qty; i++)
        {
            wr16(out + 2 + i * 2, src[start + i]);
        }
        return (embed_word)2 + bytes;
    }

    // FC5: write one coil (value 0xFF00 = on, 0x0000 = off); echo the request back.
    case MODBUS_FC_WRITE_SINGLE_COIL: {
        if (pdu_len < 5)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        embed_u16 addr = rd16(pdu + 1);
        embed_u16 value = rd16(pdu + 3);
        if (value != 0x0000 && value != 0xFF00)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        if (addr >= PROTOCORE_MODBUS_COILS)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_ADDRESS, out);
        }
        if (out_cap < 5)
        {
            return 0;
        }
        bit_set(MODBUS_CTX(work)->coils, addr, value == 0xFF00);
        if (MODBUS_CTX(work)->write_cb)
        {
            MODBUS_CTX(work)->write_cb((embed_u8)fc, addr, 1);
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = pdu, .bytes = 5); // echo request
        return 5;
    }

    // FC6: write one holding register; echo the request back.
    case MODBUS_FC_WRITE_SINGLE_REG: {
        if (pdu_len < 5)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        embed_u16 addr = rd16(pdu + 1);
        embed_u16 value = rd16(pdu + 3);
        if (addr >= PROTOCORE_MODBUS_HOLDING_REGS)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_ADDRESS, out);
        }
        if (out_cap < 5)
        {
            return 0;
        }
        MODBUS_CTX(work)->holding[addr] = value;
        if (MODBUS_CTX(work)->write_cb)
        {
            MODBUS_CTX(work)->write_cb((embed_u8)fc, addr, 1);
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = pdu, .bytes = 5);
        return 5;
    }

    // FC15: write up to 1968 coils from a packed bitfield; reply start + quantity.
    case MODBUS_FC_WRITE_MULTIPLE_COILS: {
        if (pdu_len < 6)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        embed_u16 start = rd16(pdu + 1);
        embed_u16 qty = rd16(pdu + 3);
        embed_u8 bc = pdu[5];
        if (qty < 1 || qty > 1968 || bc != (embed_u8)((qty + 7) / 8) || pdu_len < (embed_word)6 + bc)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        if ((embed_u32)start + qty > PROTOCORE_MODBUS_COILS)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_ADDRESS, out);
        }
        if (out_cap < 5)
        {
            return 0;
        }
        for (embed_u16 i = 0; i < qty; i++)
        {
            embed_bool v = (pdu[6 + (i >> 3)] >> (i & 7)) & 1u;
            bit_set(MODBUS_CTX(work)->coils, (embed_u16)(start + i), v);
        }
        if (MODBUS_CTX(work)->write_cb)
        {
            MODBUS_CTX(work)->write_cb((embed_u8)fc, start, qty);
        }
        out[0] = (embed_u8)fc;
        wr16(out + 1, start);
        wr16(out + 3, qty);
        return 5;
    }

    // FC16: write up to 123 holding registers; reply start + quantity.
    case MODBUS_FC_WRITE_MULTIPLE_REGS: {
        if (pdu_len < 6)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        embed_u16 start = rd16(pdu + 1);
        embed_u16 qty = rd16(pdu + 3);
        embed_u8 bc = pdu[5];
        if (qty < 1 || qty > 123 || bc != (embed_u8)(qty * 2) || pdu_len < (embed_word)6 + bc)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        if ((embed_u32)start + qty > PROTOCORE_MODBUS_HOLDING_REGS)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_ADDRESS, out);
        }
        if (out_cap < 5)
        {
            return 0;
        }
        for (embed_u16 i = 0; i < qty; i++)
        {
            MODBUS_CTX(work)->holding[start + i] = rd16(pdu + 6 + i * 2);
        }
        if (MODBUS_CTX(work)->write_cb)
        {
            MODBUS_CTX(work)->write_cb((embed_u8)fc, start, qty);
        }
        out[0] = (embed_u8)fc;
        wr16(out + 1, start);
        wr16(out + 3, qty);
        return 5;
    }

    // FC22: mask-write one holding register: reg = (reg AND And_Mask) OR (Or_Mask AND NOT And_Mask). Echo.
    case MODBUS_FC_MASK_WRITE_REG: {
        if (pdu_len < 7)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        embed_u16 addr = rd16(pdu + 1);
        embed_u16 and_mask = rd16(pdu + 3);
        embed_u16 or_mask = rd16(pdu + 5);
        if (addr >= PROTOCORE_MODBUS_HOLDING_REGS)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_ADDRESS, out);
        }
        if (out_cap < 7)
        {
            return 0;
        }
        embed_u16 cur = MODBUS_CTX(work)->holding[addr];
        MODBUS_CTX(work)->holding[addr] = (embed_u16)((cur & and_mask) | (or_mask & (embed_u16)~and_mask));
        if (MODBUS_CTX(work)->write_cb)
        {
            MODBUS_CTX(work)->write_cb((embed_u8)fc, addr, 1);
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = pdu, .bytes = 7); // echo request (address + both masks)
        return 7;
    }

    // FC23: one transaction writes a span of holding registers, and then reads a span. Thus the read gives the new
    // values. The reply is the read data.
    case MODBUS_FC_READ_WRITE_MULTIPLE_REGS: {
        if (pdu_len < 10)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        embed_u16 r_start = rd16(pdu + 1);
        embed_u16 r_qty = rd16(pdu + 3);
        embed_u16 w_start = rd16(pdu + 5);
        embed_u16 w_qty = rd16(pdu + 7);
        embed_u8 w_bc = pdu[9];
        if (r_qty < 1 || r_qty > 125 || w_qty < 1 || w_qty > 121 || w_bc != (embed_u8)(w_qty * 2) ||
            pdu_len < (embed_word)10 + w_bc)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_VALUE, out);
        }
        if ((embed_u32)r_start + r_qty > PROTOCORE_MODBUS_HOLDING_REGS ||
            (embed_u32)w_start + w_qty > PROTOCORE_MODBUS_HOLDING_REGS)
        {
            return pdu_exception(fc, MODBUS_EX_ILLEGAL_DATA_ADDRESS, out);
        }
        embed_u8 r_bytes = (embed_u8)(r_qty * 2);
        if ((embed_word)2 + r_bytes > out_cap)
        {
            return 0;
        }
        for (embed_u16 i = 0; i < w_qty; i++) // write first (§6.17)
        {
            MODBUS_CTX(work)->holding[w_start + i] = rd16(pdu + 10 + i * 2);
        }
        if (MODBUS_CTX(work)->write_cb)
        {
            MODBUS_CTX(work)->write_cb((embed_u8)fc, w_start, w_qty);
        }
        out[0] = (embed_u8)fc;
        out[1] = r_bytes;
        for (embed_u16 i = 0; i < r_qty; i++)
        {
            wr16(out + 2 + i * 2, MODBUS_CTX(work)->holding[r_start + i]);
        }
        return (embed_word)2 + r_bytes;
    }

    // Any unsupported function code: reply with the ILLEGAL FUNCTION exception.
    default:
        return pdu_exception(fc, MODBUS_EX_ILLEGAL_FUNCTION, out);
    }
}

void protocore_modbus_process_adu(embed_u8 *work)
{
    const embed_u8 *req = ModbusV.process_adu_args.req;
    embed_word req_len = ModbusV.process_adu_args.req_len;
    embed_u8 *resp = ModbusV.process_adu_args.resp;
    embed_word protocore_resp_cap = ModbusV.process_adu_args.protocore_resp_cap;

    if (req_len < 8 || protocore_resp_cap < 8)
    {
        ModbusV.n = 0; // need MBAP (7) + at least a function code
        return;
    }

    embed_u16 tid = rd16(req);
    embed_u16 pid = rd16(req + 2);
    embed_u16 len = rd16(req + 4);
    embed_u8 uid = req[6];

    if (pid != 0)
    {
        ModbusV.n = 0; // not Modbus
        return;
    }
    if (len < 2 || (embed_word)6 + len > req_len)
    {
        ModbusV.n = 0; // length field disagrees with the frame
        return;
    }

    const embed_u8 *pdu = req + 7;
    embed_word pdu_len = (embed_word)len - 1; // len counts the unit id + the PDU

    embed_word rlen = protocore_modbus_process_pdu(work, pdu, pdu_len, resp + 7, protocore_resp_cap - 7);
    if (rlen == 0)
    {
        ModbusV.n = 0;
        return;
    }

    wr16(resp, tid);                       // echo transaction id
    wr16(resp + 2, 0);                     // protocol id = 0
    wr16(resp + 4, (embed_u16)(1 + rlen)); // length = unit id + response PDU
    resp[6] = uid;                         // echo unit id
    ModbusV.n = 7 + rlen;
}

#if PROTOCORE_ENABLE_MODBUS_RTU
// CRC16-Modbus (init 0xFFFF, reflected poly 0xA001); transmitted low byte first.
static embed_u16 protocore_modbus_crc16(const embed_u8 *data, embed_word len)
{
    CrcV.args.params = &PROTOCORE_CRC16_MODBUS;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.compute(protocore_modbus_span());
    return (embed_u16)CrcV.value;
}

void protocore_modbus_rtu_process_adu(embed_u8 *work)
{
    const embed_u8 *req = ModbusV.rtu_process_adu_args.req;
    embed_word req_len = ModbusV.rtu_process_adu_args.req_len;
    embed_u8 *resp = ModbusV.rtu_process_adu_args.resp;
    embed_word protocore_resp_cap = ModbusV.rtu_process_adu_args.protocore_resp_cap;
    embed_u8 my_addr = ModbusV.rtu_process_adu_args.my_addr;

    if (req_len < 4 || protocore_resp_cap < 4) // addr(1) + min PDU(1) + CRC(2)
    {
        ModbusV.n = 0;
        return;
    }

    // Check the CRC at the end. It covers the octets from the address to the last PDU octet, low octet first.
    embed_u16 want = protocore_modbus_crc16(req, req_len - 2);
    embed_u16 got = (embed_u16)(req[req_len - 2] | (req[req_len - 1] << 8));
    if (want != got)
    {
        ModbusV.n = 0; // corrupt frame - drop silently (no response), per Modbus RTU
        return;
    }

    embed_u8 addr = req[0];
    embed_bool broadcast = (addr == 0);
    if (!broadcast && addr != my_addr)
    {
        ModbusV.n = 0; // not addressed to this slave
        return;
    }

    const embed_u8 *pdu = req + 1;
    embed_word pdu_len = req_len - 3; // strip addr + 2 CRC bytes

    embed_word rlen =
        protocore_modbus_process_pdu(work, pdu, pdu_len, resp + 1, protocore_resp_cap - 3); // leave addr + CRC room
    if (rlen == 0)
    {
        ModbusV.n = 0;
        return;
    }
    if (broadcast)
    {
        ModbusV.n = 0; // executed, but a broadcast gets no reply
        return;
    }

    resp[0] = my_addr;
    embed_u16 crc = protocore_modbus_crc16(resp, 1 + rlen);
    resp[1 + rlen] = (embed_u8)(crc & 0xFFu);
    resp[2 + rlen] = (embed_u8)(crc >> 8);
    ModbusV.n = 1 + rlen + 2;
}
#endif // PROTOCORE_ENABLE_MODBUS_RTU

// ---------------------------------------------------------------------------
// TCP transport. The code above needs no network stack.
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_NET_STACK

// The ADU length that mbap_frame_total gives for a header that is not one of Modbus TCP.
#define MODBUS_FRAME_BAD ((embed_word) ~(embed_word)0u)

// The length of the ADU at the front of the rx ring, from its MBAP header. It is 0 while the header and a function
// code are not in the ring yet. It is MODBUS_FRAME_BAD when the header is not one of Modbus TCP.
static embed_word mbap_frame_total(embed_u8 *work, embed_u8 slot, embed_word avail)
{
    if (avail < 8) // MBAP (7) + at least a function code
    {
        return 0;
    }
    // The header goes to the head of the request buffer. The peek of the whole frame writes it there again.
    const embed_u8 *const hdr = MODBUS_CTX(work)->adu;
    conn_io_peek(slot, 0, MODBUS_CTX(work)->adu, 6);
    const embed_u16 pid = (embed_u16)((hdr[2] << 8) | hdr[3]);
    const embed_u16 len = (embed_u16)((hdr[4] << 8) | hdr[5]);
    if (pid != 0 || len < 2 || len > (MODBUS_ADU_MAX - 6))
    {
        return MODBUS_FRAME_BAD;
    }
    return (embed_word)6 + len;
}

void protocore_modbus_rx(embed_u8 *work)
{
    embed_u8 slot = ModbusV.rx_args.slot;

    // Frame complete ADUs out of the rx ring; a partial frame stays buffered.
    for (;;)
    {
        const embed_word avail = conn_io_available(slot);
        const embed_word frame_total = mbap_frame_total(work, slot, avail);
        if (frame_total == MODBUS_FRAME_BAD)
        {
            conn_io_close(slot); // not a Modbus TCP frame - drop the connection
            return;
        }
        if (frame_total == 0 || avail < frame_total)
        {
            break; // wait for the rest of the frame
        }

        conn_io_peek(slot, 0, MODBUS_CTX(work)->adu, frame_total);
        conn_io_consume(slot, frame_total);

        ModbusV.process_adu_args.req = MODBUS_CTX(work)->adu;
        ModbusV.process_adu_args.req_len = frame_total;
        ModbusV.process_adu_args.resp = MODBUS_CTX(work)->resp;
        ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(MODBUS_CTX(work)->resp);
        protocore_modbus_process_adu(work);
        embed_word rl = ModbusV.n;
        if (rl)
        {
            conn_io_send(slot, MODBUS_CTX(work)->resp, rl);
        }
    }
}

// The Modbus ProtoHandler has a data handler alone, and the other members stay EMBED_NULL. A partial ADU waits in the
// receive ring. Thus a connection has no state here. Session.proto->register_builtins() installs the handler.

// The dispatcher has one signature for each protocol. Thus the index of the connection is a parameter, and it goes to
// the operands of the entry.
static void modbus_on_data(embed_u8 slot)
{
    ModbusV.rx_args.slot = slot;
    protocore_modbus_rx(protocore_modbus_span());
}

static const ProtoHandler s_modbus_handler = {.on_data = modbus_on_data};

void protocore_modbus_handler(const embed_u8 *work)
{
    (void)work;

    ModbusV.ptr = &s_modbus_handler;
}

#endif // PROTOCORE_HAS_NET_STACK

/** @brief The operands and the outcome. */
ModbusVars ModbusV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MODBUS
