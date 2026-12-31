// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file j1939.c
 * @brief SAE J1939 message codec (pure, host-tested).
 */

#include "services/fieldbus/j1939/j1939.h"
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "shared/can/can.h"

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_J1939

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_J1939_BORROW persistent bytes
} J1939OwnCtx;
static J1939OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(j1939_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_J1939_BORROW));
LocusCarcerum(j1939_span_site, MMGR_MINIMUM_SECURITY(j1939_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_j1939_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&j1939_span_site.j1939_span_cells, PROTOCORE_J1939_BORROW);
    }
    return s_own.borrow;
}

void protocore_j1939_decode_id(const embed_u8 *work);
void protocore_j1939_tp_num_packets(const embed_u8 *work);
void protocore_j1939_tp_reset(const embed_u8 *work);

// The identifier of a frame, from operands in their range. PDU1 (peer-to-peer) carries the destination address in PS.
// PDU2 (broadcast) carries the low octet of the PGN there.
static embed_u32 id_of(embed_u8 priority, embed_u32 pgn, embed_u8 sa, embed_u8 da)
{
    // Explicit casts keep one octet of the PGN each
    const embed_u8 pf = (embed_u8)(pgn >> 8u);
    const embed_u8 ps = (pf < J1939_PDU2_THRESHOLD) ? da : (embed_u8)pgn;
    // EDP and DP are bits 17 and 16 of the PGN, and go to bits 25 and 24
    return ((embed_u32)priority << 26u) | ((pgn >> 16u) << 24u) | ((embed_u32)pf << 16u) | ((embed_u32)ps << 8u) |
           (embed_u32)sa;
}

void protocore_j1939_encode_id(const embed_u8 *work)
{
    (void)work;
    const J1939EncodeIdArgs *const args = &J1939V.encode_id_args;
    J1939V.ok = args->id != EMBED_NULL && args->priority <= PROTOCORE_J1939_PRIORITY_MAX &&
                args->pgn <= PROTOCORE_J1939_PGN_MAX;
    if (J1939V.ok)
    {
        *args->id = id_of(args->priority, args->pgn, args->sa, args->da);
    }
}

void protocore_j1939_decode_id(const embed_u8 *work)
{
    (void)work;
    embed_u32 id = J1939V.decode_id_args.id;
    J1939Id *out = J1939V.decode_id_args.out;

    if (!out)
    {
        J1939V.ok = EMBED_FALSE;
        return;
    }
    id &= PROTOCORE_CAN_EXT_ID_MASK;
    out->priority = (embed_u8)((id >> 26) & 7u);
    embed_u8 edp = (embed_u8)((id >> 25) & 1u);
    embed_u8 dp = (embed_u8)((id >> 24) & 1u);
    out->pf = (embed_u8)((id >> 16) & 0xFFu);
    out->ps = (embed_u8)((id >> 8) & 0xFFu);
    out->sa = (embed_u8)(id & 0xFFu);
    out->pdu1 = out->pf < J1939_PDU2_THRESHOLD;
    if (out->pdu1)
    {
        out->da = out->ps;
        out->pgn = ((embed_u32)edp << 17) | ((embed_u32)dp << 16) | ((embed_u32)out->pf << 8);
    }
    else
    {
        out->da = J1939_ADDR_GLOBAL;
        out->pgn = ((embed_u32)edp << 17) | ((embed_u32)dp << 16) | ((embed_u32)out->pf << 8) | out->ps;
    }
    J1939V.ok = EMBED_TRUE;
}

// The operands the private helper below reads, all of them: the widest set any one caller supplies.
typedef struct
{
    CanFrame *f;       ///< the frame being filled
    embed_u32 pgn;     ///< its parameter group number
    embed_u8 priority; ///< its 3-bit priority
    embed_u8 sa;       ///< its source address
    embed_u8 da;       ///< its destination address
    embed_u8 dlc;      ///< its data length
} J1939Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define J1939_OFF_CTX 0u
EMBED_STATIC_ASSERT(J1939_OFF_CTX + EMBED_SIZEOF(J1939Ctx) <= PROTOCORE_J1939_BORROW,
                    "PROTOCORE_J1939_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(J1939_OFF_CTX % EMBED_ALIGNOF(J1939Ctx) == 0,
                    "J1939_OFF_CTX is not a multiple of alignof(J1939Ctx) - J1939_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define J1939_CTX(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const J1939Ctx *)(const void *)((w) + J1939_OFF_CTX),                                       \
        default: (J1939Ctx *)(void *)((w) + J1939_OFF_CTX))

// Fill a CanFrame as a 29-bit extended frame, from the operands on the context. Each caller holds the priority and the
// PGN in their range. J1939 pads the octets with no value with 0xFF.
static void ext_frame(embed_u8 *work)
{
    const J1939Ctx *const ctx = J1939_CTX(work);
    ctx->f->id = id_of(ctx->priority, ctx->pgn, ctx->sa, ctx->da);
    ctx->f->extended = EMBED_TRUE;
    ctx->f->rtr = EMBED_FALSE;
    ctx->f->dlc = ctx->dlc;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->f->data, .val = 0xFF, .bytes = EMBED_SIZEOF(ctx->f->data));
}

void protocore_j1939_build_message(embed_u8 *work)
{
    CanFrame *out = J1939V.build_message_args.out;
    embed_u8 priority = J1939V.build_message_args.priority;
    embed_u32 pgn = J1939V.build_message_args.pgn;
    embed_u8 sa = J1939V.build_message_args.sa;
    embed_u8 da = J1939V.build_message_args.da;
    const embed_u8 *data = J1939V.build_message_args.data;
    embed_u8 len = J1939V.build_message_args.len;

    if (!out || priority > PROTOCORE_J1939_PRIORITY_MAX || pgn > PROTOCORE_J1939_PGN_MAX ||
        len > PROTOCORE_CAN_MAX_DLC || (len && !data))
    {
        J1939V.ok = EMBED_FALSE;
        return;
    }
    J1939_CTX(work)->f = out;
    J1939_CTX(work)->priority = priority;
    J1939_CTX(work)->pgn = pgn;
    J1939_CTX(work)->sa = sa;
    J1939_CTX(work)->da = da;
    J1939_CTX(work)->dlc = len;
    ext_frame(work);
    if (len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->data, .src = data, .bytes = len);
    }
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_build_request(embed_u8 *work)
{
    CanFrame *out = J1939V.build_request_args.out;
    embed_u8 sa = J1939V.build_request_args.sa;
    embed_u8 da = J1939V.build_request_args.da;
    embed_u32 requested_pgn = J1939V.build_request_args.requested_pgn;

    if (!out || requested_pgn > PROTOCORE_J1939_PGN_MAX)
    {
        J1939V.ok = EMBED_FALSE;
        return;
    }
    // Request PGN (priority 6): 3-octet little-endian requested PGN.
    J1939_CTX(work)->f = out;
    J1939_CTX(work)->priority = 6;
    J1939_CTX(work)->pgn = J1939_PGN_REQUEST;
    J1939_CTX(work)->sa = sa;
    J1939_CTX(work)->da = da;
    J1939_CTX(work)->dlc = 3;
    ext_frame(work);
    out->data[0] = (embed_u8)requested_pgn;
    out->data[1] = (embed_u8)(requested_pgn >> 8);
    out->data[2] = (embed_u8)(requested_pgn >> 16);
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_build_name(const embed_u8 *work)
{
    (void)work;
    embed_bool arbitrary_address_capable = J1939V.build_name_args.arbitrary_address_capable;
    embed_u8 industry_group = J1939V.build_name_args.industry_group;
    embed_u8 vehicle_system_instance = J1939V.build_name_args.vehicle_system_instance;
    embed_u8 vehicle_system = J1939V.build_name_args.vehicle_system;
    embed_u8 function = J1939V.build_name_args.function;
    embed_u8 function_instance = J1939V.build_name_args.function_instance;
    embed_u8 ecu_instance = J1939V.build_name_args.ecu_instance;
    embed_u16 manufacturer_code = J1939V.build_name_args.manufacturer_code;
    embed_u32 identity_number = J1939V.build_name_args.identity_number;

    // NAME bit layout (J1939-81), LSB first:
    //  [0..20] identity number, [21..31] manufacturer code, [32..34] ECU instance,
    //  [35..39] function instance, [40..47] function, [48] reserved, [49..55] vehicle system,
    //  [56..59] vehicle system instance, [60..62] industry group, [63] arbitrary-address-capable.
    embed_u64 n = 0;
    n |= (embed_u64)(identity_number & 0x1FFFFFu);
    n |= (embed_u64)(manufacturer_code & 0x7FFu) << 21;
    n |= (embed_u64)(ecu_instance & 0x7u) << 32;
    n |= (embed_u64)(function_instance & 0x1Fu) << 35;
    n |= (embed_u64)(function & 0xFFu) << 40;
    n |= (embed_u64)(vehicle_system & 0x7Fu) << 49;
    n |= (embed_u64)(vehicle_system_instance & 0xFu) << 56;
    n |= (embed_u64)(industry_group & 0x7u) << 60;
    n |= (embed_u64)(arbitrary_address_capable ? 1u : 0u) << 63;
    J1939V.value = n;
}

void protocore_j1939_build_address_claim(embed_u8 *work)
{
    CanFrame *out = J1939V.build_address_claim_args.out;
    embed_u8 sa = J1939V.build_address_claim_args.sa;
    embed_u64 name = J1939V.build_address_claim_args.name;

    if (!out)
    {
        J1939V.ok = EMBED_FALSE;
        return;
    }
    // Address Claimed (priority 6, broadcast): NAME as 8 octets, little-endian.
    J1939_CTX(work)->f = out;
    J1939_CTX(work)->priority = 6;
    J1939_CTX(work)->pgn = J1939_PGN_ADDRESS_CLAIM;
    J1939_CTX(work)->sa = sa;
    J1939_CTX(work)->da = J1939_ADDR_GLOBAL;
    J1939_CTX(work)->dlc = 8;
    ext_frame(work);
    for (int i = 0; i < 8; i++)
    {
        out->data[i] = (embed_u8)(name >> (8 * i));
    }
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_tp_num_packets(const embed_u8 *work)
{
    (void)work;
    embed_u16 total_size = J1939V.tp_num_packets_args.total_size;

    J1939V.u8 = (embed_u8)((total_size + (J1939_TP_DT_LEN - 1)) / J1939_TP_DT_LEN);
}

void protocore_j1939_build_bam_cm(embed_u8 *work)
{
    CanFrame *out = J1939V.build_bam_cm_args.out;
    embed_u8 sa = J1939V.build_bam_cm_args.sa;
    embed_u32 pgn = J1939V.build_bam_cm_args.pgn;
    embed_u16 total_size = J1939V.build_bam_cm_args.total_size;

    if (!out || total_size < 9 || total_size > PROTOCORE_J1939_TP_MAX || pgn > PROTOCORE_J1939_PGN_MAX)
    {
        J1939V.ok = EMBED_FALSE; // BAM is for 9..1785 octet messages
        return;
    }
    J1939_CTX(work)->f = out;
    J1939_CTX(work)->priority = 7;
    J1939_CTX(work)->pgn = J1939_PGN_TP_CM;
    J1939_CTX(work)->sa = sa;
    J1939_CTX(work)->da = J1939_ADDR_GLOBAL;
    J1939_CTX(work)->dlc = 8;
    ext_frame(work);
    out->data[0] = J1939_TP_CM_BAM;
    out->data[1] = (embed_u8)total_size; // message size, little-endian
    out->data[2] = (embed_u8)(total_size >> 8);
    J1939V.tp_num_packets_args.total_size = total_size;
    protocore_j1939_tp_num_packets(work);
    out->data[3] = J1939V.u8;     // total packets
    out->data[4] = 0xFF;          // reserved
    out->data[5] = (embed_u8)pgn; // transported PGN, little-endian
    out->data[6] = (embed_u8)(pgn >> 8);
    out->data[7] = (embed_u8)(pgn >> 16);
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_build_tp_dt(embed_u8 *work)
{
    CanFrame *out = J1939V.build_tp_dt_args.out;
    embed_u8 sa = J1939V.build_tp_dt_args.sa;
    embed_u8 da = J1939V.build_tp_dt_args.da;
    embed_u8 seq = J1939V.build_tp_dt_args.seq;
    const embed_u8 *chunk = J1939V.build_tp_dt_args.chunk;
    embed_u8 chunk_len = J1939V.build_tp_dt_args.chunk_len;

    if (!out || seq == 0 || chunk_len == 0 || chunk_len > J1939_TP_DT_LEN || !chunk)
    {
        J1939V.ok = EMBED_FALSE;
        return;
    }
    J1939_CTX(work)->f = out;
    J1939_CTX(work)->priority = 7;
    J1939_CTX(work)->pgn = J1939_PGN_TP_DT;
    J1939_CTX(work)->sa = sa;
    J1939_CTX(work)->da = da;
    J1939_CTX(work)->dlc = 8;
    ext_frame(work);
    out->data[0] = seq; // sequence number, 1-based
    // remaining octets stay 0xFF padding
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->data + 1, .src = chunk, .bytes = chunk_len);
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_tp_reset(const embed_u8 *work)
{
    (void)work;
    J1939TpRx *rx = J1939V.tp_reset_args.rx;

    if (rx)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = rx, .val = 0, .bytes = EMBED_SIZEOF(*rx));
    }
}

void protocore_j1939_tp_feed(const embed_u8 *work)
{
    J1939TpRx *rx = J1939V.tp_feed_args.rx;
    const CanFrame *f = J1939V.tp_feed_args.f;

    if (!rx || !f || !f->extended)
    {
        J1939V.tp = J1939_TP_IGNORED;
        return;
    }
    J1939Id id;
    J1939V.decode_id_args.id = f->id;
    J1939V.decode_id_args.out = &id;
    protocore_j1939_decode_id(work);
    J1939V.decode_id_args.out = EMBED_NULL;

    if (id.pgn == J1939_PGN_TP_CM && f->dlc >= 8)
    {
        embed_u8 control = f->data[0];
        if (control != J1939_TP_CM_BAM && control != J1939_TP_CM_RTS)
        {
            J1939V.tp = J1939_TP_IGNORED; // CTS / EOM / Abort are not receiver-side session starts
            return;
        }
        embed_u16 total = (embed_u16)(f->data[1] | (f->data[2] << 8));
        embed_u8 packets = f->data[3];
        embed_u32 pgn = (embed_u32)f->data[5] | ((embed_u32)f->data[6] << 8) | ((embed_u32)f->data[7] << 16);
        if (total < 9 || total > PROTOCORE_J1939_TP_MAX)
        {
            J1939V.tp = J1939_TP_ERROR;
            return;
        }
        // Split from the bounds above and not hoisted above them: the packet count is only
        // defined for a size in range.
        J1939V.tp_num_packets_args.total_size = total;
        protocore_j1939_tp_num_packets(work);
        if (packets != J1939V.u8)
        {
            J1939V.tp = J1939_TP_ERROR;
            return;
        }
        rx->active = EMBED_TRUE;
        rx->sa = id.sa;
        rx->pgn = pgn;
        rx->total_size = total;
        rx->num_packets = packets;
        rx->next_seq = 1;
        rx->received = 0;
        J1939V.tp = J1939_TP_STARTED;
        return;
    }

    // J1939-21 sec 5.10.2: each TP.DT has 8 octets. A shorter one does not carry the octets that the session counts.
    if (id.pgn == J1939_PGN_TP_DT && f->dlc >= 8)
    {
        if (!rx->active || id.sa != rx->sa)
        {
            J1939V.tp = J1939_TP_IGNORED;
            return;
        }
        embed_u8 seq = f->data[0];
        if (seq != rx->next_seq)
        {
            J1939V.tp_reset_args.rx = rx;
            protocore_j1939_tp_reset(work);
            J1939V.tp = J1939_TP_ERROR; // out-of-sequence: abort the session
            return;
        }
        embed_u16 remaining = (embed_u16)(rx->total_size - rx->received);
        embed_u8 take = remaining < J1939_TP_DT_LEN ? (embed_u8)remaining : (embed_u8)J1939_TP_DT_LEN;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rx->buf + rx->received, .src = f->data + 1, .bytes = take);
        rx->received = (embed_u16)(rx->received + take);
        rx->next_seq++;
        if (rx->received >= rx->total_size)
        {
            rx->active = EMBED_FALSE;
            J1939V.tp = J1939_TP_COMPLETE;
            return;
        }
        J1939V.tp = J1939_TP_PROGRESS;
        return;
    }

    J1939V.tp = J1939_TP_IGNORED;
}

// --- typed decoders (SAE J1939-71) ---

// True where @p f is a whole frame of @p pgn, and the caller gives a place @p out for its values.
static embed_bool frame_has_pgn(const embed_u8 *work, const CanFrame *f, const void *out, embed_u32 pgn)
{
    if (!f || !out || f->dlc < 8)
    {
        return EMBED_FALSE;
    }
    J1939Id id;
    J1939V.decode_id_args.id = f->id;
    J1939V.decode_id_args.out = &id;
    protocore_j1939_decode_id(work);
    J1939V.decode_id_args.out = EMBED_NULL;
    return id.pgn == pgn;
}

void protocore_j1939_decode_eec1(const embed_u8 *work)
{
    const CanFrame *f = J1939V.decode_eec1_args.f;
    J1939Eec1 *out = J1939V.decode_eec1_args.out;

    J1939V.ok = frame_has_pgn(work, f, out, J1939_PGN_EEC1);
    if (!J1939V.ok)
    {
        return;
    }
    out->torque_mode = (embed_u8)(f->data[0] & 0x0Fu);
    // percent torque: raw 0..250 maps to -125..+125 %; 0xFB..0xFF is error / not-available.
    out->drivers_demand_torque_pct = (f->data[1] <= 0xFAu) ? (embed_i16)((int)f->data[1] - 125) : J1939_TORQUE_NA;
    out->actual_engine_torque_pct = (f->data[2] <= 0xFAu) ? (embed_i16)((int)f->data[2] - 125) : J1939_TORQUE_NA;
    embed_u16 raw = (embed_u16)(f->data[3] | ((embed_u16)f->data[4] << 8)); // little-endian
    out->engine_speed_valid = (raw <= 0xFAFFu);                             // >= 0xFB00 is error / not-available
    out->engine_speed_rpm = (float)raw * 0.125f;
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_decode_et1(const embed_u8 *work)
{
    const CanFrame *f = J1939V.decode_et1_args.f;
    J1939Et1 *out = J1939V.decode_et1_args.out;

    J1939V.ok = frame_has_pgn(work, f, out, J1939_PGN_ET1);
    if (!J1939V.ok)
    {
        return;
    }
    out->coolant_valid = (f->data[0] <= 0xFAu);
    out->coolant_temp_c = (float)((int)f->data[0] - 40); // 1 degC/bit, -40 offset
    out->fuel_valid = (f->data[1] <= 0xFAu);
    out->fuel_temp_c = (float)((int)f->data[1] - 40);
    embed_u16 oilraw = (embed_u16)(f->data[2] | ((embed_u16)f->data[3] << 8));
    out->oil_valid = (oilraw <= 0xFAFFu);
    out->oil_temp_c = (float)oilraw * 0.03125f - 273.0f; // 0.03125 degC/bit, -273 offset
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_decode_lfe(const embed_u8 *work)
{
    const CanFrame *f = J1939V.decode_lfe_args.f;
    J1939Lfe *out = J1939V.decode_lfe_args.out;

    J1939V.ok = frame_has_pgn(work, f, out, J1939_PGN_LFE);
    if (!J1939V.ok)
    {
        return;
    }
    embed_u16 fr = (embed_u16)(f->data[0] | ((embed_u16)f->data[1] << 8)); // SPN 183, 0.05 L/h/bit
    out->fuel_rate_valid = (fr <= 0xFAFFu);
    out->fuel_rate_lph = (float)fr * 0.05f;
    embed_u16 ie = (embed_u16)(f->data[2] | ((embed_u16)f->data[3] << 8)); // SPN 184, 1/512 km/L per bit
    out->instant_econ_valid = (ie <= 0xFAFFu);
    out->instant_econ_kmpl = (float)ie * (1.0f / 512.0f);
    embed_u16 ae = (embed_u16)(f->data[4] | ((embed_u16)f->data[5] << 8)); // SPN 185, 1/512 km/L per bit
    out->avg_econ_valid = (ae <= 0xFAFFu);
    out->avg_econ_kmpl = (float)ae * (1.0f / 512.0f);
    out->throttle_valid = (f->data[6] <= 0xFAu); // SPN 51, 0.4 %/bit
    out->throttle_pct = (float)f->data[6] * 0.4f;
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_decode_amb(const embed_u8 *work)
{
    const CanFrame *f = J1939V.decode_amb_args.f;
    J1939Amb *out = J1939V.decode_amb_args.out;

    J1939V.ok = frame_has_pgn(work, f, out, J1939_PGN_AMB);
    if (!J1939V.ok)
    {
        return;
    }
    out->baro_valid = (f->data[0] <= 0xFAu); // SPN 108, 0.5 kPa/bit
    out->baro_kpa = (float)f->data[0] * 0.5f;
    embed_u16 cab = (embed_u16)(f->data[1] | ((embed_u16)f->data[2] << 8)); // SPN 170
    out->cab_temp_valid = (cab <= 0xFAFFu);
    out->cab_temp_c = (float)cab * 0.03125f - 273.0f;                       // 0.03125 degC/bit, -273 offset
    embed_u16 amb = (embed_u16)(f->data[3] | ((embed_u16)f->data[4] << 8)); // SPN 171
    out->ambient_temp_valid = (amb <= 0xFAFFu);
    out->ambient_temp_c = (float)amb * 0.03125f - 273.0f;
    out->inlet_temp_valid = (f->data[5] <= 0xFAu); // SPN 172, 1 degC/bit, -40 offset
    out->inlet_temp_c = (float)((int)f->data[5] - 40);
    embed_u16 road = (embed_u16)(f->data[6] | ((embed_u16)f->data[7] << 8)); // SPN 79
    out->road_temp_valid = (road <= 0xFAFFu);
    out->road_temp_c = (float)road * 0.03125f - 273.0f;
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_decode_ic1(const embed_u8 *work)
{
    const CanFrame *f = J1939V.decode_ic1_args.f;
    J1939Ic1 *out = J1939V.decode_ic1_args.out;

    J1939V.ok = frame_has_pgn(work, f, out, J1939_PGN_IC1);
    if (!J1939V.ok)
    {
        return;
    }
    out->trap_inlet_valid = (f->data[0] <= 0xFAu); // SPN 81, 0.5 kPa/bit
    out->trap_inlet_kpa = (float)f->data[0] * 0.5f;
    out->boost_valid = (f->data[1] <= 0xFAu); // SPN 102, 2 kPa/bit
    out->boost_kpa = (float)f->data[1] * 2.0f;
    out->intake_temp_valid = (f->data[2] <= 0xFAu); // SPN 105, 1 degC/bit, -40 offset
    out->intake_temp_c = (float)((int)f->data[2] - 40);
    out->air_inlet_valid = (f->data[3] <= 0xFAu); // SPN 106, 2 kPa/bit
    out->air_inlet_kpa = (float)f->data[3] * 2.0f;
    out->air_filter_valid = (f->data[4] <= 0xFAu); // SPN 107, 0.05 kPa/bit
    out->air_filter_kpa = (float)f->data[4] * 0.05f;
    embed_u16 egt = (embed_u16)(f->data[5] | ((embed_u16)f->data[6] << 8)); // SPN 173
    out->exhaust_temp_valid = (egt <= 0xFAFFu);
    out->exhaust_temp_c = (float)egt * 0.03125f - 273.0f; // 0.03125 degC/bit, -273 offset
    out->coolant_filter_valid = (f->data[7] <= 0xFAu);    // SPN 112, 0.5 kPa/bit
    out->coolant_filter_kpa = (float)f->data[7] * 0.5f;
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_decode_vd(const embed_u8 *work)
{
    const CanFrame *f = J1939V.decode_vd_args.f;
    J1939Vd *out = J1939V.decode_vd_args.out;

    J1939V.ok = frame_has_pgn(work, f, out, J1939_PGN_VD);
    if (!J1939V.ok)
    {
        return;
    }
    // SPN 244 trip distance + SPN 245 total distance: 4-octet little-endian, 0.125 km/bit.
    embed_u32 trip = (embed_u32)f->data[0] | ((embed_u32)f->data[1] << 8) | ((embed_u32)f->data[2] << 16) |
                     ((embed_u32)f->data[3] << 24);
    out->trip_valid = (trip <= 0xFAFFFFFFu); // >= 0xFB000000 is error / not-available
    out->trip_km = (double)trip * 0.125;
    embed_u32 total = (embed_u32)f->data[4] | ((embed_u32)f->data[5] << 8) | ((embed_u32)f->data[6] << 16) |
                      ((embed_u32)f->data[7] << 24);
    out->total_valid = (total <= 0xFAFFFFFFu);
    out->total_km = (double)total * 0.125;
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_decode_ccvs(const embed_u8 *work)
{
    const CanFrame *f = J1939V.decode_ccvs_args.f;
    J1939Ccvs *out = J1939V.decode_ccvs_args.out;

    J1939V.ok = frame_has_pgn(work, f, out, J1939_PGN_CCVS);
    if (!J1939V.ok)
    {
        return;
    }
    // SPN 84 Wheel-Based Vehicle Speed: bytes 2-3, little-endian, 1/256 km/h per bit, 0 offset.
    embed_u16 ws = (embed_u16)(f->data[1] | ((embed_u16)f->data[2] << 8));
    out->speed_valid = (ws <= 0xFAFFu); // >= 0xFB00 is error / not-available
    out->wheel_speed_kmh = (float)ws * (1.0f / 256.0f);
    // SPN 595 Cruise Control Active: byte 4, bits 1-2 (the low 2 bits) - a 2-bit state.
    out->cruise_active = (embed_u8)(f->data[3] & 0x03u);
    J1939V.ok = EMBED_TRUE;
}

void protocore_j1939_decode_dm1(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *body = J1939V.decode_dm1_args.body;
    embed_word len = J1939V.decode_dm1_args.len;
    J1939Dm1 *out = J1939V.decode_dm1_args.out;
    J1939Dtc *out_dtcs = J1939V.decode_dm1_args.out_dtcs;
    embed_word max = J1939V.decode_dm1_args.max;

    if (!body || !out || len < 2) // the lamp-status + flash-status octets
    {
        J1939V.ok = EMBED_FALSE;
        return;
    }
    // Lamp status (J1939-73): 2 bits each, protect (0-1) / amber (2-3) / red-stop (4-5) / MIL (6-7).
    out->protect = (embed_u8)(body[0] & 0x03u);
    out->amber_warning = (embed_u8)((body[0] >> 2) & 0x03u);
    out->red_stop = (embed_u8)((body[0] >> 4) & 0x03u);
    out->mil = (embed_u8)((body[0] >> 6) & 0x03u);
    // body[1] is the flash status (same 2-bit layout); not decoded here.
    embed_word ndtc = (len - 2) / 4; // whole 4-octet DTC blocks after the two status octets
    embed_u8 stored = 0;
    for (embed_word i = 0; i < ndtc; i++)
    {
        if (stored >= max) // the output buffer is full; stop scanning further DTC blocks
        {
            break;
        }
        const embed_u8 *d = body + 2 + i * 4;
        embed_u32 spn = (embed_u32)d[0] | ((embed_u32)d[1] << 8) | (((embed_u32)d[2] >> 5) << 16);
        embed_u8 fmi = (embed_u8)(d[2] & 0x1Fu);
        if (spn == 0 && fmi == 0) // the "no active DTC" placeholder
        {
            continue;
        }
        if (out_dtcs)
        {
            out_dtcs[stored].spn = spn;
            out_dtcs[stored].fmi = fmi;
            out_dtcs[stored].cm = (embed_u8)((d[3] >> 7) & 0x01u);
            out_dtcs[stored].oc = (embed_u8)(d[3] & 0x7Fu);
        }
        stored++;
    }
    out->dtc_count = stored;
    J1939V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
J1939Vars J1939V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_J1939
