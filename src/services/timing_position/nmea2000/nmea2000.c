// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nmea2000.c
 * @brief NMEA 2000 codec (Fast Packet over J1939; pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NMEA2000

#include "memoria_operor/memoria_operor.h"
#include "services/timing_position/nmea2000/nmea2000.h"
#include "shared/can/can.h"

EMBED_BEGIN_DECLS

embed_u8 protocore_n2k_fastpacket_num_frames(embed_u16 total_len)
{
    if (total_len <= N2K_FP_F0_DATA)
    {
        return 1;
    }
    return (embed_u8)(1u + (total_len - N2K_FP_F0_DATA + (N2K_FP_FN_DATA - 1)) / N2K_FP_FN_DATA);
}

embed_bool protocore_n2k_fastpacket_build_frame(CanFrame *out, embed_u8 seq, embed_u8 frame_idx, embed_u8 priority,
                                                embed_u32 pgn, embed_u8 sa, embed_u8 da, const embed_u8 *data,
                                                embed_u16 total_len)
{
    if (!out || !data || seq > 7 || total_len == 0 || total_len > PROTOCORE_N2K_FP_MAX)
    {
        return EMBED_FALSE;
    }
    if (frame_idx >= protocore_n2k_fastpacket_num_frames(total_len))
    {
        return EMBED_FALSE;
    }
    embed_u32 id;
    J1939V.encode_id_args.id = &id;
    J1939V.encode_id_args.priority = priority;
    J1939V.encode_id_args.pgn = pgn;
    J1939V.encode_id_args.sa = sa;
    J1939V.encode_id_args.da = da;
    J1939.encode_id(protocore_j1939_span());
    if (!J1939V.ok)
    {
        return EMBED_FALSE;
    }
    out->id = id;
    out->extended = EMBED_TRUE;
    out->rtr = EMBED_FALSE;
    out->dlc = PROTOCORE_CAN_MAX_DLC; // Fast Packet frames are full 8-octet frames
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out->data, .val = 0xFF,
               .bytes = EMBED_SIZEOF(out->data)); // pad unused octets with 0xFF

    out->data[0] = (embed_u8)(((embed_u32)seq << N2K_FP_SEQ_SHIFT) | (frame_idx & N2K_FP_FRAME_MASK));
    if (frame_idx == 0)
    {
        out->data[1] = (embed_u8)total_len;
        embed_u8 n = total_len < N2K_FP_F0_DATA ? (embed_u8)total_len : (embed_u8)N2K_FP_F0_DATA;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->data + 2, .src = data, .bytes = n);
    }
    else
    {
        embed_u16 off = (embed_u16)(N2K_FP_F0_DATA + (frame_idx - 1) * N2K_FP_FN_DATA);
        embed_u16 remaining = (embed_u16)(total_len - off);
        embed_u8 n = remaining < N2K_FP_FN_DATA ? (embed_u8)remaining : (embed_u8)N2K_FP_FN_DATA;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->data + 1, .src = data + off, .bytes = n);
    }
    return EMBED_TRUE;
}

void protocore_n2k_fastpacket_reset(N2kFastPacketRx *rx)
{
    if (rx)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = rx, .val = 0, .bytes = EMBED_SIZEOF(*rx));
    }
}

N2kFpResult protocore_n2k_fastpacket_feed(N2kFastPacketRx *rx, const CanFrame *f)
{
    if (!rx || !f || !f->extended || f->dlc < 2)
    {
        return N2K_FP_IGNORED;
    }
    J1939Id id;
    J1939V.decode_id_args.id = f->id;
    J1939V.decode_id_args.out = &id;
    J1939.decode_id(protocore_j1939_span());

    embed_u8 seq = (embed_u8)(f->data[0] >> N2K_FP_SEQ_SHIFT);
    embed_u8 frame_idx = (embed_u8)(f->data[0] & N2K_FP_FRAME_MASK);

    if (frame_idx == 0) // first frame: total length + first 6 data octets
    {
        embed_u16 total = f->data[1];
        const embed_u8 n = total < N2K_FP_F0_DATA ? (embed_u8)total : (embed_u8)N2K_FP_F0_DATA; // 6 at most
        if (total == 0 || total > PROTOCORE_N2K_FP_MAX || n > f->dlc - 2)
        {
            return N2K_FP_ERR;
        }
        protocore_n2k_fastpacket_reset(rx);
        rx->active = EMBED_TRUE;
        rx->seq = seq;
        rx->sa = id.sa;
        rx->pgn = id.pgn;
        rx->total_len = total;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rx->buf, .src = f->data + 2, .bytes = n);
        rx->received = n;
        rx->next_frame = 1;
        if (rx->received >= total)
        {
            rx->active = EMBED_FALSE;
            return N2K_FP_COMPLETE;
        }
        return N2K_FP_STARTED;
    }

    // continuation frame: must match the active sequence / source / PGN and be in order.
    if (!rx->active || seq != rx->seq || id.sa != rx->sa || id.pgn != rx->pgn)
    {
        return N2K_FP_IGNORED;
    }
    const embed_u16 remaining = (embed_u16)(rx->total_len - rx->received); // received is below total_len here
    const embed_u8 n = remaining < N2K_FP_FN_DATA ? (embed_u8)remaining : (embed_u8)N2K_FP_FN_DATA; // 7 at most
    if (frame_idx != rx->next_frame || n > f->dlc - 1)
    {
        protocore_n2k_fastpacket_reset(rx);
        return N2K_FP_ERR;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rx->buf + rx->received, .src = f->data + 1, .bytes = n);
    rx->received = (embed_u16)(rx->received + n);
    rx->next_frame++;
    if (rx->received >= rx->total_len)
    {
        rx->active = EMBED_FALSE;
        return N2K_FP_COMPLETE;
    }
    return N2K_FP_PROGRESS;
}

embed_bool protocore_n2k_build_single(CanFrame *out, embed_u8 priority, embed_u32 pgn, embed_u8 sa, embed_u8 da,
                                      const embed_u8 *data, embed_u8 len)
{
    J1939V.build_message_args.out = out;
    J1939V.build_message_args.priority = priority;
    J1939V.build_message_args.pgn = pgn;
    J1939V.build_message_args.sa = sa;
    J1939V.build_message_args.da = da;
    J1939V.build_message_args.data = data;
    J1939V.build_message_args.len = len;
    J1939.build_message(protocore_j1939_span());
    return J1939V.ok;
}

// --- typed PGN decoders ---

// True when a decoder has a payload with the octets that it reads, and an output.
static embed_bool record_ok(const embed_u8 *payload, const void *out, embed_word len, embed_word need)
{
    return payload && out && len >= need;
}

static embed_u16 rd_u16le(const embed_u8 *p)
{
    return (embed_u16)(p[0] | ((embed_u16)p[1] << 8));
}
static embed_i32 rd_i32le(const embed_u8 *p)
{
    return (embed_i32)((embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16) | ((embed_u32)p[3] << 24));
}
static embed_u32 rd_u32le(const embed_u8 *p)
{
    return (embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16) | ((embed_u32)p[3] << 24);
}
static embed_i16 rd_i16le(const embed_u8 *p)
{
    return (embed_i16)rd_u16le(p);
}

embed_bool protocore_n2k_decode_position_rapid(const embed_u8 *payload, embed_word len, N2kPositionRapid *out)
{
    if (!record_ok(payload, out, len, 8u))
    {
        return EMBED_FALSE;
    }
    embed_i32 lat = rd_i32le(payload); // 1e-7 deg/bit
    embed_i32 lon = rd_i32le(payload + 4);
    out->valid = (lat != (embed_i32)0x7FFFFFFF && lon != (embed_i32)0x7FFFFFFF); // 0x7FFFFFFF = not available
    out->lat_deg = (double)lat * 1e-7;
    out->lon_deg = (double)lon * 1e-7;
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_cog_sog_rapid(const embed_u8 *payload, embed_word len, N2kCogSogRapid *out)
{
    if (!record_ok(payload, out, len, 6u)) // SID(1) + ref(1) + COG(2) + SOG(2)
    {
        return EMBED_FALSE;
    }
    out->sid = payload[0];
    out->cog_ref = (embed_u8)(payload[1] & 0x03u);
    embed_u16 cog = rd_u16le(payload + 2); // 0.0001 rad per bit
    embed_u16 sog = rd_u16le(payload + 4); // 0.01 m/s per bit
    out->cog_valid = (cog != 0xFFFFu);
    out->cog_rad = (float)cog * 0.0001f;
    out->sog_valid = (sog != 0xFFFFu);
    out->sog_mps = (float)sog * 0.01f;
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_engine_rapid(const embed_u8 *payload, embed_word len, N2kEngineRapid *out)
{
    if (!record_ok(payload, out, len, 6u)) // instance(1) + speed(2) + boost(2) + tilt(1)
    {
        return EMBED_FALSE;
    }
    out->instance = payload[0];
    embed_u16 rpm = rd_u16le(payload + 1); // 0.25 rpm per bit
    out->speed_valid = (rpm != 0xFFFFu);
    out->speed_rpm = (float)rpm * 0.25f;
    embed_u16 boost = rd_u16le(payload + 3); // 100 Pa per bit
    out->boost_valid = (boost != 0xFFFFu);
    out->boost_pa = (float)boost * 100.0f;
    out->tilt_valid = (payload[5] != 0x7Fu); // 0x7F = not-available for a signed 1-octet field
    out->tilt_pct = (embed_i8)payload[5];
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_temperature(const embed_u8 *payload, embed_word len, N2kTemperature *out)
{
    if (!record_ok(payload, out, len, 7u)) // sid(1) + instance(1) + source(1) + actual(2) + set(2)
    {
        return EMBED_FALSE;
    }
    out->sid = payload[0];
    out->instance = payload[1];
    out->source = payload[2];
    embed_u16 act = rd_u16le(payload + 3); // 0.01 K per bit
    out->actual_valid = (act != 0xFFFFu);
    out->actual_c = (float)act * 0.01f - 273.15f; // Kelvin -> Celsius
    embed_u16 set = rd_u16le(payload + 5);
    out->set_valid = (set != 0xFFFFu);
    out->set_c = (float)set * 0.01f - 273.15f;
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_battery_status(const embed_u8 *payload, embed_word len, N2kBatteryStatus *out)
{
    if (!record_ok(payload, out, len, 8u)) // instance(1) + voltage(2) + current(2) + temperature(2) + sid(1)
    {
        return EMBED_FALSE;
    }
    out->instance = payload[0];
    embed_i16 v = rd_i16le(payload + 1); // 0.01 V per bit, signed (0x7FFF = not available)
    out->voltage_valid = (v != (embed_i16)0x7FFF);
    out->voltage_v = (float)v * 0.01f;
    embed_i16 c = rd_i16le(payload + 3); // 0.1 A per bit, signed
    out->current_valid = (c != (embed_i16)0x7FFF);
    out->current_a = (float)c * 0.1f;
    embed_u16 t = rd_u16le(payload + 5); // 0.01 K per bit, unsigned (0xFFFF = not available)
    out->temp_valid = (t != 0xFFFFu);
    out->temp_c = (float)t * 0.01f - 273.15f; // Kelvin -> Celsius
    out->sid = payload[7];
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_fluid_level(const embed_u8 *payload, embed_word len, N2kFluidLevel *out)
{
    if (!record_ok(payload, out, len, 7u)) // instance/type(1) + level(2) + capacity(4)
    {
        return EMBED_FALSE;
    }
    out->instance = (embed_u8)(payload[0] & 0x0F);          // instance in the low nibble
    out->fluid_type = (embed_u8)((payload[0] >> 4) & 0x0F); // fluid type in the high nibble
    embed_i16 lv = rd_i16le(payload + 1);                   // 0.004 % per bit, signed (0x7FFF = not available)
    out->level_valid = (lv != (embed_i16)0x7FFF);
    out->level_pct = (float)lv * 0.004f;
    embed_u32 cap = rd_u32le(payload + 3); // 0.1 L per bit, unsigned (0xFFFFFFFF = not available)
    out->capacity_valid = (cap != 0xFFFFFFFFu);
    out->capacity_l = (float)cap * 0.1f;
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_actual_pressure(const embed_u8 *payload, embed_word len, N2kActualPressure *out)
{
    if (!record_ok(payload, out, len, 7u)) // sid(1) + instance(1) + source(1) + pressure(4)
    {
        return EMBED_FALSE;
    }
    out->sid = payload[0];
    out->instance = payload[1];
    out->source = payload[2];
    embed_i32 p = rd_i32le(payload + 3); // 0.1 Pa per bit, signed (0x7FFFFFFF = not available)
    out->pressure_valid = (p != (embed_i32)0x7FFFFFFF);
    out->pressure_pa = (float)p * 0.1f;
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_rudder(const embed_u8 *payload, embed_word len, N2kRudder *out)
{
    if (!record_ok(payload, out, len, 6u)) // instance(1) + direction(1) + angle order(2) + position(2)
    {
        return EMBED_FALSE;
    }
    out->instance = payload[0];
    out->direction_order = (embed_u8)(payload[1] & 0x07u); // low 3 bits
    embed_i16 angle = rd_i16le(payload + 2);               // 0.0001 rad per bit, signed
    out->angle_order_valid = ((embed_u16)angle != 0x7FFFu);
    out->angle_order_rad = (float)angle * 0.0001f;
    embed_i16 pos = rd_i16le(payload + 4);
    out->position_valid = ((embed_u16)pos != 0x7FFFu);
    out->position_rad = (float)pos * 0.0001f;
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_attitude(const embed_u8 *payload, embed_word len, N2kAttitude *out)
{
    if (!record_ok(payload, out, len, 7u)) // sid(1) + yaw(2) + pitch(2) + roll(2)
    {
        return EMBED_FALSE;
    }
    out->sid = payload[0];
    embed_i16 yaw = rd_i16le(payload + 1); // 0.0001 rad per bit, signed
    out->yaw_valid = ((embed_u16)yaw != 0x7FFFu);
    out->yaw_rad = (float)yaw * 0.0001f;
    embed_i16 pitch = rd_i16le(payload + 3);
    out->pitch_valid = ((embed_u16)pitch != 0x7FFFu);
    out->pitch_rad = (float)pitch * 0.0001f;
    embed_i16 roll = rd_i16le(payload + 5);
    out->roll_valid = ((embed_u16)roll != 0x7FFFu);
    out->roll_rad = (float)roll * 0.0001f;
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_engine_dynamic(const embed_u8 *payload, embed_word len, N2kEngineDynamic *out)
{
    if (!record_ok(payload, out, len, 26u))
    {
        return EMBED_FALSE;
    }
    out->instance = payload[0];
    embed_u16 oilp = rd_u16le(payload + 1); // 100 Pa per bit
    out->oil_pressure_valid = (oilp != 0xFFFFu);
    out->oil_pressure_pa = (float)oilp * 100.0f;
    embed_u16 oilt = rd_u16le(payload + 3); // 0.1 K per bit
    out->oil_temp_valid = (oilt != 0xFFFFu);
    out->oil_temp_c = (float)oilt * 0.1f - 273.15f;
    embed_u16 clt = rd_u16le(payload + 5); // 0.01 K per bit
    out->coolant_temp_valid = (clt != 0xFFFFu);
    out->coolant_temp_c = (float)clt * 0.01f - 273.15f;
    embed_i16 alt = rd_i16le(payload + 7); // 0.01 V per bit, signed
    out->alt_voltage_valid = ((embed_u16)alt != 0x7FFFu);
    out->alt_voltage_v = (float)alt * 0.01f;
    embed_i16 fr = rd_i16le(payload + 9); // 0.1 L/h per bit, signed
    out->fuel_rate_valid = ((embed_u16)fr != 0x7FFFu);
    out->fuel_rate_lph = (float)fr * 0.1f;
    embed_u32 hrs = rd_u32le(payload + 11); // 1 s per bit
    out->engine_hours_valid = (hrs != 0xFFFFFFFFu);
    out->engine_hours_s = hrs;
    embed_u16 clp = rd_u16le(payload + 15); // 100 Pa per bit
    out->coolant_pressure_valid = (clp != 0xFFFFu);
    out->coolant_pressure_pa = (float)clp * 100.0f;
    embed_u16 fp = rd_u16le(payload + 17); // 1000 Pa per bit
    out->fuel_pressure_valid = (fp != 0xFFFFu);
    out->fuel_pressure_pa = (float)fp * 1000.0f;
    // payload[19] is reserved
    out->discrete_status_1 = rd_u16le(payload + 20);
    out->discrete_status_2 = rd_u16le(payload + 22);
    out->load_valid = (payload[24] != 0x7Fu); // signed 1-octet, 0x7F = not-available
    out->load_pct = (embed_i8)payload[24];
    out->torque_valid = (payload[25] != 0x7Fu);
    out->torque_pct = (embed_i8)payload[25];
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_wind_data(const embed_u8 *payload, embed_word len, N2kWindData *out)
{
    if (!record_ok(payload, out, len, 6u))
    {
        return EMBED_FALSE;
    }
    out->sid = payload[0];
    embed_u16 speed = rd_u16le(payload + 1); // 0.01 m/s per bit
    embed_u16 angle = rd_u16le(payload + 3); // 0.0001 rad per bit
    out->speed_valid = (speed != 0xFFFFu);
    out->speed_mps = (float)speed * 0.01f;
    out->angle_valid = (angle != 0xFFFFu);
    out->angle_rad = (float)angle * 0.0001f;
    out->reference = (embed_u8)(payload[5] & 0x07u);
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_speed(const embed_u8 *payload, embed_word len, N2kSpeed *out)
{
    if (!record_ok(payload, out, len, 6u)) // sid(1) + water(2) + ground(2) + type(1)
    {
        return EMBED_FALSE;
    }
    out->sid = payload[0];
    embed_u16 w = rd_u16le(payload + 1); // 0.01 m/s per bit
    out->water_valid = (w != 0xFFFFu);
    out->water_mps = (float)w * 0.01f;
    embed_u16 g = rd_u16le(payload + 3);
    out->ground_valid = (g != 0xFFFFu);
    out->ground_mps = (float)g * 0.01f;
    out->water_ref_type = payload[5];
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_water_depth(const embed_u8 *payload, embed_word len, N2kWaterDepth *out)
{
    if (!record_ok(payload, out, len, 7u)) // SID(1) + depth(4) + offset(2)
    {
        return EMBED_FALSE;
    }
    out->sid = payload[0];
    embed_u32 depth = rd_u32le(payload + 1); // 0.01 m per bit
    out->depth_valid = (depth != 0xFFFFFFFFu);
    out->depth_m = (float)depth * 0.01f;
    const embed_i16 offset = rd_i16le(payload + 5); // 0.001 m per bit, signed
    out->offset_valid = (offset != 32767);
    out->offset_m = (float)offset * 0.001f;
    return EMBED_TRUE;
}

embed_bool protocore_n2k_decode_vessel_heading(const embed_u8 *payload, embed_word len, N2kVesselHeading *out)
{
    if (!record_ok(payload, out, len, 8u))
    {
        return EMBED_FALSE;
    }
    out->sid = payload[0];
    embed_u16 heading = rd_u16le(payload + 1); // 0.0001 rad per bit
    out->heading_valid = (heading != 0xFFFFu);
    out->heading_rad = (float)heading * 0.0001f;
    const embed_i16 deviation = rd_i16le(payload + 3); // 0.0001 rad per bit, signed
    out->deviation_valid = (deviation != 32767);
    out->deviation_rad = (float)deviation * 0.0001f;
    const embed_i16 variation = rd_i16le(payload + 5);
    out->variation_valid = (variation != 32767);
    out->variation_rad = (float)variation * 0.0001f;
    out->reference = (embed_u8)(payload[7] & 0x03u);
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NMEA2000
