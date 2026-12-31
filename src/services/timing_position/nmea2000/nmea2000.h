// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nmea2000.h
 * @brief NMEA 2000 codec (PROTOCORE_ENABLE_NMEA2000) - the marine instrumentation network, built on
 *        J1939 over CAN.
 *
 * NMEA 2000 is J1939 at the transport layer (the same 29-bit priority / PGN / source /
 * destination identifier). Thus this codec reuses the J1939 id encode / decode
 * (`PROTOCORE_ENABLE_NMEA2000` force-enables `PROTOCORE_ENABLE_J1939`). What it adds is the
 * NMEA-specific **Fast Packet** transport: messages of 9..223 octets are split across CAN
 * frames using a per-frame control octet (sequence counter + frame counter) instead of the
 * J1939 BAM/CMDT protocol. The first frame carries the total length; continuations carry 7
 * data octets each.
 *
 * Pure and host-tested. Drive it from the ESP32 TWAI peripheral or an MCP2515 over SPI to
 * bridge an NMEA 2000 backbone (GPS, wind, depth, engine PGNs) onto Wi-Fi.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NMEA2000_H
#define PROTOCORE_NMEA2000_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_NMEA2000

EMBED_BEGIN_DECLS

#include "services/fieldbus/j1939/j1939.h" // reuses the J1939 29-bit identifier codec
#include "shared/can/can.h"

#define N2K_FP_SEQ_SHIFT 5      ///< control octet: sequence counter in bits 7..5
#define N2K_FP_FRAME_MASK 0x1Fu ///< control octet: frame counter in bits 4..0
#define N2K_FP_F0_DATA 6u       ///< data octets in the first frame (after control + length octets)
#define N2K_FP_FN_DATA 7u       ///< data octets in a continuation frame

/** @brief Result of feeding a frame to the Fast Packet reassembler. */
EMBED_ENUM_BYTE(N2kFpResult,
                N2K_FP_IGNORED = 0, ///< not part of the active sequence
                N2K_FP_STARTED,     ///< first frame opened a sequence
                N2K_FP_PROGRESS,    ///< a continuation frame was accepted
                N2K_FP_COMPLETE,    ///< the message is fully reassembled
                N2K_FP_ERR,         ///< out of order, too large, or a frame without its octets
);

/** @brief Fast Packet reassembly context (one in-flight message). */
typedef struct
{
    embed_bool active;
    embed_u8 seq;        ///< sequence counter of the in-progress message
    embed_u8 sa;         ///< source address
    embed_u32 pgn;       ///< the message PGN
    embed_u16 total_len; ///< announced total length
    embed_u16 received;  ///< octets stored so far
    embed_u8 next_frame; ///< next expected frame counter
    embed_u8 buf[PROTOCORE_N2K_FP_MAX];
} N2kFastPacketRx;

/** @brief Number of Fast Packet frames needed for @p total_len octets. */
embed_u8 protocore_n2k_fastpacket_num_frames(embed_u16 total_len);

/**
 * @brief Build Fast Packet frame @p frame_idx (0-based) of a message.
 * @p seq is the 0..7 sequence counter for this message; @p total_len is the whole payload.
 */
embed_bool protocore_n2k_fastpacket_build_frame(CanFrame *out, embed_u8 seq, embed_u8 frame_idx, embed_u8 priority,
                                                embed_u32 pgn, embed_u8 sa, embed_u8 da, const embed_u8 *data,
                                                embed_u16 total_len);

/** @brief Reset a Fast Packet reassembly context to idle. */
void protocore_n2k_fastpacket_reset(N2kFastPacketRx *rx);

/**
 * @brief Feed a received frame to the Fast Packet reassembler; see @ref N2kFpResult.
 *
 * The context holds one message. A first frame starts a new message, and the message before it ends. Thus a caller
 * gives each source and each PGN its own context, and it feeds only the PGNs that use Fast Packet.
 */
N2kFpResult protocore_n2k_fastpacket_feed(N2kFastPacketRx *rx, const CanFrame *f);

/** @brief Build a single-frame (<= 8 octet) NMEA 2000 message (a thin wrap of J1939). */
embed_bool protocore_n2k_build_single(CanFrame *out, embed_u8 priority, embed_u32 pgn, embed_u8 sa, embed_u8 da,
                                      const embed_u8 *data, embed_u8 len);

// --- typed decoders for common single-frame PGNs ---
//
// These decode a raw PGN payload (a single frame's data[] or a reassembled Fast Packet buffer) into
// engineering units. The caller matches the PGN off the CAN id first, then calls the matching decoder.
// NMEA 2000 marks a field "not available" with an all-ones raw (0xFFFF for a U2, 0x7FFFFFFF for the
// signed lat/lon), which clears the field's validity flag.

#define N2K_PGN_POSITION_RAPID 129025u ///< Position, Rapid Update: latitude + longitude
#define N2K_PGN_COG_SOG_RAPID 129026u  ///< COG & SOG, Rapid Update: course + speed over ground
#define N2K_PGN_ENGINE_RAPID 127488u   ///< Engine Parameters, Rapid Update: speed + boost + tilt/trim
#define N2K_PGN_ENGINE_DYNAMIC 127489u ///< Engine Parameters, Dynamic: oil / coolant / hours / load / ...
#define N2K_PGN_WIND_DATA 130306u      ///< Wind Data: speed + angle + reference
#define N2K_PGN_SPEED 128259u          ///< Speed: water-referenced + ground-referenced speed
#define N2K_PGN_WATER_DEPTH 128267u    ///< Water Depth: depth below transducer + offset
#define N2K_PGN_VESSEL_HEADING 127250u ///< Vessel Heading: heading + deviation + variation
#define N2K_PGN_RUDDER 127245u         ///< Rudder: direction order + angle order + position
#define N2K_PGN_ATTITUDE 127257u       ///< Attitude: yaw + pitch + roll
#define N2K_PGN_TEMPERATURE 130312u    ///< Temperature: instance + source + actual / set temperature

// Temperature source (PGN 130312 byte 2).
#define N2K_TEMP_SRC_SEA 0
#define N2K_TEMP_SRC_OUTSIDE 1
#define N2K_TEMP_SRC_INSIDE 2
#define N2K_TEMP_SRC_ENGINE_ROOM 3
#define N2K_TEMP_SRC_MAIN_CABIN 4
#define N2K_TEMP_SRC_LIVE_WELL 5
#define N2K_TEMP_SRC_BAIT_WELL 6
#define N2K_TEMP_SRC_REFRIGERATION 7
#define N2K_TEMP_SRC_HEATING_SYSTEM 8
#define N2K_TEMP_SRC_FREEZER 13
#define N2K_TEMP_SRC_EXHAUST_GAS 14

// COG reference (PGN 129026 byte 1, low 2 bits).
#define N2K_COG_REF_TRUE 0     ///< course over ground referenced to True North
#define N2K_COG_REF_MAGNETIC 1 ///< course over ground referenced to Magnetic North
#define N2K_COG_REF_ERROR 2    ///< reference in error
#define N2K_COG_REF_NULL 3     ///< reference not available / null

// Heading reference (PGN 127250 byte 7, low 2 bits).
#define N2K_HEADING_REF_TRUE 0     ///< true heading
#define N2K_HEADING_REF_MAGNETIC 1 ///< magnetic heading

// Wind reference (PGN 130306 byte 5, low 3 bits).
#define N2K_WIND_REF_TRUE_NORTH 0 ///< true, referenced to North
#define N2K_WIND_REF_MAGNETIC 1   ///< magnetic, referenced to North
#define N2K_WIND_REF_APPARENT 2   ///< apparent
#define N2K_WIND_REF_TRUE_BOAT 3  ///< true, referenced to the vessel (boat)
#define N2K_WIND_REF_TRUE_WATER 4 ///< true, referenced to the water

/** @brief Decoded Position Rapid Update (PGN 129025). */
typedef struct
{
    embed_bool valid; ///< false if either coordinate is not-available
    embed_i32 lat_e7; ///< latitude (in 1e-7 degrees)
    embed_i32 lon_e7; ///< longitude (in 1e-7 degrees)
} N2kPositionRapid;

/** @brief Decoded COG & SOG Rapid Update (PGN 129026). */
typedef struct
{
    embed_u8 sid;         ///< sequence id
    embed_u8 cog_ref;     ///< course reference (@ref N2K_COG_REF_TRUE / _MAGNETIC)
    embed_bool cog_valid; ///< false if the course over ground is not-available
    embed_i32 cog_urad;   ///< course over ground (millionths of a radian, 100 per bit)
    embed_bool sog_valid; ///< false if the speed over ground is not-available
    embed_u16 sog_cmps;   ///< speed over ground (cm/s, 1 per bit)
} N2kCogSogRapid;

/** @brief Decoded Engine Parameters, Rapid Update (PGN 127488). */
typedef struct
{
    embed_u8 instance;      ///< engine instance (0 = single / port, 1 = starboard, ...)
    embed_bool speed_valid; ///< false if the engine speed is not-available
    embed_u32 speed_mrpm;   ///< engine speed (thousandths of a rpm, 250 per bit)
    embed_bool boost_valid; ///< false if the boost pressure is not-available
    embed_u32 boost_pa;     ///< engine boost pressure (Pa, 100 per bit)
    embed_bool tilt_valid;  ///< false if the tilt/trim is not-available
    embed_i8 tilt_pct;      ///< engine tilt / trim (percent, 1 %/bit, signed)
} N2kEngineRapid;

// Rudder direction order (PGN 127245 byte 1, low 3 bits).
#define N2K_RUDDER_NO_ORDER 0
#define N2K_RUDDER_MOVE_TO_STARBOARD 1
#define N2K_RUDDER_MOVE_TO_PORT 2

/** @brief Decoded Rudder (PGN 127245): the commanded and actual rudder state. */
typedef struct
{
    embed_u8 instance;            ///< rudder instance
    embed_u8 direction_order;     ///< commanded direction (@ref N2K_RUDDER_NO_ORDER etc.)
    embed_bool angle_order_valid; ///< false if the angle order is not-available
    embed_i32 angle_order_urad;   ///< commanded rudder angle (millionths of a radian, 100 per bit)
    embed_bool position_valid;    ///< false if the position is not-available
    embed_i32 position_urad;      ///< actual rudder position (millionths of a radian, 100 per bit)
} N2kRudder;

/** @brief Decoded Attitude (PGN 127257): the vessel's orientation. Each angle is signed at 0.0001 rad/bit. */
typedef struct
{
    embed_u8 sid;           ///< sequence id
    embed_bool yaw_valid;   ///< false if yaw is not-available
    embed_i32 yaw_urad;     ///< yaw (millionths of a radian, 100 per bit); + = bow rotating to starboard
    embed_bool pitch_valid; ///< false if pitch is not-available
    embed_i32 pitch_urad;   ///< pitch (millionths of a radian, 100 per bit); + = bow up
    embed_bool roll_valid;  ///< false if roll is not-available
    embed_i32 roll_urad;    ///< roll (millionths of a radian, 100 per bit); + = starboard side down
} N2kAttitude;

/** @brief Decoded Temperature (PGN 130312). Temperatures are carried in Kelvin (0.01 K/bit) on the wire and
 *  exposed here in Celsius. */
typedef struct
{
    embed_u8 sid;            ///< sequence id
    embed_u8 instance;       ///< temperature instance
    embed_u8 source;         ///< temperature source (@ref N2K_TEMP_SRC_SEA etc.)
    embed_bool actual_valid; ///< false if the actual temperature is not-available
    embed_i32 actual_mc;     ///< actual temperature (thousandths of a degree Celsius; 0.01 K/bit on the wire)
    embed_bool set_valid;    ///< false if the set/target temperature is not-available
    embed_i32 set_mc;        ///< set / target temperature (thousandths of a degree Celsius; 0.01 K/bit on the wire)
} N2kTemperature;

/** @brief Decoded Engine Parameters, Dynamic (PGN 127489): the full engine-monitoring picture. Each measured
 *  field clears its validity flag for a not-available raw; the two discrete-status words are raw bitfields. */
typedef struct // NOSONAR(cpp:S1820): one decoded PGN is one logical message; the field count mirrors the
               // protocol's signals. Thus splitting the struct would be artificial, not clearer
{
    embed_u8 instance; ///< engine instance
    embed_bool oil_pressure_valid;
    embed_u32 oil_pressure_pa; ///< engine oil pressure (Pa, 100 per bit)
    embed_bool oil_temp_valid;
    embed_i32 oil_temp_mc; ///< engine oil temperature (thousandths of a degree Celsius; 0.1 K/bit on the wire)
    embed_bool coolant_temp_valid;
    embed_i32 coolant_temp_mc; ///< engine coolant temperature (thousandths of a degree Celsius; 0.01 K/bit on the wire)
    embed_bool alt_voltage_valid;
    embed_i32 alt_voltage_mv; ///< alternator potential (mV, 10 per bit)
    embed_bool fuel_rate_valid;
    embed_i32 fuel_rate_mlph; ///< fuel rate (mL/h, 100 per bit)
    embed_bool engine_hours_valid;
    embed_u32 engine_hours_s; ///< total engine hours (seconds, 1 s per bit)
    embed_bool coolant_pressure_valid;
    embed_u32 coolant_pressure_pa; ///< coolant pressure (Pa, 100 per bit)
    embed_bool fuel_pressure_valid;
    embed_u32 fuel_pressure_pa;  ///< fuel pressure (Pa, 1000 per bit)
    embed_u16 discrete_status_1; ///< discrete status 1 (raw bitfield)
    embed_u16 discrete_status_2; ///< discrete status 2 (raw bitfield)
    embed_bool load_valid;
    embed_i8 load_pct; ///< percent engine load (%, 1 %/bit, signed)
    embed_bool torque_valid;
    embed_i8 torque_pct; ///< percent engine torque (%, 1 %/bit, signed)
} N2kEngineDynamic;

/** @brief Decoded Wind Data (PGN 130306). */
typedef struct
{
    embed_u8 sid;           ///< sequence id
    embed_bool speed_valid; ///< false if the wind speed is not-available
    embed_u16 speed_cmps;   ///< wind speed (cm/s, 1 per bit)
    embed_bool angle_valid; ///< false if the wind angle is not-available
    embed_i32 angle_urad;   ///< wind angle (millionths of a radian, 100 per bit)
    embed_u8 reference;     ///< wind reference (@ref N2K_WIND_REF_TRUE_NORTH etc.)
} N2kWindData;

// Speed water-referenced sensor type (PGN 128259 byte 5).
#define N2K_SPEED_TYPE_PADDLE_WHEEL 0
#define N2K_SPEED_TYPE_PITOT_TUBE 1
#define N2K_SPEED_TYPE_DOPPLER 2
#define N2K_SPEED_TYPE_CORRELATION 3     ///< correlation / ultrasound
#define N2K_SPEED_TYPE_ELECTROMAGNETIC 4 ///< electromagnetic

/** @brief Decoded Speed (PGN 128259): through-water and over-ground speed. */
typedef struct
{
    embed_u8 sid;            ///< sequence id
    embed_bool water_valid;  ///< false if the water-referenced speed is not-available
    embed_u16 water_cmps;    ///< speed through water (cm/s, 1 per bit)
    embed_bool ground_valid; ///< false if the ground-referenced speed is not-available
    embed_u16 ground_cmps;   ///< speed over ground (cm/s, 1 per bit)
    embed_u8 water_ref_type; ///< water-speed sensor type (@ref N2K_SPEED_TYPE_PADDLE_WHEEL etc.)
} N2kSpeed;

/** @brief Decoded Water Depth (PGN 128267). */
typedef struct
{
    embed_u8 sid;            ///< sequence id
    embed_bool depth_valid;  ///< false if the depth is not-available
    embed_u32 depth_cm;      ///< water depth below the transducer (cm, 1 per bit)
    embed_bool offset_valid; ///< false if the offset is not-available
    embed_i16 offset_mm; ///< transducer offset (mm, 1 per bit); positive = distance to waterline, negative = to keel
} N2kWaterDepth;

/** @brief Decoded Vessel Heading (PGN 127250). */
typedef struct
{
    embed_u8 sid;               ///< sequence id
    embed_bool heading_valid;   ///< false if the heading is not-available
    embed_i32 heading_urad;     ///< heading (millionths of a radian, 100 per bit)
    embed_bool deviation_valid; ///< false if the deviation is not-available
    embed_i32 deviation_urad;   ///< magnetic deviation (millionths of a radian, 100 per bit)
    embed_bool variation_valid; ///< false if the variation is not-available
    embed_i32 variation_urad;   ///< magnetic variation (millionths of a radian, 100 per bit)
    embed_u8 reference;         ///< heading reference (@ref N2K_HEADING_REF_TRUE / _MAGNETIC)
} N2kVesselHeading;

/**
 * @brief Decode a Position Rapid Update (PGN 129025) payload into @p out.
 * @return true iff @p len is at least 8 octets; false otherwise.
 */
embed_bool protocore_n2k_decode_position_rapid(const embed_u8 *payload, embed_word len, N2kPositionRapid *out);

/**
 * @brief Decode a COG & SOG Rapid Update (PGN 129026) payload into @p out.
 * @return true iff @p len is at least 6 octets (SID + reference + COG + SOG); false otherwise.
 */
embed_bool protocore_n2k_decode_cog_sog_rapid(const embed_u8 *payload, embed_word len, N2kCogSogRapid *out);

/**
 * @brief Decode an Engine Parameters Rapid Update (PGN 127488) payload into @p out.
 * @return true iff @p len is at least 6 octets (instance + speed + boost + tilt); false otherwise.
 */
embed_bool protocore_n2k_decode_engine_rapid(const embed_u8 *payload, embed_word len, N2kEngineRapid *out);

/**
 * @brief Decode an Engine Parameters Dynamic (PGN 127489) payload into @p out. This is a Fast Packet PGN. Thus
 *        @p payload is the reassembled message body.
 * @return true iff @p len is at least 26 octets (the full engine-parameters record); false otherwise.
 */
embed_bool protocore_n2k_decode_engine_dynamic(const embed_u8 *payload, embed_word len, N2kEngineDynamic *out);

/**
 * @brief Decode a Rudder (PGN 127245) payload into @p out.
 * @return true iff @p len is at least 6 octets (instance + direction + angle order + position); false otherwise.
 */
embed_bool protocore_n2k_decode_rudder(const embed_u8 *payload, embed_word len, N2kRudder *out);

/**
 * @brief Decode an Attitude (PGN 127257) payload into @p out.
 * @return true iff @p len is at least 7 octets (SID + yaw + pitch + roll); false otherwise.
 */
embed_bool protocore_n2k_decode_attitude(const embed_u8 *payload, embed_word len, N2kAttitude *out);

/**
 * @brief Decode a Temperature (PGN 130312) payload into @p out.
 * @return true iff @p len is at least 7 octets (SID + instance + source + actual + set); false otherwise.
 */
embed_bool protocore_n2k_decode_temperature(const embed_u8 *payload, embed_word len, N2kTemperature *out);

/** @brief Decoded Battery Status (PGN 127508): a battery bank's voltage, current, and temperature. Each
 *  measurement clears a validity flag for a not-available raw. */
typedef struct
{
    embed_u8 instance;        ///< battery instance
    embed_bool voltage_valid; ///< false when the raw voltage is in the not-available range
    embed_i32 voltage_mv;     ///< battery voltage (mV, 10 per bit)
    embed_bool current_valid;
    embed_i32 current_ma; ///< battery current (mA, 100 per bit)
    embed_bool temp_valid;
    embed_i32 temp_mc; ///< battery temperature (thousandths of a degree Celsius; 0.01 K/bit on the wire)
    embed_u8 sid;      ///< sequence id (correlates related messages)
} N2kBatteryStatus;

/**
 * @brief Decode a Battery Status (PGN 127508) payload into @p out: instance + voltage (2, signed, 0.01 V) +
 *        current (2, signed, 0.1 A) + temperature (2, unsigned, 0.01 K) + SID.
 * @return true iff @p len is at least 8 octets; false otherwise.
 */
embed_bool protocore_n2k_decode_battery_status(const embed_u8 *payload, embed_word len, N2kBatteryStatus *out);

// Fluid / tank type (PGN 127505 byte 0, high nibble).
#define PROTOCORE_N2K_FLUID_FUEL 0
#define PROTOCORE_N2K_FLUID_WATER 1
#define PROTOCORE_N2K_FLUID_GRAY_WATER 2
#define PROTOCORE_N2K_FLUID_LIVE_WELL 3
#define PROTOCORE_N2K_FLUID_OIL 4
#define PROTOCORE_N2K_FLUID_BLACK_WATER 5

/** @brief Decoded Fluid Level (PGN 127505): a tank's fill level and total capacity. */
typedef struct
{
    embed_u8 instance;      ///< tank instance (0..15)
    embed_u8 fluid_type;    ///< fluid / tank type (PROTOCORE_N2K_FLUID_*)
    embed_bool level_valid; ///< false when the raw level is in the not-available range
    embed_i32 level_ppm;    ///< tank level (millionths of full, 40 per bit)
    embed_bool capacity_valid;
    embed_u32 capacity_dl; ///< total tank capacity (tenths of a litre, 1 per bit)
} N2kFluidLevel;

/**
 * @brief Decode a Fluid Level (PGN 127505) payload into @p out: the instance + fluid type (packed in byte 0),
 *        the level (2, signed, 0.004 %) and the total capacity (4, unsigned, 0.1 L).
 * @return true iff @p len is at least 7 octets; false otherwise.
 */
embed_bool protocore_n2k_decode_fluid_level(const embed_u8 *payload, embed_word len, N2kFluidLevel *out);

// Pressure source (PGN 130314 byte 2).
#define PROTOCORE_N2K_PRESSURE_ATMOSPHERIC 0
#define PROTOCORE_N2K_PRESSURE_WATER 1
#define PROTOCORE_N2K_PRESSURE_STEAM 2
#define PROTOCORE_N2K_PRESSURE_COMPRESSED_AIR 3
#define PROTOCORE_N2K_PRESSURE_HYDRAULIC 4
#define PROTOCORE_N2K_PRESSURE_FILTER 5
#define PROTOCORE_N2K_PRESSURE_ALTIMETER_SETTING 6
#define PROTOCORE_N2K_PRESSURE_OIL 7
#define PROTOCORE_N2K_PRESSURE_FUEL 8

/** @brief Decoded Actual Pressure (PGN 130314): a measured pressure from one of several sources. */
typedef struct
{
    embed_u8 sid;              ///< sequence id (correlates related messages)
    embed_u8 instance;         ///< pressure instance
    embed_u8 source;           ///< pressure source (PROTOCORE_N2K_PRESSURE_*)
    embed_bool pressure_valid; ///< false when the raw pressure is in the not-available range
    embed_i32 pressure_dpa;    ///< measured pressure (tenths of a Pa, 1 per bit)
} N2kActualPressure;

/**
 * @brief Decode an Actual Pressure (PGN 130314) payload into @p out: SID + instance + source + pressure
 *        (4, signed, 0.1 Pa/bit). The trailing reserved octet is not required.
 * @return true iff @p len is at least 7 octets (SID + instance + source + pressure); false otherwise.
 */
embed_bool protocore_n2k_decode_actual_pressure(const embed_u8 *payload, embed_word len, N2kActualPressure *out);

/**
 * @brief Decode a Wind Data (PGN 130306) payload into @p out.
 * @return true iff @p len is at least 6 octets; false otherwise.
 */
embed_bool protocore_n2k_decode_wind_data(const embed_u8 *payload, embed_word len, N2kWindData *out);

/**
 * @brief Decode a Speed (PGN 128259) payload into @p out.
 * @return true iff @p len is at least 6 octets (SID + water speed + ground speed + type); false otherwise.
 */
embed_bool protocore_n2k_decode_speed(const embed_u8 *payload, embed_word len, N2kSpeed *out);

/**
 * @brief Decode a Water Depth (PGN 128267) payload into @p out.
 * @return true iff @p len is at least 7 octets (SID + depth + offset); false otherwise.
 */
embed_bool protocore_n2k_decode_water_depth(const embed_u8 *payload, embed_word len, N2kWaterDepth *out);

/**
 * @brief Decode a Vessel Heading (PGN 127250) payload into @p out.
 * @return true iff @p len is at least 8 octets; false otherwise.
 */
embed_bool protocore_n2k_decode_vessel_heading(const embed_u8 *payload, embed_word len, N2kVesselHeading *out);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NMEA2000

#endif // PROTOCORE_NMEA2000_H
