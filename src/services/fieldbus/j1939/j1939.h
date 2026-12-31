// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file j1939.h
 * @brief SAE J1939 message codec (PROTOCORE_ENABLE_J1939) - the heavy-duty-vehicle / agriculture /
 *        marine / genset CAN higher-layer protocol, over 29-bit extended CAN frames.
 *
 * J1939 packs a 29-bit extended identifier as:
 * @code
 *   bits 28-26 Priority | 25 EDP | 24 DP | 23-16 PF | 15-8 PS | 7-0 SA
 * @endcode
 * The 18-bit Parameter Group Number (PGN) is EDP|DP|PF|PS, where PS is part of the PGN only
 * for PDU2 (broadcast, PF >= 240). For PDU1 (PF < 240) PS is the destination address (DA) and
 * the PGN's low octet is 0. This codec encodes / decodes that id, builds single-frame
 * messages, runs the Transport Protocol (BAM broadcast + RTS/CTS connection mode) with a
 * reassembler for messages up to `PROTOCORE_J1939_TP_MAX` octets, and builds the Address Claimed
 * (with a 64-bit NAME) and Request PGN messages.
 *
 * Pure and host-tested. Drive it from the ESP32 TWAI peripheral (or an MCP2515 over SPI) to
 * bridge a J1939 bus onto Wi-Fi - decode engine / transmission / genset PGNs and publish them.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_J1939_H
#define PROTOCORE_J1939_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths
#include "shared/can/can.h"   // CanFrame: the type a parameter points at

#if PROTOCORE_ENABLE_J1939

EMBED_BEGIN_DECLS

// PROTOCORE_J1939_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena. A
// caller takes them once, and passes the pointer to every call. This module alone sets their layout, and this
// file never names it.

// Well-known PGNs and addresses.
#define J1939_PGN_TP_CM 0x00EC00u         ///< Transport Protocol - Connection Management (60416)
#define J1939_PGN_TP_DT 0x00EB00u         ///< Transport Protocol - Data Transfer (60160)
#define J1939_PGN_ADDRESS_CLAIM 0x00EE00u ///< Address Claimed / Cannot Claim (60928)
#define J1939_PGN_REQUEST 0x00EA00u       ///< Request PGN (59904)
#define J1939_ADDR_GLOBAL 0xFFu           ///< broadcast destination address
#define J1939_ADDR_NULL 0xFEu             ///< null / unclaimed source address
#define PROTOCORE_J1939_PRIORITY_MAX 7u   ///< the priority has 3 bits
#define PROTOCORE_J1939_PGN_MAX 0x3FFFFu  ///< the PGN has 18 bits: EDP, DP, PF and PS
#define J1939_PDU2_THRESHOLD 240u         ///< PF >= 240 is PDU2 (broadcast); < 240 is PDU1 (peer)

// TP.CM control bytes (data[0] of a TP.CM frame).
#define J1939_TP_CM_RTS 0x10u     ///< Request To Send (connection mode)
#define J1939_TP_CM_CTS 0x11u     ///< Clear To Send
#define J1939_TP_CM_EOM_ACK 0x13u ///< End Of Message Acknowledge
#define J1939_TP_CM_BAM 0x20u     ///< Broadcast Announce Message
#define J1939_TP_CM_ABORT 0xFFu   ///< Connection Abort

#define J1939_TP_DT_LEN 7u ///< data octets carried per TP.DT packet (1 seq byte + 7 data)

#define J1939_PGN_EEC1 0x00F004u ///< Electronic Engine Controller 1 (61444): engine speed + torque
#define J1939_PGN_ET1 0x00FEEEu  ///< Engine Temperature 1 (65262): coolant / fuel / oil temperature
#define J1939_PGN_LFE 0x00FEF2u  ///< Fuel Economy (65266): fuel rate + instantaneous / average economy
#define J1939_PGN_AMB 0x00FEF5u  ///< Ambient Conditions (65269): barometric pressure + air / road temperatures
#define J1939_PGN_IC1 0x00FEF6u  ///< Inlet/Exhaust Conditions 1 (65270): boost + intake / exhaust + filter pressures
#define J1939_PGN_VD 0x00FEE0u   ///< Vehicle Distance (65248): trip + total vehicle distance
#define J1939_PGN_CCVS 0x00FEF1u ///< Cruise Control/Vehicle Speed (65265): wheel-based vehicle speed + cruise state
#define J1939_PGN_DM1 0x00FECAu  ///< Active Diagnostic Trouble Codes (65226): lamp status + DTC list

/** @brief Sentinel percent-torque value meaning "not available". */
#define J1939_TORQUE_NA ((embed_i16)0x7FFF)

/** @brief A decoded J1939 identifier. */
typedef struct
{
    embed_u8 priority; ///< 0 (highest) .. 7
    embed_u32 pgn;     ///< 18-bit Parameter Group Number
    embed_u8 sa;       ///< source address
    embed_u8 da;       ///< destination address (PDU1), or J1939_ADDR_GLOBAL (PDU2)
    embed_u8 pf;       ///< PDU format
    embed_u8 ps;       ///< PDU specific (DA for PDU1, group extension for PDU2)
    embed_bool pdu1;   ///< true => peer-to-peer (PF < 240); false => broadcast
} J1939Id;

/** @brief Result of feeding a frame to the TP reassembler. */
EMBED_ENUM_BYTE(J1939TpResult,
                J1939_TP_IGNORED = 0, ///< not a TP frame for the active session
                J1939_TP_STARTED,     ///< a BAM / RTS opened a session
                J1939_TP_PROGRESS,    ///< a data packet was accepted, more to come
                J1939_TP_COMPLETE,    ///< the message is fully reassembled (see fields below)
                J1939_TP_ERROR,       ///< malformed / out-of-sequence / too large
);

/** @brief Transport-Protocol reassembly context (one in-flight message). */
typedef struct
{
    embed_bool active;
    embed_u8 sa;          ///< source of the session
    embed_u32 pgn;        ///< the transported PGN
    embed_u16 total_size; ///< announced message size
    embed_u8 num_packets; ///< announced packet count
    embed_u8 next_seq;    ///< next expected sequence number (1-based)
    embed_u16 received;   ///< octets stored so far
    embed_u8 buf[PROTOCORE_J1939_TP_MAX];
} J1939TpRx;

/** @brief Decoded EEC1 (PGN 61444). Percent-torque fields are @ref J1939_TORQUE_NA when not available. */
typedef struct
{
    embed_u8 torque_mode;                ///< engine torque mode (data[0] low nibble)
    embed_i16 drivers_demand_torque_pct; ///< driver's demand percent torque (-125..125), or J1939_TORQUE_NA
    embed_i16 actual_engine_torque_pct;  ///< actual engine percent torque (-125..125), or J1939_TORQUE_NA
    embed_bool engine_speed_valid;       ///< false when the raw speed is in the not-available range
    embed_u32 engine_speed_mrpm;         ///< engine speed (thousandths of a rpm, 125 per bit)
} J1939Eec1;

/** @brief Decoded ET1 (PGN 65262). Each temperature has its own validity flag. */
typedef struct
{
    embed_bool coolant_valid;
    embed_i16 coolant_temp_c; ///< engine coolant temperature (degC, 1 degC/bit, -40 offset)
    embed_bool fuel_valid;
    embed_i16 fuel_temp_c; ///< fuel temperature (degC, 1 degC/bit, -40 offset)
    embed_bool oil_valid;
    embed_i32 oil_temp_uc; ///< engine oil temperature (millionths of a degC, 31250 per bit, -273 degC offset)
} J1939Et1;

/** @brief Decoded LFE (PGN 65266). Each value has its own validity flag (cleared for a not-available raw). */
typedef struct
{
    embed_bool fuel_rate_valid;
    embed_u32 fuel_rate_mlph; ///< engine fuel rate (mL/h, 50 per bit)
    embed_bool instant_econ_valid;
    embed_u16 instant_econ_kmpl_512; ///< instantaneous fuel economy (in 1/512 km/L)
    embed_bool avg_econ_valid;
    embed_u16 avg_econ_kmpl_512; ///< average fuel economy (in 1/512 km/L)
    embed_bool throttle_valid;
    embed_u16 throttle_permille; ///< throttle valve 1 position (tenths of a percent, 4 per bit)
} J1939Lfe;

/** @brief Decoded AMB (PGN 65269). Each measurement has its own validity flag (cleared for a
 *  not-available raw). Barometric pressure is a 1-octet SPN; the temperatures are 2-octet except the
 *  air inlet, which is a 1-octet SPN. */
typedef struct
{
    embed_bool baro_valid;
    embed_u32 baro_pa; ///< barometric pressure (Pa, 500 per bit) - SPN 108
    embed_bool cab_temp_valid;
    embed_i32
        cab_temp_uc; ///< cab interior temperature (millionths of a degC, 31250 per bit, -273 degC offset) - SPN 170
    embed_bool ambient_temp_valid;
    embed_i32
        ambient_temp_uc; ///< ambient air temperature (millionths of a degC, 31250 per bit, -273 degC offset) - SPN 171
    embed_bool inlet_temp_valid;
    embed_i16 inlet_temp_c; ///< engine air inlet temperature (degC, 1 degC/bit, -40 offset) - SPN 172
    embed_bool road_temp_valid;
    embed_i32
        road_temp_uc; ///< road surface temperature (millionths of a degC, 31250 per bit, -273 degC offset) - SPN 79
} J1939Amb;

/** @brief Decoded IC1 (PGN 65270). Each measurement has its own validity flag (cleared for a
 *  not-available raw). Exhaust gas temperature is a 2-octet SPN; the rest are 1-octet. */
typedef struct
{
    embed_bool trap_inlet_valid;
    embed_u32 trap_inlet_pa; ///< particulate trap inlet pressure (Pa, 500 per bit) - SPN 81
    embed_bool boost_valid;
    embed_u32 boost_pa; ///< boost pressure (Pa, 2000 per bit) - SPN 102
    embed_bool intake_temp_valid;
    embed_i16 intake_temp_c; ///< intake manifold 1 temperature (degC, 1 degC/bit, -40 offset) - SPN 105
    embed_bool air_inlet_valid;
    embed_u32 air_inlet_pa; ///< air inlet pressure (Pa, 2000 per bit) - SPN 106
    embed_bool air_filter_valid;
    embed_u32 air_filter_pa; ///< air filter 1 differential pressure (Pa, 50 per bit) - SPN 107
    embed_bool exhaust_temp_valid;
    embed_i32
        exhaust_temp_uc; ///< exhaust gas temperature (millionths of a degC, 31250 per bit, -273 degC offset) - SPN 173
    embed_bool coolant_filter_valid;
    embed_u32 coolant_filter_pa; ///< coolant filter differential pressure (Pa, 500 per bit) - SPN 112
} J1939Ic1;

/** @brief Decoded VD (PGN 65248). The distances take 64 bits: at 125 m per bit, a 32-bit odometer spans hundreds of
 *  millions of km. */
typedef struct
{
    embed_bool trip_valid;
    embed_u64 trip_m; ///< trip distance (m, 125 per bit) - SPN 244
    embed_bool total_valid;
    embed_u64 total_m; ///< total vehicle distance (m, 125 per bit) - SPN 245
} J1939Vd;

/** @brief Decoded CCVS (PGN 65265): the wheel-based vehicle speed plus the cruise-control-active state.
 *  Only the two signals with cross-source-verified positions are decoded. The many discrete switches in
 *  this PGN are left to the caller (their bit positions vary between vendor definitions). */
typedef struct
{
    embed_bool speed_valid;        ///< false when the raw wheel-based speed is in the not-available range
    embed_u16 wheel_speed_kmh_256; ///< wheel-based vehicle speed (in 1/256 km/h) - SPN 84
    embed_u8
        cruise_active; ///< cruise control active state, a 2-bit value (0 off / 1 active / 2 error / 3 n/a) - SPN 595
} J1939Ccvs;

/** @brief One decoded Diagnostic Trouble Code (J1939-73 SPN conversion method 4). */
typedef struct
{
    embed_u32 spn; ///< suspect parameter number (19-bit)
    embed_u8 fmi;  ///< failure mode identifier (5-bit)
    embed_u8 cm;   ///< SPN conversion method (1-bit)
    embed_u8 oc;   ///< occurrence count (7-bit)
} J1939Dtc;

/** @brief Decoded DM1 lamp status (each field 0 = off, 1 = on; 2/3 reserved / not available). */
typedef struct
{
    embed_u8 mil;           ///< malfunction indicator lamp
    embed_u8 red_stop;      ///< red stop lamp
    embed_u8 amber_warning; ///< amber warning lamp
    embed_u8 protect;       ///< protect lamp
    embed_u8 dtc_count;     ///< number of active DTCs decoded into the caller's array
} J1939Dm1;

/** @brief What encode_id takes: id, priority, pgn, sa, da. */
typedef struct
{
    embed_u32 *id;
    embed_u8 priority;
    embed_u32 pgn;
    embed_u8 sa;
    embed_u8 da;
} J1939EncodeIdArgs;

/** @brief What decode_id takes: id, out. */
typedef struct
{
    embed_u32 id;
    J1939Id *out;
} J1939DecodeIdArgs;

/** @brief What build_message takes: out, priority, pgn, sa, da, data, ... */
typedef struct
{
    CanFrame *out;
    embed_u8 priority;
    embed_u32 pgn;
    embed_u8 sa;
    embed_u8 da;
    const embed_u8 *data;
    embed_u8 len;
} J1939BuildMessageArgs;

/** @brief What build_request takes: out, sa, da, requested_pgn. */
typedef struct
{
    CanFrame *out;
    embed_u8 sa;
    embed_u8 da;
    embed_u32 requested_pgn;
} J1939BuildRequestArgs;

/** @brief What build_address_claim takes: out, sa, name. */
typedef struct
{
    CanFrame *out;
    embed_u8 sa;
    embed_u64 name;
} J1939BuildAddressClaimArgs;

/** @brief What build_name takes: arbitrary_address_capable, ... */
typedef struct
{
    embed_bool arbitrary_address_capable;
    embed_u8 industry_group;
    embed_u8 vehicle_system_instance;
    embed_u8 vehicle_system;
    embed_u8 function;
    embed_u8 function_instance;
    embed_u8 ecu_instance;
    embed_u16 manufacturer_code;
    embed_u32 identity_number;
} J1939BuildNameArgs;

/** @brief What tp_num_packets takes: total_size. */
typedef struct
{
    embed_u16 total_size;
} J1939TpNumPacketsArgs;

/** @brief What build_bam_cm takes: out, sa, pgn, total_size. */
typedef struct
{
    CanFrame *out;
    embed_u8 sa;
    embed_u32 pgn;
    embed_u16 total_size;
} J1939BuildBamCmArgs;

/** @brief What build_tp_dt takes: out, sa, da, seq, chunk, chunk_len. */
typedef struct
{
    CanFrame *out;
    embed_u8 sa;
    embed_u8 da;
    embed_u8 seq;
    const embed_u8 *chunk;
    embed_u8 chunk_len;
} J1939BuildTpDtArgs;

/** @brief What tp_reset takes: rx. */
typedef struct
{
    J1939TpRx *rx;
} J1939TpResetArgs;

/** @brief What tp_feed takes: rx, f. */
typedef struct
{
    J1939TpRx *rx;
    const CanFrame *f;
} J1939TpFeedArgs;

/** @brief What decode_eec1 takes: f, out. */
typedef struct
{
    const CanFrame *f;
    J1939Eec1 *out;
} J1939DecodeEec1Args;

/** @brief What decode_et1 takes: f, out. */
typedef struct
{
    const CanFrame *f;
    J1939Et1 *out;
} J1939DecodeEt1Args;

/** @brief What decode_lfe takes: f, out. */
typedef struct
{
    const CanFrame *f;
    J1939Lfe *out;
} J1939DecodeLfeArgs;

/** @brief What decode_amb takes: f, out. */
typedef struct
{
    const CanFrame *f;
    J1939Amb *out;
} J1939DecodeAmbArgs;

/** @brief What decode_ic1 takes: f, out. */
typedef struct
{
    const CanFrame *f;
    J1939Ic1 *out;
} J1939DecodeIc1Args;

/** @brief What decode_vd takes: f, out. */
typedef struct
{
    const CanFrame *f;
    J1939Vd *out;
} J1939DecodeVdArgs;

/** @brief What decode_ccvs takes: f, out. */
typedef struct
{
    const CanFrame *f;
    J1939Ccvs *out;
} J1939DecodeCcvsArgs;

/** @brief What decode_dm1 takes: body, len, out, out_dtcs, max. */
typedef struct
{
    const embed_u8 *body;
    embed_word len;
    J1939Dm1 *out;
    J1939Dtc *out_dtcs; ///< caller array receiving up to max decoded DTCs (may be null to only read the lamps)
    embed_word max;
} J1939DecodeDm1Args;

/**
 * @brief SAE J1939 message codec (PROTOCORE_ENABLE_J1939) - the heavy-duty-vehicle / agriculture / marine / genset CAN
 * higher-layer protocol, over 29-bit extended CAN frames.
 *
 * A caller sets the members a call takes, invokes it through ::J1939 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   J1939.encode_id_args.id = ...;
 *   J1939.encode_id_args.priority = ...;
 *   J1939.encode_id_args.pgn = ...;
 *   J1939.encode_id_args.sa = ...;
 *   J1939.encode_id_args.da = ...;
 *   J1939.encode_id(work);
 *   // Result: J1939.ok
 * @endcode
 *
 * @var J1939Vars::encode_id_args
 *                                 what encode_id takes: id, priority, pgn, sa, da
 * @var J1939Vars::decode_id_args
 *                                 what decode_id takes: id, out
 * @var J1939Vars::build_message_args
 *                                     what build_message takes: out, priority, pgn, sa, da, data,
 * @var J1939Vars::build_request_args
 *                                     what build_request takes: out, sa, da, requested_pgn
 * @var J1939Vars::build_address_claim_args
 *                                           what build_address_claim takes: out, sa, name
 * @var J1939Vars::build_name_args
 *                                  what build_name takes: arbitrary_address_capable,
 * @var J1939Vars::tp_num_packets_args
 *                                      what tp_num_packets takes: total_size
 * @var J1939Vars::build_bam_cm_args
 *                                    what build_bam_cm takes: out, sa, pgn, total_size
 * @var J1939Vars::build_tp_dt_args
 *                                   what build_tp_dt takes: out, sa, da, seq, chunk, chunk_len
 * @var J1939Vars::tp_reset_args
 *                                what tp_reset takes: rx
 * @var J1939Vars::tp_feed_args
 *                               what tp_feed takes: rx, f
 * @var J1939Vars::decode_eec1_args
 *                                   what decode_eec1 takes: f, out
 * @var J1939Vars::decode_et1_args
 *                                  what decode_et1 takes: f, out
 * @var J1939Vars::decode_lfe_args
 *                                  what decode_lfe takes: f, out
 * @var J1939Vars::decode_amb_args
 *                                  what decode_amb takes: f, out
 * @var J1939Vars::decode_ic1_args
 *                                  what decode_ic1 takes: f, out
 * @var J1939Vars::decode_vd_args
 *                                 what decode_vd takes: f, out
 * @var J1939Vars::decode_ccvs_args
 *                                   what decode_ccvs takes: f, out
 * @var J1939Vars::decode_dm1_args
 *                                  what decode_dm1 takes: body, len, out, out_dtcs, max
 * @var J1939Vars::ok
 *                     true iff f decodes to PGN 61444 and carries 8 data octets; false ...
 * @var J1939Vars::value
 *                        the value a call reports
 * @var J1939Vars::u8
 *                     what a call reports
 * @var J1939Vars::tp
 *                     what a call reports
 * @var J1939Ns::encode_id
 *                          encode a 29-bit J1939 id. da is used only for a PDU1 (PF < 240) PGN
 * @var J1939Ns::decode_id
 *                          decode a 29-bit J1939 id into its fields
 * @var J1939Ns::build_message
 *                              build a single-frame (<= 8 octet) J1939 message
 * @var J1939Ns::build_request
 *                              build a Request-PGN frame asking da for requested_pgn
 * @var J1939Ns::build_address_claim
 *                                    build an Address-Claimed frame announcing sa with the 64-bit name
 * @var J1939Ns::build_name
 *                           compose a 64-bit J1939 NAME from its fields (see J1939-81)
 * @var J1939Ns::tp_num_packets
 *                               octet count -> TP packet count (ceil(size / 7))
 * @var J1939Ns::build_bam_cm
 *                             build the BAM (broadcast) TP.CM announce frame for pgn / total_size
 * @var J1939Ns::build_tp_dt
 *                            build TP.DT data packet seq (1-based) carrying chunk_len (1..7) ...
 * @var J1939Ns::tp_reset
 *                         reset a reassembly context to idle
 * @var J1939Ns::tp_feed
 *                        feed a received frame to the reassembler; see J1939TpResult
 * @var J1939Ns::decode_eec1
 *                            decode an EEC1 (PGN 61444) single frame into out
 * @var J1939Ns::decode_et1
 *                           decode an ET1 (PGN 65262) single frame into out
 * @var J1939Ns::decode_lfe
 *                           decode an LFE (PGN 65266) single frame into out
 * @var J1939Ns::decode_amb
 *                           decode an AMB (PGN 65269) single frame into out
 * @var J1939Ns::decode_ic1
 *                           decode an IC1 (PGN 65270) single frame into out
 * @var J1939Ns::decode_vd
 *                          decode a VD (PGN 65248) single frame into out
 * @var J1939Ns::decode_ccvs
 *                            decode a CCVS (PGN 65265) single frame into out
 * @var J1939Ns::decode_dm1
 *                           decode a DM1 (PGN 65226) body: the lamp-status octet, the ...
 *
 * @c work is PROTOCORE_J1939_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
 * nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    J1939EncodeIdArgs encode_id_args;
    J1939DecodeIdArgs decode_id_args;
    J1939BuildMessageArgs build_message_args;
    J1939BuildRequestArgs build_request_args;
    J1939BuildAddressClaimArgs build_address_claim_args;
    J1939BuildNameArgs build_name_args;
    J1939TpNumPacketsArgs tp_num_packets_args;
    J1939BuildBamCmArgs build_bam_cm_args;
    J1939BuildTpDtArgs build_tp_dt_args;
    J1939TpResetArgs tp_reset_args;
    J1939TpFeedArgs tp_feed_args;
    J1939DecodeEec1Args decode_eec1_args;
    J1939DecodeEt1Args decode_et1_args;
    J1939DecodeLfeArgs decode_lfe_args;
    J1939DecodeAmbArgs decode_amb_args;
    J1939DecodeIc1Args decode_ic1_args;
    J1939DecodeVdArgs decode_vd_args;
    J1939DecodeCcvsArgs decode_ccvs_args;
    J1939DecodeDm1Args decode_dm1_args;
    embed_bool ok;
    embed_u64 value;
    embed_u8 u8;
    J1939TpResult tp;
} J1939Vars;

/** @brief The operands and the outcome. */
extern J1939Vars J1939V;

/** @brief The entries. */
typedef struct
{
    void (*const encode_id)(const embed_u8 *work);
    void (*const decode_id)(const embed_u8 *work);
    void (*const build_message)(embed_u8 *work);
    void (*const build_request)(embed_u8 *work);
    void (*const build_address_claim)(embed_u8 *work);
    void (*const build_name)(const embed_u8 *work);
    void (*const tp_num_packets)(const embed_u8 *work);
    void (*const build_bam_cm)(embed_u8 *work);
    void (*const build_tp_dt)(embed_u8 *work);
    void (*const tp_reset)(const embed_u8 *work);
    void (*const tp_feed)(const embed_u8 *work);
    void (*const decode_eec1)(const embed_u8 *work);
    void (*const decode_et1)(const embed_u8 *work);
    void (*const decode_lfe)(const embed_u8 *work);
    void (*const decode_amb)(const embed_u8 *work);
    void (*const decode_ic1)(const embed_u8 *work);
    void (*const decode_vd)(const embed_u8 *work);
    void (*const decode_ccvs)(const embed_u8 *work);
    void (*const decode_dm1)(const embed_u8 *work);
} J1939Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in J1939V, or a region of the borrow at a fixed offset.
void protocore_j1939_encode_id(const embed_u8 *work);
void protocore_j1939_decode_id(const embed_u8 *work);
void protocore_j1939_build_message(embed_u8 *work);
void protocore_j1939_build_request(embed_u8 *work);
void protocore_j1939_build_address_claim(embed_u8 *work);
void protocore_j1939_build_name(const embed_u8 *work);
void protocore_j1939_tp_num_packets(const embed_u8 *work);
void protocore_j1939_build_bam_cm(embed_u8 *work);
void protocore_j1939_build_tp_dt(embed_u8 *work);
void protocore_j1939_tp_reset(const embed_u8 *work);
void protocore_j1939_tp_feed(const embed_u8 *work);
void protocore_j1939_decode_eec1(const embed_u8 *work);
void protocore_j1939_decode_et1(const embed_u8 *work);
void protocore_j1939_decode_lfe(const embed_u8 *work);
void protocore_j1939_decode_amb(const embed_u8 *work);
void protocore_j1939_decode_ic1(const embed_u8 *work);
void protocore_j1939_decode_vd(const embed_u8 *work);
void protocore_j1939_decode_ccvs(const embed_u8 *work);
void protocore_j1939_decode_dm1(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `J1939.encode_id(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const J1939Ns J1939 EMBED_UNUSED = {
    .encode_id = protocore_j1939_encode_id,
    .decode_id = protocore_j1939_decode_id,
    .build_message = protocore_j1939_build_message,
    .build_request = protocore_j1939_build_request,
    .build_address_claim = protocore_j1939_build_address_claim,
    .build_name = protocore_j1939_build_name,
    .tp_num_packets = protocore_j1939_tp_num_packets,
    .build_bam_cm = protocore_j1939_build_bam_cm,
    .build_tp_dt = protocore_j1939_build_tp_dt,
    .tp_reset = protocore_j1939_tp_reset,
    .tp_feed = protocore_j1939_tp_feed,
    .decode_eec1 = protocore_j1939_decode_eec1,
    .decode_et1 = protocore_j1939_decode_et1,
    .decode_lfe = protocore_j1939_decode_lfe,
    .decode_amb = protocore_j1939_decode_amb,
    .decode_ic1 = protocore_j1939_decode_ic1,
    .decode_vd = protocore_j1939_decode_vd,
    .decode_ccvs = protocore_j1939_decode_ccvs,
    .decode_dm1 = protocore_j1939_decode_dm1,
};

/**
 * @brief The PROTOCORE_J1939_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_j1939_span(void);

EMBED_END_DECLS

#endif //

#endif // PROTOCORE_J1939_H
