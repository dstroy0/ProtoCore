// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file j2735.h
 * @brief SAE J2735 V2X - ASN.1 UPER primitive codec + Basic Safety Message core (PROTOCORE_ENABLE_J2735).
 *
 * J2735 (the Vehicle-to-Everything message dictionary: BSM, SPaT, MAP) is serialized with ASN.1 **UPER**
 * (Unaligned Packed Encoding Rules). UPER packs fields at the bit level with no padding. Thus the codec is
 * a bit-writer / bit-reader plus the UPER rules for the common types:
 *
 *  - a **constrained INTEGER** in [lo, hi] is the offset (value - lo) in exactly ceil(log2(range)) bits;
 *  - a **BOOLEAN** is one bit;
 *  - an unconstrained/length-prefixed **OCTET STRING** uses a length determinant then the bytes.
 *
 * This provides that bit-level UPER primitive layer (host-testable against hand-computed bit patterns)
 * and, on top of it, the J2735 **BSMcore** position block (msgCnt, id, secMark, lat, long, elev, speed,
 * heading) encode/decode - the high-rate safety kernel every BSM carries. The DSRC / C-V2X radio is an
 * external module; this is the message codec. Pure, zero heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_J2735_H
#define PROTOCORE_J2735_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_J2735

EMBED_BEGIN_DECLS

/** @brief A UPER bit writer over a caller buffer (MSB-first within each octet). */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_word bit_pos; ///< bits written so far.
    embed_bool ok;      ///< cleared on overflow.
} UperWriter;

/** @brief A UPER bit reader over a caller buffer. */
typedef struct
{
    const embed_u8 *buf;
    embed_word nbits; ///< total bits available.
    embed_word bit_pos;
    embed_bool ok; ///< cleared on read past the end.
} UperReader;

void protocore_uper_writer_init(UperWriter *w, embed_u8 *buf, embed_word cap);
/** @return the number of whole octets produced (rounds the bit length up), or 0 if the writer overflowed. */
embed_word protocore_uper_writer_finish(const UperWriter *w);

/** @brief Write @p nbits low bits of @p value, MSB-first. */
void protocore_uper_put_bits(UperWriter *w, embed_u32 value, unsigned nbits);
/** @brief Write a BOOLEAN (1 bit). */
void protocore_uper_put_bool(UperWriter *w, embed_bool v);
/** @brief Write a constrained INTEGER in [lo, hi] as (value-lo) in ceil(log2(hi-lo+1)) bits. */
void protocore_uper_put_cint(UperWriter *w, embed_i64 value, embed_i64 lo, embed_i64 hi);

void protocore_uper_reader_init(UperReader *r, const embed_u8 *buf, embed_word nbits);
/** @brief Read @p nbits bits, MSB-first, into the low bits of the result. */
embed_u32 protocore_uper_get_bits(UperReader *r, unsigned nbits);
embed_bool protocore_uper_get_bool(UperReader *r);
/** @brief Read a constrained INTEGER in [lo, hi]. */
embed_i64 protocore_uper_get_cint(UperReader *r, embed_i64 lo, embed_i64 hi);

/** @brief Number of bits a constrained INTEGER in [lo, hi] occupies (0 when lo == hi). */
unsigned protocore_uper_cint_bits(embed_i64 lo, embed_i64 hi);

/** @brief The J2735 BSMcoreData safety kernel (values in J2735 units; see the SAE ranges). */
typedef struct
{
    embed_u8 msg_count; ///< MsgCount 0..127.
    embed_u32 id;       ///< TemporaryID (4 octets).
    embed_u16 sec_mark; ///< DSecond 0..65535 (ms of the minute; 65535 = unavailable).
    embed_i32 lat;      ///< Latitude 1/10 microdegree, -900000000..900000001.
    embed_i32 lon;      ///< Longitude 1/10 microdegree, -1799999999..1800000001.
    embed_i32 elev;     ///< Elevation, -4096..61439 (decimeters).
    embed_u16 speed;    ///< Speed 0..8191 (0.02 m/s; 8191 = unavailable).
    embed_u16 heading;  ///< Heading 0..28800 (0.0125 deg; 28800 = unavailable).
} J2735BsmCore;

/**
 * @brief UPER-encode a BSMcore block. @return octets written, or 0 on overflow.
 *
 * Encodes, in order: msgCnt [0..127], id (32 bits), secMark [0..65535], lat [-900000000..900000001],
 * long [-1799999999..1800000001], elev [-4096..61439], speed [0..8191], heading [0..28800].
 */
embed_word protocore_j2735_bsm_core_encode(const J2735BsmCore *c, embed_u8 *out, embed_word cap);

/** @brief UPER-decode a BSMcore block. @return true on success. */
embed_bool protocore_j2735_bsm_core_decode(const embed_u8 *in, embed_word len, J2735BsmCore *c);

/** @brief J2735 MovementPhaseState (the signal-group state in a SPaT MovementState). */
EMBED_ENUM_BYTE(J2735PhaseState,
                J2735_PHASE_UNAVAILABLE = 0,                 ///< the phase is not known or not sent.
                J2735_PHASE_DARK = 1,                        ///< dark, no indication.
                J2735_PHASE_STOP_THEN_PROCEED = 2,           ///< flashing red.
                J2735_PHASE_STOP_AND_REMAIN = 3,             ///< red.
                J2735_PHASE_PRE_MOVEMENT = 4,                ///< red + yellow, about to change.
                J2735_PHASE_PERMISSIVE_MOVEMENT_ALLOWED = 5, ///< permissive green.
                J2735_PHASE_PROTECTED_MOVEMENT_ALLOWED = 6,  ///< protected green.
                J2735_PHASE_PERMISSIVE_CLEARANCE = 7,        ///< permissive yellow.
                J2735_PHASE_PROTECTED_CLEARANCE = 8,         ///< protected yellow.
                J2735_PHASE_CAUTION_CONFLICTING_TRAFFIC = 9  ///< flashing yellow.
);

/** @brief One SPaT MovementState: a signal group, its current phase, and the min/max end times. */
typedef struct
{
    embed_u8 signal_group;  ///< SignalGroupID 0..255.
    embed_u8 phase;         ///< J2735PhaseState (eventState 0..9).
    embed_u16 min_end_time; ///< TimeMark 0..36000 (tenths of a second in the hour; 36001 = undefined here).
    embed_u16 max_end_time; ///< TimeMark 0..36000.
} J2735MovementState;

/**
 * @brief UPER-encode a SPaT MovementState list into @p out.
 * @param states  the movement states.
 * @param count   number of states (0..31; encoded as a 5-bit count).
 * @param out     the destination buffer.
 * @param cap     the capacity of @p out, in bytes.
 * @return octets written, or 0 on overflow.
 *
 * Encodes count [0..31] then, per state: signalGroup [0..255], eventState [0..9], minEndTime [0..36000],
 * maxEndTime [0..36000] - the timing core a vehicle uses for a countdown.
 */
embed_word protocore_j2735_spat_encode(const J2735MovementState *states, embed_word count, embed_u8 *out,
                                       embed_word cap);

/**
 * @brief UPER-decode a SPaT MovementState list.
 * @param in          the UPER-encoded bytes.
 * @param len         the number of bytes in @p in.
 * @param out_states  buffer for the decoded states.
 * @param max_states  capacity of @p out_states.
 * @param out_count   set to the number decoded.
 * @return true on success (and the encoded count fit in @p max_states).
 */
embed_bool protocore_j2735_spat_decode(const embed_u8 *in, embed_word len, J2735MovementState *out_states,
                                       embed_word max_states, embed_word *out_count);

/** @brief One MAP lane: an id and an approach/egress flag (the minimal LaneID + directionalUse bit). */
typedef struct
{
    embed_u8 lane_id;      ///< LaneID 0..255.
    embed_bool is_ingress; ///< true = an approach (ingress) lane, false = egress.
    embed_i16 node_x;      ///< first node offset X, -2048..2047 (cm, node-XY offset).
    embed_i16 node_y;      ///< first node offset Y, -2048..2047 (cm).
} J2735Lane;

/** @brief The MAP intersection-geometry core: an intersection id + a list of lanes. */
typedef struct
{
    embed_u16 intersection_id; ///< IntersectionID 0..65535.
    embed_u16 ref_lat;         ///< reference point offset lat surrogate (0..65535 here for the codec).
    embed_u16 ref_lon;         ///< reference point offset lon surrogate (0..65535 here).
} J2735MapIntersection;

/**
 * @brief UPER-encode a MAP intersection: id + refLat + refLon, then a 5-bit lane count and each lane
 *        (laneID [0..255], directionalUse bit, nodeX [-2048..2047], nodeY [-2048..2047]).
 * @param isect the intersection: its id, and its reference latitude and longitude.
 * @param lanes the lanes of the intersection, @p count of them.
 * @param count number of lanes (0..31).
 * @param out   the destination buffer.
 * @param cap   the capacity of @p out, in bytes.
 * @return octets written, or 0 on overflow.
 */
embed_word protocore_j2735_map_encode(const J2735MapIntersection *isect, const J2735Lane *lanes, embed_word count,
                                      embed_u8 *out, embed_word cap);

/**
 * @brief UPER-decode a MAP intersection. @return true on success (and the lane count fit @p max_lanes).
 */
embed_bool protocore_j2735_map_decode(const embed_u8 *in, embed_word len, J2735MapIntersection *isect,
                                      J2735Lane *out_lanes, embed_word max_lanes, embed_word *out_count);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_J2735

#endif // PROTOCORE_J2735_H
