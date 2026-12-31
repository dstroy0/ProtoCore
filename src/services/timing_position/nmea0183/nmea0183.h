// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nmea0183.h
 * @brief NMEA 0183 sentence codec (PROTOCORE_ENABLE_NMEA0183) - the marine / GPS ASCII protocol.
 *
 * NMEA 0183 sentences look like `$GPGGA,123519,4807.038,N,...*47<CR><LF>`: a `$` (or `!` for
 * AIS-encapsulated), a comma-separated field list whose first field is the 5-char address
 * (2-char talker id + 3-char sentence type), a `*`, and a two-hex-digit XOR checksum. This
 * codec builds a sentence, and it adds the `$`, the checksum and the CR/LF. It parses a sentence: it does a check of
 * the checksum, and it splits the fields. Two helpers read whole and decimal numbers.
 *
 * GPS / marine receivers are cheap UART breakouts. Thus on an ESP32 this is a plain
 * `HardwareSerial` link (commonly 4800 or 9600 baud); the UART is the application's. Pure
 * codec, host-tested. Bridge position / wind / depth data onto Wi-Fi.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NMEA0183_H
#define PROTOCORE_NMEA0183_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_NMEA0183

EMBED_BEGIN_DECLS

/** @brief A parsed NMEA 0183 sentence. Field pointers reference the caller's buffer. */
typedef struct Nmea0183
{
    char talker[3];                                    ///< 2-char talker id (e.g. "GP") + NUL
    char type[4];                                      ///< 3-char sentence type (e.g. "GGA") + NUL
    embed_u8 field_count;                              ///< number of fields, including field 0 (the address)
    const char *fields[PROTOCORE_NMEA0183_MAX_FIELDS]; ///< field 0 is the address; data is 1..n
    embed_u8 field_len[PROTOCORE_NMEA0183_MAX_FIELDS]; ///< each field's length (0 for an empty field)
} Nmea0183;

/** @brief XOR checksum over @p len octets (the sentence body between `$` and `*`). */
embed_u8 protocore_nmea0183_checksum(const char *s, embed_word len);

/**
 * @brief Build a sentence from @p body (e.g. "GPGGA,123519,..."): writes `$<body>*HH\r\n` and
 * NUL-terminates. Returns the length (excluding the NUL) or 0 on overflow.
 */
embed_word protocore_nmea0183_build(char *buf, embed_word cap, const char *body);

/**
 * @brief Parse a sentence: requires a leading `$`/`!`, validates the `*HH` XOR checksum, and
 * splits the comma-separated fields. Fills @p out (field 0 is the address; talker / type are
 * derived from it). Returns false on a bad frame or checksum.
 */
embed_bool protocore_nmea0183_parse(const char *s, embed_word len, Nmea0183 *out);

/**
 * @brief Decode the decimal number of field @p idx as a whole count of 10^-@p decimals.
 *
 * With 3 decimals the field "4807.038" gives 4807038. The call drops each digit after them.
 * @return false if the field is absent, empty or no number, and if the count is past 9 * 10^18.
 */
embed_bool protocore_nmea0183_field_fixed(const Nmea0183 *m, embed_u8 idx, embed_u8 decimals, embed_i64 *out);

/** @brief Decode field @p idx as a long integer (false if absent / empty / non-numeric). */
embed_bool protocore_nmea0183_field_int(const Nmea0183 *m, embed_u8 idx, long *out);

// -- typed decoders for the two common GPS position sentences --
//
// These put a parsed sentence (protocore_nmea0183_parse) into a position struct. The ddmm.mmmm coordinates become
// counts of 1e-7 degrees, 11 mm or less, with the sign of the hemisphere. The hhmmss.ss and ddmmyy fields split into
// their parts. Each other decimal number is a whole count of thousandths.

/** @brief Decoded GGA (fix data). */
typedef struct
{
    embed_u8 hour;        ///< UTC time of the fix
    embed_u8 minute;      ///< UTC time of the fix
    embed_u32 second_ms;  ///< seconds of that time, in thousandths
    embed_i32 lat_e7;     ///< latitude in 1e-7 degrees (+ N, - S); 0 if absent
    embed_i32 lon_e7;     ///< longitude in 1e-7 degrees (+ E, - W); 0 if absent
    embed_u8 fix_quality; ///< 0 = no fix, 1 = GPS, 2 = DGPS, ... (field 6)
    embed_u8 num_sats;    ///< satellites used in the fix
    embed_i32 hdop_milli; ///< horizontal dilution of precision, in thousandths
    embed_i32 alt_mm;     ///< altitude above mean sea level, in mm
} protocore_nmea_gga;

/** @brief Decoded RMC (recommended minimum: position + velocity + date). */
typedef struct
{
    embed_bool valid;       ///< true when the status field is 'A' (data valid), false for 'V' (warning)
    embed_u8 hour;          ///< UTC time
    embed_u8 minute;        ///< UTC time
    embed_u32 second_ms;    ///< seconds of that time, in thousandths
    embed_u8 day;           ///< UTC date (year is the 2-digit field value, 0..99)
    embed_u8 month;         ///< UTC date (year is the 2-digit field value, 0..99)
    embed_u8 year;          ///< UTC date (year is the 2-digit field value, 0..99)
    embed_i32 lat_e7;       ///< latitude in 1e-7 degrees
    embed_i32 lon_e7;       ///< longitude in 1e-7 degrees
    embed_i32 speed_mknots; ///< speed over ground, in thousandths of a knot
    embed_i32 course_mdeg;  ///< course over ground true, in thousandths of a degree
} protocore_nmea_rmc;

/**
 * @brief Decode a parsed GGA sentence into @p out. @return true iff @p m is a GGA sentence with enough
 *        fields; false (and @p out untouched) otherwise. Empty optional fields read back as 0.
 */
embed_bool protocore_nmea0183_parse_gga(const Nmea0183 *m, protocore_nmea_gga *out);

/**
 * @brief Decode a parsed RMC sentence into @p out. @return true iff @p m is an RMC sentence with enough
 *        fields; false otherwise. @c valid reflects the A/V status field (a 'V' sentence still decodes).
 */
embed_bool protocore_nmea0183_parse_rmc(const Nmea0183 *m, protocore_nmea_rmc *out);

/** @brief One satellite record from a GSV sentence. */
typedef struct
{
    embed_u8 prn;         ///< satellite PRN / id
    embed_i16 elev_deg;   ///< elevation (degrees, 0..90)
    embed_i16 azim_deg;   ///< azimuth (degrees true, 0..359)
    embed_u8 snr_db;      ///< signal-to-noise ratio (dB-Hz), valid only when @ref snr_valid
    embed_bool snr_valid; ///< false when the SNR field is blank (the satellite is not being tracked)
} protocore_nmea_gsv_sat;

/** @brief Decoded GSV (satellites in view). One sentence carries up to four satellite records; a full sky
 *  view spans @ref total_msgs sentences. */
typedef struct
{
    embed_u8 total_msgs;   ///< total GSV sentences in this cycle
    embed_u8 msg_num;      ///< this sentence's number (1-based)
    embed_u8 sats_in_view; ///< total satellites in view across the cycle
    embed_u8 sat_count;    ///< satellite records present in THIS sentence (0..4)
    protocore_nmea_gsv_sat sats[4];
} protocore_nmea_gsv;

/**
 * @brief Decode a parsed GSV sentence into @p out. @return true iff @p m is a GSV sentence with at least
 *        the 3-field header. The per-satellite records present in this sentence are filled (0..4).
 */
embed_bool protocore_nmea0183_parse_gsv(const Nmea0183 *m, protocore_nmea_gsv *out);

/** @brief Decoded ZDA (UTC time + calendar date + local zone offset). Unlike RMC this carries the full
 *  4-digit year. Thus it is the sentence to read for wall-clock time sync. */
typedef struct
{
    embed_u8 hour;         ///< UTC time
    embed_u8 minute;       ///< UTC time
    embed_u32 second_ms;   ///< seconds of that time, in thousandths
    embed_u8 day;          ///< UTC date
    embed_u8 month;        ///< UTC date
    embed_u16 year;        ///< UTC year (4-digit)
    embed_i8 zone_hours;   ///< local zone offset hours (-13..+13); 0 if the field is absent
    embed_u8 zone_minutes; ///< local zone offset minutes (0..59); 0 if the field is absent
} protocore_nmea_zda;

/**
 * @brief Decode a parsed ZDA sentence into @p out. @return true iff @p m is a ZDA sentence with at least
 *        the time / day / month / year fields; false otherwise. The zone offset reads back 0 when absent.
 */
embed_bool protocore_nmea0183_parse_zda(const Nmea0183 *m, protocore_nmea_zda *out);

/** @brief Decoded VTG (course over ground + ground speed). The course-over-ground vector complements the
 *  RMC/GGA position - it is the sentence to read for heading and speed. */
typedef struct
{
    embed_i32 course_true_mdeg; ///< course over ground true (0 if the field is absent), in thousandths of a degree
    embed_i32 course_mag_mdeg;  ///< course over ground magnetic (0 if absent), in thousandths of a degree
    embed_i32 speed_mknots;     ///< speed over ground (0 if absent), in thousandths of a knot
    embed_i32 speed_m_per_h;    ///< speed over ground (0 if absent), in meters an hour
    char mode;                  ///< NMEA 2.3+ mode indicator ('A'/'D'/'E'/'N'), or '\0' when the field is absent
} protocore_nmea_vtg;

/**
 * @brief Decode a parsed VTG sentence into @p out. @return true iff @p m is a VTG sentence with at least the
 *        course / speed fields (through the km/h unit); false otherwise. The mode reads back '\0' when absent.
 */
embed_bool protocore_nmea0183_parse_vtg(const Nmea0183 *m, protocore_nmea_vtg *out);

/** @brief Decoded GSA (GPS DOP + the satellites active in the fix). Where GSV lists satellites in view and
 *  GGA gives the fix quality, GSA gives the 2D/3D fix mode, which satellites were used, and all three DOPs. */
typedef struct
{
    char mode;            ///< selection mode: 'M' manual, 'A' automatic 2D/3D
    embed_u8 fix_type;    ///< 1 = no fix, 2 = 2D, 3 = 3D
    embed_u8 sat_count;   ///< number of satellite PRNs present (0..12)
    embed_u8 sats[12];    ///< PRNs of the satellites used in the fix
    embed_i32 pdop_milli; ///< position (3D) dilution of precision, in thousandths
    embed_i32 hdop_milli; ///< horizontal dilution of precision, in thousandths
    embed_i32 vdop_milli; ///< vertical dilution of precision, in thousandths
} protocore_nmea_gsa;

/**
 * @brief Decode a parsed GSA sentence into @p out. @return true iff @p m is a GSA sentence with the full
 *        field set (through VDOP). False otherwise. Empty PRN slots are skipped (not counted).
 */
embed_bool protocore_nmea0183_parse_gsa(const Nmea0183 *m, protocore_nmea_gsa *out);

/** @brief Decoded MWV (wind speed + angle): the standard wind-instrument sentence. */
typedef struct
{
    embed_i32 wind_angle_mdeg;  ///< wind angle, in thousandths of a degree
    char reference;             ///< 'R' relative (apparent) or 'T' true, or '\0' if the field is absent
    embed_i32 wind_speed_milli; ///< wind speed in thousandths of the unit that @ref speed_units gives
    char speed_units;           ///< 'K' km/h, 'M' m/s, 'N' knots, or '\0' if absent
    embed_bool valid;           ///< status field: true for 'A' (valid), false for 'V'
} protocore_nmea_mwv;

/**
 * @brief Decode a parsed MWV sentence into @p out. @return true iff @p m is an MWV sentence with the angle /
 *        reference / speed / units / status fields; false otherwise.
 */
embed_bool protocore_nmea0183_parse_mwv(const Nmea0183 *m, protocore_nmea_mwv *out);

/** @brief Decoded DPT (depth of water): depth relative to the transducer plus the transducer offset. */
typedef struct
{
    embed_i32 depth_mm;   ///< water depth relative to the transducer, in mm
    embed_i32 offset_mm;  ///< transducer offset: + = transducer to waterline, - = transducer to keel, in mm
    embed_bool has_range; ///< true when the optional maximum-range-scale field is present
    embed_i32 range_mm;   ///< maximum range scale in use, valid only when @ref has_range, in mm
} protocore_nmea_dpt;

/**
 * @brief Decode a parsed DPT sentence into @p out. @return true iff @p m is a DPT sentence with the depth
 *        and offset fields; false otherwise. The optional range scale sets @ref protocore_nmea_dpt::has_range.
 */
embed_bool protocore_nmea0183_parse_dpt(const Nmea0183 *m, protocore_nmea_dpt *out);

/** @brief Decoded HDG (magnetic heading + deviation + variation): the compass sentence. The deviation and
 *  variation are signed with East positive / West negative. Thus true heading = heading + deviation + variation. */
typedef struct
{
    embed_i32 heading_mdeg;   ///< magnetic sensor heading, in thousandths of a degree
    embed_i32 deviation_mdeg; ///< magnetic deviation, + East / - West; 0 if absent, in thousandths of a degree
    embed_i32 variation_mdeg; ///< magnetic variation, + East / - West; 0 if absent, in thousandths of a degree
} protocore_nmea_hdg;

/**
 * @brief Decode a parsed HDG sentence into @p out. @return true iff @p m is an HDG sentence with the heading
 *        / deviation / variation fields. False otherwise. The E/W direction fields are folded into the sign.
 */
embed_bool protocore_nmea0183_parse_hdg(const Nmea0183 *m, protocore_nmea_hdg *out);

/** @brief Decoded GLL (geographic position - latitude / longitude): position + UTC time + validity. Where
 *  GGA carries the full fix quality and RMC adds velocity, GLL is the minimal position report. */
typedef struct
{
    embed_i32 lat_e7;    ///< latitude in 1e-7 degrees (+ N, - S); 0 if absent
    embed_i32 lon_e7;    ///< longitude in 1e-7 degrees (+ E, - W); 0 if absent
    embed_u8 hour;       ///< UTC time of the position
    embed_u8 minute;     ///< UTC time of the position
    embed_u32 second_ms; ///< seconds of that time, in thousandths
    embed_bool valid;    ///< true when the status field is 'A' (data valid), false for 'V' (warning)
    char mode;           ///< FAA mode indicator (NMEA 2.3+), or '\0' if the field is absent
} protocore_nmea_gll;

/**
 * @brief Decode a parsed GLL sentence into @p out. @return true iff @p m is a GLL sentence through the
 *        status field; false otherwise. @c valid reflects the A/V status (a 'V' sentence still decodes);
 *        the FAA mode indicator is set only when the (optional, NMEA 2.3+) field is present.
 */
embed_bool protocore_nmea0183_parse_gll(const Nmea0183 *m, protocore_nmea_gll *out);

/** @brief Decoded VHW (water speed + heading): the vessel's heading and its speed through the water. Where VTG
 *  reports GPS course + speed over ground, VHW reports the heading the vessel points and its speed relative to
 *  the water (from a paddlewheel / pitot log). */
typedef struct
{
    embed_i32 heading_true_mdeg; ///< vessel heading true (0 if the field is absent), in thousandths of a degree
    embed_i32 heading_mag_mdeg;  ///< vessel heading magnetic (0 if absent), in thousandths of a degree
    embed_i32 speed_mknots;      ///< speed through the water (0 if absent), in thousandths of a knot
    embed_i32 speed_m_per_h;     ///< speed through the water (0 if absent), in meters an hour
} protocore_nmea_vhw;

/**
 * @brief Decode a parsed VHW sentence into @p out. @return true iff @p m is a VHW sentence with at least the
 *        heading / speed fields (through the km/h value); false otherwise. Empty optional fields read back 0.
 */
embed_bool protocore_nmea0183_parse_vhw(const Nmea0183 *m, protocore_nmea_vhw *out);

/** @brief Decoded VLW (distance traveled through the water): the cumulative and trip water-distance log from a
 *  paddlewheel / pitot log - the marine odometer, the through-water companion to VHW's speed. */
typedef struct
{
    embed_i32 total_water_mnm; ///< total cumulative water distance (0 if absent), in thousandths of a nautical mile
    embed_i32 trip_water_mnm;  ///< water distance since the last reset (0 if absent), in thousandths of a nautical mile
} protocore_nmea_vlw;

/**
 * @brief Decode a parsed VLW sentence into @p out. @return true iff @p m is a VLW sentence with at least the
 *        total + trip water-distance fields; false otherwise. Empty optional fields read back 0.
 */
embed_bool protocore_nmea0183_parse_vlw(const Nmea0183 *m, protocore_nmea_vlw *out);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NMEA0183

#endif // PROTOCORE_NMEA0183_H
