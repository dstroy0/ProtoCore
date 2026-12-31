// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iec60870.h
 * @brief IEC 60870-5-101 / -104 telecontrol (SCADA) codec (PROTOCORE_ENABLE_IEC60870).
 *
 * The IEC 60870-5 utility-SCADA protocol in its two common transports:
 *  - **-104** over TCP: the APCI (`68 LEN` + 4 control octets) in its I / S / U formats,
 *    carrying an ASDU. I-format transfers numbered information (send/receive sequence
 *    numbers); S-format acknowledges; U-format does STARTDT / STOPDT / TESTFR.
 *  - **-101** over serial: the FT1.2 link frames - fixed length (`10 C A CS 16`) and variable
 *    length (`68 L L 68 C A <ASDU> CS 16`, 8-bit sum checksum), with a 1-octet link address.
 *  - The shared **ASDU** header (type id, variable structure qualifier, cause of transmission,
 *    common address) and the 3-octet Information Object Address used by both.
 *
 * Typed information objects for the common type ids are provided: single-point (M_SP_NA_1), double-point
 * (M_DP_NA_1), short-float measured value (M_ME_NC_1), single command (C_SC_NA_1), and double command
 * (C_DC_NA_1), each an IOA + value + quality / qualifier descriptor.
 * The remaining per-type-id elements are the application's; this is the framing + ASDU layer with named
 * type-id / COT constants for the common ones. Pure and host-tested. Bridge an RTU / outstation onto Wi-Fi:
 * run -104 over the shipped TCP stack, or -101 over a UART through an RS-232/485 transceiver.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_IEC60870_H
#define PROTOCORE_IEC60870_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_IEC60870

EMBED_BEGIN_DECLS

#define IEC_START_104 0x68u   ///< -104 APCI start octet (also the -101 variable-frame start)
#define IEC_START_FIXED 0x10u ///< -101 fixed-length frame start octet
#define IEC_STOP 0x16u        ///< -101 frame stop octet
#define IEC104_APCI_LEN 6u    ///< -104 control field: start + length + 4 control octets

// -104 U-format control commands (octet 1).
#define IEC104_STARTDT_ACT 0x07u
#define IEC104_STARTDT_CON 0x0Bu
#define IEC104_STOPDT_ACT 0x13u
#define IEC104_STOPDT_CON 0x23u
#define IEC104_TESTFR_ACT 0x43u
#define IEC104_TESTFR_CON 0x83u

// Common ASDU type identifications (IEC 60870-5-101 ch. 7.2.1).
#define IEC_TYPE_M_SP_NA_1 1   ///< single-point information
#define IEC_TYPE_M_DP_NA_1 3   ///< double-point information
#define IEC_TYPE_M_ME_NA_1 9   ///< measured value, normalized
#define IEC_TYPE_M_ME_NB_1 11  ///< measured value, scaled
#define IEC_TYPE_M_ME_NC_1 13  ///< measured value, short float
#define IEC_TYPE_M_IT_NA_1 15  ///< integrated totals (counter)
#define IEC_TYPE_C_SC_NA_1 45  ///< single command
#define IEC_TYPE_C_DC_NA_1 46  ///< double command
#define IEC_TYPE_M_EI_NA_1 70  ///< end of initialization
#define IEC_TYPE_C_IC_NA_1 100 ///< interrogation command
#define IEC_TYPE_C_CS_NA_1 103 ///< clock synchronization command

// Common causes of transmission (COT, low 6 bits).
#define IEC_COT_PERIODIC 1
#define IEC_COT_SPONTANEOUS 3
#define IEC_COT_REQUEST 5
#define IEC_COT_ACTIVATION 6
#define IEC_COT_ACT_CON 7
#define IEC_COT_DEACTIVATION 8
#define IEC_COT_ACT_TERM 10
#define IEC_COT_INTERROGATED 20

// -101 link-layer control-field function codes (low nibble; direction/FCB/FCV in the high bits).
#define IEC_FC_RESET_LINK 0x00        ///< reset of remote link (SEND/CONFIRM)
#define IEC_FC_TEST_LINK 0x02         ///< test function for link
#define IEC_FC_USER_DATA_CONFIRM 0x03 ///< user data, confirmed
#define IEC_FC_USER_DATA_NOREPLY 0x04 ///< user data, no reply
#define IEC_FC_REQUEST_CLASS1 0x0A    ///< request class 1 data
#define IEC_FC_REQUEST_CLASS2 0x0B    ///< request class 2 data

/** @brief -104 APCI frame formats. */
EMBED_ENUM_BYTE(Iec104Format,
                IEC104_I = 0, ///< information transfer (numbered; carries an ASDU)
                IEC104_S,     ///< supervisory (acknowledge only)
                IEC104_U,     ///< unnumbered (STARTDT / STOPDT / TESTFR)
);

/** @brief A parsed -104 APCI. */
typedef struct
{
    Iec104Format format;
    embed_u16 ns;         ///< send sequence number (I-format)
    embed_u16 nr;         ///< receive sequence number (I + S formats)
    embed_u8 u_cmd;       ///< U-format command octet
    const embed_u8 *asdu; ///< ASDU slice (I-format), or nullptr
    embed_word asdu_len;
} Iec104Apci;

/** @brief A parsed ASDU header (the 6 octets before the information objects). */
typedef struct
{
    embed_u8 type_id;
    embed_bool sq;         ///< structure qualifier: elements share one base IOA
    embed_u8 count;        ///< number of information objects / elements (0..127)
    embed_bool test;       ///< COT test bit
    embed_bool negative;   ///< COT positive/negative confirm bit
    embed_u8 cot;          ///< cause of transmission (low 6 bits)
    embed_u8 orig_addr;    ///< originator address
    embed_u16 common_addr; ///< common address of the ASDU
} IecAsduHeader;

// --- IEC 60870-5-104 APCI (over TCP) ---

/** @brief Build an I-format APDU carrying @p asdu (numbered with @p ns / @p nr). */
embed_word protocore_iec104_build_i(embed_u8 *buf, embed_word cap, embed_u16 ns, embed_u16 nr, const embed_u8 *asdu,
                                    embed_word asdu_len);

/** @brief Build an S-format (supervisory) APDU acknowledging up to @p nr. */
embed_word protocore_iec104_build_s(embed_u8 *buf, embed_word cap, embed_u16 nr);

/** @brief Build a U-format APDU with command @p u_cmd (IEC104_STARTDT_ACT, ...). */
embed_word protocore_iec104_build_u(embed_u8 *buf, embed_word cap, embed_u8 u_cmd);

/** @brief Parse one -104 APDU. Fills @p out and @p consumed (the whole APDU length). */
embed_bool protocore_iec104_parse(const embed_u8 *buf, embed_word len, Iec104Apci *out, embed_word *consumed);

// --- ASDU header + Information Object Address (shared by -101 and -104) ---

/** @brief Build the 6-octet ASDU header (type id, VSQ, COT[2], common address[2]). */
embed_word protocore_iec_asdu_build_header(embed_u8 *buf, embed_word cap, const IecAsduHeader *h);

/** @brief Parse the 6-octet ASDU header; @p consumed is 6 on success. */
embed_bool protocore_iec_asdu_parse_header(const embed_u8 *buf, embed_word len, IecAsduHeader *out,
                                           embed_word *consumed);

/** @brief Write a 3-octet Information Object Address (little-endian). */
embed_word protocore_iec_put_ioa(embed_u8 *buf, embed_word cap, embed_u32 ioa);

/** @brief Read a 3-octet Information Object Address (little-endian). */
embed_u32 protocore_iec_get_ioa(const embed_u8 *p);

// --- typed information objects (the value(s) inside an ASDU, without a time tag) ---
//
// Each object is an IOA(3) followed by the type-specific value + a quality descriptor. The quality bits
// are shared: the low bit is value-specific (SPI for a single point, OV overflow for a measured value),
// and bits 4..7 are BL (blocked) / SB (substituted) / NT (not topical) / IV (invalid).

#define IEC_QUAL_OV 0x01u ///< measured-value overflow (QDS bit 0)
#define IEC_QUAL_BL 0x10u ///< blocked
#define IEC_QUAL_SB 0x20u ///< substituted
#define IEC_QUAL_NT 0x40u ///< not topical
#define IEC_QUAL_IV 0x80u ///< invalid
#define IEC_SCO_ON 0x01u  ///< single command: command state ON (SCS)
#define IEC_SCO_SE 0x80u  ///< single command: select (1) vs execute (0)

// Double-point value (DPI in a DIQ, DCS in a DCO): the low 2 bits of the octet.
#define IEC_DP_INDETERMINATE 0u   ///< indeterminate or intermediate state
#define IEC_DP_OFF 1u             ///< determined state OFF
#define IEC_DP_ON 2u              ///< determined state ON
#define IEC_DP_INDETERMINATE_3 3u ///< indeterminate state (alternate encoding)
#define IEC_DP_MASK 0x03u         ///< the DPI / DCS field occupies bits 0..1
#define IEC_DCO_SE 0x80u          ///< double command: select (1) vs execute (0)
#define IEC_DCO_QU_SHIFT 2u       ///< double command: qualifier of command (QU) occupies bits 2..6
#define IEC_DCO_QU_MASK 0x1Fu     ///< the 5-bit qualifier value (after shifting down)

// Binary counter reading (BCR) sequence-notation octet (M_IT_NA_1, type 15).
#define IEC_BCR_SQ_MASK 0x1Fu ///< the 5-bit sequence number occupies bits 0..4
#define IEC_BCR_CY 0x20u      ///< counter overflow (carry) occurred since the last reading
#define IEC_BCR_CA 0x40u      ///< counter was adjusted since the last reading
#define IEC_BCR_IV 0x80u      ///< the counter reading is invalid

/**
 * @brief Build a single-point information object (M_SP_NA_1, type 1): IOA(3) + SIQ(1).
 * @param buf      the destination buffer.
 * @param cap      the capacity of @p buf, in bytes.
 * @param ioa      the information object address (IOA). The object holds it in 3 octets, the least significant octet
 * first.
 * @param on       the single-point value (SPI bit).
 * @param quality  the quality flags (IEC_QUAL_BL / _SB / _NT / _IV; the low bits are ignored).
 * @return 4 on success, 0 on overflow / a null buffer.
 */
embed_word protocore_iec_io_build_sp(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_bool on, embed_u8 quality);

/** @brief Parse a single-point information object into its IOA, value, and quality flags. False if < 4 octets. */
embed_bool protocore_iec_io_parse_sp(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_bool *on,
                                     embed_u8 *quality);

/**
 * @brief Build a short-float measured-value object (M_ME_NC_1, type 13): IOA(3) + IEEE-754 float(4, LE) + QDS(1).
 * @param bits the 32 bits of the IEEE-754 single.
 * @return 8 on success, 0 on overflow / a null buffer.
 */
embed_word protocore_iec_io_build_float(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_u32 bits, embed_u8 qds);

/** @brief Parse a short-float measured-value object into its IOA, the 32 bits of its value, and quality byte. False if
 * < 8 octets. */
embed_bool protocore_iec_io_parse_float(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_u32 *bits,
                                        embed_u8 *qds);

/**
 * @brief Build a scaled measured-value object (M_ME_NB_1, type 11): IOA(3) + SVA(2, signed 16-bit LE) + QDS(1).
 *        The scaled value is a raw signed integer the receiver rescales by its engineering range.
 * @return 6 on success, 0 on overflow / a null buffer.
 */
embed_word protocore_iec_io_build_scaled(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_i16 value, embed_u8 qds);

/** @brief Parse a scaled measured-value object into its IOA, signed value, and quality byte. False if < 6 octets. */
embed_bool protocore_iec_io_parse_scaled(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_i16 *value,
                                         embed_u8 *qds);

/**
 * @brief Build a normalized measured-value object (M_ME_NA_1, type 9): IOA(3) + NVA(2, signed 16-bit LE) +
 *        QDS(1). @p value counts steps of 1/32768. Thus -32768 is -1, and 32767 is the largest value below +1.
 * @return 6 on success, 0 on overflow / a null buffer.
 */
embed_word protocore_iec_io_build_normalized(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_i16 value,
                                             embed_u8 qds);

/** @brief Parse a normalized measured-value object into its IOA, its value in steps of 1/32768, and the
 *  quality byte. False if < 6 octets. */
embed_bool protocore_iec_io_parse_normalized(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_i16 *value,
                                             embed_u8 *qds);

/**
 * @brief Build an integrated-totals object (M_IT_NA_1, type 15): IOA(3) + BCR(5) = a signed 32-bit counter
 *        value (LE, two's complement) followed by a sequence-notation octet (the 5-bit sequence number in
 *        IEC_BCR_SQ_MASK plus the IEC_BCR_CY / _CA / _IV flags). The counter reading is the metering (energy /
 *        pulse total) companion to the measured values.
 * @return 8 on success, 0 on overflow / a null buffer.
 */
embed_word protocore_iec_io_build_counter(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_i32 value, embed_u8 seq);

/** @brief Parse an integrated-totals object into its IOA, the signed counter value, and the raw sequence-notation
 *  octet (test it with IEC_BCR_SQ_MASK / _CY / _CA / _IV). False if < 8 octets. */
embed_bool protocore_iec_io_parse_counter(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_i32 *value,
                                          embed_u8 *seq);

/**
 * @brief Build a single command object (C_SC_NA_1, type 45): IOA(3) + SCO(1).
 * @param buf     the destination buffer.
 * @param cap     the capacity of @p buf, in bytes.
 * @param ioa     the information object address (IOA). The object holds it in 3 octets, the least significant octet
 * first.
 * @param on      the commanded state (SCS bit).
 * @param select  true for a select, false for an execute (S/E bit).
 * @return 4 on success, 0 on overflow / a null buffer.
 */
embed_word protocore_iec_io_build_sc(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_bool on, embed_bool select);

/** @brief Parse a single command object into its IOA, commanded state, and select/execute flag. False if < 4. */
embed_bool protocore_iec_io_parse_sc(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_bool *on,
                                     embed_bool *select);

/**
 * @brief Build a double-point information object (M_DP_NA_1, type 3): IOA(3) + DIQ(1).
 * @param buf      the destination buffer.
 * @param cap      the capacity of @p buf, in bytes.
 * @param ioa      the information object address (IOA). The object holds it in 3 octets, the least significant octet
 * first.
 * @param dpi      the 2-bit double-point value (IEC_DP_OFF / _ON / _INDETERMINATE).
 * @param quality  the quality flags (IEC_QUAL_BL / _SB / _NT / _IV; other bits are ignored).
 * @return 4 on success, 0 on overflow / a null buffer.
 */
embed_word protocore_iec_io_build_dp(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_u8 dpi, embed_u8 quality);

/** @brief Parse a double-point information object into its IOA, 2-bit value, and quality flags. False if < 4. */
embed_bool protocore_iec_io_parse_dp(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_u8 *dpi,
                                     embed_u8 *quality);

/**
 * @brief Build a double command object (C_DC_NA_1, type 46): IOA(3) + DCO(1).
 * @param buf     the destination buffer.
 * @param cap     the capacity of @p buf, in bytes.
 * @param ioa     the information object address (IOA). The object holds it in 3 octets, the least significant octet
 * first.
 * @param dcs     the 2-bit double command state (IEC_DP_OFF / _ON).
 * @param qu      the 5-bit qualifier of command (QU).
 * @param select  true for a select, false for an execute (S/E bit).
 * @return 4 on success, 0 on overflow / a null buffer.
 */
embed_word protocore_iec_io_build_dc(embed_u8 *buf, embed_word cap, embed_u32 ioa, embed_u8 dcs, embed_u8 qu,
                                     embed_bool select);

/** @brief Parse a double command object into its IOA, 2-bit state, qualifier, and select/execute flag. False if < 4. */
embed_bool protocore_iec_io_parse_dc(const embed_u8 *buf, embed_word len, embed_u32 *ioa, embed_u8 *dcs, embed_u8 *qu,
                                     embed_bool *select);

// --- IEC 60870-5-101 FT1.2 link frames (over serial) ---

/** @brief Build a fixed-length frame: 10 C A CS 16 (1-octet link address). */
embed_word protocore_iec101_build_fixed(embed_u8 *buf, embed_word cap, embed_u8 control, embed_u8 addr);

/** @brief Build a variable-length frame: 68 L L 68 C A `<asdu>` CS 16 (1-octet link address). */
embed_word protocore_iec101_build_variable(embed_u8 *buf, embed_word cap, embed_u8 control, embed_u8 addr,
                                           const embed_u8 *asdu, embed_u8 asdu_len);

/** @brief A parsed -101 FT1.2 frame. */
typedef struct
{
    embed_bool fixed;     ///< true => fixed-length frame (no ASDU)
    embed_u8 control;     ///< link control field
    embed_u8 addr;        ///< link address
    const embed_u8 *asdu; ///< ASDU slice (variable frame), or nullptr
    embed_u8 asdu_len;
} Iec101Frame;

/** @brief Parse one -101 FT1.2 frame (validates start/stop, doubled length, sum checksum). */
embed_bool protocore_iec101_parse(const embed_u8 *buf, embed_word len, Iec101Frame *out, embed_word *consumed);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IEC60870

#endif // PROTOCORE_IEC60870_H
