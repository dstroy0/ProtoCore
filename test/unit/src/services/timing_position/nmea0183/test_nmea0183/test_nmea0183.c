// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NMEA 0183 sentence codec (services/timing_position/nmea0183/nmea0183.h).
//
// NMEA 0183 itself is not a public document. Thus the sentences below are the complete worked examples
// published in the gpsd NMEA reference (gpsd.gitlab.io/gpsd/NMEA.html), each carrying the checksum
// its own publisher computed. test_published_sentence_checksums is the load-bearing case: it accepts
// every published sentence and rejects each one with a single character changed, which pins the
// checksum rule ("the 8-bit XOR of all characters in the sentence, excluding the '$' and '*'") to
// values this code had no part in producing. Two of them are also folded by hand in the comments so
// a reader can audit the rule without trusting the source: $INDPT,2.3,0.0*46 and
// $GPZDA,160012.71,11,03,2004,-1,00*7D.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/timing_position/nmea0183/nmea0183.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// The published sentences. Trailing empty fields never change the checksum, since ',' is XORed in
// and cancels in pairs.
static const char *const GGA = "$GNGGA,001043.00,4404.14036,N,12118.85961,W,1,12,0.98,1113.0,M,-21.3,M,,*47";
static const char *const RMC = "$GNRMC,001031.00,A,4404.13993,N,12118.86023,W,0.146,,100117,,,A*7B";
static const char *const GSV = "$GPGSV,3,1,11,03,03,111,00,04,15,270,00,06,01,010,00,13,06,292,00*74";
static const char *const ZDA = "$GPZDA,160012.71,11,03,2004,-1,00*7D";
static const char *const VTG = "$GPVTG,220.86,T,,M,2.550,N,4.724,K,A*34";
static const char *const GSA = "$GNGSA,A,3,80,71,73,79,69,,,,,,,,1.83,1.09,1.47*17";
static const char *const GLL = "$GNGLL,4404.14012,N,12118.85993,W,001037.00,A,A*67";
static const char *const DPT = "$INDPT,2.3,0.0*46";

static const char *const PUBLISHED[8] = {GGA, RMC, GSV, ZDA, VTG, GSA, GLL, DPT};

static embed_bool parse(const char *s, Nmea0183 *out)
{
    return protocore_nmea0183_parse(s, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX),
                                    out);
}

// The load-bearing case: every published sentence validates, and every single-character edit of one
// breaks it. Editing a body character changes the computed XOR; editing a checksum digit changes the
// declared one.
void test_published_sentence_checksums(void)
{
    for (unsigned i = 0; i < 8; i++)
    {
        Nmea0183 m;
        TEST_ASSERT_TRUE_MESSAGE(parse(PUBLISHED[i], &m), PUBLISHED[i]);
    }

    char edit[128];
    for (unsigned i = 0; i < 8; i++)
    {
        const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (PUBLISHED[i]), .cap = MMGR_CARCER_MAX);
        for (embed_word k = 1; k < n; k++)
        {
            if (PUBLISHED[i][k] == '*')
            {
                continue; // moving the delimiter is a framing change, not a checksum one
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (edit), .src = (PUBLISHED[i]), .bytes = (n + 1));
            edit[k] = (edit[k] == '0') ? '1' : '0';
            Nmea0183 m;
            TEST_ASSERT_FALSE_MESSAGE(parse(edit, &m), edit);
        }
    }
}

// The checksum rule folded by hand over the shortest published sentence:
//
// ```
//   'I'^'N' = 49^4E = 07;  ^'D' = 43;  ^'P' = 13;  ^'T' = 47;  ^',' = 6B;  ^'2' = 59;
//   ^'.'    = 77;          ^'3' = 44;  ^',' = 68;  ^'0' = 58;  ^'.' = 76;  ^'0' = 46
// ```
//
// which is the *46 the sentence declares.
void test_checksum_is_the_xor_of_the_body(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x46, protocore_nmea0183_checksum("INDPT,2.3,0.0", 13));

    // $GPZDA,160012.71,11,03,2004,-1,00*7D, folded the same way, lands on 7D.
    TEST_ASSERT_EQUAL_HEX8(0x7D, protocore_nmea0183_checksum("GPZDA,160012.71,11,03,2004,-1,00", 32));

    // An empty body XORs to 0, and one character to itself.
    TEST_ASSERT_EQUAL_HEX8(0x00, protocore_nmea0183_checksum("", 0));
    TEST_ASSERT_EQUAL_HEX8(0x41, protocore_nmea0183_checksum("A", 1));
    // A character folded in twice cancels: XOR is its own inverse.
    TEST_ASSERT_EQUAL_HEX8(0x00, protocore_nmea0183_checksum("AA", 2));
    TEST_ASSERT_EQUAL_HEX8(protocore_nmea0183_checksum("AB", 2), protocore_nmea0183_checksum("BA", 2));
}

// A built sentence is "$" + body + "*HH" + CR LF, and parsing it back gives the body's fields.
void test_build_frames_the_body(void)
{
    char buf[96];
    embed_word n = protocore_nmea0183_build(buf, EMBED_SIZEOF(buf), "INDPT,2.3,0.0");
    TEST_ASSERT_EQUAL_UINT32(
        (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("$INDPT,2.3,0.0*46\r\n"), .cap = MMGR_CARCER_MAX),
        (embed_u32)n);
    TEST_ASSERT_EQUAL_STRING("$INDPT,2.3,0.0*46\r\n", buf);

    // The build of every published sentence's body reproduces that sentence.
    for (unsigned i = 0; i < 8; i++)
    {
        const char *star = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (PUBLISHED[i]),
                                                              .cap = MMGR_CARCER_MAX, .byte = (embed_u8)('*')));
        char body[128];
        embed_word blen = (embed_word)(star - PUBLISHED[i] - 1);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (body), .src = (PUBLISHED[i] + 1), .bytes = (blen));
        body[blen] = '\0';

        char out[160];
        TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)protocore_nmea0183_build(out, EMBED_SIZEOF(out), body));
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(
            PUBLISHED[i], out, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (PUBLISHED[i]), .cap = MMGR_CARCER_MAX),
            PUBLISHED[i]);
        TEST_ASSERT_EQUAL_CHAR(
            '\r', out[EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (PUBLISHED[i]), .cap = MMGR_CARCER_MAX)]);
        TEST_ASSERT_EQUAL_CHAR(
            '\n', out[EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (PUBLISHED[i]), .cap = MMGR_CARCER_MAX) + 1]);
    }

    // A buffer too small for the framed sentence writes nothing and not a truncated one.
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_nmea0183_build(buf, 8, "INDPT,2.3,0.0"));
}

// Field 0 is the 5-character address; the talker is its first two characters and the sentence type
// the last three.
void test_address_splits_into_talker_and_type(void)
{
    Nmea0183 m;
    TEST_ASSERT_TRUE(parse(GGA, &m));
    TEST_ASSERT_EQUAL_STRING("GN", m.talker);
    TEST_ASSERT_EQUAL_STRING("GGA", m.type);
    TEST_ASSERT_EQUAL_MEMORY("GNGGA", m.fields[0], 5);
    TEST_ASSERT_EQUAL_UINT8(5, m.field_len[0]);

    TEST_ASSERT_TRUE(parse(DPT, &m));
    TEST_ASSERT_EQUAL_STRING("IN", m.talker);
    TEST_ASSERT_EQUAL_STRING("DPT", m.type);
    TEST_ASSERT_EQUAL_UINT8(3, m.field_count); // address + depth + offset
}

// Commas separate fields and an empty field is a zero-length one, not a missing one: the GSA
// sentence has eight blank satellite slots between its PRNs and its DOPs.
void test_empty_fields_are_counted(void)
{
    Nmea0183 m;
    TEST_ASSERT_TRUE(parse(GSA, &m));
    TEST_ASSERT_EQUAL_UINT8(18, m.field_count); // address + 17 data fields
    TEST_ASSERT_EQUAL_UINT8(0, m.field_len[8]); // the first blank PRN slot
    TEST_ASSERT_EQUAL_UINT8(4, m.field_len[15]);
    TEST_ASSERT_EQUAL_MEMORY("1.83", m.fields[15], 4);

    long v = 0;
    TEST_ASSERT_FALSE(protocore_nmea0183_field_int(&m, 8, &v)); // empty is not a number
    TEST_ASSERT_TRUE(protocore_nmea0183_field_int(&m, 2, &v));
    TEST_ASSERT_EQUAL_INT32(3, (embed_i32)v); // 3D fix
    embed_i64 f = 0;
    TEST_ASSERT_TRUE(protocore_nmea0183_field_fixed(&m, 16, 3u, &f));
    TEST_ASSERT_EQUAL_INT64(1090, f);
    TEST_ASSERT_FALSE(protocore_nmea0183_field_fixed(&m, m.field_count, 3u, &f)); // past the end
}

// A sentence must start with '$' or '!', must carry a '*HH' checksum, and must have two hex digits
// there. Anything else is not a sentence.
void test_framing_is_enforced(void)
{
    Nmea0183 m;
    TEST_ASSERT_FALSE(parse("GNGGA,001043.00*47", &m)); // no start delimiter
    TEST_ASSERT_FALSE(parse("$INDPT,2.3,0.0", &m));     // no checksum
    TEST_ASSERT_FALSE(parse("$INDPT,2.3,0.0*4", &m));   // one checksum digit
    TEST_ASSERT_FALSE(parse("$INDPT,2.3,0.0*4G", &m));  // not hex
    TEST_ASSERT_FALSE(parse("$", &m));
    TEST_ASSERT_FALSE(parse("", &m));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse(
        DPT, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (DPT), .cap = MMGR_CARCER_MAX), EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse(EMBED_NULL, 8, &m));

    // A NUL adds nothing to the XOR. Thus the checksum 46 still matches with a NUL in the body. The search for the '*'
    // stops at the NUL, and the parse refuses the sentence.
    static const char WITH_NUL[] = "$INDPT,2.3\0,0.0*46";
    TEST_ASSERT_FALSE(protocore_nmea0183_parse(WITH_NUL, EMBED_SIZEOF(WITH_NUL) - 1u, &m));

    // '!' is the AIS-encapsulation delimiter and is accepted; the checksum rule is unchanged.
    char ais[32];
    embed_word n = protocore_nmea0183_build(ais, EMBED_SIZEOF(ais), "INDPT,2.3,0.0");
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n);
    ais[0] = '!';
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(ais, n, &m));
    TEST_ASSERT_EQUAL_STRING("DPT", m.type);

    // Lowercase hex in the checksum is the same value.
    TEST_ASSERT_TRUE(parse("$INDPT,2.3,0.0*46", &m));
    TEST_ASSERT_TRUE(parse("$GNGLL,4404.14012,N,12118.85993,W,001037.00,A,A*67", &m));
}

// GGA: hhmmss.ss time, ddmm.mmmm coordinates hemisphere-adjusted into signed decimal degrees, fix
// quality, satellite count, HDOP and altitude.
//   4404.14036 N -> 44 + 4.14036/60   =  44.0690060
//   12118.85961 W -> -(121 + 18.85961/60) = -121.3143268
void test_gga_decodes_the_published_fix(void)
{
    Nmea0183 m;
    protocore_nmea_gga g;
    TEST_ASSERT_TRUE(parse(GGA, &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gga(&m, &g));
    TEST_ASSERT_EQUAL_UINT8(0, g.hour);
    TEST_ASSERT_EQUAL_UINT8(10, g.minute);
    TEST_ASSERT_EQUAL_UINT32(43000u, g.second_ms);
    TEST_ASSERT_EQUAL_INT32(440690060, g.lat_e7);
    TEST_ASSERT_EQUAL_INT32(-1213143268, g.lon_e7);
    TEST_ASSERT_EQUAL_UINT8(1, g.fix_quality);
    TEST_ASSERT_EQUAL_UINT8(12, g.num_sats);
    TEST_ASSERT_EQUAL_INT32(980, g.hdop_milli);
    TEST_ASSERT_EQUAL_INT32(1113000, g.alt_mm);

    // A GGA decoder refuses a sentence that is not a GGA.
    TEST_ASSERT_TRUE(parse(RMC, &m));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_gga(&m, &g));
}

// RMC: status, position, speed, course and the ddmmyy date.
void test_rmc_decodes_the_published_fix(void)
{
    Nmea0183 m;
    protocore_nmea_rmc r;
    TEST_ASSERT_TRUE(parse(RMC, &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_rmc(&m, &r));
    TEST_ASSERT_TRUE(r.valid); // status 'A'
    TEST_ASSERT_EQUAL_UINT8(0, r.hour);
    TEST_ASSERT_EQUAL_UINT8(10, r.minute);
    TEST_ASSERT_EQUAL_UINT32(31000u, r.second_ms);
    TEST_ASSERT_EQUAL_INT32(440689988, r.lat_e7);   // 44 + 4.13993/60
    TEST_ASSERT_EQUAL_INT32(-1213143372, r.lon_e7); // -(121 + 18.86023/60)
    TEST_ASSERT_EQUAL_INT32(146, r.speed_mknots);
    TEST_ASSERT_EQUAL_UINT8(10, r.day); // 100117 = 10 Jan 2017
    TEST_ASSERT_EQUAL_UINT8(1, r.month);
    TEST_ASSERT_EQUAL_UINT8(17, r.year);
}

// GSV: the cycle header plus up to four satellite records, each PRN / elevation / azimuth / SNR.
void test_gsv_decodes_the_published_sky_view(void)
{
    Nmea0183 m;
    protocore_nmea_gsv g;
    TEST_ASSERT_TRUE(parse(GSV, &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gsv(&m, &g));
    TEST_ASSERT_EQUAL_UINT8(3, g.total_msgs);
    TEST_ASSERT_EQUAL_UINT8(1, g.msg_num);
    TEST_ASSERT_EQUAL_UINT8(11, g.sats_in_view);
    TEST_ASSERT_EQUAL_UINT8(4, g.sat_count);

    TEST_ASSERT_EQUAL_UINT8(3, g.sats[0].prn);
    TEST_ASSERT_EQUAL_INT16(3, g.sats[0].elev_deg);
    TEST_ASSERT_EQUAL_INT16(111, g.sats[0].azim_deg);
    TEST_ASSERT_EQUAL_UINT8(4, g.sats[1].prn);
    TEST_ASSERT_EQUAL_INT16(15, g.sats[1].elev_deg);
    TEST_ASSERT_EQUAL_INT16(270, g.sats[1].azim_deg);
    TEST_ASSERT_EQUAL_UINT8(13, g.sats[3].prn);
    TEST_ASSERT_EQUAL_INT16(292, g.sats[3].azim_deg);
}

// ZDA carries the four-digit year and a signed local-zone offset, which is why it is the sentence a
// clock synchronizes from.
void test_zda_decodes_the_published_time(void)
{
    Nmea0183 m;
    protocore_nmea_zda z;
    TEST_ASSERT_TRUE(parse(ZDA, &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_zda(&m, &z));
    TEST_ASSERT_EQUAL_UINT8(16, z.hour);
    TEST_ASSERT_EQUAL_UINT8(0, z.minute);
    TEST_ASSERT_EQUAL_UINT32(12710u, z.second_ms);
    TEST_ASSERT_EQUAL_UINT8(11, z.day);
    TEST_ASSERT_EQUAL_UINT8(3, z.month);
    TEST_ASSERT_EQUAL_UINT16(2004, z.year);
    TEST_ASSERT_EQUAL_INT8(-1, z.zone_hours);
    TEST_ASSERT_EQUAL_UINT8(0, z.zone_minutes);
}

// VTG: course true and magnetic, then speed in knots and km/h with their unit letters. The magnetic
// course field is blank here, which must read back as 0 and not failing the decode.
void test_vtg_decodes_the_published_course(void)
{
    Nmea0183 m;
    protocore_nmea_vtg v;
    TEST_ASSERT_TRUE(parse(VTG, &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_vtg(&m, &v));
    TEST_ASSERT_EQUAL_INT32(220860, v.course_true_mdeg);
    TEST_ASSERT_EQUAL_INT32(0, v.course_mag_mdeg);
    TEST_ASSERT_EQUAL_INT32(2550, v.speed_mknots);
    TEST_ASSERT_EQUAL_INT32(4724, v.speed_m_per_h);
    TEST_ASSERT_EQUAL_CHAR('A', v.mode);
}

// GSA: selection mode, fix type, the PRNs actually used, and the three DOPs. The blank PRN slots are
// skipped and not counted as satellites.
void test_gsa_decodes_the_published_fix_set(void)
{
    Nmea0183 m;
    protocore_nmea_gsa g;
    TEST_ASSERT_TRUE(parse(GSA, &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gsa(&m, &g));
    TEST_ASSERT_EQUAL_CHAR('A', g.mode);
    TEST_ASSERT_EQUAL_UINT8(3, g.fix_type); // 3D
    TEST_ASSERT_EQUAL_UINT8(5, g.sat_count);
    TEST_ASSERT_EQUAL_UINT8(80, g.sats[0]);
    TEST_ASSERT_EQUAL_UINT8(71, g.sats[1]);
    TEST_ASSERT_EQUAL_UINT8(73, g.sats[2]);
    TEST_ASSERT_EQUAL_UINT8(79, g.sats[3]);
    TEST_ASSERT_EQUAL_UINT8(69, g.sats[4]);
    TEST_ASSERT_EQUAL_INT32(1830, g.pdop_milli);
    TEST_ASSERT_EQUAL_INT32(1090, g.hdop_milli);
    TEST_ASSERT_EQUAL_INT32(1470, g.vdop_milli);
}

// GLL is the minimal position report: coordinates, time, status, and the NMEA 2.3 mode indicator.
void test_gll_decodes_the_published_position(void)
{
    Nmea0183 m;
    protocore_nmea_gll g;
    TEST_ASSERT_TRUE(parse(GLL, &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gll(&m, &g));
    TEST_ASSERT_EQUAL_INT32(440690020, g.lat_e7);   // 44 + 4.14012/60
    TEST_ASSERT_EQUAL_INT32(-1213143322, g.lon_e7); // -(121 + 18.85993/60)
    TEST_ASSERT_EQUAL_UINT8(0, g.hour);
    TEST_ASSERT_EQUAL_UINT8(10, g.minute);
    TEST_ASSERT_EQUAL_UINT32(37000u, g.second_ms);
    TEST_ASSERT_TRUE(g.valid);
    TEST_ASSERT_EQUAL_CHAR('A', g.mode);
}

// DPT: depth below the transducer and the transducer offset, with the range scale optional.
void test_dpt_decodes_the_published_depth(void)
{
    Nmea0183 m;
    protocore_nmea_dpt d;
    TEST_ASSERT_TRUE(parse(DPT, &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_dpt(&m, &d));
    TEST_ASSERT_EQUAL_INT32(2300, d.depth_mm);
    TEST_ASSERT_EQUAL_INT32(0, d.offset_mm);
    TEST_ASSERT_FALSE(d.has_range);

    char with_range[64];
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_nmea0183_build(with_range, EMBED_SIZEOF(with_range), "INDPT,12.5,-0.5,200.0"));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(
        with_range, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (with_range), .cap = MMGR_CARCER_MAX), &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_dpt(&m, &d));
    TEST_ASSERT_EQUAL_INT32(12500, d.depth_mm);
    TEST_ASSERT_EQUAL_INT32(-500, d.offset_mm);
    TEST_ASSERT_TRUE(d.has_range);
    TEST_ASSERT_EQUAL_INT32(200000, d.range_mm);
}

// The instrument sentences the standard templates but gpsd prints no complete example for: built
// through this codec's own framing and read back. Thus the field order and the sign folding of the
// E/W direction letters are still checked end to end.
void test_instrument_sentences_round_trip(void)
{
    char buf[96];
    Nmea0183 m;

    // MWV: angle, reference, speed, units, status.
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_nmea0183_build(buf, EMBED_SIZEOF(buf), "WIMWV,214.8,R,0.1,K,A"));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(
        buf, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), &m));
    protocore_nmea_mwv w;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_mwv(&m, &w));
    TEST_ASSERT_EQUAL_INT32(214800, w.wind_angle_mdeg);
    TEST_ASSERT_EQUAL_CHAR('R', w.reference);
    TEST_ASSERT_EQUAL_INT32(100, w.wind_speed_milli);
    TEST_ASSERT_EQUAL_CHAR('K', w.speed_units);
    TEST_ASSERT_TRUE(w.valid);

    // HDG: heading, deviation E/W, variation E/W. East is positive, West negative. Thus a westerly
    // variation of 3.5 reads back as -3.5.
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_nmea0183_build(buf, EMBED_SIZEOF(buf), "HCHDG,98.3,2.0,E,3.5,W"));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(
        buf, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), &m));
    protocore_nmea_hdg h;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_hdg(&m, &h));
    TEST_ASSERT_EQUAL_INT32(98300, h.heading_mdeg);
    TEST_ASSERT_EQUAL_INT32(2000, h.deviation_mdeg);
    TEST_ASSERT_EQUAL_INT32(-3500, h.variation_mdeg);

    // VHW: heading true / magnetic, then speed in knots and km/h.
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_nmea0183_build(buf, EMBED_SIZEOF(buf), "VWVHW,100.0,T,102.0,M,5.5,N,10.2,K"));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(
        buf, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), &m));
    protocore_nmea_vhw v;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_vhw(&m, &v));
    TEST_ASSERT_EQUAL_INT32(100000, v.heading_true_mdeg);
    TEST_ASSERT_EQUAL_INT32(102000, v.heading_mag_mdeg);
    TEST_ASSERT_EQUAL_INT32(5500, v.speed_mknots);
    TEST_ASSERT_EQUAL_INT32(10200, v.speed_m_per_h);

    // VLW: cumulative and trip water distance.
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_nmea0183_build(buf, EMBED_SIZEOF(buf), "VWVLW,1234.5,N,12.3,N"));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(
        buf, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), &m));
    protocore_nmea_vlw l;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_vlw(&m, &l));
    TEST_ASSERT_EQUAL_INT32(1234500, l.total_water_mnm);
    TEST_ASSERT_EQUAL_INT32(12300, l.trip_water_mnm);
}

// Every typed decoder refuses a sentence of the wrong type and not reading another sentence's
// fields as its own.
void test_typed_decoders_check_the_sentence_type(void)
{
    Nmea0183 m;
    TEST_ASSERT_TRUE(parse(DPT, &m));

    protocore_nmea_gga gga;
    protocore_nmea_rmc rmc;
    protocore_nmea_gsv gsv;
    protocore_nmea_zda zda;
    protocore_nmea_vtg vtg;
    protocore_nmea_gsa gsa;
    protocore_nmea_gll gll;
    protocore_nmea_mwv mwv;
    protocore_nmea_hdg hdg;
    protocore_nmea_vhw vhw;
    protocore_nmea_vlw vlw;
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_gga(&m, &gga));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_rmc(&m, &rmc));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_gsv(&m, &gsv));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_zda(&m, &zda));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_vtg(&m, &vtg));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_gsa(&m, &gsa));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_gll(&m, &gll));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_mwv(&m, &mwv));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_hdg(&m, &hdg));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_vhw(&m, &vhw));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_vlw(&m, &vlw));

    // A GGA truncated before its altitude no longer has the fields the decoder needs.
    char shortgga[64];
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_nmea0183_build(shortgga, EMBED_SIZEOF(shortgga), "GNGGA,001043.00"));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(
        shortgga, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (shortgga), .cap = MMGR_CARCER_MAX), &m));
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_gga(&m, &gga));
}

// The southern and eastern hemispheres take the opposite sign to the published northern / western
// example, which is what the hemisphere letter is for.
void test_hemisphere_letters_set_the_sign(void)
{
    char buf[96];
    Nmea0183 m;
    protocore_nmea_gga g;

    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_nmea0183_build(buf, EMBED_SIZEOF(buf),
                                               "GPGGA,123519,4807.038,S,01131.000,E,1,08,0.9,545.4,M,,M,,"));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(
        buf, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gga(&m, &g));
    TEST_ASSERT_EQUAL_INT32(-481173000, g.lat_e7); // -(48 + 7.038/60)
    TEST_ASSERT_EQUAL_INT32(115166667, g.lon_e7);  // 11 + 31.000/60
    TEST_ASSERT_EQUAL_UINT8(12, g.hour);
    TEST_ASSERT_EQUAL_UINT8(35, g.minute);
    TEST_ASSERT_EQUAL_UINT32(19000u, g.second_ms);

    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_nmea0183_build(buf, EMBED_SIZEOF(buf),
                                               "GPGGA,123519,4807.038,N,01131.000,W,1,08,0.9,545.4,M,,M,,"));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse(
        buf, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), &m));
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gga(&m, &g));
    TEST_ASSERT_EQUAL_INT32(481173000, g.lat_e7);
    TEST_ASSERT_EQUAL_INT32(-115166667, g.lon_e7);
}

// The sentence that make_sentence() builds. The fields of a parsed sentence point into it.
static char s_sentence[256];

// The parsed sentence of @p body.
static Nmea0183 make_sentence(const char *body)
{
    Nmea0183 m;
    TEST_ASSERT_GREATER_THAN_size_t(0u, protocore_nmea0183_build(s_sentence, EMBED_SIZEOF(s_sentence), body));
    TEST_ASSERT_TRUE_MESSAGE(parse(s_sentence, &m), body);
    return m;
}

// Each decoder refuses a null sentence, a null result, and a sentence of its type with a field too few.
#define REFUSES(parse_, type_, short_)                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        type_ result;                                                                                                  \
        const Nmea0183 sentence = make_sentence(short_);                                                               \
        TEST_ASSERT_FALSE(parse_(EMBED_NULL, &result));                                                                \
        TEST_ASSERT_FALSE(parse_(&sentence, EMBED_NULL));                                                              \
        TEST_ASSERT_FALSE(parse_(&sentence, &result));                                                                 \
    } while (0)

void test_each_decoder_refuses_a_null_and_a_short_sentence(void)
{
    REFUSES(protocore_nmea0183_parse_gga, protocore_nmea_gga, "GPGGA,,,,,,,,");
    REFUSES(protocore_nmea0183_parse_rmc, protocore_nmea_rmc, "GPRMC,,,,,,,,");
    REFUSES(protocore_nmea0183_parse_gsv, protocore_nmea_gsv, "GPGSV,,");
    REFUSES(protocore_nmea0183_parse_zda, protocore_nmea_zda, "GPZDA,,,");
    REFUSES(protocore_nmea0183_parse_vtg, protocore_nmea_vtg, "GPVTG,,,,,,,");
    REFUSES(protocore_nmea0183_parse_gsa, protocore_nmea_gsa, "GPGSA,,,,,,,,,,,,,,,,");
    REFUSES(protocore_nmea0183_parse_mwv, protocore_nmea_mwv, "WIMWV,,,,");
    REFUSES(protocore_nmea0183_parse_dpt, protocore_nmea_dpt, "INDPT,");
    REFUSES(protocore_nmea0183_parse_hdg, protocore_nmea_hdg, "HCHDG,,,,");
    REFUSES(protocore_nmea0183_parse_gll, protocore_nmea_gll, "GPGLL,,,,,");
    REFUSES(protocore_nmea0183_parse_vhw, protocore_nmea_vhw, "VWVHW,,,,,,");
    REFUSES(protocore_nmea0183_parse_vlw, protocore_nmea_vlw, "VWVLW,,");
}

// A receiver with no fix sends its fields empty. Each value then stays at zero.
void test_empty_fields_decode_as_zero(void)
{
    Nmea0183 m = make_sentence("GPGGA,,,,,,,,,");
    protocore_nmea_gga gga;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gga(&m, &gga));
    TEST_ASSERT_EQUAL_UINT8(0u, gga.hour);
    TEST_ASSERT_EQUAL_UINT8(0u, gga.fix_quality);
    TEST_ASSERT_EQUAL_UINT8(0u, gga.num_sats);
    TEST_ASSERT_EQUAL_INT32(0, gga.lat_e7);

    m = make_sentence("GPRMC,,,,,,,,,");
    protocore_nmea_rmc rmc;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_rmc(&m, &rmc));
    TEST_ASSERT_FALSE(rmc.valid);
    TEST_ASSERT_EQUAL_UINT8(0u, rmc.day);
    TEST_ASSERT_EQUAL_INT32(0, rmc.lon_e7);

    m = make_sentence("GPGSV,,,,,,,");
    protocore_nmea_gsv gsv;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gsv(&m, &gsv));
    TEST_ASSERT_EQUAL_UINT8(0u, gsv.total_msgs);
    TEST_ASSERT_EQUAL_UINT8(1u, gsv.sat_count);
    TEST_ASSERT_EQUAL_UINT8(0u, gsv.sats[0].prn);
    TEST_ASSERT_FALSE(gsv.sats[0].snr_valid);

    m = make_sentence("GPZDA,,,,");
    protocore_nmea_zda zda;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_zda(&m, &zda));
    TEST_ASSERT_EQUAL_UINT16(0u, zda.year);
    TEST_ASSERT_EQUAL_INT8(0, zda.zone_hours);

    m = make_sentence("GPGSA,,,,,,,,,,,,,,,,,");
    protocore_nmea_gsa gsa;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gsa(&m, &gsa));
    TEST_ASSERT_EQUAL_CHAR('\0', gsa.mode);
    TEST_ASSERT_EQUAL_UINT8(0u, gsa.fix_type);
    TEST_ASSERT_EQUAL_UINT8(0u, gsa.sat_count);

    m = make_sentence("WIMWV,,,,,");
    protocore_nmea_mwv mwv;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_mwv(&m, &mwv));
    TEST_ASSERT_EQUAL_CHAR('\0', mwv.reference);
    TEST_ASSERT_EQUAL_CHAR('\0', mwv.speed_units);
    TEST_ASSERT_FALSE(mwv.valid);

    m = make_sentence("HCHDG,,,,,");
    protocore_nmea_hdg hdg;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_hdg(&m, &hdg));
    TEST_ASSERT_EQUAL_INT32(0, hdg.deviation_mdeg);
    TEST_ASSERT_EQUAL_INT32(0, hdg.variation_mdeg);

    m = make_sentence("GPGLL,,,,,,");
    protocore_nmea_gll gll;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gll(&m, &gll));
    TEST_ASSERT_FALSE(gll.valid);
    TEST_ASSERT_EQUAL_CHAR('\0', gll.mode);
}

// A coordinate with no hemisphere letter has no sign. Thus the decoder leaves it at zero.
void test_a_coordinate_with_no_hemisphere_stays_at_zero(void)
{
    Nmea0183 m = make_sentence("GPGGA,,4404.0,,12118.0,,,,,");
    protocore_nmea_gga gga;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gga(&m, &gga));
    TEST_ASSERT_EQUAL_INT32(0, gga.lat_e7);
    TEST_ASSERT_EQUAL_INT32(0, gga.lon_e7);

    m = make_sentence("GPRMC,,V,4404.0,,12118.0,,,,");
    protocore_nmea_rmc rmc;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_rmc(&m, &rmc));
    TEST_ASSERT_FALSE(rmc.valid);
    TEST_ASSERT_EQUAL_INT32(0, rmc.lat_e7);
    TEST_ASSERT_EQUAL_INT32(0, rmc.lon_e7);

    m = make_sentence("GPGLL,4404.0,,12118.0,,,V,");
    protocore_nmea_gll gll;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gll(&m, &gll));
    TEST_ASSERT_FALSE(gll.valid);
    TEST_ASSERT_EQUAL_CHAR('\0', gll.mode);
    TEST_ASSERT_EQUAL_INT32(0, gll.lat_e7);
    TEST_ASSERT_EQUAL_INT32(0, gll.lon_e7);
}

// The decoders take a letter in either case.
void test_lower_case_letters_decode_as_upper_case(void)
{
    Nmea0183 m = make_sentence("GPRMC,010203,a,4430.0,s,12130.0,w,,,040506");
    protocore_nmea_rmc rmc;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_rmc(&m, &rmc));
    TEST_ASSERT_TRUE(rmc.valid);
    TEST_ASSERT_EQUAL_INT32(-445000000, rmc.lat_e7);
    TEST_ASSERT_EQUAL_INT32(-1215000000, rmc.lon_e7);
    TEST_ASSERT_EQUAL_UINT8(4u, rmc.day);
    TEST_ASSERT_EQUAL_UINT8(5u, rmc.month);
    TEST_ASSERT_EQUAL_UINT8(6u, rmc.year);

    m = make_sentence("GPGLL,4430.0,s,12130.0,w,010203,a");
    protocore_nmea_gll gll;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gll(&m, &gll));
    TEST_ASSERT_TRUE(gll.valid);
    TEST_ASSERT_EQUAL_INT32(-445000000, gll.lat_e7);

    m = make_sentence("WIMWV,1.0,T,2.0,N,a");
    protocore_nmea_mwv mwv;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_mwv(&m, &mwv));
    TEST_ASSERT_TRUE(mwv.valid);
    m = make_sentence("WIMWV,1.0,T,2.0,N,V");
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_mwv(&m, &mwv));
    TEST_ASSERT_FALSE(mwv.valid);
}

// HDG gives the sign of the deviation and of the variation in the next field. West is negative, and no letter is East.
void test_heading_corrections_take_their_sign(void)
{
    static const struct
    {
        const char *body;
        embed_i32 deviation;
        embed_i32 variation;
    } CASE[] = {
        {"HCHDG,10.0,2.0,W,3.0,W", -2000, -3000},
        {"HCHDG,10.0,2.0,w,3.0,w", -2000, -3000},
        {"HCHDG,10.0,2.0,E,3.0,E", 2000, 3000},
        {"HCHDG,10.0,2.0,,3.0,", 2000, 3000},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(CASE) / EMBED_SIZEOF(CASE[0]); i++)
    {
        const Nmea0183 m = make_sentence(CASE[i].body);
        protocore_nmea_hdg hdg;
        TEST_ASSERT_TRUE(protocore_nmea0183_parse_hdg(&m, &hdg));
        TEST_ASSERT_EQUAL_INT32(CASE[i].deviation, hdg.deviation_mdeg);
        TEST_ASSERT_EQUAL_INT32(CASE[i].variation, hdg.variation_mdeg);
    }
}

// NMEA 2.3 added the mode field. An older receiver sends none, and a newer one can leave it empty.
void test_the_mode_field_is_optional(void)
{
    protocore_nmea_vtg vtg;
    Nmea0183 m = make_sentence("GPVTG,1.0,T,,M,2.0,N,3.0,K");
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_vtg(&m, &vtg));
    TEST_ASSERT_EQUAL_CHAR('\0', vtg.mode);
    m = make_sentence("GPVTG,1.0,T,,M,2.0,N,3.0,K,");
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_vtg(&m, &vtg));
    TEST_ASSERT_EQUAL_CHAR('\0', vtg.mode);
    protocore_nmea_dpt dpt;
    TEST_ASSERT_FALSE(protocore_nmea0183_parse_dpt(&m, &dpt));
}

// The field table holds PROTOCORE_NMEA0183_MAX_FIELDS fields, and a GSV result holds 4 satellites. The rest goes.
void test_a_sentence_with_too_many_fields_keeps_the_first(void)
{
    const Nmea0183 m = make_sentence("GPGSV,1,1,06,01,1,1,1,02,1,1,1,03,1,1,1,04,1,1,1,05,1,1,1,06,1,1,1");
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NMEA0183_MAX_FIELDS, m.field_count);
    protocore_nmea_gsv gsv;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gsv(&m, &gsv));
    TEST_ASSERT_EQUAL_UINT8(4u, gsv.sat_count);
    TEST_ASSERT_EQUAL_UINT8(4u, gsv.sats[3].prn);
}

// The address can be shorter than a talker and a type.
void test_a_short_address_gives_a_short_talker_and_type(void)
{
    static const struct
    {
        const char *body;
        const char *talker;
        const char *type;
    } CASE[] = {{",1", "", ""}, {"G,1", "G", ""}, {"GP,1", "GP", ""}, {"GPG,1", "GP", "G"}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(CASE) / EMBED_SIZEOF(CASE[0]); i++)
    {
        const Nmea0183 m = make_sentence(CASE[i].body);
        TEST_ASSERT_EQUAL_STRING(CASE[i].talker, m.talker);
        TEST_ASSERT_EQUAL_STRING(CASE[i].type, m.type);
    }
}

// The two digits after the '*' are hexadecimal in either case. Each other character refuses the sentence.
void test_the_checksum_digits_are_hexadecimal(void)
{
    static const char LOWER[] = "$GPZDA,160012.71,11,03,2004,-1,00*7d";
    Nmea0183 m;
    TEST_ASSERT_TRUE(parse(LOWER, &m));
    static const char *const BAD[] = {"$INDPT,2.3,0.0*!6", "$INDPT,2.3,0.0*4!", "$INDPT,2.3,0.0*:6",
                                      "$INDPT,2.3,0.0*4G", "$INDPT,2.3,0.0*4g", "$INDPT,2.3,0.0*~6"};
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse(BAD[i], &m), BAD[i]);
    }
}

void test_a_field_that_is_no_number_is_refused(void)
{
    const Nmea0183 m = make_sentence("INDPT,x,1.5");
    embed_i64 real = 7;
    long whole = 7;
    TEST_ASSERT_FALSE(protocore_nmea0183_field_fixed(&m, 1, 3u, &real));
    TEST_ASSERT_FALSE(protocore_nmea0183_field_int(&m, 1, &whole));
    TEST_ASSERT_FALSE(protocore_nmea0183_field_int(&m, m.field_count, &whole));
    TEST_ASSERT_FALSE(protocore_nmea0183_field_fixed(EMBED_NULL, 2, 3u, &real));
    TEST_ASSERT_FALSE(protocore_nmea0183_field_fixed(&m, 2, 3u, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_nmea0183_field_int(EMBED_NULL, 2, &whole));
    TEST_ASSERT_FALSE(protocore_nmea0183_field_int(&m, 2, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT64(7, real);
    TEST_ASSERT_EQUAL_INT32(7, (embed_i32)whole);
}

// A decimal number comes from its digits. The call drops a digit past the count, and it refuses a count past 63 bits.
void test_a_decimal_field_gives_a_whole_count(void)
{
    static const struct
    {
        const char *body;
        embed_i64 want;
        embed_u8 decimals;
        embed_bool ok;
    } CASE[] = {
        {"INDPT,4807.038", 4807038, 3u, EMBED_TRUE},
        {"INDPT,-0.5", -500, 3u, EMBED_TRUE},
        {"INDPT,+7", 7, 0u, EMBED_TRUE},
        {"INDPT,.25", 2, 1u, EMBED_TRUE},
        {"INDPT,3.", 300, 2u, EMBED_TRUE},
        {"INDPT,1.99999", 1999, 3u, EMBED_TRUE},
        {"INDPT,-", 0, 3u, EMBED_FALSE},
        {"INDPT,.", 0, 3u, EMBED_FALSE},
        {"INDPT,", 0, 3u, EMBED_FALSE},
        {"INDPT,99999999999999999999", 0, 0u, EMBED_FALSE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(CASE) / EMBED_SIZEOF(CASE[0]); i++)
    {
        const Nmea0183 m = make_sentence(CASE[i].body);
        embed_i64 value = 0;
        TEST_ASSERT_EQUAL_MESSAGE(CASE[i].ok, protocore_nmea0183_field_fixed(&m, 1, CASE[i].decimals, &value),
                                  CASE[i].body);
        TEST_ASSERT_EQUAL_INT64_MESSAGE(CASE[i].want, value, CASE[i].body);
    }
}

// A coordinate past 180 degrees, seconds that are no two digits, and a value past 32 bits leave their fields at zero.
void test_a_value_out_of_its_range_reads_as_zero(void)
{
    Nmea0183 m = make_sentence("GPGGA,1235-9,18000.001,N,-1131.0,E,1,08,3000000.0,-3000000.0,M");
    protocore_nmea_gga gga;
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gga(&m, &gga));
    TEST_ASSERT_EQUAL_INT32(0, gga.lat_e7);
    TEST_ASSERT_EQUAL_INT32(0, gga.lon_e7);
    TEST_ASSERT_EQUAL_INT32(0, gga.hdop_milli);
    TEST_ASSERT_EQUAL_INT32(0, gga.alt_mm);
    TEST_ASSERT_EQUAL_UINT32(0u, gga.second_ms);
    m = make_sentence("GPGGA,1235199,18000.0,W,11.0,,1,08,1.0,2.0,M");
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gga(&m, &gga));
    TEST_ASSERT_EQUAL_INT32(-1800000000, gga.lat_e7);
    TEST_ASSERT_EQUAL_INT32(0, gga.lon_e7); // no hemisphere letter
    TEST_ASSERT_EQUAL_UINT32(0u, gga.second_ms);
    m = make_sentence("GPGGA,1235:x,,,,,1,08,1.0,2.0,M");
    TEST_ASSERT_TRUE(protocore_nmea0183_parse_gga(&m, &gga));
    TEST_ASSERT_EQUAL_UINT32(0u, gga.second_ms);
}

void test_build_refuses_a_null(void)
{
    char out[32];
    TEST_ASSERT_EQUAL_size_t(0u, protocore_nmea0183_build(EMBED_NULL, EMBED_SIZEOF(out), "INDPT,1.0,0.0"));
    TEST_ASSERT_EQUAL_size_t(0u, protocore_nmea0183_build(out, EMBED_SIZEOF(out), EMBED_NULL));
}
