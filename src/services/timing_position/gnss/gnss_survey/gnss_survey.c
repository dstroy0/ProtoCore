// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file gnss_survey.c
 * @brief GNSS survey-in: WGS84 geodetic <-> ECEF + fixed-position averaging. See gnss_survey.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NTRIP_CASTER

#include "arith/arith.h" // The root, the sine, the cosine and the arctangent.
#include "memoria_operor/memoria_operor.h"
#include "services/timing_position/gnss/gnss_survey/gnss_survey.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_NMEA0183
#include "cellularum_laboro/cellularum_laboro.h"
#include "services/timing_position/nmea0183/nmea0183.h"
#endif
// WGS84 ellipsoid.
static const double WGS84_A = 6378137.0;                  // semi-major axis (m)
static const double WGS84_F = 1.0 / 298.257223563;        // flattening
static const double WGS84_E2 = WGS84_F * (2.0 - WGS84_F); // first eccentricity squared
static const double DEG2RAD = 0.017453292519943295;       // pi / 180
static const double RAD2DEG = 57.29577951308232;          // 180 / pi

void protocore_gnss_geodetic_to_ecef(const GnssGeodetic *g, GnssEcef *e)
{
    double lat = g->lat_deg * DEG2RAD;
    double lon = g->lon_deg * DEG2RAD;
    double slat = arith_sin(lat);
    double clat = arith_cos(lat);
    double slon = arith_sin(lon);
    double clon = arith_cos(lon);
    double n = WGS84_A / arith_root(1.0 - WGS84_E2 * slat * slat); // prime vertical radius of curvature
    e->x = (n + g->height_m) * clat * clon;
    e->y = (n + g->height_m) * clat * slon;
    e->z = (n * (1.0 - WGS84_E2) + g->height_m) * slat;
}

void protocore_gnss_ecef_to_geodetic(const GnssEcef *e, GnssGeodetic *g)
{
    double p = arith_root(e->x * e->x + e->y * e->y);
    g->lon_deg = arith_atan2(e->y, e->x) * RAD2DEG;
    if (p < 1e-9) // on the polar axis: latitude is +/-90, height is measured along z
    {
        double b = WGS84_A * (1.0 - WGS84_F);
        g->lat_deg = (e->z >= 0.0) ? 90.0 : -90.0;
        g->height_m = arith_abs(e->z) - b;
        return;
    }
    double lat = arith_atan2(e->z, p * (1.0 - WGS84_E2)); // Bowring-style seed
    double n = WGS84_A;
    for (int i = 0; i < 6; i++) // fixed-point iteration; sub-mm after a few passes
    {
        double slat = arith_sin(lat);
        n = WGS84_A / arith_root(1.0 - WGS84_E2 * slat * slat);
        double h = p / arith_cos(lat) - n;
        lat = arith_atan2(e->z, p * (1.0 - WGS84_E2 * n / (n + h)));
    }
    g->lat_deg = lat * RAD2DEG;
    g->height_m = p / arith_cos(lat) - n;
}

embed_i64 protocore_gnss_ecef_m_to_01mm(double metres)
{
    double v = metres * 10000.0; // metres -> 0.1 mm
    return (embed_i64)(v >= 0.0 ? v + 0.5 : v - 0.5);
}

// ---------------------------------------------------------------------------------------------
// Survey-in accumulator.
// ---------------------------------------------------------------------------------------------

void protocore_gnss_survey_reset(GnssSurvey *s)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = EMBED_SIZEOF(*s));
}

void protocore_gnss_survey_add_ecef(GnssSurvey *s, const GnssEcef *e)
{
    if (!s->has_origin)
    {
        s->has_origin = EMBED_TRUE;
        s->ox = e->x;
        s->oy = e->y;
        s->oz = e->z;
    }
    double dx = e->x - s->ox;
    double dy = e->y - s->oy;
    double dz = e->z - s->oz;
    s->sdx += dx;
    s->sdy += dy;
    s->sdz += dz;
    s->sdx2 += dx * dx;
    s->sdy2 += dy * dy;
    s->sdz2 += dz * dz;
    s->count++;
}

void protocore_gnss_survey_add_geodetic(GnssSurvey *s, const GnssGeodetic *g)
{
    GnssEcef e;
    protocore_gnss_geodetic_to_ecef(g, &e);
    protocore_gnss_survey_add_ecef(s, &e);
}

embed_u32 protocore_gnss_survey_count(const GnssSurvey *s)
{
    return s->count;
}

embed_bool protocore_gnss_survey_mean(const GnssSurvey *s, GnssEcef *out)
{
    if (s->count == 0)
    {
        return EMBED_FALSE;
    }
    double n = (double)s->count;
    out->x = s->ox + s->sdx / n;
    out->y = s->oy + s->sdy / n;
    out->z = s->oz + s->sdz / n;
    return EMBED_TRUE;
}

double protocore_gnss_survey_accuracy_m(const GnssSurvey *s)
{
    if (s->count < 2)
    {
        return 0.0;
    }
    double n = (double)s->count;
    double mx = s->sdx / n;
    double my = s->sdy / n;
    double mz = s->sdz / n;
    double vx = s->sdx2 / n - mx * mx; // population variance of the shifted coordinates
    double vy = s->sdy2 / n - my * my;
    double vz = s->sdz2 / n - mz * mz;
    // The rounding of the sums can give a spread a little below zero for equal observations.
    const double spread = vx + vy + vz;
    return spread > 0.0 ? arith_root(spread) : 0.0;
}

embed_bool protocore_gnss_survey_complete(const GnssSurvey *s, embed_u32 min_obs, double acc_limit_m)
{
    return s->count >= min_obs && s->count >= 2 && protocore_gnss_survey_accuracy_m(s) <= acc_limit_m;
}

// ---------------------------------------------------------------------------------------------
// GGA -> geodetic (only when the NMEA 0183 codec is available).
// ---------------------------------------------------------------------------------------------

#if PROTOCORE_ENABLE_NMEA0183

// A coordinate of a GGA is ddmm.mmmm or dddmm.mmmm. The field ends at a comma, and the conversion stops there. A value
// past @p max_deg degrees, or with 60 minutes or more, is no coordinate.
static embed_bool dm_to_deg(const char *field, double max_deg, double *out)
{
    const char *end = field;
    const double dm = EMBED_CALL(cellul.to_double, TransfiguroCfg, .src = field, .end = &end);
    if (end == field || !(dm >= 0.0 && dm <= max_deg * 100.0))
    {
        return EMBED_FALSE;
    }
    // Explicit casts drop the fraction. The test above bounds the value far below the range of embed_i32.
    const double deg = (double)(embed_i32)(dm / 100.0);
    const double minutes = dm - deg * 100.0;
    *out = deg + minutes / 60.0;
    return minutes < 60.0;
}

// Give @p deg the sign of the hemisphere letter in field @p idx. A field with no letter of the two is an error, because
// the sign is then not known.
static embed_bool sign_of(const Nmea0183 *m, embed_u8 idx, char plus, char minus, double *deg)
{
    const char letter = m->field_len[idx] == 1u ? (char)(m->fields[idx][0] & ~0x20) : '\0'; // to the capital letter
    if (letter == minus)
    {
        *deg = -*deg;
        return EMBED_TRUE;
    }
    return letter == plus;
}

embed_bool protocore_gnss_gga_to_geodetic(const Nmea0183 *m, GnssGeodetic *out)
{
    if (!m || !out || m->type[0] != 'G' || m->type[1] != 'G' || m->type[2] != 'A')
    {
        return EMBED_FALSE;
    }
    if (m->field_count < 10) // need through the altitude field (index 9)
    {
        return EMBED_FALSE;
    }

    long quality = 0;
    if (!protocore_nmea0183_field_int(m, 6, &quality) || quality <= 0) // 0 = no fix
    {
        return EMBED_FALSE;
    }

    double lat = 0.0;
    double lon = 0.0;
    if (!dm_to_deg(m->fields[2], 90.0, &lat) || !sign_of(m, 3, 'N', 'S', &lat) ||
        !dm_to_deg(m->fields[4], 180.0, &lon) || !sign_of(m, 5, 'E', 'W', &lon))
    {
        return EMBED_FALSE;
    }

    embed_i64 msl = 0;
    if (!protocore_nmea0183_field_fixed(m, 9, 3u, &msl)) // orthometric (mean-sea-level) altitude, in mm
    {
        return EMBED_FALSE;
    }
    embed_i64 geoid = 0;
    // geoid separation, in mm; absent -> 0 (ellipsoidal height = MSL)
    (void)protocore_nmea0183_field_fixed(m, 11, 3u, &geoid);

    out->lat_deg = lat;
    out->lon_deg = lon;
    out->height_m = ((double)msl + (double)geoid) / 1000.0; // ellipsoidal height above WGS84
    return EMBED_TRUE;
}

embed_bool protocore_gnss_survey_add_gga(GnssSurvey *s, const Nmea0183 *m)
{
    GnssGeodetic g;
    if (!protocore_gnss_gga_to_geodetic(m, &g))
    {
        return EMBED_FALSE;
    }
    protocore_gnss_survey_add_geodetic(s, &g);
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_NMEA0183

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTRIP_CASTER
