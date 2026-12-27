// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_date.c
 * @brief The HTTP-date of RFC 9110 sec 5.6.7: its text from an epoch, and its epoch from a text. See http_date.h.
 *
 * Pure: the caller owns the destination, and no state stays between two calls. Thus there is no storage member.
 */

#include "shared/http_date/http_date.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "verba_scribo/verba_scribo.h"

// The day-name and month literals of RFC 9110 sec 5.6.7, in the order TimeCompatCivil numbers them:
// wday counts from Sunday and month from January. The section states "HTTP-date is case sensitive". Thus these are
// the exact octets.
static const char PROTOCORE_HTTP_DATE_DAY[7][3] = {{'S', 'u', 'n'}, {'M', 'o', 'n'}, {'T', 'u', 'e'}, {'W', 'e', 'd'},
                                                   {'T', 'h', 'u'}, {'F', 'r', 'i'}, {'S', 'a', 't'}};

static const char PROTOCORE_HTTP_DATE_MON[12][3] = {{'J', 'a', 'n'}, {'F', 'e', 'b'}, {'M', 'a', 'r'}, {'A', 'p', 'r'},
                                                    {'M', 'a', 'y'}, {'J', 'u', 'n'}, {'J', 'u', 'l'}, {'A', 'u', 'g'},
                                                    {'S', 'e', 'p'}, {'O', 'c', 't'}, {'N', 'o', 'v'}, {'D', 'e', 'c'}};

#define PROTOCORE_HTTP_DATE_2DIGIT 2      // day, hour, minute and second are each 2DIGIT
#define PROTOCORE_HTTP_DATE_4DIGIT 4      // year is 4DIGIT
#define PROTOCORE_HTTP_DATE_YEAR_MAX 9999 // the widest year 4DIGIT holds

void protocore_http_date_format(const embed_u8 *work)
{
    (void)work;
    char *out = HttpDateV.args.out;
    const embed_u32 out_cap = HttpDateV.args.out_cap;

    HttpDateV.n = 0;
    if (!out || out_cap == 0)
    {
        return;
    }
    if (HttpDateV.args.epoch == 0)
    {
        out[0] = '\0';
        return;
    }
    TimeCompatCivil broken_down;
    TimeCompatV.args.epoch = HttpDateV.args.epoch;
    TimeCompatV.args.out = &broken_down;
    TimeCompat.gmtime(work);
    if (!TimeCompatV.civil_out)
    {
        out[0] = '\0';
        return;
    }
    const embed_i32 year = broken_down.year;
    if (year < 0 || year > PROTOCORE_HTTP_DATE_YEAR_MAX)
    {
        out[0] = '\0';
        return;
    }
    // IMF-fixdate (RFC 9110 sec 5.6.7):
    //
    // ```
    //   day-name "," SP day SP month SP year SP hour ":" minute ":" second SP "GMT"
    // ```
    //
    // Each field has one width. Thus the whole form is 29 octets, and one bound of the builder tells whether it fits.
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = out_cap, .at = b,
                   .text = PROTOCORE_HTTP_DATE_DAY[broken_down.wday],
                   .text_len = EMBED_SIZEOF(PROTOCORE_HTTP_DATE_DAY[0]));
    b = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = out_cap, .at = b, .text = ", ",
                   .text_len = 2);
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b,
                   .val = (embed_u32)broken_down.mday, .min = PROTOCORE_HTTP_DATE_2DIGIT);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ' ');
    b = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = out_cap, .at = b,
                   .text = PROTOCORE_HTTP_DATE_MON[broken_down.month],
                   .text_len = EMBED_SIZEOF(PROTOCORE_HTTP_DATE_MON[0]));
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ' ');
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b, .val = (embed_u32)year,
                   .min = PROTOCORE_HTTP_DATE_4DIGIT);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ' ');
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b,
                   .val = (embed_u32)broken_down.hour, .min = PROTOCORE_HTTP_DATE_2DIGIT);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ':');
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b,
                   .val = (embed_u32)broken_down.minute, .min = PROTOCORE_HTTP_DATE_2DIGIT);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ':');
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b,
                   .val = (embed_u32)broken_down.second, .min = PROTOCORE_HTTP_DATE_2DIGIT);
    b = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = out_cap, .at = b, .text = " GMT",
                   .text_len = 4);
    HttpDateV.n = (embed_u8)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = out_cap, .at = b);
    if (HttpDateV.n == 0)
    {
        // The builder writes each part that fits. Half an IMF-fixdate is another instant. Thus the text becomes empty.
        out[0] = '\0';
    }
}

// The text of an HTTP-date that the parse reads: the next byte, and the end of the text. No read goes to the end.
typedef struct
{
    const char *at;
    const char *end;
} DateCursor;

// The longest run of digits in one field of a date. Nine digits stay below 10^9, which an int holds.
#define PROTOCORE_HTTP_DATE_FIELD_DIGITS 9u

// The longest text that the parse takes. The RFC 850 form with the longest day has 33 characters.
#define PROTOCORE_HTTP_DATE_TEXT_MAX 63u

// Step the cursor past the bytes at its start that @p set holds.
static void date_skip(DateCursor *c, const char *set)
{
    c->at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = c->at, .cap = (embed_word)(c->end - c->at), .other = set);
}

// Step the cursor past one byte when that byte is @p byte. False, with no step, when it is not.
static embed_bool date_take(DateCursor *c, char byte)
{
    if (c->at == c->end || c->at[0] != byte)
    {
        return EMBED_FALSE;
    }
    c->at++;
    return EMBED_TRUE;
}

// Read a run of decimal digits into @p out, and step past it. False when no digit opens the text, or when the run is
// longer than an int holds.
static embed_bool rd_uint(DateCursor *c, int *out)
{
    const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = c->at,
                                         .cap = (embed_word)(c->end - c->at), .other = "0123456789");
    if (digits == 0u || digits > PROTOCORE_HTTP_DATE_FIELD_DIGITS)
    {
        return EMBED_FALSE;
    }
    // Each digit is a step of the value. The text can end behind the last one, thus the count bounds the read.
    int value = 0;
    for (embed_word digit = 0u; digit < digits; digit++)
    {
        value = (value * 10) + (c->at[digit] - '0');
    }
    *out = value;
    c->at += digits;
    return EMBED_TRUE;
}

// Read a month abbreviation of three letters as 1..12, and step past it. False when no month opens the text.
static embed_bool rd_month(DateCursor *c, int *out)
{
    static const char MONTHS[12][4] = {"jan", "feb", "mar", "apr", "may", "jun",
                                       "jul", "aug", "sep", "oct", "nov", "dec"};
    for (int m = 0; m < 12 && c->end - c->at >= 3; m++)
    {
        if (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = c->at, .other = MONTHS[m], .cap = 3u, .ci = EMBED_TRUE) ==
            3u)
        {
            c->at += 3;
            *out = m + 1;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Read "hh:mm:ss", and step past it. Each call steps the cursor. Thus the second ':' is a second step.
static embed_bool rd_time(DateCursor *c, int *hh, int *mm, int *ss)
{
    if (!rd_uint(c, hh) || !date_take(c, ':') || !rd_uint(c, mm))
    {
        return EMBED_FALSE;
    }
    return date_take(c, ':') && rd_uint(c, ss);
}

// Days since 1970-01-01 for a proleptic-Gregorian y-m-d (Howard Hinnant's civil algorithm).
static embed_i64 days_from_civil(int y, int m, int d)
{
    if (m <= 2)
    {
        y -= 1;
    }
    embed_i64 era = (y >= 0 ? y : y - 399) / 400;
    embed_i64 yoe = y - era * 400;                                  // [0, 399]
    embed_i64 doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1; // [0, 365]
    embed_i64 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;          // [0, 146096]
    return era * 146097 + doe - 719468;
}

// IMF-fixdate "Sun, 06 Nov 1994 08:49:37 GMT" or RFC 850 "Sunday, 06-Nov-94 08:49:37 GMT" (from past ',').
static embed_bool parse_date_after_comma(DateCursor *c, int *mday, int *mon, int *year, int *hh, int *mm, int *ss)
{
    date_skip(c, " ");
    if (!rd_uint(c, mday))
    {
        return EMBED_FALSE;
    }
    const embed_bool rfc850 = date_take(c, '-');
    if (!rfc850 && !date_take(c, ' '))
    {
        return EMBED_FALSE;
    }
    if (!rd_month(c, mon))
    {
        return EMBED_FALSE;
    }
    if (!date_take(c, '-'))
    {
        date_skip(c, " ");
    }
    if (!rd_uint(c, year))
    {
        return EMBED_FALSE;
    }
    if (rfc850 && *year < 100) // 2-digit year window (RFC 6265-style)
    {
        *year += 1900;
        if (*year < 1970)
        {
            *year += 100;
        }
    }
    date_skip(c, " ");
    return rd_time(c, hh, mm, ss);
}

// asctime "Sun Nov  6 08:49:37 1994".
static embed_bool parse_date_asctime(DateCursor *c, int *mday, int *mon, int *year, int *hh, int *mm, int *ss)
{
    c->at +=
        EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = c->at, .cap = (embed_word)(c->end - c->at), .other = " ");
    date_skip(c, " ");
    if (!rd_month(c, mon))
    {
        return EMBED_FALSE;
    }
    date_skip(c, " ");
    if (!rd_uint(c, mday))
    {
        return EMBED_FALSE;
    }
    date_skip(c, " ");
    if (!rd_time(c, hh, mm, ss))
    {
        return EMBED_FALSE;
    }
    date_skip(c, " ");
    return rd_uint(c, year);
}

void protocore_http_date_parse(const embed_u8 *work)
{
    (void)work;
    HttpDateV.epoch = -1;
    if (HttpDateV.parse_args.text == EMBED_NULL || HttpDateV.parse_args.text_len == 0u)
    {
        return;
    }
    DateCursor c = {HttpDateV.parse_args.text, HttpDateV.parse_args.text + HttpDateV.parse_args.text_len};
    date_skip(&c, " \t");
    // Explicit cast takes a distance inside the text, which is not negative
    const embed_word len = (embed_word)(c.end - c.at);
    if (len > PROTOCORE_HTTP_DATE_TEXT_MAX)
    {
        return;
    }

    int mday = 0;
    int mon = 0;
    int year = 0;
    int hh = 0;
    int mm = 0;
    int ss = 0;
    // A comma stands behind the name of the day in two of the forms
    const char *comma = EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = c.at, .cap = len, .byte = (embed_u8)',');
    embed_bool ok = EMBED_FALSE;
    if (comma != EMBED_NULL)
    {
        c.at = comma + 1;
        ok = parse_date_after_comma(&c, &mday, &mon, &year, &hh, &mm, &ss);
    }
    else
    {
        ok = parse_date_asctime(&c, &mday, &mon, &year, &hh, &mm, &ss);
    }
    if (!ok || mday < 1 || mday > 31 || hh > 23 || mm > 59 || ss > 60)
    {
        return;
    }
    embed_i64 days = days_from_civil(year, mon, mday);
    HttpDateV.epoch = days * 86400 + (embed_i64)hh * 3600 + (embed_i64)mm * 60 + ss;
}

/** @brief The operands and the outcome. */
HttpDateVars HttpDateV;
