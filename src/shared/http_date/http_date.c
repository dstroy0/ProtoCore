// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file http_date.c
 * @brief The IMF-fixdate an HTTP Date header carries. See http_date.h.
 *
 * Pure: the destination is the caller's and nothing is held between calls. Thus there is no storage
 * member.
 */

#include "shared/http_date/http_date.h"

#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

// The day-name and month literals of RFC 9110 sec 5.6.7, in the order struct tm numbers them:
// tm_wday counts from Sunday and tm_mon from January. The grammar spells both with ABNF's
// case-sensitive %s prefix and states "HTTP-date is case sensitive". Thus these are the exact octets.
static const char PROTOCORE_HTTP_DATE_DAY[7][3] = {{'S', 'u', 'n'}, {'M', 'o', 'n'}, {'T', 'u', 'e'}, {'W', 'e', 'd'},
                                                   {'T', 'h', 'u'}, {'F', 'r', 'i'}, {'S', 'a', 't'}};

static const char PROTOCORE_HTTP_DATE_MON[12][3] = {{'J', 'a', 'n'}, {'F', 'e', 'b'}, {'M', 'a', 'r'}, {'A', 'p', 'r'},
                                                    {'M', 'a', 'y'}, {'J', 'u', 'n'}, {'J', 'u', 'l'}, {'A', 'u', 'g'},
                                                    {'S', 'e', 'p'}, {'O', 'c', 't'}, {'N', 'o', 'v'}, {'D', 'e', 'c'}};

#define PROTOCORE_HTTP_DATE_2DIGIT 2       // day, hour, minute and second are each 2DIGIT
#define PROTOCORE_HTTP_DATE_4DIGIT 4       // year is 4DIGIT
#define PROTOCORE_HTTP_DATE_YEAR_BASE 1900 // tm_year counts from here
#define PROTOCORE_HTTP_DATE_YEAR_MAX 9999  // the widest year 4DIGIT holds

void protocore_http_date_format(const uint8_t *work)
{
    (void)work;
    char *out = HttpDateV.args.out;
    const uint32_t out_cap = HttpDateV.args.out_cap;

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
    struct tm broken_down;
    TimeCompatV.args.epoch = HttpDateV.args.epoch;
    TimeCompatV.args.out = &broken_down;
    TimeCompat.gmtime(work);
    if (!TimeCompatV.tm_out)
    {
        out[0] = '\0';
        return;
    }
    const long year = (long)broken_down.tm_year + PROTOCORE_HTTP_DATE_YEAR_BASE;
    if (broken_down.tm_wday < 0 || broken_down.tm_wday > 6 || broken_down.tm_mon < 0 || broken_down.tm_mon > 11 ||
        year < 0 || year > PROTOCORE_HTTP_DATE_YEAR_MAX)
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
    // Every field is fixed width. Thus the whole form is 29 octets and the builder's one bound decides
    // whether it lands. finish reports 0 when it did not fit, which empties the buffer and not
    // leaving a partial date.
    size_t b = 0;
    b = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = out_cap, .at = b,
                   .text = PROTOCORE_HTTP_DATE_DAY[broken_down.tm_wday], .text_len = sizeof PROTOCORE_HTTP_DATE_DAY[0]);
    b = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = out_cap, .at = b, .text = ", ",
                   .text_len = 2);
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b,
                   .val = (uint32_t)broken_down.tm_mday, .min = PROTOCORE_HTTP_DATE_2DIGIT);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ' ');
    b = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = out_cap, .at = b,
                   .text = PROTOCORE_HTTP_DATE_MON[broken_down.tm_mon], .text_len = sizeof PROTOCORE_HTTP_DATE_MON[0]);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ' ');
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b, .val = (uint32_t)year,
                   .min = PROTOCORE_HTTP_DATE_4DIGIT);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ' ');
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b,
                   .val = (uint32_t)broken_down.tm_hour, .min = PROTOCORE_HTTP_DATE_2DIGIT);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ':');
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b,
                   .val = (uint32_t)broken_down.tm_min, .min = PROTOCORE_HTTP_DATE_2DIGIT);
    b = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = out_cap, .at = b, .ch = ':');
    b = EMBED_CALL(verba_numerus.u32w, VerbaNumerusCfg, .out = out, .cap = out_cap, .at = b,
                   .val = (uint32_t)broken_down.tm_sec, .min = PROTOCORE_HTTP_DATE_2DIGIT);
    b = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = out_cap, .at = b, .text = " GMT",
                   .text_len = 4);
    HttpDateV.n = (uint8_t)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = out_cap, .at = b);
    if (HttpDateV.n == 0)
    {
        // The builder appends as it goes. Thus an overflow leaves the octets it managed to write.
        // Half an IMF-fixdate is a different instant. Thus the destination is emptied.
        out[0] = '\0';
    }
}

/** @brief The operands and the outcome. */
HttpDateVars HttpDateV;
