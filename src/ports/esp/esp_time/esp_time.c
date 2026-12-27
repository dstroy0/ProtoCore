// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_time.c
 * @brief The calendar and the time zone that the file system drivers of an ESP die call.
 */

#include "ports/esp/esp_time/esp_time.h"

#include "cellularum_laboro/cellularum_laboro.h" // The runs of the TZ text (cellul.span, cellul.span_not).
#include "memoria_operor/memoria_operor.h"       // The name of a zone (memor.cpy).

EMBED_BEGIN_DECLS

#define ESP_DAY_S 86400
#define ESP_HOUR_S 3600
#define ESP_MINUTE_S 60
#define ESP_ERA_DAYS 146097    // the days of 400 Gregorian years
#define ESP_EPOCH_SHIFT 719468 // the days from 0000-03-01 to 1970-01-01
#define ESP_EPOCH_WEEKDAY 4    // 1970-01-01 is a Thursday, and Sunday is 0

/** @brief POSIX.1-2024 sec 8.3: the hours of an offset are 0 to 24. */
#define ESP_OFFSET_HOURS_MAX 24
/** @brief POSIX.1-2024 sec 8.3: the hours of the time of a change are -167 to 167. */
#define ESP_CHANGE_HOURS_MAX 167
/** @brief POSIX.1-2024 sec 8.3: a name has three octets at least. */
#define ESP_ZONE_NAME_MIN 3u
/** @brief The octets of a TZ text that the read looks at. */
#define ESP_ZONE_TEXT_MAX 96u
/** @brief The longest number in a TZ text: 365. */
#define ESP_ZONE_DIGITS_MAX 3u

#define ESP_DIGITS "0123456789"
#define ESP_LETTERS "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

/** @brief The part of a TZ text that the read has not taken. */
typedef struct
{
    const char *at;
    const char *end;
} ZoneText;

// The quotient of @p number by a positive @p divisor, rounded toward minus infinity.
static int64_t time_floor_div(int64_t number, int64_t divisor)
{
    const int64_t quotient = number / divisor;

    return (number % divisor < 0) ? quotient - 1 : quotient;
}

static embed_bool time_leap(int64_t year)
{
    return (embed_bool)((year % 4 == 0 && year % 100 != 0) || year % 400 == 0);
}

// The days from 1970-01-01 to the first day of @p month, 0 to 11, in @p year. The year starts on 1 March here. Thus
// the leap day is the last day of a year.
static int64_t time_days_to(int64_t year, int32_t month)
{
    const int64_t from_march = month >= 2 ? month - 2 : month + 10;
    const int64_t march_year = month >= 2 ? year : year - 1;
    const int64_t era = time_floor_div(march_year, 400);
    const int64_t of_era = march_year - era * 400;
    const int64_t day_of_year = (153 * from_march + 2) / 5;

    return era * ESP_ERA_DAYS + of_era * 365 + of_era / 4 - of_era / 100 + day_of_year - ESP_EPOCH_SHIFT;
}

// The weekday of @p days since 1970-01-01.
static int32_t time_weekday(int64_t days)
{
    const int64_t shifted = days + ESP_EPOCH_WEEKDAY;

    // Explicit cast narrows the remainder, which is 0 to 6
    return (int32_t)(shifted - time_floor_div(shifted, 7) * 7);
}

// Takes one octet when it is @p octet.
static embed_bool zone_take(ZoneText *text, char octet)
{
    if (text->at == text->end || text->at[0] != octet)
    {
        return EMBED_FALSE;
    }
    text->at++;
    return EMBED_TRUE;
}

// Takes a number of @p low to @p high.
static embed_bool zone_number(ZoneText *text, int32_t low, int32_t high, int32_t *out)
{
    // Explicit cast gives the octets from here to the end of the text, and the end is never before the start
    const embed_word digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text->at,
                                         .cap = (embed_word)(text->end - text->at), .other = ESP_DIGITS);
    int32_t value = 0;

    if (digits == 0u || digits > ESP_ZONE_DIGITS_MAX)
    {
        return EMBED_FALSE;
    }
    // Each digit is a step of the value
    for (embed_word digit = 0u; digit < digits; digit++)
    {
        value = value * 10 + (text->at[digit] - '0');
    }
    text->at += digits;
    *out = value;
    return (embed_bool)(value >= low && value <= high);
}

// Takes [+|-]hh[:mm[:ss]] as seconds.
static embed_bool zone_seconds(ZoneText *text, int32_t hours_max, int32_t *out)
{
    const embed_bool negative = zone_take(text, '-');
    int32_t hours = 0;
    int32_t minutes = 0;
    int32_t seconds = 0;

    if (!negative)
    {
        (void)zone_take(text, '+');
    }
    if (!zone_number(text, 0, hours_max, &hours))
    {
        return EMBED_FALSE;
    }
    if (zone_take(text, ':'))
    {
        if (!zone_number(text, 0, 59, &minutes))
        {
            return EMBED_FALSE;
        }
        if (zone_take(text, ':') && !zone_number(text, 0, 59, &seconds))
        {
            return EMBED_FALSE;
        }
    }
    const int32_t total = hours * ESP_HOUR_S + minutes * ESP_MINUTE_S + seconds;
    *out = negative ? -total : total;
    return EMBED_TRUE;
}

// Takes the name of a zone: letters, or <letters, digits, + and ->.
static embed_bool zone_name(ZoneText *text, char *out)
{
    const embed_bool quoted = zone_take(text, '<');
    const char *const set = quoted ? ESP_LETTERS ESP_DIGITS "+-" : ESP_LETTERS;
    // Explicit cast gives the octets from here to the end of the text, and the end is never before the start
    const embed_word length = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text->at,
                                         .cap = (embed_word)(text->end - text->at), .other = set);

    if (length < ESP_ZONE_NAME_MIN || length > PROTOCORE_ESP_ZONE_NAME_MAX)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = text->at, .bytes = length);
    out[length] = '\0';
    text->at += length;
    return (embed_bool)(!quoted || zone_take(text, '>'));
}

// Takes one change: a day in one of its forms, and [/time]. The time is 02:00:00 when the text has none.
static embed_bool zone_change(ZoneText *text, EspChange *out)
{
    embed_bool whole = EMBED_FALSE;

    out->second = 2 * ESP_HOUR_S;
    if (zone_take(text, 'M'))
    {
        out->form = ESP_DAY_WEEK;
        whole = (embed_bool)(zone_number(text, 1, 12, &out->month) && zone_take(text, '.') &&
                             zone_number(text, 1, 5, &out->week) && zone_take(text, '.') &&
                             zone_number(text, 0, 6, &out->day));
    }
    else if (zone_take(text, 'J'))
    {
        out->form = ESP_DAY_JULIAN;
        whole = zone_number(text, 1, 365, &out->day);
    }
    else
    {
        out->form = ESP_DAY_COUNT;
        whole = zone_number(text, 0, 365, &out->day);
    }
    if (whole && zone_take(text, '/'))
    {
        whole = zone_seconds(text, ESP_CHANGE_HOURS_MAX, &out->second);
    }
    return whole;
}

// Reads the whole text. The caller makes the zone UTC when this fails.
static embed_bool zone_parse(ZoneText *text, EspZone *out)
{
    if (!zone_name(text, out->name) || !zone_seconds(text, ESP_OFFSET_HOURS_MAX, &out->offset))
    {
        return EMBED_FALSE;
    }
    if (text->at == text->end)
    {
        return EMBED_TRUE;
    }
    if (!zone_name(text, out->summer_name))
    {
        return EMBED_FALSE;
    }
    out->summer_offset = out->offset - ESP_HOUR_S;
    if (text->at != text->end && text->at[0] != ',' && !zone_seconds(text, ESP_OFFSET_HOURS_MAX, &out->summer_offset))
    {
        return EMBED_FALSE;
    }
    if (text->at == text->end)
    {
        out->start = (EspChange){.form = ESP_DAY_WEEK, .month = 3, .week = 2, .day = 0, .second = 2 * ESP_HOUR_S};
        out->end = (EspChange){.form = ESP_DAY_WEEK, .month = 11, .week = 1, .day = 0, .second = 2 * ESP_HOUR_S};
        return EMBED_TRUE;
    }
    return (embed_bool)(zone_take(text, ',') && zone_change(text, &out->start) && zone_take(text, ',') &&
                        zone_change(text, &out->end) && text->at == text->end);
}

embed_bool protocore_esp_zone_read(const char *text, EspZone *out)
{
    static const EspZone UTC = {.name = "UTC"};

    *out = UTC;
    if (text == NULL)
    {
        return EMBED_FALSE;
    }
    // POSIX.1-2024 sec 8.3: a colon starts a text in a form of the implementation. The vendor skips it.
    const char *const start = text[0] == ':' ? text + 1 : text;
    const embed_word length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = start, .cap = ESP_ZONE_TEXT_MAX);
    ZoneText rest = {.at = start, .end = start + length};

    if (length < ESP_ZONE_TEXT_MAX && zone_parse(&rest, out))
    {
        return EMBED_TRUE;
    }
    *out = UTC;
    return EMBED_FALSE;
}

embed_bool protocore_esp_civil(int64_t epoch, EspCivil *out)
{
    const int64_t days = time_floor_div(epoch, ESP_DAY_S);
    // Explicit cast narrows the seconds of the day, which are below 86400
    const int32_t seconds = (int32_t)(epoch - days * ESP_DAY_S);
    const int64_t shifted = days + ESP_EPOCH_SHIFT;
    const int64_t era = time_floor_div(shifted, ESP_ERA_DAYS);
    const int64_t of_era = shifted - era * ESP_ERA_DAYS;
    const int64_t year_of_era = (of_era - of_era / 1460 + of_era / 36524 - of_era / 146096) / 365;
    const int64_t of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    const int64_t from_march = (5 * of_year + 2) / 153;
    const int64_t year = year_of_era + era * 400 + (from_march >= 10 ? 1 : 0);

    if (year > INT32_MAX || year < INT32_MIN)
    {
        return EMBED_FALSE;
    }
    // Explicit casts narrow each field to its member, and each value is inside the range of that member
    out->year = (int32_t)year;
    out->month = (int32_t)(from_march < 10 ? from_march + 2 : from_march - 10);
    out->day = (int32_t)(of_year - (153 * from_march + 2) / 5 + 1);
    out->hour = seconds / ESP_HOUR_S;
    out->minute = seconds % ESP_HOUR_S / ESP_MINUTE_S;
    out->second = seconds % ESP_MINUTE_S;
    out->weekday = time_weekday(days);
    out->yearday = (int32_t)(days - time_days_to(year, 0));
    out->summer = 0;
    return EMBED_TRUE;
}

// The instant of @p change in @p year. @p offset is the offset before the change.
static int64_t time_of_change(const EspChange *change, int64_t year, int32_t offset)
{
    int64_t days = 0;

    if (change->form == ESP_DAY_WEEK)
    {
        const int32_t month = change->month - 1;
        const int64_t first = time_days_to(year, month);
        const int64_t next = month == 11 ? time_days_to(year + 1, 0) : time_days_to(year, month + 1);
        const int32_t ahead = change->day - time_weekday(first);

        days = first + (ahead < 0 ? ahead + 7 : ahead) + (int64_t)(change->week - 1) * 7;
        // Week 5 is the last one, and a month can have four of a weekday
        if (days >= next)
        {
            days -= 7;
        }
    }
    else if (change->form == ESP_DAY_JULIAN)
    {
        // Day 60 is 1 March in each year
        days = time_days_to(year, 0) + change->day - 1 + ((change->day >= 60 && time_leap(year)) ? 1 : 0);
    }
    else
    {
        days = time_days_to(year, 0) + change->day;
    }
    return days * ESP_DAY_S + change->second + offset;
}

// Whether summer time is on in @p zone at @p epoch.
static embed_bool time_in_summer(int64_t epoch, const EspZone *zone)
{
    EspCivil standard = {0};

    if (zone->summer_name[0] == '\0' || !protocore_esp_civil(epoch - zone->offset, &standard))
    {
        return EMBED_FALSE;
    }
    const int64_t start = time_of_change(&zone->start, standard.year, zone->offset);
    const int64_t end = time_of_change(&zone->end, standard.year, zone->summer_offset);

    // South of the equator, summer time goes over the end of a year
    return (embed_bool)(start < end ? (epoch >= start && epoch < end) : (epoch >= start || epoch < end));
}

embed_bool protocore_esp_civil_in(int64_t epoch, const EspZone *zone, EspCivil *out)
{
    const embed_bool summer = time_in_summer(epoch, zone);

    if (!protocore_esp_civil(epoch - (summer ? zone->summer_offset : zone->offset), out))
    {
        return EMBED_FALSE;
    }
    out->summer = summer ? 1 : 0;
    return EMBED_TRUE;
}

embed_bool protocore_esp_epoch(EspCivil *civil, const EspZone *zone, int64_t *epoch)
{
    const int64_t year = (int64_t)civil->year + time_floor_div(civil->month, 12);
    // Explicit cast narrows the remainder, which is 0 to 11
    const int32_t month = (int32_t)(civil->month - time_floor_div(civil->month, 12) * 12);
    const int64_t days = time_days_to(year, month) + civil->day - 1;
    const int64_t local =
        days * ESP_DAY_S + (int64_t)civil->hour * ESP_HOUR_S + (int64_t)civil->minute * ESP_MINUTE_S + civil->second;
    const int64_t as_standard = local + zone->offset;
    const int64_t as_summer = local + zone->summer_offset;
    const embed_bool has_summer = (embed_bool)(zone->summer_name[0] != '\0');
    // A caller that does not know gets summer time when the time is in it
    const embed_bool summer =
        (embed_bool)(has_summer && (civil->summer > 0 || (civil->summer < 0 && time_in_summer(as_summer, zone))));
    const int64_t instant = summer ? as_summer : as_standard;

    if (!protocore_esp_civil_in(instant, zone, civil))
    {
        return EMBED_FALSE;
    }
    *epoch = instant;
    return EMBED_TRUE;
}

EMBED_END_DECLS
