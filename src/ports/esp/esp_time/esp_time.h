// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_time.h
 * @brief The calendar and the time zone that the file system drivers of an ESP die call.
 *
 * The FAT driver stores the local time of a file. The zone is the POSIX TZ text (POSIX.1-2024, Base Definitions
 * sec 8.3). esp_runtime.c gives the functions the names of the C library.
 *
 * No state stays between two calls, and each operand is an argument. Thus each task can call these functions.
 *
 * This module includes no ESP-IDF header. Thus a host build compiles it and tests it.
 */

#ifndef PROTOCORE_ESP_TIME_H
#define PROTOCORE_ESP_TIME_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/** @brief The most octets of the name of a zone. A longer name makes the TZ text wrong. */
#define PROTOCORE_ESP_ZONE_NAME_MAX 10u

/** @brief One instant, field by field. The members have the values of struct tm (ISO C 7.27.1). */
typedef struct
{
    embed_i32 year;    ///< the Gregorian year
    embed_i32 month;   ///< 0 for January to 11 for December
    embed_i32 day;     ///< the day of the month, 1 to 31
    embed_i32 hour;    ///< 0 to 23
    embed_i32 minute;  ///< 0 to 59
    embed_i32 second;  ///< 0 to 59
    embed_i32 weekday; ///< 0 for Sunday to 6 for Saturday
    embed_i32 yearday; ///< 0 for 1 January
    embed_i32 summer;  ///< above 0 for summer time, 0 for standard time, below 0 for a caller that does not know
} EspCivil;

/** @brief The forms of a day in the rule of a zone. */
typedef enum
{
    ESP_DAY_WEEK,   ///< Mm.w.d: day d of week w of month m. Week 5 is the last one
    ESP_DAY_JULIAN, ///< Jn: day 1 to 365, and 29 February has no number
    ESP_DAY_COUNT   ///< n: day 0 to 365, and 29 February has a number
} EspDayForm;

/** @brief One change of a zone, from or to summer time. */
typedef struct
{
    EspDayForm form;
    embed_i32 month;  ///< 1 to 12, for ESP_DAY_WEEK
    embed_i32 week;   ///< 1 to 5, for ESP_DAY_WEEK
    embed_i32 day;    ///< the day in its form
    embed_i32 second; ///< the seconds from midnight, in the local time before the change
} EspChange;

/** @brief One zone. An offset is the seconds to add to the local time for UTC, as the TZ text has it. */
typedef struct
{
    char name[PROTOCORE_ESP_ZONE_NAME_MAX + 1u];        ///< the name of standard time
    char summer_name[PROTOCORE_ESP_ZONE_NAME_MAX + 1u]; ///< the name of summer time, empty with no summer time
    embed_i32 offset;                                   ///< of standard time
    embed_i32 summer_offset;                            ///< of summer time
    EspChange start;                                    ///< the change to summer time
    EspChange end;                                      ///< the change to standard time
} EspZone;

/**
 * @brief Reads the POSIX TZ text @p text into @p out.
 *
 * A text with a summer name and no rule gets M3.2.0,M11.1.0, as in the C library of the vendor.
 *
 * @return EMBED_FALSE for EMBED_NULL and for a wrong text. @p out is then UTC.
 */
embed_bool protocore_esp_zone_read(const char *text, EspZone *out);

/**
 * @brief Writes the UTC fields of @p epoch, the seconds since 1970, to @p out.
 *
 * @return EMBED_FALSE when the year does not fit its member. @p out does not change then.
 */
embed_bool protocore_esp_civil(embed_i64 epoch, EspCivil *out);

/** @brief Writes the fields of @p epoch in @p zone to @p out. The return value is that of ::protocore_esp_civil. */
embed_bool protocore_esp_civil_in(embed_i64 epoch, const EspZone *zone, EspCivil *out);

/**
 * @brief Gives the seconds since 1970 of the local time @p civil in @p zone, and writes each field in its range.
 *
 * A field can be out of its range, as ISO C 7.27.2.3 permits: 32 January is 1 February. The function does not read
 * weekday and yearday.
 *
 * @return EMBED_FALSE when the year does not fit its member. @p civil and @p epoch do not change then.
 */
embed_bool protocore_esp_epoch(EspCivil *civil, const EspZone *zone, embed_i64 *epoch);

EMBED_END_DECLS

#endif // PROTOCORE_ESP_TIME_H
