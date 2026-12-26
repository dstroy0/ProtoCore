// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
    int32_t year;    ///< the Gregorian year
    int32_t month;   ///< 0 for January to 11 for December
    int32_t day;     ///< the day of the month, 1 to 31
    int32_t hour;    ///< 0 to 23
    int32_t minute;  ///< 0 to 59
    int32_t second;  ///< 0 to 59
    int32_t weekday; ///< 0 for Sunday to 6 for Saturday
    int32_t yearday; ///< 0 for 1 January
    int32_t summer;  ///< above 0 for summer time, 0 for standard time, below 0 for a caller that does not know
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
    int32_t month;  ///< 1 to 12, for ESP_DAY_WEEK
    int32_t week;   ///< 1 to 5, for ESP_DAY_WEEK
    int32_t day;    ///< the day in its form
    int32_t second; ///< the seconds from midnight, in the local time before the change
} EspChange;

/** @brief One zone. An offset is the seconds to add to the local time for UTC, as the TZ text has it. */
typedef struct
{
    char name[PROTOCORE_ESP_ZONE_NAME_MAX + 1u];        ///< the name of standard time
    char summer_name[PROTOCORE_ESP_ZONE_NAME_MAX + 1u]; ///< the name of summer time, empty with no summer time
    int32_t offset;                                     ///< of standard time
    int32_t summer_offset;                              ///< of summer time
    EspChange start;                                    ///< the change to summer time
    EspChange end;                                      ///< the change to standard time
} EspZone;

/**
 * @brief Reads the POSIX TZ text @p text into @p out.
 *
 * A text with a summer name and no rule gets M3.2.0,M11.1.0, as in the C library of the vendor.
 *
 * @return EMBED_FALSE for NULL and for a wrong text. @p out is then UTC.
 */
embed_bool protocore_esp_zone_read(const char *text, EspZone *out);

/**
 * @brief Writes the UTC fields of @p epoch, the seconds since 1970, to @p out.
 *
 * @return EMBED_FALSE when the year does not fit its member. @p out does not change then.
 */
embed_bool protocore_esp_civil(int64_t epoch, EspCivil *out);

/** @brief Writes the fields of @p epoch in @p zone to @p out. The return value is that of ::protocore_esp_civil. */
embed_bool protocore_esp_civil_in(int64_t epoch, const EspZone *zone, EspCivil *out);

/**
 * @brief Gives the seconds since 1970 of the local time @p civil in @p zone, and writes each field in its range.
 *
 * A field can be out of its range, as ISO C 7.27.2.3 permits: 32 January is 1 February. The function does not read
 * weekday and yearday.
 *
 * @return EMBED_FALSE when the year does not fit its member. @p civil and @p epoch do not change then.
 */
embed_bool protocore_esp_epoch(EspCivil *civil, const EspZone *zone, int64_t *epoch);

EMBED_END_DECLS

#endif // PROTOCORE_ESP_TIME_H
