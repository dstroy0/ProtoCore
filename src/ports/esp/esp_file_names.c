// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_file_names.c
 * @brief The time and text names of the C library that the file system drivers of the vendor call.
 *
 * The calendar and the time zone come from esp_time. Each call reads the TZ text again. Thus no state stays between
 * two calls, and tzset has no work.
 */

#include "protocore_config.h"

#if PROTOCORE_VENDOR_ESP

#include "ports/esp/esp_stdlib/esp_stdlib.h" // The digits of an error number.
#include "ports/esp/esp_time/esp_time.h"     // The calendar and the time zone.
#include "ports/esp/esp_vendor_name.h"       // The names of the C library.

#include "cellularum_laboro/cellularum_laboro.h" // The lengths and the runs (cellul.len, cellul.span).
#include "memoria_operor/memoria_operor.h"       // The copies (memor.cpy).

#include "esp_heap_caps.h" // heap_caps_malloc
#include "esp_vfs.h"       // struct tm, time_t

/** @brief ISO C 7.27.1: tm_year counts from 1900. */
#define ESP_TM_YEAR_BASE 1900

/** @brief The environment of the program. A sketch that calls setenv gives it variables. */
extern char **protocore_esp_file_environment __asm__("environ");

// Reads the zone of the TZ variable. The zone is UTC with no variable and with a wrong text.
static void file_zone(EspZone *zone)
{
    const char *text = NULL;

    if (protocore_esp_file_environment != NULL)
    {
        for (char *const *entry = protocore_esp_file_environment; *entry != NULL && text == NULL; entry++)
        {
            if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = *entry, .cap = sizeof "TZ=", .other = "TZ="))
            {
                text = *entry + sizeof "TZ=" - 1u;
            }
        }
    }
    (void)protocore_esp_zone_read(text, zone);
}

// Writes @p civil to @p out. The year of @p civil is inside the range of tm_year, which the caller made sure of.
static struct tm *file_fields(const EspCivil *civil, struct tm *out)
{
    out->tm_year = civil->year - ESP_TM_YEAR_BASE;
    out->tm_mon = civil->month;
    out->tm_mday = civil->day;
    out->tm_hour = civil->hour;
    out->tm_min = civil->minute;
    out->tm_sec = civil->second;
    out->tm_wday = civil->weekday;
    out->tm_yday = civil->yearday;
    out->tm_isdst = civil->summer;
    return out;
}

/** @brief gmtime_r: the UTC fields of an instant. */
struct tm *protocore_esp_gmtime(const time_t *seconds, struct tm *out) PROTOCORE_ESP_VENDOR_NAME("gmtime_r");
struct tm *protocore_esp_gmtime(const time_t *seconds, struct tm *out)
{
    EspCivil civil = {0};

    if (!protocore_esp_civil(*seconds, &civil) || civil.year < INT32_MIN + ESP_TM_YEAR_BASE)
    {
        return NULL;
    }
    return file_fields(&civil, out);
}

/** @brief localtime_r: the local fields of an instant. */
struct tm *protocore_esp_localtime(const time_t *seconds, struct tm *out) PROTOCORE_ESP_VENDOR_NAME("localtime_r");
struct tm *protocore_esp_localtime(const time_t *seconds, struct tm *out)
{
    EspCivil civil = {0};
    EspZone zone = {0};

    file_zone(&zone);
    if (!protocore_esp_civil_in(*seconds, &zone, &civil) || civil.year < INT32_MIN + ESP_TM_YEAR_BASE)
    {
        return NULL;
    }
    return file_fields(&civil, out);
}

/** @brief mktime: the instant of a local time, and -1 when no instant has it. */
time_t protocore_esp_mktime(struct tm *local) PROTOCORE_ESP_VENDOR_NAME("mktime");
time_t protocore_esp_mktime(struct tm *local)
{
    EspZone zone = {0};
    int64_t epoch = 0;

    if (local->tm_year > INT32_MAX - ESP_TM_YEAR_BASE)
    {
        return -1;
    }
    EspCivil civil = {
        .year = local->tm_year + ESP_TM_YEAR_BASE,
        .month = local->tm_mon,
        .day = local->tm_mday,
        .hour = local->tm_hour,
        .minute = local->tm_min,
        .second = local->tm_sec,
        .summer = local->tm_isdst,
    };
    file_zone(&zone);
    if (!protocore_esp_epoch(&civil, &zone, &epoch) || civil.year < INT32_MIN + ESP_TM_YEAR_BASE)
    {
        return -1;
    }
    (void)file_fields(&civil, local);
    return (time_t)epoch; // Explicit cast: time_t has 64 bits in the C library of the vendor
}

/** @brief tzset: no work, because each call reads the TZ text. */
void protocore_esp_tzset(void) PROTOCORE_ESP_VENDOR_NAME("tzset");
void protocore_esp_tzset(void)
{
}

/**
 * @brief _tzset_unlocked: no work, as tzset.
 *
 * One object of the C library defines tzset and this name. Thus the linker takes that object for each of the two that
 * has no definition here, and the other one is then there two times.
 */
void protocore_esp_tzset_unlocked(void) PROTOCORE_ESP_VENDOR_NAME("_tzset_unlocked");
void protocore_esp_tzset_unlocked(void)
{
}

/** @brief strspn: the octets at the start of @p text that are in @p set. */
size_t protocore_esp_span(const char *text, const char *set) PROTOCORE_ESP_VENDOR_NAME("strspn");
size_t protocore_esp_span(const char *text, const char *set)
{
    const size_t length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = SIZE_MAX);

    return EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text, .cap = length, .other = set);
}

/** @brief strcspn: the octets at the start of @p text that are not in @p set. */
size_t protocore_esp_span_not(const char *text, const char *set) PROTOCORE_ESP_VENDOR_NAME("strcspn");
size_t protocore_esp_span_not(const char *text, const char *set)
{
    const size_t length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = SIZE_MAX);

    return EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = text, .cap = length, .other = set);
}

/** @brief strdup: a copy of @p text on the heap of the vendor, and NULL for no memory. */
char *protocore_esp_text_copy(const char *text) PROTOCORE_ESP_VENDOR_NAME("strdup");
char *protocore_esp_text_copy(const char *text)
{
    const size_t bytes = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = SIZE_MAX) + 1u;
    // Explicit cast gives the block the type of its text
    char *const copy = (char *)heap_caps_malloc(bytes, MALLOC_CAP_DEFAULT);

    if (copy != NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = text, .bytes = bytes);
    }
    return copy;
}

/** @brief strlcat: adds @p source to the text in @p dest, and gives the length that the whole text needs. */
size_t protocore_esp_text_add(char *dest, const char *source, size_t size) PROTOCORE_ESP_VENDOR_NAME("strlcat");
size_t protocore_esp_text_add(char *dest, const char *source, size_t size)
{
    const size_t used = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = dest, .cap = size);
    const size_t more = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = source, .cap = SIZE_MAX);

    if (used < size)
    {
        const size_t room = size - used - 1u;
        const size_t part = more < room ? more : room;

        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dest + used, .src = source, .bytes = part);
        dest[used + part] = '\0';
    }
    return used + more;
}

/** @brief The octets of the text of an error: "error ", 11 octets of a number, and the terminator. */
#define ESP_ERROR_TEXT_MAX 18u

/** @brief strerror_r: the text of @p error_number in @p out, as "error 5". A short @p out gets a part of it. */
char *protocore_esp_error_text(int error_number, char *out, size_t size) PROTOCORE_ESP_VENDOR_NAME("strerror_r");
char *protocore_esp_error_text(int error_number, char *out, size_t size)
{
    char text[ESP_ERROR_TEXT_MAX] = "error ";
    const embed_bool negative = (embed_bool)(error_number < 0);
    // Explicit cast gives the 32 bits of the number, and the subtraction gives its magnitude
    const uint32_t bits = (uint32_t)error_number;

    (void)protocore_esp_digits(negative ? 0u - bits : bits, negative, text + sizeof "error " - 1u, 10);
    if (size != 0u)
    {
        out[0] = '\0';
        (void)protocore_esp_text_add(out, text, size);
    }
    return out;
}

/** @brief strerror: the text of an error. ISO C 7.24.6.2 lets the next call write over the text. */
char *protocore_esp_error_name(int error_number) PROTOCORE_ESP_VENDOR_NAME("strerror");
char *protocore_esp_error_name(int error_number)
{
    static char s_text[ESP_ERROR_TEXT_MAX];

    return protocore_esp_error_text(error_number, s_text, sizeof s_text);
}

#endif // PROTOCORE_VENDOR_ESP
