// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file edge_cache.c
 * @brief CDN edge-cache tier - pure engine. See edge_cache.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_EDGE_CACHE

#include "ascii_persona_bitorum/ascii_persona_bitorum.h" // ascii.lower: the fold of a key and of a Vary name
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "server/core/worker/worker.h" // protocore_plain_guard: the pool of a temporary cell
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "shared/http_date/http_date.h"

#include "crypto/hash/sha256/sha256.h"

EMBED_BEGIN_DECLS

// The text of an HTTP-date that the parse reads: the next byte, and the terminator of the text. The terminator is
// readable. Thus each read of at[0] is in bounds.
typedef struct
{
    const char *at;
    const char *end;
} DateCursor;

// The longest run of digits in one field of a date. Nine digits stay below 10^9, which an int holds.
#define EDGE_DATE_FIELD_DIGITS 9u

// Step the cursor past the bytes at its start that @p set holds.
static void date_skip(DateCursor *c, const char *set)
{
    c->at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = c->at, .cap = (size_t)(c->end - c->at), .other = set);
}

// Step the cursor past one byte when that byte is @p byte. False, with no step, when it is not.
static embed_bool date_take(DateCursor *c, char byte)
{
    if (c->at[0] != byte)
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
    const size_t digits =
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = c->at, .cap = (size_t)(c->end - c->at), .other = "0123456789");
    if (digits == 0u || digits > EDGE_DATE_FIELD_DIGITS)
    {
        return EMBED_FALSE;
    }
    // Explicit cast puts the word, which holds at most nine digits, into the int of the field
    *out = (int)EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = c->at, .end = NULL);
    c->at += digits;
    return EMBED_TRUE;
}

// Read a month abbreviation of three letters as 1..12, and step past it. False when no month opens the text.
static embed_bool rd_month(DateCursor *c, int *out)
{
    static const char MONTHS[12][4] = {"jan", "feb", "mar", "apr", "may", "jun",
                                       "jul", "aug", "sep", "oct", "nov", "dec"};
    const size_t room = (size_t)(c->end - c->at) + 1u; // the terminator ends a text shorter than a month
    for (int m = 0; m < 12; m++)
    {
        if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = c->at, .cap = room, .other = MONTHS[m],
                       .other_cap = sizeof(MONTHS[m]), .ci = EMBED_TRUE))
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
static int64_t days_from_civil(int y, int m, int d)
{
    if (m <= 2)
    {
        y -= 1;
    }
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;                                  // [0, 399]
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1; // [0, 365]
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;          // [0, 146096]
    return era * 146097 + doe - 719468;
}

// Fold the @p n bytes at @p text to lower case.
static void fold_lower(char *text, size_t n)
{
    for (size_t i = 0u; i < n; i++)
    {
        // Each byte is a step of the fold. Thus this loop writes each byte, and makes no class test.
        text[i] = (char)EMBED_CALL(ascii.lower, AsciiCfg, .byte = (uint8_t)text[i]);
    }
}

// Append @p s to out[*pos..cap), optionally lowercased. False (and no write) on overflow.
static embed_bool k_append(char *out, size_t *pos, size_t cap, const char *s, embed_bool lower)
{
    const size_t p = *pos;       // each append leaves room for the terminator, thus p stays below cap
    const size_t room = cap - p; // the bytes of s, and one byte for the terminator
    const size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = room);
    if (n >= room)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = s, .bytes = n);
    if (lower)
    {
        fold_lower(out + p, n);
    }
    *pos = p + n;
    return EMBED_TRUE;
}

// If the header line [p, lend) is "<name>: <value>" (case-insensitive name), copy the OWS-trimmed value
// into out[0..out_cap) and return true. A line with another name returns false with no write. A value that does
// not fit sets *overflow. The caller then fails the whole lookup, because a cut validator is not the validator.
static embed_bool header_line_value(const char *p, const char *lend, const char *name, size_t namelen, char *out,
                                    size_t out_cap, embed_bool *overflow)
{
    const char *const colon = EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (size_t)(lend - p), .val = ':');
    if (!colon || (size_t)(colon - p) != namelen)
    {
        return EMBED_FALSE;
    }
    if (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = p, .other = name, .cap = namelen, .ci = EMBED_TRUE) != namelen)
    {
        return EMBED_FALSE;
    }
    const char *const v =
        colon + 1 +
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = colon + 1, .cap = (size_t)(lend - colon - 1), .other = " \t");
    const size_t trimmed = (size_t)(lend - v);
    const size_t vl = trimmed - EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = v, .cap = trimmed, .other = " \t");
    if (vl >= out_cap)
    {
        *overflow = EMBED_TRUE;
        return EMBED_FALSE; // never truncate a validator
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = v, .bytes = vl);
    out[vl] = '\0';
    return EMBED_TRUE;
}

// Find the next line of field @p name in [*at, end), and step past it. The value goes to @p value with no space
// around it, and with no terminator. False at the end of the header block.
static embed_bool field_line_next(const char **at, const char *end, const char *name, size_t namelen,
                                  const char **value, size_t *value_len)
{
    const char *p = *at;
    while (p < end && *p != '\r' && *p != '\n') // a blank line ends the header block
    {
        const char *const lf = EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (size_t)(end - p), .val = '\n');
        const char *const line_end = lf ? lf : end;
        const char *const next = lf ? lf + 1 : end;
        const char *const colon =
            EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (size_t)(line_end - p), .val = ':');
        if (colon && (size_t)(colon - p) == namelen &&
            EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = p, .other = name, .cap = namelen, .ci = EMBED_TRUE) ==
                namelen)
        {
            const size_t rest = (size_t)(line_end - colon) - 1u;
            const char *const v =
                colon + 1 + EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = colon + 1, .cap = rest, .other = " \t");
            const size_t held = (size_t)(line_end - v);
            *value = v;
            *value_len = held - EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = v, .cap = held, .other = " \t\r");
            *at = next;
            return EMBED_TRUE;
        }
        p = next;
    }
    return EMBED_FALSE;
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_edge_cache_current_age(const uint8_t *work);
void protocore_edge_cache_entry_fresh(const uint8_t *work);
void protocore_edge_cache_entry_has_validator(const uint8_t *work);
void protocore_edge_cache_entry_set_freshness(const uint8_t *work);
void protocore_edge_cache_freshness_lifetime(const uint8_t *work);
void protocore_edge_cache_header_value(const uint8_t *work);
void protocore_edge_cache_heuristic_lifetime(const uint8_t *work);
void protocore_edge_cache_initial_age(const uint8_t *work);
void protocore_edge_cache_is_fresh_at(const uint8_t *work);
void protocore_edge_cache_key_digest(const uint8_t *work);
void protocore_edge_cache_parse_http_date(const uint8_t *work);
void protocore_edge_cache_vary_serialize(const uint8_t *work);

void protocore_edge_cache_header_value(const uint8_t *work)
{
    (void)work;
    const char *hdrs = EdgeCacheV.header_value_args.hdrs;
    size_t len = EdgeCacheV.header_value_args.len;
    const char *name = EdgeCacheV.header_value_args.name;
    char *out = EdgeCacheV.header_value_args.out;
    size_t out_cap = EdgeCacheV.header_value_args.out_cap;

    if (!hdrs || !name || !out || out_cap == 0)
    {
        EdgeCacheV.ok = EMBED_FALSE;
        return;
    }
    out[0] = '\0';
    size_t namelen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name,
                                .cap = out_cap); // header names are short literals, always < the value buffer
    const char *const end = hdrs + len;
    // Skip the status line.
    const char *p = EMBED_CALL(memor.chr, MemoriaCfg, .src = hdrs, .bytes = len, .val = '\n');
    if (p)
    {
        p++;
    }
    else
    {
        p = end;
    }
    while (p < end)
    {
        if (*p == '\r' || *p == '\n') // blank line: end of the header block
        {
            break;
        }
        const char *le = EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = (size_t)(end - p), .val = '\n');
        if (!le)
        {
            le = end;
        }
        const char *lend = le; // One past the last byte of the line, with no CR.
        // The loop stops above at a line that starts with CR or LF. Thus this line has one byte or more, and lend[-1]
        // is in it.
        if (lend[-1] == '\r')
        {
            lend--;
        }
        embed_bool overflow = EMBED_FALSE;
        if (header_line_value(p, lend, name, namelen, out, out_cap, &overflow))
        {
            EdgeCacheV.ok = EMBED_TRUE;
            return;
        }
        if (overflow)
        {
            EdgeCacheV.ok = EMBED_FALSE;
            return;
        }
        p = (le < end) ? le + 1 : end;
    }
    EdgeCacheV.ok = EMBED_FALSE;
}

// RFC 9110 sec 5.3: the lines of one list field are one list, with a comma between them. The member ok is true where
// the field has a line and the list fits. The member too_long is true where the list does not fit.
void protocore_edge_cache_header_list(const uint8_t *work)
{
    (void)work;
    const char *const hdrs = EdgeCacheV.header_list_args.hdrs;
    const size_t len = EdgeCacheV.header_list_args.len;
    const char *const name = EdgeCacheV.header_list_args.name;
    char *const out = EdgeCacheV.header_list_args.out;
    const size_t out_cap = EdgeCacheV.header_list_args.out_cap;

    EdgeCacheV.ok = EMBED_FALSE;
    EdgeCacheV.too_long = EMBED_FALSE;
    out[0] = '\0';
    const char *at = EMBED_CALL(memor.chr, MemoriaCfg, .src = hdrs, .bytes = len, .val = '\n');
    if (!at)
    {
        return; // a status line and no field
    }
    at++;
    const size_t namelen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = len + 1u);
    const char *value = NULL;
    size_t value_len = 0u;
    size_t pos = 0u;
    while (field_line_next(&at, hdrs + len, name, namelen, &value, &value_len))
    {
        const size_t comma = EdgeCacheV.ok ? 1u : 0u;
        if (value_len + comma >= out_cap - pos) // the terminator takes one byte
        {
            out[0] = '\0';
            EdgeCacheV.ok = EMBED_FALSE;
            EdgeCacheV.too_long = EMBED_TRUE;
            return;
        }
        if (EdgeCacheV.ok)
        {
            out[pos] = ',';
            pos++;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = value, .bytes = value_len);
        pos += value_len;
        out[pos] = '\0';
        EdgeCacheV.ok = EMBED_TRUE;
    }
}

// The octets of the Cache-Control lines of one answer, joined to one list, with the NUL.
#define EDGE_CONTROL_LIST_CAP 128u

// Read the Cache-Control of an answer. The member ok is true where the answer has the field. A field that does not fit
// the cell can hold a directive that nobody reads. Thus it counts as no-store, and so does a pool with no cell.
void protocore_edge_cache_response_control(const uint8_t *work)
{
    protocore_cache_control *const cc = EdgeCacheV.response_control_args.cc;
    // The call gives the cell back before it returns
    char *const list =
        (char *)protocore_plain_guard()->temporary_buf_alloc(EDGE_CONTROL_LIST_CAP, protocore_plain_owner());
    if (list == NULL)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = cc, .val = 0u, .bytes = sizeof(*cc));
        cc->no_store = EMBED_TRUE;
        EdgeCacheV.ok = EMBED_TRUE;
        return;
    }
    EdgeCacheV.header_list_args.hdrs = EdgeCacheV.response_control_args.hdrs;
    EdgeCacheV.header_list_args.len = EdgeCacheV.response_control_args.len;
    EdgeCacheV.header_list_args.name = "Cache-Control";
    EdgeCacheV.header_list_args.out = list;
    EdgeCacheV.header_list_args.out_cap = EDGE_CONTROL_LIST_CAP;
    protocore_edge_cache_header_list(work);
    EdgeCacheV.header_list_args.out = NULL;
    HttpcacheV.control_parse_args.s = list;
    HttpcacheV.control_parse_args.len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = list, .cap = EDGE_CONTROL_LIST_CAP);
    HttpcacheV.control_parse_args.cc = cc;
    Httpcache.control_parse(work);
    HttpcacheV.control_parse_args.s = NULL;
    protocore_plain_guard()->buf_release(list, protocore_plain_owner());
    if (EdgeCacheV.too_long)
    {
        cc->no_store = EMBED_TRUE;
        EdgeCacheV.ok = EMBED_TRUE;
    }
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
    c->at += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = c->at, .cap = (size_t)(c->end - c->at), .other = " ");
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

void protocore_edge_cache_parse_http_date(const uint8_t *work)
{
    (void)work;
    const char *s = EdgeCacheV.parse_http_date_args.s;
    size_t len = EdgeCacheV.parse_http_date_args.len;

    if (!s)
    {
        EdgeCacheV.epoch = -1;
        return;
    }
    char buf[64];
    const size_t ows = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = s, .cap = len, .other = " \t");
    s += ows;
    len -= ows;
    if (len == 0 || len >= sizeof(buf))
    {
        EdgeCacheV.epoch = -1;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = s, .bytes = len);
    buf[len] = '\0';

    int mday = 0;
    int mon = 0;
    int year = 0;
    int hh = 0;
    int mm = 0;
    int ss = 0;
    const char *comma = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = buf, .cap = len + 1u, .other = ",",
                                   .other_cap = sizeof(","), .ci = EMBED_FALSE);
    DateCursor c = {buf, buf + len};
    embed_bool ok = EMBED_FALSE;
    if (comma)
    {
        c.at = comma + 1;
        ok = parse_date_after_comma(&c, &mday, &mon, &year, &hh, &mm, &ss);
    }
    else
    {
        ok = parse_date_asctime(&c, &mday, &mon, &year, &hh, &mm, &ss);
    }
    if (!ok)
    {
        EdgeCacheV.epoch = -1;
        return;
    }

    if (mday < 1 || mday > 31 || hh > 23 || mm > 59 || ss > 60)
    {
        EdgeCacheV.epoch = -1;
        return;
    }
    int64_t days = days_from_civil(year, mon, mday);
    EdgeCacheV.epoch = days * 86400 + (int64_t)hh * 3600 + (int64_t)mm * 60 + ss;
}

// Read the Expires of an answer. The member epoch is -1 where the answer does not have the field. RFC 9111 sec 5.3: a
// value that is no date, "0" above all, is a time in the past, and gives the epoch 0.
void protocore_edge_cache_response_expires(const uint8_t *work)
{
    static const char NAME[] = "Expires";
    const char *at = EdgeCacheV.response_expires_args.hdrs;
    const char *const end = at + EdgeCacheV.response_expires_args.len;
    const char *value = NULL;
    size_t value_len = 0u;
    if (!field_line_next(&at, end, NAME, sizeof(NAME) - 1u, &value, &value_len))
    {
        EdgeCacheV.epoch = -1;
        return;
    }
    EdgeCacheV.parse_http_date_args.s = value;
    EdgeCacheV.parse_http_date_args.len = value_len;
    protocore_edge_cache_parse_http_date(work);
    if (EdgeCacheV.epoch < 0)
    {
        EdgeCacheV.epoch = 0;
    }
}

void protocore_edge_cache_freshness_lifetime(const uint8_t *work)
{
    (void)work;
    const protocore_cache_control *cc = EdgeCacheV.freshness_lifetime_args.cc;
    embed_bool shared = EdgeCacheV.freshness_lifetime_args.shared;
    int64_t date_epoch = EdgeCacheV.freshness_lifetime_args.date_epoch;
    int64_t expires_epoch = EdgeCacheV.freshness_lifetime_args.expires_epoch;

    HttpcacheV.freshness_lifetime_args.cc = cc;
    HttpcacheV.freshness_lifetime_args.shared = shared;
    HttpcacheV.freshness_lifetime_args.expires_minus_date = -1;
    Httpcache.freshness_lifetime(work);
    long lifetime = HttpcacheV.value; // s-maxage / max-age, or -1
    if (lifetime >= 0)
    {
        EdgeCacheV.secs = lifetime;
        return;
    }
    if (date_epoch >= 0 && expires_epoch >= 0)
    {
        // RFC 9111 sec 4.2.1: Expires minus Date. An Expires in the past gives a negative lifetime. That is an
        // explicit expiration in the past, and it differs from no expiration.
        EdgeCacheV.secs = (long)(expires_epoch - date_epoch);
        return;
    }
    EdgeCacheV.secs = -1;
}

void protocore_edge_cache_heuristic_lifetime(const uint8_t *work)
{
    (void)work;
    int64_t date_epoch = EdgeCacheV.heuristic_lifetime_args.date_epoch;
    int64_t last_modified_epoch = EdgeCacheV.heuristic_lifetime_args.last_modified_epoch;

    if (date_epoch < 0 || last_modified_epoch < 0 || last_modified_epoch >= date_epoch)
    {
        EdgeCacheV.secs = -1;
        return;
    }
    EdgeCacheV.secs = (long)((date_epoch - last_modified_epoch) / 10);
    return; // RFC 9111 sec 4.2.2 (10%)
}

void protocore_edge_cache_initial_age(const uint8_t *work)
{
    (void)work;
    int32_t age_hdr = EdgeCacheV.initial_age_args.age_hdr;
    int64_t date_epoch = EdgeCacheV.initial_age_args.date_epoch;
    int64_t response_time_epoch = EdgeCacheV.initial_age_args.response_time_epoch;

    long apparent = 0;
    if (date_epoch >= 0 && response_time_epoch >= 0 && response_time_epoch > date_epoch)
    {
        apparent = (long)(response_time_epoch - date_epoch);
    }
    long corrected = (age_hdr > 0) ? (long)age_hdr : 0;
    EdgeCacheV.secs = (apparent > corrected) ? apparent : corrected;
}

void protocore_edge_cache_current_age(const uint8_t *work)
{
    (void)work;
    long initial_age = EdgeCacheV.current_age_args.initial_age;
    uint32_t insert_ms = EdgeCacheV.current_age_args.insert_ms;
    uint32_t now_ms = EdgeCacheV.current_age_args.now_ms;

    uint32_t resident_ms = now_ms - insert_ms;         // unsigned: wrap-safe
    const long resident = (long)(resident_ms / 1000u); // Explicit cast: the seconds stay below 2^23
    // RFC 9111 sec 1.2.2: an age past 2^31 - 1 stays at that value
    EdgeCacheV.secs = initial_age > INT32_MAX - resident ? INT32_MAX : initial_age + resident;
}

void protocore_edge_cache_is_fresh_at(const uint8_t *work)
{
    (void)work;
    long lifetime = EdgeCacheV.is_fresh_at_args.lifetime;
    long current_age = EdgeCacheV.is_fresh_at_args.current_age;

    EdgeCacheV.ok = lifetime >= 0 && current_age < lifetime;
}

void protocore_edge_cache_key_canon(const uint8_t *work)
{
    (void)work;
    const char *method = EdgeCacheV.key_canon_args.method;
    const char *host = EdgeCacheV.key_canon_args.host;
    const char *path = EdgeCacheV.key_canon_args.path;
    const char *query = EdgeCacheV.key_canon_args.query;
    embed_bool include_query = EdgeCacheV.key_canon_args.include_query;
    char *out = EdgeCacheV.key_canon_args.out;
    size_t out_cap = EdgeCacheV.key_canon_args.out_cap;

    if (!method || !host || !path || !out || out_cap == 0)
    {
        EdgeCacheV.n = 0;
        return;
    }
    size_t pos = 0;
    if (!k_append(out, &pos, out_cap, method, EMBED_FALSE))
    {
        EdgeCacheV.n = 0;
        return;
    }
    if (!k_append(out, &pos, out_cap, "\n", EMBED_FALSE) || !k_append(out, &pos, out_cap, host, EMBED_TRUE))
    {
        EdgeCacheV.n = 0;
        return;
    }
    if (!k_append(out, &pos, out_cap, "\n", EMBED_FALSE) || !k_append(out, &pos, out_cap, path, EMBED_FALSE))
    {
        EdgeCacheV.n = 0;
        return;
    }
    if (include_query && query && query[0] &&
        (!k_append(out, &pos, out_cap, "\n", EMBED_FALSE) || !k_append(out, &pos, out_cap, query, EMBED_FALSE)))
    {
        EdgeCacheV.n = 0;
        return;
    }
    out[pos] = '\0';
    EdgeCacheV.n = pos;
}

void protocore_edge_cache_key_digest(const uint8_t *work)
{
    (void)work;
    uint8_t *digest_work = EdgeCacheV.key_digest_args.digest_work;
    const char *canon = EdgeCacheV.key_digest_args.canon;
    size_t len = EdgeCacheV.key_digest_args.len;
    uint8_t *digest = EdgeCacheV.key_digest_args.digest;

    Sha256.hash(digest_work, (const uint8_t *)canon, len,
                digest); // the caller's SHA-256 borrow, PROTOCORE_SHA256_BORROW bytes
}

// Parse the Vary field-name token at *pp, which has one byte or more, and step past it. Emit its "name\x1e value"
// record to out. A \x1f closes the record when the request carried the field, and a \x1d when it did not. Thus two
// names cannot give the same record, and an empty value differs from no value. Returns false on "Vary: *"
// (uncacheable) or on overflow.
static embed_bool vary_emit_one(const char **pp, const char *end, EdgeHdrLookup lookup, void *ctx, char *out,
                                size_t *pos, size_t out_cap)
{
    const char *const p = *pp;
    const size_t nl = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = p, .cap = (size_t)(end - p), .other = ", \t");
    *pp = p + nl;
    if (EMBED_CALL(memor.chr, MemoriaCfg, .src = p, .bytes = nl, .val = '*')) // Vary: * -> uncacheable
    {
        return EMBED_FALSE;
    }
    // A name past the bound gives no key. A cut name could equal the cut of another name.
    char name[48];
    if (nl >= sizeof(name))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name, .src = p, .bytes = nl);
    fold_lower(name, nl);
    name[nl] = '\0';
    const char *val = lookup ? lookup(ctx, name) : NULL;
    if (!k_append(out, pos, out_cap, name, EMBED_FALSE) || !k_append(out, pos, out_cap, "\x1e", EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    if (val && !k_append(out, pos, out_cap, val, EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    return k_append(out, pos, out_cap, val ? "\x1f" : "\x1d", EMBED_FALSE);
}

void protocore_edge_cache_vary_serialize(const uint8_t *work)
{
    (void)work;
    const char *vary_header = EdgeCacheV.vary_serialize_args.vary_header;
    EdgeHdrLookup lookup = EdgeCacheV.vary_serialize_args.lookup;
    void *ctx = EdgeCacheV.vary_serialize_args.ctx;
    char *out = EdgeCacheV.vary_serialize_args.out;
    size_t out_cap = EdgeCacheV.vary_serialize_args.out_cap;

    if (!out || out_cap == 0)
    {
        EdgeCacheV.ok = EMBED_FALSE;
        return;
    }
    out[0] = '\0';
    if (!vary_header)
    {
        EdgeCacheV.ok = EMBED_TRUE;
        return; // no Vary -> empty key
    }
    size_t pos = 0;
    const char *const end =
        vary_header + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = vary_header, .cap = PROTOCORE_EDGE_VARY_MAX);
    const char *p = vary_header;
    for (;;)
    {
        p += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = (size_t)(end - p), .other = " \t,");
        if (p >= end)
        {
            break;
        }
        if (!vary_emit_one(&p, end, lookup, ctx, out, &pos, out_cap))
        {
            EdgeCacheV.ok = EMBED_FALSE;
            return;
        }
    }
    out[pos] = '\0';
    EdgeCacheV.ok = EMBED_TRUE;
}

// --- L1 store ------------------------------------------------------------------------------------

static void lru_unlink(EdgeCacheStore *s, uint16_t i)
{
    EdgeEntry *e = &s->entries[i];
    if (e->lru.prev != PROTOCORE_EDGE_LRU_NONE)
    {
        s->entries[e->lru.prev].lru.next = e->lru.next;
    }
    else
    {
        s->lru_head = e->lru.next;
    }
    if (e->lru.next != PROTOCORE_EDGE_LRU_NONE)
    {
        s->entries[e->lru.next].lru.prev = e->lru.prev;
    }
    else
    {
        s->lru_tail = e->lru.prev;
    }
    e->lru.next = PROTOCORE_EDGE_LRU_NONE;
    e->lru.prev = PROTOCORE_EDGE_LRU_NONE;
}

static void lru_push_front(EdgeCacheStore *s, uint16_t i)
{
    EdgeEntry *e = &s->entries[i];
    e->lru.prev = PROTOCORE_EDGE_LRU_NONE;
    e->lru.next = s->lru_head;
    if (s->lru_head != PROTOCORE_EDGE_LRU_NONE)
    {
        s->entries[s->lru_head].lru.prev = i;
    }
    s->lru_head = i;
    if (s->lru_tail == PROTOCORE_EDGE_LRU_NONE)
    {
        s->lru_tail = i;
    }
}

// A fetch or a response reads an entry across many polls. Its bytes stay until that ends, also after a free.
static embed_bool entry_in_use(const EdgeCacheStore *s, uint16_t i)
{
    return s->in_use != NULL && s->in_use(&s->entries[i]);
}

static void store_free(EdgeCacheStore *s, uint16_t i)
{
    lru_unlink(s, i);
    s->entries[i].used = EMBED_FALSE;
}

// The path portion of a canonical key "METHOD\nhost\npath[\nquery]" (after the 2nd '\n'), or nullptr.
static const char *key_path(const char *key)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = PROTOCORE_EDGE_KEY_MAX);
    const char *const method_end = EMBED_CALL(memor.chr, MemoriaCfg, .src = key, .bytes = len, .val = '\n');
    if (!method_end)
    {
        return NULL;
    }
    const size_t host_at = (size_t)(method_end - key) + 1u;
    const char *const host_end =
        EMBED_CALL(memor.chr, MemoriaCfg, .src = key + host_at, .bytes = len - host_at, .val = '\n');
    if (!host_end)
    {
        return NULL;
    }
    return host_end + 1;
}

static embed_bool vary_is_star(const char *vary_header)
{
    if (!vary_header)
    {
        return EMBED_FALSE;
    }
    return EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = vary_header, .cap = PROTOCORE_EDGE_VARY_MAX,
                      .byte = (uint8_t)'*') != NULL;
}

void protocore_edge_cache_store_init(const uint8_t *work)
{
    (void)work;
    EdgeCacheStore *s = EdgeCacheV.store_init_args.s;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = sizeof(*s));
    s->lru_head = PROTOCORE_EDGE_LRU_NONE;
    s->lru_tail = PROTOCORE_EDGE_LRU_NONE;
    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        s->entries[i].lru.prev = PROTOCORE_EDGE_LRU_NONE;
        s->entries[i].lru.next = PROTOCORE_EDGE_LRU_NONE;
    }
}

void protocore_edge_cache_store_alloc(const uint8_t *work)
{
    (void)work;
    EdgeCacheStore *s = EdgeCacheV.store_alloc_args.s;
    const char *canon = EdgeCacheV.store_alloc_args.canon;
    const char *vary_key = EdgeCacheV.store_alloc_args.vary_key;

    size_t klen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = canon, .cap = sizeof(s->entries[0].key));
    const char *const vary = vary_key ? vary_key : "";
    const size_t vl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = vary, .cap = sizeof(s->entries[0].vary_vals));
    if (klen >= sizeof(s->entries[0].key) || vl >= sizeof(s->entries[0].vary_vals))
    {
        EdgeCacheV.entry = NULL;
        return; // a part of a key also names other requests, thus the store refuses it
    }
    uint16_t slot = PROTOCORE_EDGE_LRU_NONE;
    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        if (!s->entries[i].used && !entry_in_use(s, i))
        {
            slot = i;
            break;
        }
    }
    if (slot == PROTOCORE_EDGE_LRU_NONE)
    {
        slot = s->lru_tail;
        while (slot != PROTOCORE_EDGE_LRU_NONE && entry_in_use(s, slot))
        {
            slot = s->entries[slot].lru.prev;
        }
        if (slot == PROTOCORE_EDGE_LRU_NONE)
        {
            EdgeCacheV.entry = NULL;
            return; // each entry is in use
        }
        // Offer the evicted entry, with its content, to the L2 write-back hook. A transient entry has no key, and
        // the hook does not get it.
        if (s->on_evict && s->entries[slot].key[0] != '\0')
        {
            s->on_evict(s->evict_ctx, &s->entries[slot]);
        }
        store_free(s, slot);
        s->stats.evictions++;
    }
    EdgeEntry *e = &s->entries[slot];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = e, .val = 0, .bytes = sizeof(*e));
    e->lru.prev = PROTOCORE_EDGE_LRU_NONE;
    e->lru.next = PROTOCORE_EDGE_LRU_NONE;
    e->used = EMBED_TRUE;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->key, .src = canon, .bytes = klen);
    e->key[klen] = '\0';
    EdgeCacheV.key_digest_args.digest_work = s->digest_work;
    EdgeCacheV.key_digest_args.canon = canon;
    EdgeCacheV.key_digest_args.len = klen;
    EdgeCacheV.key_digest_args.digest = e->digest;
    protocore_edge_cache_key_digest(work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->vary_vals, .src = vary, .bytes = vl);
    e->vary_vals[vl] = '\0';
    e->date_epoch = -1;
    e->expires_epoch = -1;
    lru_push_front(s, slot);
    s->stats.stores++;
    EdgeCacheV.entry = e;
}

void protocore_edge_cache_store_lookup(const uint8_t *work)
{
    (void)work;
    EdgeCacheStore *s = EdgeCacheV.store_lookup_args.s;
    const char *canon = EdgeCacheV.store_lookup_args.canon;
    const char *vary_key = EdgeCacheV.store_lookup_args.vary_key;
    uint32_t now_ms = EdgeCacheV.store_lookup_args.now_ms;

    const char *vk = vary_key ? vary_key : "";
    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        EdgeEntry *e = &s->entries[i];
        if (e->used &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = canon, .other = e->key, .cap = sizeof(e->key),
                       .ci = EMBED_FALSE) &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = vk, .other = e->vary_vals, .cap = sizeof(e->vary_vals),
                       .ci = EMBED_FALSE))
        {
            lru_unlink(s, i);
            lru_push_front(s, i);
            e->last_used_ms = now_ms;
            EdgeCacheV.entry = e;
            return;
        }
    }
    EdgeCacheV.entry = NULL;
}

void protocore_edge_cache_store_find(const uint8_t *work)
{
    (void)work;
    EdgeCacheStore *s = EdgeCacheV.store_find_args.s;
    const char *canon = EdgeCacheV.store_find_args.canon;
    EdgeHdrLookup lookup = EdgeCacheV.store_find_args.lookup;
    void *ctx = EdgeCacheV.store_find_args.ctx;
    uint32_t now_ms = EdgeCacheV.store_find_args.now_ms;

    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        EdgeEntry *e = &s->entries[i];
        if (!e->used || !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = canon, .other = e->key, .cap = sizeof(e->key),
                                    .ci = EMBED_FALSE))
        {
            continue;
        }
        char cur[PROTOCORE_EDGE_VARY_MAX];
        // re-serialize the current request against this variant's Vary names (empty names -> "")
        EdgeCacheV.vary_serialize_args.vary_header = e->vary_names;
        EdgeCacheV.vary_serialize_args.lookup = lookup;
        EdgeCacheV.vary_serialize_args.ctx = ctx;
        EdgeCacheV.vary_serialize_args.out = cur;
        EdgeCacheV.vary_serialize_args.out_cap = sizeof(cur);
        protocore_edge_cache_vary_serialize(work);
        if (!EdgeCacheV.ok)
        {
            continue;
        }
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = cur, .other = e->vary_vals, .cap = sizeof(cur),
                       .ci = EMBED_FALSE))
        {
            lru_unlink(s, i);
            lru_push_front(s, i);
            e->last_used_ms = now_ms;
            EdgeCacheV.entry = e;
            return;
        }
    }
    EdgeCacheV.entry = NULL;
}

void protocore_edge_cache_entry_set_freshness(const uint8_t *work)
{
    (void)work;
    EdgeEntry *e = EdgeCacheV.entry_set_freshness_args.e;
    const protocore_cache_control *cc = EdgeCacheV.entry_set_freshness_args.cc;
    embed_bool shared = EdgeCacheV.entry_set_freshness_args.shared;
    int64_t date_epoch = EdgeCacheV.entry_set_freshness_args.date_epoch;
    int64_t expires_epoch = EdgeCacheV.entry_set_freshness_args.expires_epoch;
    int64_t last_modified_epoch = EdgeCacheV.entry_set_freshness_args.last_modified_epoch;
    int32_t age_hdr = EdgeCacheV.entry_set_freshness_args.age_hdr;
    int64_t response_time_epoch = EdgeCacheV.entry_set_freshness_args.response_time_epoch;
    uint32_t now_ms = EdgeCacheV.entry_set_freshness_args.now_ms;

    // RFC 9110 sec 6.6.1: the time of the arrival stands for a Date that the answer does not have
    int64_t sent_epoch = date_epoch;
    if (sent_epoch < 0)
    {
        sent_epoch = response_time_epoch;
    }
    EdgeCacheV.freshness_lifetime_args.cc = cc;
    EdgeCacheV.freshness_lifetime_args.shared = shared;
    EdgeCacheV.freshness_lifetime_args.date_epoch = sent_epoch;
    EdgeCacheV.freshness_lifetime_args.expires_epoch = expires_epoch;
    protocore_edge_cache_freshness_lifetime(work);
    long lifetime = EdgeCacheV.secs;
    // RFC 9111 sec 4.2.2: heuristics apply only when no explicit expiration time is present. Date
    // plus Expires is an explicit one, however far in the past it lies. Thus it clamps to 0, stale on
    // arrival, and the heuristic and the default do not apply. An Expires of 0 is in the past with no Date too.
    if (lifetime < 0 && expires_epoch != 0 && !(sent_epoch >= 0 && expires_epoch >= 0))
    {
        EdgeCacheV.heuristic_lifetime_args.date_epoch = date_epoch;
        EdgeCacheV.heuristic_lifetime_args.last_modified_epoch = last_modified_epoch;
        protocore_edge_cache_heuristic_lifetime(work);
        lifetime = EdgeCacheV.secs;
        if (lifetime < 0)
        {
            lifetime = PROTOCORE_EDGE_DEFAULT_TTL_S;
        }
    }
    // RFC 9111 sec 5.2.2.4: an answer with no-cache serves no request before the origin validates it. Thus it is
    // stale on arrival. The same applies to a stored answer that a 304 with no-store names.
    if (lifetime < 0 || cc->no_cache || cc->no_store)
    {
        lifetime = 0;
    }
    e->lifetime_s = lifetime;
    // RFC 9111 sec 4.2.4: these directives forbid a stale answer
    e->no_stale = cc->no_cache || cc->no_store || cc->must_revalidate || cc->proxy_revalidate || cc->s_maxage >= 0;
    EdgeCacheV.initial_age_args.age_hdr = age_hdr;
    EdgeCacheV.initial_age_args.date_epoch = date_epoch;
    EdgeCacheV.initial_age_args.response_time_epoch = response_time_epoch;
    protocore_edge_cache_initial_age(work);
    e->initial_age = EdgeCacheV.secs;
    e->insert_ms = now_ms;
    e->date_epoch = date_epoch;
    e->expires_epoch = expires_epoch;
    e->age_hdr = (age_hdr > 0) ? age_hdr : 0;
}

void protocore_edge_cache_entry_has_validator(const uint8_t *work)
{
    (void)work;
    const EdgeEntry *e = EdgeCacheV.entry_has_validator_args.e;

    // A lookup that misses gives no entry. An entry that is not there has no validator.
    EdgeCacheV.ok = e != NULL && (e->etag[0] != '\0' || e->last_modified[0] != '\0');
}

void protocore_edge_cache_entry_fresh(const uint8_t *work)
{
    (void)work;
    const EdgeEntry *e = EdgeCacheV.entry_fresh_args.e;
    uint32_t now_ms = EdgeCacheV.entry_fresh_args.now_ms;

    // A lookup that misses gives no entry. An entry that is not there is not fresh.
    if (e == NULL)
    {
        EdgeCacheV.ok = EMBED_FALSE;
        return;
    }
    // This call keeps the age before the freshness test runs. Both report through the one namespace. Thus a test
    // inside the other call would read its own outcome.
    EdgeCacheV.current_age_args.initial_age = e->initial_age;
    EdgeCacheV.current_age_args.insert_ms = e->insert_ms;
    EdgeCacheV.current_age_args.now_ms = now_ms;
    protocore_edge_cache_current_age(work);
    const long age = EdgeCacheV.secs;
    EdgeCacheV.is_fresh_at_args.lifetime = e->lifetime_s;
    EdgeCacheV.is_fresh_at_args.current_age = age;
    protocore_edge_cache_is_fresh_at(work);
}

void protocore_edge_cache_store_sweep(const uint8_t *work)
{
    (void)work;
    EdgeCacheStore *s = EdgeCacheV.store_sweep_args.s;
    uint32_t now_ms = EdgeCacheV.store_sweep_args.now_ms;

    uint32_t n = 0;
    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        const EdgeEntry *e = &s->entries[i];
        if (!e->used)
        {
            continue;
        }
        // The loop keeps each outcome before the next test runs, because both report through the one namespace.
        // The short-circuit tests the kept values and not the calls.
        EdgeCacheV.entry_has_validator_args.e = e;
        protocore_edge_cache_entry_has_validator(work);
        const embed_bool has_validator = EdgeCacheV.ok;
        EdgeCacheV.entry_fresh_args.e = e;
        EdgeCacheV.entry_fresh_args.now_ms = now_ms;
        protocore_edge_cache_entry_fresh(work);
        const embed_bool fresh = EdgeCacheV.ok;
        if (!has_validator && !fresh)
        {
            store_free(s, i);
            s->stats.evictions++;
            n++;
        }
    }
    EdgeCacheV.count = n;
}

void protocore_edge_cache_store_purge(const uint8_t *work)
{
    (void)work;
    EdgeCacheStore *s = EdgeCacheV.store_purge_args.s;
    const char *canon = EdgeCacheV.store_purge_args.canon;

    uint32_t n = 0;
    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        if (s->entries[i].used && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = canon, .other = s->entries[i].key,
                                             .cap = sizeof(s->entries[i].key), .ci = EMBED_FALSE))
        {
            store_free(s, i);
            s->stats.purges++;
            n++;
        }
    }
    EdgeCacheV.count = n;
}

void protocore_edge_cache_store_purge_prefix(const uint8_t *work)
{
    (void)work;
    EdgeCacheStore *s = EdgeCacheV.store_purge_prefix_args.s;
    const char *prefix = EdgeCacheV.store_purge_prefix_args.prefix;

    size_t plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = prefix, .cap = sizeof(s->entries[0].key));
    uint32_t n = 0;
    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        if (!s->entries[i].used)
        {
            continue;
        }
        const char *path = key_path(s->entries[i].key);
        if (path &&
            EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = path, .other = prefix, .cap = plen, .ci = EMBED_FALSE))
        {
            store_free(s, i);
            s->stats.purges++;
            n++;
        }
    }
    EdgeCacheV.count = n;
}

void protocore_edge_cache_store_free_entry(const uint8_t *work)
{
    (void)work;
    EdgeCacheStore *s = EdgeCacheV.store_free_entry_args.s;
    const EdgeEntry *e = EdgeCacheV.store_free_entry_args.e;

    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        if (&s->entries[i] == e && s->entries[i].used)
        {
            store_free(s, i);
            return;
        }
    }
}

void protocore_edge_cache_is_storeable(const uint8_t *work)
{
    (void)work;
    int status = EdgeCacheV.is_storeable_args.status;
    const char *method = EdgeCacheV.is_storeable_args.method;
    const protocore_cache_control *cc = EdgeCacheV.is_storeable_args.cc;
    const char *vary_header = EdgeCacheV.is_storeable_args.vary_header;
    size_t body_len = EdgeCacheV.is_storeable_args.body_len;

    if (!method ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = method, .other = "GET", .cap = sizeof("GET"), .ci = EMBED_FALSE))
    {
        EdgeCacheV.ok = EMBED_FALSE;
        return;
    }
    if (status != 200)
    {
        EdgeCacheV.ok = EMBED_FALSE;
        return; // v1: only 200 (other cacheable-by-default statuses are a follow-up)
    }
    if (cc && (cc->no_store || cc->cc_private))
    {
        EdgeCacheV.ok = EMBED_FALSE;
        return;
    }
    if (vary_is_star(vary_header))
    {
        EdgeCacheV.ok = EMBED_FALSE;
        return;
    }
    if (body_len > PROTOCORE_EDGE_BODY_MAX)
    {
        EdgeCacheV.ok = EMBED_FALSE;
        return;
    }
    EdgeCacheV.ok = EMBED_TRUE;
}

// --- conditional revalidation --------------------------------------------------------------------

// Append "<name>: <value>\r\n" to out[*pos..cap). False (and no write) on overflow.
static embed_bool hdr_line(char *out, size_t *pos, size_t cap, const char *name, const char *value)
{
    return k_append(out, pos, cap, name, EMBED_FALSE) && k_append(out, pos, cap, ": ", EMBED_FALSE) &&
           k_append(out, pos, cap, value, EMBED_FALSE) && k_append(out, pos, cap, "\r\n", EMBED_FALSE);
}

void protocore_edge_cache_build_conditional(const uint8_t *work)
{
    (void)work;
    const EdgeEntry *e = EdgeCacheV.build_conditional_args.e;
    char *out = EdgeCacheV.build_conditional_args.out;
    size_t cap = EdgeCacheV.build_conditional_args.cap;

    if (!out || cap == 0)
    {
        EdgeCacheV.n = 0;
        return;
    }
    size_t pos = 0;
    if (e->etag[0] && !hdr_line(out, &pos, cap, "If-None-Match", e->etag))
    {
        EdgeCacheV.n = 0;
        return;
    }
    if (e->last_modified[0] && !hdr_line(out, &pos, cap, "If-Modified-Since", e->last_modified))
    {
        EdgeCacheV.n = 0;
        return;
    }
    out[pos] = '\0';
    EdgeCacheV.n = pos;
}

// RFC 9111 sec 5.1: the Age field is delta-seconds, and sec 1.2.2 makes that 1*DIGIT. A value past the greatest
// integer that the cache holds counts as that integer. The text of INT32_MAX orders the runs of ten digits. Its array
// fills two words, because memor.cmp reads whole words.
void protocore_edge_cache_age_seconds(const uint8_t *work)
{
    (void)work;
    static const char AGE_MAX[16] = "2147483647";
    const size_t max_digits = 10u;
    const char *const s = EdgeCacheV.age_seconds_args.s;
    const size_t digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = s, .cap = EdgeCacheV.age_seconds_args.cap,
                                     .other = "0123456789");
    EdgeCacheV.secs = 0;
    EdgeCacheV.ok = digits > 0u;
    if (!EdgeCacheV.ok)
    {
        return;
    }
    if (digits > max_digits || (digits == max_digits &&
                                EMBED_CALL(memor.cmp, MemoriaCfg, .src = s, .other = AGE_MAX, .bytes = max_digits) > 0))
    {
        EdgeCacheV.secs = INT32_MAX;
        return;
    }
    // Explicit cast puts the word, which holds at most INT32_MAX here, into the long of the result
    EdgeCacheV.secs = (long)EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = s, .end = NULL);
}

void protocore_edge_cache_apply_304(const uint8_t *work)
{
    (void)work;
    EdgeEntry *e = EdgeCacheV.apply_304_args.e;
    const char *new_hdrs = EdgeCacheV.apply_304_args.new_hdrs;
    size_t hdr_len = EdgeCacheV.apply_304_args.hdr_len;
    int64_t response_time_epoch = EdgeCacheV.apply_304_args.response_time_epoch;
    uint32_t now_ms = EdgeCacheV.apply_304_args.now_ms;

    char v[128];
    protocore_cache_control cc;
    EdgeCacheV.response_control_args.hdrs = new_hdrs;
    EdgeCacheV.response_control_args.len = hdr_len;
    EdgeCacheV.response_control_args.cc = &cc;
    protocore_edge_cache_response_control(work);
    const embed_bool has_control = EdgeCacheV.ok;
    const long kept_lifetime = e->lifetime_s;
    const embed_bool kept_no_stale = e->no_stale;

    int64_t date = -1;
    EdgeCacheV.header_value_args.hdrs = new_hdrs;
    EdgeCacheV.header_value_args.len = hdr_len;
    EdgeCacheV.header_value_args.name = "Date";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = sizeof(v);
    protocore_edge_cache_header_value(work);
    if (EdgeCacheV.ok)
    {
        EdgeCacheV.parse_http_date_args.s = v;
        EdgeCacheV.parse_http_date_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = v, .cap = sizeof(v));
        protocore_edge_cache_parse_http_date(work);
        date = EdgeCacheV.epoch;
    }
    EdgeCacheV.response_expires_args.hdrs = new_hdrs;
    EdgeCacheV.response_expires_args.len = hdr_len;
    protocore_edge_cache_response_expires(work);
    const int64_t expires = EdgeCacheV.epoch;

    int32_t age = 0;
    EdgeCacheV.header_value_args.hdrs = new_hdrs;
    EdgeCacheV.header_value_args.len = hdr_len;
    EdgeCacheV.header_value_args.name = "Age";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = sizeof(v);
    protocore_edge_cache_header_value(work);
    if (EdgeCacheV.ok)
    {
        EdgeCacheV.age_seconds_args.s = v;
        EdgeCacheV.age_seconds_args.cap = sizeof(v);
        protocore_edge_cache_age_seconds(work);
        if (EdgeCacheV.ok)
        {
            // Explicit cast keeps the value, which age_seconds clamps at INT32_MAX, in the int32_t of the age
            age = (int32_t)EdgeCacheV.secs;
        }
    }

    // Adopt any validators the 304 carried (RFC 9111 4.3.4: the newer representation metadata wins).
    EdgeCacheV.header_value_args.hdrs = new_hdrs;
    EdgeCacheV.header_value_args.len = hdr_len;
    EdgeCacheV.header_value_args.name = "ETag";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = sizeof(v);
    protocore_edge_cache_header_value(work);
    if (EdgeCacheV.ok)
    {
        size_t vlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = v, .cap = sizeof(v));
        if (vlen < sizeof(e->etag))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->etag, .src = v, .bytes = vlen + 1);
        }
    }
    int64_t last_mod = -1;
    EdgeCacheV.header_value_args.hdrs = new_hdrs;
    EdgeCacheV.header_value_args.len = hdr_len;
    EdgeCacheV.header_value_args.name = "Last-Modified";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = sizeof(v);
    protocore_edge_cache_header_value(work);
    if (EdgeCacheV.ok)
    {
        size_t vlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = v, .cap = sizeof(v));
        EdgeCacheV.parse_http_date_args.s = v;
        EdgeCacheV.parse_http_date_args.len = vlen;
        protocore_edge_cache_parse_http_date(work);
        last_mod = EdgeCacheV.epoch;
        if (vlen < sizeof(e->last_modified))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->last_modified, .src = v, .bytes = vlen + 1);
        }
    }
    else if (e->last_modified[0])
    {
        EdgeCacheV.parse_http_date_args.s = e->last_modified;
        EdgeCacheV.parse_http_date_args.len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = e->last_modified, .cap = sizeof(e->last_modified));
        protocore_edge_cache_parse_http_date(work);
        last_mod = EdgeCacheV.epoch;
    }

    EdgeCacheV.entry_set_freshness_args.e = e;
    EdgeCacheV.entry_set_freshness_args.cc = &cc;
    EdgeCacheV.entry_set_freshness_args.shared = EMBED_TRUE;
    EdgeCacheV.entry_set_freshness_args.date_epoch = date;
    EdgeCacheV.entry_set_freshness_args.expires_epoch = expires;
    EdgeCacheV.entry_set_freshness_args.last_modified_epoch = last_mod;
    EdgeCacheV.entry_set_freshness_args.age_hdr = age;
    EdgeCacheV.entry_set_freshness_args.response_time_epoch = response_time_epoch;
    EdgeCacheV.entry_set_freshness_args.now_ms = now_ms;
    protocore_edge_cache_entry_set_freshness(work);
    // RFC 9111 sec 3.2: a field that the 304 does not have stays as the store has it. Thus a 304 with no
    // Cache-Control makes no limit of the stored answer weaker. A lifetime below zero is one that nobody knows.
    if (has_control)
    {
        EdgeCacheV.header_list_args.hdrs = new_hdrs;
        EdgeCacheV.header_list_args.len = hdr_len;
        EdgeCacheV.header_list_args.name = "Cache-Control";
        EdgeCacheV.header_list_args.out = e->cache_control;
        EdgeCacheV.header_list_args.out_cap = sizeof(e->cache_control);
        protocore_edge_cache_header_list(work);
        if (EdgeCacheV.too_long)
        {
            // The client must not miss a directive. This one stands for each limit.
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = e->cache_control, .src = "no-store",
                       .cap = sizeof(e->cache_control));
        }
    }
    else
    {
        e->no_stale = kept_no_stale;
        if (kept_lifetime >= 0 && kept_lifetime < e->lifetime_s)
        {
            e->lifetime_s = kept_lifetime;
        }
    }
}

/** @brief The operands and the outcome. */
EdgeCacheVars EdgeCacheV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EDGE_CACHE
