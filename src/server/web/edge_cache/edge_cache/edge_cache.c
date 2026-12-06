// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file edge_cache.c
 * @brief CDN edge-cache tier - pure engine. See edge_cache.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_EDGE_CACHE

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "shared/http_date/http_date.h"

#include "crypto/hash/sha256/sha256.h"

EMBED_BEGIN_DECLS

static char lc(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

// Read a run of decimal digits at *pp into @p out; advance *pp. False if no digit is present.
static embed_bool rd_uint(const char **pp, int *out)
{
    const char *p = *pp;
    if (*p < '0' || *p > '9')
    {
        return EMBED_FALSE;
    }
    int v = 0;
    while (*p >= '0' && *p <= '9')
    {
        v = v * 10 + (*p - '0');
        p++;
    }
    *pp = p;
    *out = v;
    return EMBED_TRUE;
}

// Read a 3-letter month abbreviation at *pp -> 1..12; advance past it. False if unrecognized.
static embed_bool rd_month(const char **pp, int *out)
{
    static const char MONTHS[] = "janfebmaraprmayjunjulaugsepoctnovdec";
    const char *p = *pp;
    char a = lc(p[0]);
    char b = lc(p[1]);
    char c = lc(p[2]);
    for (int m = 0; m < 12; m++)
    {
        if (a == MONTHS[m * 3] && b == MONTHS[m * 3 + 1] && c == MONTHS[m * 3 + 2])
        {
            *pp = p + 3;
            *out = m + 1;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Read "hh:mm:ss" at *pp; advance past it.
static embed_bool rd_time(const char **pp, int *hh, int *mm, int *ss)
{
    const char *p = *pp;
    if (!rd_uint(&p, hh) || *p != ':')
    {
        return EMBED_FALSE;
    }
    p++;
    if (!rd_uint(&p, mm) || *p != ':')
    {
        return EMBED_FALSE;
    }
    p++;
    if (!rd_uint(&p, ss))
    {
        return EMBED_FALSE;
    }
    *pp = p;
    return EMBED_TRUE;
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

// Append @p s to out[*pos..cap), optionally lowercased. False (and no write) on overflow.
static embed_bool k_append(char *out, size_t *pos, size_t cap, const char *s, embed_bool lower)
{
    size_t p = *pos;
    for (const char *q = s; *q; q++)
    {
        if (p + 1 >= cap) // leave room for the terminating NUL
        {
            return EMBED_FALSE;
        }
        out[p++] = lower ? lc(*q) : *q;
    }
    *pos = p;
    return EMBED_TRUE;
}

// If the header line [p, lend) is "<name>: <value>" (case-insensitive name), copy the OWS-trimmed value
// into out[0..out_cap) and return true. Non-match returns false with no write; a value that will not fit
// sets *overflow (the caller must then fail the whole lookup - a validator is never truncated).
static embed_bool header_line_value(const char *p, const char *lend, const char *name, size_t namelen, char *out,
                                    size_t out_cap, embed_bool *overflow)
{
    const char *colon = p;
    while (colon < lend && *colon != ':')
    {
        colon++;
    }
    if (colon >= lend || (size_t)(colon - p) != namelen)
    {
        return EMBED_FALSE;
    }
    for (size_t i = 0; i < namelen; i++)
    {
        if (lc(p[i]) != lc(name[i]))
        {
            return EMBED_FALSE;
        }
    }
    const char *v = colon + 1;
    while (v < lend && (*v == ' ' || *v == '\t'))
    {
        v++;
    }
    const char *ve = lend;
    while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
    {
        ve--;
    }
    size_t vl = (size_t)(ve - v);
    if (vl >= out_cap)
    {
        *overflow = EMBED_TRUE;
        return EMBED_FALSE; // never truncate a validator
    }
    for (size_t i = 0; i < vl; i++)
    {
        out[i] = v[i];
    }
    out[vl] = '\0';
    return EMBED_TRUE;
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
    const char *p = hdrs;
    const char *end = hdrs + len;
    // Skip the status line.
    while (p < end && *p != '\n')
    {
        p++;
    }
    if (p < end)
    {
        p++;
    }
    while (p < end)
    {
        if (*p == '\r' || *p == '\n') // blank line: end of the header block
        {
            break;
        }
        const char *le = p;
        while (le < end && *le != '\n')
        {
            le++;
        }
        const char *lend = le; // exclusive; drop a trailing CR
        // `lend > p` has no false arm to reach: a line starting with CR or LF is the blank line that
        // ends the header block and already broke out above. Thus p is always on a content byte and
        // the line is at least one byte long. The guard stays to keep lend[-1] in bounds.
        if (lend > p && lend[-1] == '\r')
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

// IMF-fixdate "Sun, 06 Nov 1994 08:49:37 GMT" or RFC 850 "Sunday, 06-Nov-94 08:49:37 GMT" (from past ',').
static embed_bool parse_date_after_comma(const char *p, int *mday, int *mon, int *year, int *hh, int *mm, int *ss)
{
    while (*p == ' ')
    {
        p++;
    }
    if (!rd_uint(&p, mday))
    {
        return EMBED_FALSE;
    }
    embed_bool rfc850 = (*p == '-');
    if (*p == '-' || *p == ' ')
    {
        p++;
    }
    else
    {
        return EMBED_FALSE;
    }
    if (!rd_month(&p, mon))
    {
        return EMBED_FALSE;
    }
    if (*p == '-')
    {
        p++;
    }
    else
    {
        while (*p == ' ')
        {
            p++;
        }
    }
    if (!rd_uint(&p, year))
    {
        return EMBED_FALSE;
    }
    if (rfc850 && *year < 100) // 2-digit year window (RFC 6265-style)
    {
        *year += (*year < 70) ? 2000 : 1900;
    }
    while (*p == ' ')
    {
        p++;
    }
    return rd_time(&p, hh, mm, ss);
}

// asctime "Sun Nov  6 08:49:37 1994".
static embed_bool parse_date_asctime(const char *p, int *mday, int *mon, int *year, int *hh, int *mm, int *ss)
{
    while (*p && *p != ' ')
    {
        p++;
    }
    while (*p == ' ')
    {
        p++;
    }
    if (!rd_month(&p, mon))
    {
        return EMBED_FALSE;
    }
    while (*p == ' ')
    {
        p++;
    }
    if (!rd_uint(&p, mday))
    {
        return EMBED_FALSE;
    }
    while (*p == ' ')
    {
        p++;
    }
    if (!rd_time(&p, hh, mm, ss))
    {
        return EMBED_FALSE;
    }
    while (*p == ' ')
    {
        p++;
    }
    return rd_uint(&p, year);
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
    while (len && (*s == ' ' || *s == '\t')) // trim leading OWS
    {
        s++;
        len--;
    }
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
    embed_bool ok = comma ? parse_date_after_comma(comma + 1, &mday, &mon, &year, &hh, &mm, &ss)
                          : parse_date_asctime(buf, &mday, &mon, &year, &hh, &mm, &ss);
    if (!ok)
    {
        EdgeCacheV.epoch = -1;
        return;
    }

    if (mon < 1 || mon > 12)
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
        // RFC 9111 sec 4.2.1: Expires minus Date. An Expires in the past is a negative lifetime -
        // an explicit expiration that has already passed, not an absent one.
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

    uint32_t resident_ms = now_ms - insert_ms; // unsigned: wrap-safe
    EdgeCacheV.secs = initial_age + (long)(resident_ms / 1000u);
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

// Parse one Vary field-name token at *pp (advancing past it) and, when non-empty, emit its
// "name\x1e value" record to out, closed by \x1f when the request carried the field and by \x1d when
// it did not. Thus distinct names cannot alias and a present-but-empty value does not serialize like an
// absent one. Returns false on "Vary: *" (uncacheable) or on overflow.
static embed_bool vary_emit_one(const char **pp, EdgeHdrLookup lookup, void *ctx, char *out, size_t *pos,
                                size_t out_cap)
{
    const char *p = *pp;
    char name[48];
    size_t nl = 0;
    while (*p && *p != ',' && *p != ' ' && *p != '\t')
    {
        if (*p == '*') // Vary: * -> uncacheable
        {
            return EMBED_FALSE;
        }
        if (nl + 1 < sizeof(name))
        {
            name[nl++] = lc(*p);
        }
        p++;
    }
    name[nl] = '\0';
    *pp = p;
    if (nl == 0)
    {
        return EMBED_TRUE; // nothing to emit; caller advances
    }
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
    const char *p = vary_header;
    while (*p)
    {
        while (*p == ' ' || *p == '\t' || *p == ',')
        {
            p++;
        }
        if (!*p)
        {
            break;
        }
        if (!vary_emit_one(&p, lookup, ctx, out, &pos, out_cap))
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

static void store_free(EdgeCacheStore *s, uint16_t i)
{
    lru_unlink(s, i);
    s->entries[i].used = EMBED_FALSE;
}

// The path portion of a canonical key "METHOD\nhost\npath[\nquery]" (after the 2nd '\n'), or nullptr.
static const char *key_path(const char *key)
{
    int nl = 0;
    for (const char *p = key; *p; p++)
    {
        if (*p != '\n')
        {
            continue;
        }
        if (++nl == 2)
        {
            return p + 1;
        }
    }
    return NULL;
}

static embed_bool vary_is_star(const char *vary_header)
{
    if (!vary_header)
    {
        return EMBED_FALSE;
    }
    for (const char *p = vary_header; *p; p++)
    {
        if (*p == '*')
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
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
    if (klen >= sizeof(s->entries[0].key))
    {
        EdgeCacheV.entry = NULL;
        return; // key too long -> non-cacheable
    }
    uint16_t slot = PROTOCORE_EDGE_LRU_NONE;
    for (uint16_t i = 0; i < PROTOCORE_EDGE_CACHE_SLOTS; i++)
    {
        if (!s->entries[i].used)
        {
            slot = i;
            break;
        }
    }
    if (slot == PROTOCORE_EDGE_LRU_NONE)
    {
        if (s->lru_tail == PROTOCORE_EDGE_LRU_NONE)
        {
            EdgeCacheV.entry = NULL;
            return; // PROTOCORE_EDGE_CACHE_SLOTS == 0
        }
        slot = s->lru_tail;
        // Offer the still-populated victim to the L2 write-back hook (skip transient passthrough slots).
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
    size_t vl = vary_key ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = vary_key, .cap = sizeof(e->vary_vals)) : 0;
    if (vl >= sizeof(e->vary_vals))
    {
        vl = sizeof(e->vary_vals) - 1;
    }
    if (vary_key)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->vary_vals, .src = vary_key, .bytes = vl);
    }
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

    EdgeCacheV.freshness_lifetime_args.cc = cc;
    EdgeCacheV.freshness_lifetime_args.shared = shared;
    EdgeCacheV.freshness_lifetime_args.date_epoch = date_epoch;
    EdgeCacheV.freshness_lifetime_args.expires_epoch = expires_epoch;
    protocore_edge_cache_freshness_lifetime(work);
    long lifetime = EdgeCacheV.secs;
    // RFC 9111 sec 4.2.2: heuristics apply only when no explicit expiration time is present. Date
    // plus Expires is an explicit one however far in the past it lies. So it clamps to 0 (stale on
    // arrival) instead of falling through to a heuristic or the default.
    if (lifetime < 0 && !(date_epoch >= 0 && expires_epoch >= 0))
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
    if (lifetime < 0)
    {
        lifetime = 0;
    }
    e->lifetime_s = lifetime;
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
    // The age is captured before the freshness test runs: both report through the one namespace,
    // so nesting them would have the test read its own outcome.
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
        // Each test is captured before the next runs: both report through the one namespace, and
        // the short-circuit is kept by testing the captured values and not the calls.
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
        if (&s->entries[i] == e)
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
    EdgeCacheV.header_value_args.hdrs = new_hdrs;
    EdgeCacheV.header_value_args.len = hdr_len;
    EdgeCacheV.header_value_args.name = "Cache-Control";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = sizeof(v);
    protocore_edge_cache_header_value(work);
    if (EdgeCacheV.ok)
    {
        HttpcacheV.control_parse_args.s = v;
        HttpcacheV.control_parse_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = v, .cap = sizeof(v));
        HttpcacheV.control_parse_args.cc = &cc;
        Httpcache.control_parse(work);
    }
    else
    {
        HttpcacheV.control_init_args.cc = &cc;
        Httpcache.control_init(work);
    }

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
    int64_t expires = -1;
    EdgeCacheV.header_value_args.hdrs = new_hdrs;
    EdgeCacheV.header_value_args.len = hdr_len;
    EdgeCacheV.header_value_args.name = "Expires";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = sizeof(v);
    protocore_edge_cache_header_value(work);
    if (EdgeCacheV.ok)
    {
        EdgeCacheV.parse_http_date_args.s = v;
        EdgeCacheV.parse_http_date_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = v, .cap = sizeof(v));
        protocore_edge_cache_parse_http_date(work);
        expires = EdgeCacheV.epoch;
    }

    int32_t age = 0;
    EdgeCacheV.header_value_args.hdrs = new_hdrs;
    EdgeCacheV.header_value_args.len = hdr_len;
    EdgeCacheV.header_value_args.name = "Age";
    EdgeCacheV.header_value_args.out = v;
    EdgeCacheV.header_value_args.out_cap = sizeof(v);
    protocore_edge_cache_header_value(work);
    if (EdgeCacheV.ok)
    {
        // Clamp every digit so the accumulator stays at or below INT32_MAX and the next multiply-add
        // stays inside int64_t however many digits the origin sent.
        int64_t a = 0;
        embed_bool any = EMBED_FALSE;
        for (const char *p = v; *p >= '0' && *p <= '9'; p++)
        {
            a = a * 10 + (*p - '0');
            if (a > INT32_MAX)
            {
                a = INT32_MAX;
            }
            any = EMBED_TRUE;
        }
        if (any)
        {
            age = (int32_t)a;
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
}

/** @brief The operands and the outcome. */
EdgeCacheVars EdgeCacheV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EDGE_CACHE
