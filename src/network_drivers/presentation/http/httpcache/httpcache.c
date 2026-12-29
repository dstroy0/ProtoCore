// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file httpcache.c
 * @brief Cache-Control builder / parser / freshness implementation (see httpcache.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP_CACHE

#include "cellularum_laboro/cellularum_laboro.h"
#include "httpcache.h"
#include "memoria_operor/memoria_operor.h"

EMBED_BEGIN_DECLS

static const embed_word CC_SENT = (embed_word)-1; // overflow sentinel threaded through the emitters

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_httpcache_control_init(const embed_u8 *work);

void protocore_httpcache_control_init(const embed_u8 *work)
{
    (void)work;
    protocore_cache_control *cc = HttpcacheV.control_init_args.cc;

    cc->cc_public = EMBED_FALSE;
    cc->cc_private = EMBED_FALSE;
    cc->no_store = EMBED_FALSE;
    cc->no_cache = EMBED_FALSE;
    cc->no_transform = EMBED_FALSE;
    cc->must_revalidate = EMBED_FALSE;
    cc->proxy_revalidate = EMBED_FALSE;
    cc->must_understand = EMBED_FALSE;
    cc->cc_immutable = EMBED_FALSE;
    cc->only_if_cached = EMBED_FALSE;
    cc->max_age = -1;
    cc->s_maxage = -1;
    cc->stale_while_revalidate = -1;
    cc->stale_if_error = -1;
    cc->max_stale = -1;
    cc->min_fresh = -1;
}

// --- build -----------------------------------------------------------------

static embed_word cc_emit_uint(char *buf, embed_word cap, embed_word n, unsigned v)
{
    char rev[10];
    int ri = 0;
    if (v == 0)
    {
        rev[ri++] = '0';
    }
    else
    {
        while (v)
        {
            rev[ri++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    if (n + (embed_word)ri > cap)
    {
        return CC_SENT;
    }
    for (int k = 0; k < ri; k++)
    {
        buf[n + (embed_word)k] = rev[ri - 1 - k];
    }
    return n + (embed_word)ri;
}

// Emit one bare token (with the ", " separator before all but the first).
static embed_word cc_tok(char *buf, embed_word cap, embed_word n, embed_bool *first, const char *tok)
{
    if (n == CC_SENT)
    {
        return CC_SENT;
    }
    embed_word tlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = tok, .cap = cap);
    embed_word need = (*first ? 0 : 2) + tlen;
    if (n + need > cap)
    {
        return CC_SENT;
    }
    if (!*first)
    {
        buf[n++] = ',';
        buf[n++] = ' ';
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + n, .src = tok, .bytes = tlen);
    *first = EMBED_FALSE;
    return n + tlen;
}

// Emit "key=value".
static embed_word cc_kv(char *buf, embed_word cap, embed_word n, embed_bool *first, const char *key, long v)
{
    n = cc_tok(buf, cap, n, first, key);
    if (n == CC_SENT || n >= cap)
    {
        return CC_SENT;
    }
    buf[n++] = '=';
    return cc_emit_uint(buf, cap, n, (unsigned)v);
}

void protocore_httpcache_control_build(const embed_u8 *work)
{
    (void)work;
    char *buf = HttpcacheV.control_build_args.buf;
    embed_word cap = HttpcacheV.control_build_args.cap;
    const protocore_cache_control *cc = HttpcacheV.control_build_args.cc;

    if (!buf || !cc || cap == 0)
    {
        HttpcacheV.n = 0;
        return;
    }
    embed_word n = 0;
    embed_bool first = EMBED_TRUE;

    if (cc->cc_public)
    {
        n = cc_tok(buf, cap, n, &first, "public");
    }
    if (cc->cc_private)
    {
        n = cc_tok(buf, cap, n, &first, "private");
    }
    if (cc->no_store)
    {
        n = cc_tok(buf, cap, n, &first, "no-store");
    }
    if (cc->no_cache)
    {
        n = cc_tok(buf, cap, n, &first, "no-cache");
    }
    if (cc->max_age >= 0)
    {
        n = cc_kv(buf, cap, n, &first, "max-age", cc->max_age);
    }
    if (cc->s_maxage >= 0)
    {
        n = cc_kv(buf, cap, n, &first, "s-maxage", cc->s_maxage);
    }
    if (cc->must_revalidate)
    {
        n = cc_tok(buf, cap, n, &first, "must-revalidate");
    }
    if (cc->proxy_revalidate)
    {
        n = cc_tok(buf, cap, n, &first, "proxy-revalidate");
    }
    if (cc->no_transform)
    {
        n = cc_tok(buf, cap, n, &first, "no-transform");
    }
    if (cc->must_understand)
    {
        n = cc_tok(buf, cap, n, &first, "must-understand");
    }
    if (cc->cc_immutable)
    {
        n = cc_tok(buf, cap, n, &first, "immutable");
    }
    if (cc->stale_while_revalidate >= 0)
    {
        n = cc_kv(buf, cap, n, &first, "stale-while-revalidate", cc->stale_while_revalidate);
    }
    if (cc->stale_if_error >= 0)
    {
        n = cc_kv(buf, cap, n, &first, "stale-if-error", cc->stale_if_error);
    }
    if (cc->only_if_cached)
    {
        n = cc_tok(buf, cap, n, &first, "only-if-cached");
    }
    if (cc->max_stale == -2)
    {
        n = cc_tok(buf, cap, n, &first, "max-stale");
    }
    else if (cc->max_stale >= 0)
    {
        n = cc_kv(buf, cap, n, &first, "max-stale", cc->max_stale);
    }
    if (cc->min_fresh >= 0)
    {
        n = cc_kv(buf, cap, n, &first, "min-fresh", cc->min_fresh);
    }

    if (n == CC_SENT || first || n + 1 > cap)
    {
        HttpcacheV.n = 0; // overflow, or nothing was emitted, or no room for the NUL
        return;
    }
    buf[n] = 0;
    HttpcacheV.n = n;
}

// --- parse -----------------------------------------------------------------

// Case-insensitive compare of [s,s+len) to the (lowercase) NUL-terminated @p target.
static embed_bool cc_ci_eq(const char *s, embed_word len, const char *target)
{
    embed_word i = 0;
    for (; i < len && target[i]; i++)
    {
        char c = s[i];
        if (c >= 'A' && c <= 'Z')
        {
            c = (char)(c + 32);
        }
        if (c != target[i])
        {
            return EMBED_FALSE;
        }
    }
    return i == len && target[i] == 0;
}

// Parse a non-negative delta-seconds from [v,v+vlen) (tolerates surrounding quotes / spaces).
// Returns the value clamped to 2147483647, or -1 if no digits are present.
static embed_i32 cc_parse_delta(const char *v, embed_word vlen)
{
    if (!v)
    {
        return -1;
    }
    embed_word i = 0;
    while (i < vlen && (v[i] == ' ' || v[i] == '\t' || v[i] == '"'))
    {
        i++;
    }
    // embed_i64, not long: long is 32-bit on LLP64 (Windows). Thus `val * 10` overflowed (signed UB, wrapped)
    // before the clamp below could ever observe a value above 2147483647. Clamping every iteration keeps
    // val <= 2147483647. Thus the next multiply-add stays far inside embed_i64 no matter how many digits arrive.
    embed_i64 val = -1;
    embed_bool any = EMBED_FALSE;
    while (i < vlen && v[i] >= '0' && v[i] <= '9')
    {
        if (!any)
        {
            val = 0;
            any = EMBED_TRUE;
        }
        val = val * 10 + (v[i] - '0');
        if (val > 2147483647)
        {
            val = 2147483647;
        }
        i++;
    }
    return any ? (embed_i32)val : -1;
}

static embed_bool cc_match(protocore_cache_control *cc, const char *name, embed_word nlen, const char *val,
                           embed_word vlen)
{
    if (cc_ci_eq(name, nlen, "public"))
    {
        cc->cc_public = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "private"))
    {
        cc->cc_private = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "no-store"))
    {
        cc->no_store = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "no-cache"))
    {
        cc->no_cache = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "no-transform"))
    {
        cc->no_transform = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "must-revalidate"))
    {
        cc->must_revalidate = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "proxy-revalidate"))
    {
        cc->proxy_revalidate = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "must-understand"))
    {
        cc->must_understand = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "immutable"))
    {
        cc->cc_immutable = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "only-if-cached"))
    {
        cc->only_if_cached = EMBED_TRUE;
    }
    else if (cc_ci_eq(name, nlen, "max-age"))
    {
        cc->max_age = cc_parse_delta(val, vlen);
    }
    else if (cc_ci_eq(name, nlen, "s-maxage"))
    {
        cc->s_maxage = cc_parse_delta(val, vlen);
    }
    else if (cc_ci_eq(name, nlen, "stale-while-revalidate"))
    {
        cc->stale_while_revalidate = cc_parse_delta(val, vlen);
    }
    else if (cc_ci_eq(name, nlen, "stale-if-error"))
    {
        cc->stale_if_error = cc_parse_delta(val, vlen);
    }
    else if (cc_ci_eq(name, nlen, "max-stale"))
    {
        cc->max_stale = val ? cc_parse_delta(val, vlen) : -2; // present with no value = "any"
    }
    else if (cc_ci_eq(name, nlen, "min-fresh"))
    {
        cc->min_fresh = cc_parse_delta(val, vlen);
    }
    else
    {
        return EMBED_FALSE; // unknown directive - ignored
    }
    return EMBED_TRUE;
}

// The end of the directive that starts at @p at: the next comma, or the end of the list. RFC 9111 sec 5.2: an argument
// can be a `quoted-string`, and a comma in it is a part of the argument. A quote with no partner is a plain character.
// Then each comma counts, and no directive behind the quote gets lost.
static embed_word directive_end(const char *s, embed_word len, embed_word at)
{
    embed_word end = at;
    embed_word first_comma = len;
    embed_bool quoted = EMBED_FALSE;
    while (end < len && (quoted || s[end] != ','))
    {
        if (s[end] == ',' && first_comma == len)
        {
            first_comma = end;
        }
        if (s[end] == '"')
        {
            quoted = (embed_bool)!quoted;
        }
        end += (quoted && s[end] == '\\' && end + 1u < len) ? 2u : 1u; // a quoted-pair has two octets
    }
    return quoted ? first_comma : end;
}

// Parse one comma-separated directive starting at *i (advancing past it) and apply it; returns true
// if a known directive matched.
static embed_bool cache_parse_one_directive(const char *s, embed_word len, embed_word *i, protocore_cache_control *cc)
{
    while (*i < len && (s[*i] == ',' || s[*i] == ' ' || s[*i] == '\t'))
    {
        (*i)++; // skip separators / OWS
    }
    if (*i >= len)
    {
        return EMBED_FALSE;
    }
    const embed_word start = *i;
    *i = directive_end(s, len, start);
    embed_word end = *i;
    // The first octet of the directive is no space and no tab. Thus the loop stops there at the latest.
    while (s[end - 1] == ' ' || s[end - 1] == '\t')
    {
        end--; // trim trailing OWS
    }
    embed_word eq = start;
    while (eq < end && s[eq] != '=')
    {
        eq++;
    }
    embed_word nlen = (eq < end ? eq : end) - start;
    while (nlen > 0 && (s[start + nlen - 1] == ' ' || s[start + nlen - 1] == '\t'))
    {
        nlen--; // trim trailing OWS from name
    }
    const char *val = (eq < end) ? s + eq + 1 : EMBED_NULL;
    embed_word vlen = (eq < end) ? end - (eq + 1) : 0;
    return nlen && cc_match(cc, s + start, nlen, val, vlen);
}

void protocore_httpcache_control_parse(const embed_u8 *work)
{
    const char *s = HttpcacheV.control_parse_args.s;
    embed_word len = HttpcacheV.control_parse_args.len;
    protocore_cache_control *cc = HttpcacheV.control_parse_args.cc;

    HttpcacheV.control_init_args.cc = cc;
    protocore_httpcache_control_init(work);
    if (!s)
    {
        HttpcacheV.ok = EMBED_FALSE;
        return;
    }
    embed_bool found = EMBED_FALSE;
    embed_word i = 0;
    while (i < len)
    {
        if (cache_parse_one_directive(s, len, &i, cc))
        {
            found = EMBED_TRUE;
        }
    }
    HttpcacheV.ok = found;
}

// --- presets + freshness ---------------------------------------------------

void protocore_httpcache_immutable_asset(const embed_u8 *work)
{
    protocore_cache_control *cc = HttpcacheV.immutable_asset_args.cc;
    embed_u32 max_age = HttpcacheV.immutable_asset_args.max_age;

    HttpcacheV.control_init_args.cc = cc;
    protocore_httpcache_control_init(work);
    cc->cc_public = EMBED_TRUE;
    cc->max_age = (embed_i32)(max_age > 2147483647u ? 2147483647u : max_age);
    cc->cc_immutable = EMBED_TRUE;
}

void protocore_httpcache_revalidatable(const embed_u8 *work)
{
    protocore_cache_control *cc = HttpcacheV.revalidatable_args.cc;
    embed_u32 max_age = HttpcacheV.revalidatable_args.max_age;
    embed_i32 stale_while_revalidate = HttpcacheV.revalidatable_args.stale_while_revalidate;

    HttpcacheV.control_init_args.cc = cc;
    protocore_httpcache_control_init(work);
    cc->cc_public = EMBED_TRUE;
    cc->max_age = (embed_i32)(max_age > 2147483647u ? 2147483647u : max_age);
    if (stale_while_revalidate >= 0)
    {
        cc->stale_while_revalidate = stale_while_revalidate;
    }
}

void protocore_httpcache_no_store(const embed_u8 *work)
{
    protocore_cache_control *cc = HttpcacheV.no_store_args.cc;

    HttpcacheV.control_init_args.cc = cc;
    protocore_httpcache_control_init(work);
    cc->no_store = EMBED_TRUE;
}

void protocore_httpcache_shared(const embed_u8 *work)
{
    protocore_cache_control *cc = HttpcacheV.shared_args.cc;
    embed_u32 max_age = HttpcacheV.shared_args.max_age;
    embed_u32 s_maxage = HttpcacheV.shared_args.s_maxage;

    HttpcacheV.control_init_args.cc = cc;
    protocore_httpcache_control_init(work);
    cc->cc_public = EMBED_TRUE;
    cc->max_age = (embed_i32)(max_age > 2147483647u ? 2147483647u : max_age);
    cc->s_maxage = (embed_i32)(s_maxage > 2147483647u ? 2147483647u : s_maxage);
}

void protocore_httpcache_freshness_lifetime(const embed_u8 *work)
{
    (void)work;
    const protocore_cache_control *cc = HttpcacheV.freshness_lifetime_args.cc;
    embed_bool shared = HttpcacheV.freshness_lifetime_args.shared;
    long expires_minus_date = HttpcacheV.freshness_lifetime_args.expires_minus_date;

    if (shared && cc->s_maxage >= 0)
    {
        HttpcacheV.value = cc->s_maxage;
        return;
    }
    if (cc->max_age >= 0)
    {
        HttpcacheV.value = cc->max_age;
        return;
    }
    if (expires_minus_date >= 0)
    {
        HttpcacheV.value = expires_minus_date;
        return;
    }
    HttpcacheV.value = -1; // no explicit expiration - the caller applies a heuristic
}

/** @brief The operands and the outcome. */
HttpcacheVars HttpcacheV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP_CACHE
