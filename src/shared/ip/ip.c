// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip.c
 * @brief The IP address module: the text parser of RFC 4291, the text form of RFC 5952 and the scope of an address.
 *
 * Each public call is short. The static functions below do one step each: they read a hextet, put the 16 octets
 * together, find the zero run and classify one family.
 */

#include "shared/ip/ip.h"
#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the length of a text
#include "memoria_operor/memoria_operor.h"
#include "shared/hex/hex.h" // PROTOCORE_HEX: the shared digit tables

// -------------------------------------------------------------------------------------------
// Parsing helpers (text -> bytes)
// -------------------------------------------------------------------------------------------

/** Value of one hex digit, or -1 if @p c is not a hex digit. */
static int hexval(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

/**
 * Parse the dotted-quad in s[0, len) into out[4]. False for an octet with no digit, for one above 255, and for one with
 * a zero in front. RFC 3986 sec 3.2.2 (dec-octet) has no such form, and RFC 6943 sec 3.1.1 tells that some readers take
 * it as octal. Thus one text could name two addresses.
 */
static embed_bool parse_v4(const char *s, embed_word len, embed_u8 out[4])
{
    int oct = 0;
    int val = -1;
    int digits = 0;
    for (embed_word i = 0; i < len; i++)
    {
        char c = s[i];
        if (c == '.') // octet separator: commit the octet in progress
        {
            if (digits == 0 || oct >= 3)
            {
                return EMBED_FALSE;
            }
            out[oct++] = (embed_u8)val;
            val = -1;
            digits = 0;
        }
        else if (c >= '0' && c <= '9')
        {
            if (val == 0) // a digit behind a zero in front
            {
                return EMBED_FALSE;
            }
            val = (val < 0 ? 0 : val) * 10 + (c - '0');
            if (val > 255)
            {
                return EMBED_FALSE;
            }
            digits++;
        }
        else
        {
            return EMBED_FALSE;
        }
    }
    if (oct != 3 || digits == 0) // exactly four octets, the last one non-empty
    {
        return EMBED_FALSE;
    }
    out[3] = (embed_u8)val;
    return EMBED_TRUE;
}

/** Parse one 1-4 digit IPv6 hextet in s[0, len) into *out. False if empty / too long / non-hex. */
static embed_bool parse_hextet(const char *s, embed_word len, embed_u16 *out)
{
    if (len == 0 || len > 4)
    {
        return EMBED_FALSE;
    }
    int v = 0;
    for (embed_word i = 0; i < len; i++)
    {
        int h = hexval(s[i]);
        if (h < 0)
        {
            return EMBED_FALSE;
        }
        v = (v << 4) | h;
    }
    *out = (embed_u16)v;
    return EMBED_TRUE;
}

/**
 * Put the hextets of an address into the 16 octets at @p out, the high octet first. The @p nhead hextets in front of
 * the
 * "::" start at the left. The @p ntail hextets behind it end at the right. The fields between them are zero.
 */
static void assemble_v6(const embed_u16 *head, int nhead, const embed_u16 *tail, int ntail, embed_u8 out[16])
{
    embed_u16 g[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g, .val = 0, .bytes = EMBED_SIZEOF(g));
    for (int k = 0; k < nhead; k++)
    {
        g[k] = head[k];
    }
    for (int k = 0; k < ntail; k++)
    {
        g[8 - ntail + k] = tail[k];
    }
    for (int k = 0; k < 8; k++)
    {
        out[2 * k] = (embed_u8)(g[k] >> 8);
        out[2 * k + 1] = (embed_u8)(g[k] & 0xFF);
    }
}

/**
 * Parse an IPv6 text address (RFC 4291 §2.2) into out[16].
 *
 * An address has eight hextets with a ':' between them. One "::" can stand for one or more hextets of zero. The
 * hextets in front of it go to a head list, and the ones behind it go to a tail list. The last token can be an IPv4
 * address, as in ::ffff:1.2.3.4, and gives two hextets.
 */
static embed_bool parse_v6(const char *s, embed_word len, embed_u8 out[16])
{
    embed_u16 head[8];
    embed_u16 tail[8];
    int nhead = 0;
    int ntail = 0;
    embed_bool seen_dc = EMBED_FALSE; // the "::" came
    embed_u16 *cur = head;            // the list that takes the next hextet
    int *ncur = &nhead;

    embed_word i = 0;
    if (s[0] == ':') // the caller found a ':' in the text, and thus the text has one octet or more
    {
        if (len < 2 || s[1] != ':')
        {
            return EMBED_FALSE; // a lone leading ':' is illegal
        }
        seen_dc = EMBED_TRUE;
        cur = tail;
        ncur = &ntail;
        i = 2;
        if (i == len) // the whole address is "::"
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = 16);
            return EMBED_TRUE;
        }
    }

    while (i < len)
    {
        // Span this token up to the next ':'. A '.' in it marks an embedded IPv4 tail.
        const char *colon = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = s + i, .bytes = len - i, .val = ':');
        const embed_word j = colon ? (embed_word)(colon - s) : len;
        const embed_word tlen = j - i;
        const embed_bool has_dot =
            EMBED_CALL(memor.chr, MemoriaCfg, .src = s + i, .bytes = tlen, .val = '.') != EMBED_NULL;

        if (has_dot) // embedded IPv4 -> two hextets; it must be the final token
        {
            embed_u8 q[4];
            if (!parse_v4(s + i, tlen, q) || *ncur > 6 || j != len)
            {
                return EMBED_FALSE;
            }
            cur[(*ncur)++] = (embed_u16)((q[0] << 8) | q[1]);
            cur[(*ncur)++] = (embed_u16)((q[2] << 8) | q[3]);
            break;
        }

        embed_u16 hx;
        if (!parse_hextet(s + i, tlen, &hx) || *ncur >= 8)
        {
            return EMBED_FALSE;
        }
        cur[(*ncur)++] = hx;
        i = j;

        // Step past the separator. Behind a "::", the hextets go to the tail list.
        const embed_bool double_colon = i + 1 < len && s[i + 1] == ':';
        if (double_colon && seen_dc)
        {
            return EMBED_FALSE; // a second "::"
        }
        if (double_colon)
        {
            seen_dc = EMBED_TRUE;
            cur = tail;
            ncur = &ntail;
            i += 2; // a "::" at the end reaches len, and the loop stops
        }
        else if (i < len) // single ':'
        {
            i += 1;
            if (i == len)
            {
                return EMBED_FALSE; // one ':' at the end
            }
        }
    }

    // Without "::" all eight hextets must be present; with it, the gap stands for >= 1 group.
    int total = nhead + ntail;
    if (seen_dc ? (total > 7) : (total != 8))
    {
        return EMBED_FALSE;
    }

    assemble_v6(head, nhead, tail, ntail, out);
    return EMBED_TRUE;
}

// -------------------------------------------------------------------------------------------
// Formatting helpers (bytes -> text)
// -------------------------------------------------------------------------------------------

/** Append the decimal form of @p v (0-255) at @p o. Returns the digit count (1-3). */
static embed_word put_u8(embed_u8 v, char *o)
{
    embed_word n = 0;
    if (v >= 100)
    {
        o[n++] = (char)('0' + v / 100);
    }
    if (v >= 10)
    {
        o[n++] = (char)('0' + (v / 10) % 10);
    }
    o[n++] = (char)('0' + v % 10);
    return n;
}

/** Format the four bytes at @p b as "a.b.c.d" into @p out (NUL-terminated). 0 if it won't fit. */
static embed_word format_v4(const embed_u8 *b, char *out, embed_word cap)
{
    char tmp[16];
    embed_word n = 0;
    for (int k = 0; k < 4; k++)
    {
        if (k)
        {
            tmp[n++] = '.';
        }
        n += put_u8(b[k], tmp + n);
    }
    if (n + 1 > cap)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = tmp, .bytes = n);
    out[n] = '\0';
    return n;
}

/** Append @p v as lower-case hex with no leading zeros at @p o. Returns the digit count (1-4). */
static embed_word put_hex16(embed_u16 v, char *o)
{
    char t[4];
    int n = 0;
    do
    {
        t[n] = PROTOCORE_HEX.lower[v & 0xF];
        n++;
        v >>= 4;
    } while (v);
    for (int k = 0; k < n; k++) // reverse into place (we built it least-significant first)
    {
        o[k] = t[n - 1 - k];
    }
    return (embed_word)n;
}

/**
 * Find the longest run of >= 2 zero hextets to compress to "::" (leftmost wins a tie,
 * RFC 5952 §4.2.3). Writes the run start to *start (-1 if none qualifies) and its length to *len.
 */
static void longest_zero_run(const embed_u16 g[8], int *start, int *len)
{
    int best_start = -1;
    int best_len = 0;
    int cur_start = -1;
    int cur_len = 0;
    for (int k = 0; k < 8; k++)
    {
        if (g[k] == 0)
        {
            if (cur_start < 0)
            {
                cur_start = k;
            }
            cur_len++;
            if (cur_len > best_len)
            {
                best_len = cur_len;
                best_start = cur_start;
            }
        }
        else
        {
            cur_start = -1;
            cur_len = 0;
        }
    }
    *start = (best_len >= 2) ? best_start : -1;
    *len = best_len;
}

// -------------------------------------------------------------------------------------------
// Classification helpers
// -------------------------------------------------------------------------------------------

/** True if the 16 v6 bytes carry the ::ffff:0:0/96 IPv4-mapped prefix (RFC 4291 §2.5.5.2). */
static embed_bool is_v4_mapped_bytes(const embed_u8 *b)
{
    for (int k = 0; k < 10; k++)
    {
        if (b[k])
        {
            return EMBED_FALSE;
        }
    }
    return b[10] == 0xff && b[11] == 0xff;
}

/** Classify the four v4 bytes at @p b. */
static protocore_ip_scope classify_v4(const embed_u8 *b)
{
    if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0)
    {
        return PROTOCORE_IP_SCOPE_UNSPECIFIED; // 0.0.0.0
    }
    if (b[0] == 127)
    {
        return PROTOCORE_IP_SCOPE_LOOPBACK; // 127/8
    }
    if (b[0] == 169 && b[1] == 254)
    {
        return PROTOCORE_IP_SCOPE_LINK_LOCAL; // 169.254/16
    }
    if (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168))
    {
        return PROTOCORE_IP_SCOPE_PRIVATE; // RFC 1918
    }
    if (b[0] >= 224 && b[0] <= 239)
    {
        return PROTOCORE_IP_SCOPE_MULTICAST; // 224/4
    }
    return PROTOCORE_IP_SCOPE_GLOBAL;
}

/** Classify the sixteen v6 bytes at @p b (v4-mapped addresses defer to their embedded v4). */
static protocore_ip_scope classify_v6(const embed_u8 *b)
{
    embed_bool allzero = EMBED_TRUE;
    for (int k = 0; k < 16; k++)
    {
        if (b[k])
        {
            allzero = EMBED_FALSE;
            break;
        }
    }
    if (allzero)
    {
        return PROTOCORE_IP_SCOPE_UNSPECIFIED; // ::
    }

    embed_bool loopback = (b[15] == 1);
    int k = 0;
    while (k < 15 && loopback)
    {
        if (b[k])
        {
            loopback = EMBED_FALSE;
        }
        k++;
    }
    if (loopback)
    {
        return PROTOCORE_IP_SCOPE_LOOPBACK; // ::1
    }

    if (is_v4_mapped_bytes(b))
    {
        return classify_v4(b + 12); // ::ffff:a.b.c.d takes the v4 scope
    }
    if (b[0] == 0xff)
    {
        return PROTOCORE_IP_SCOPE_MULTICAST; // ff00::/8
    }
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
    {
        return PROTOCORE_IP_SCOPE_LINK_LOCAL; // fe80::/10
    }
    if ((b[0] & 0xfe) == 0xfc)
    {
        return PROTOCORE_IP_SCOPE_PRIVATE; // fc00::/7 (unique-local)
    }
    return PROTOCORE_IP_SCOPE_GLOBAL;
}

// -------------------------------------------------------------------------------------------
// Public API
// -------------------------------------------------------------------------------------------

void protocore_ip_parse(const embed_u8 *work)
{
    (void)work;
    const char *s = IpV.args.text;
    protocore_ip *out = IpV.args.out;

    if (!s || !out)
    {
        IpV.ok = EMBED_FALSE;
        return;
    }
    IpV.ok = EMBED_FALSE;
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = PROTOCORE_IP_STR_MAX);
    if (len == 0u || len >= PROTOCORE_IP_STR_MAX)
    {
        return; // no text, or a text longer than each address
    }
    // A ':' is in each IPv6 text and in no IPv4 text. The result goes to the caller only when the whole text is right.
    protocore_ip parsed = {PROTOCORE_IP_NONE, {0}};
    if (EMBED_CALL(memor.chr, MemoriaCfg, .src = s, .bytes = len, .val = ':') != EMBED_NULL)
    {
        parsed.family = PROTOCORE_IP_V6;
        IpV.ok = parse_v6(s, len, parsed.bytes);
    }
    else
    {
        parsed.family = PROTOCORE_IP_V4;
        IpV.ok = parse_v4(s, len, parsed.bytes);
    }
    if (IpV.ok)
    {
        *out = parsed;
    }
}

void protocore_ip_format(const embed_u8 *work)
{
    (void)work;
    const protocore_ip *ip = IpV.args.ip;
    char *out = IpV.args.buf;
    const embed_word cap = IpV.args.cap;

    if (!ip || !out || cap == 0)
    {
        IpV.n = 0;
        return;
    }
    if (ip->family == PROTOCORE_IP_V4)
    {
        IpV.n = format_v4(ip->bytes, out, cap);
        return;
    }
    if (ip->family != PROTOCORE_IP_V6)
    {
        IpV.n = 0;
        return;
    }

    // IPv4-mapped addresses print with a dotted tail: ::ffff:a.b.c.d (RFC 5952 §5).
    if (protocore_ip_is_v4_mapped(ip))
    {
        char tail[16];
        embed_word tn = format_v4(ip->bytes + 12, tail, EMBED_SIZEOF(tail));
        if (7 + tn + 1 > cap)
        {
            IpV.n = 0;
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = "::ffff:", .bytes = 7);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 7, .src = tail, .bytes = tn);
        out[7 + tn] = '\0';
        IpV.n = 7 + tn;
        return;
    }

    embed_u16 g[8];
    for (int k = 0; k < 8; k++)
    {
        g[k] = (embed_u16)((ip->bytes[2 * k] << 8) | ip->bytes[2 * k + 1]);
    }

    int zs;
    int zl;
    longest_zero_run(g, &zs, &zl);

    // Write the hextets, with "::" in the place of the run that starts at zs
    char tmp[PROTOCORE_IP_STR_MAX];
    embed_word n = 0;
    for (int k = 0; k < 8; k++)
    {
        if (zs != -1 && k >= zs && k < zs + zl)
        {
            if (k == zs)
            {
                tmp[n++] = ':'; // one colon here; the pair around the run forms "::"
            }
            continue;
        }
        if (k != 0)
        {
            tmp[n++] = ':';
        }
        n += put_hex16(g[k], tmp + n);
    }
    if (zs != -1 && zs + zl == 8)
    {
        tmp[n++] = ':'; // the run ends the address: this is the second colon of the "::"
    }

    if (n + 1 > cap)
    {
        IpV.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = tmp, .bytes = n);
    out[n] = '\0';
    IpV.n = n;
}

embed_bool protocore_ip_is_v4_mapped(const protocore_ip *ip)
{
    return ip && ip->family == PROTOCORE_IP_V6 && is_v4_mapped_bytes(ip->bytes);
}

static protocore_ip_scope classify_of(const protocore_ip *ip)
{
    if (!ip)
    {
        return PROTOCORE_IP_SCOPE_UNSPECIFIED;
    }
    if (ip->family == PROTOCORE_IP_V4)
    {
        return classify_v4(ip->bytes);
    }
    if (ip->family == PROTOCORE_IP_V6)
    {
        return classify_v6(ip->bytes);
    }
    return PROTOCORE_IP_SCOPE_UNSPECIFIED;
}

void protocore_ip_classify(const embed_u8 *work)
{
    (void)work;
    IpV.scope = classify_of(IpV.args.ip);
}

// The octets of an address of @p family: 4 for IPv4, 16 for IPv6, and 0 for PROTOCORE_IP_NONE.
static embed_word ip_octets_of(IpFamily family)
{
    if (family == PROTOCORE_IP_V4)
    {
        return 4u;
    }
    return family == PROTOCORE_IP_V6 ? 16u : 0u;
}

embed_bool protocore_ip_equal_at(const protocore_ip *a, const protocore_ip *b)
{
    if (!a || !b || a->family != b->family)
    {
        return EMBED_FALSE;
    }
    const embed_word n = ip_octets_of(a->family);
    if (n == 0u)
    {
        return EMBED_TRUE; // both the same non-address family (PROTOCORE_IP_NONE)
    }
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = a->bytes, .other = b->bytes, .bytes = n) == 0;
}

void protocore_ip_equal(const embed_u8 *work)
{
    (void)work;
    IpV.ok = protocore_ip_equal_at(IpV.args.ip, IpV.args.b);
}

protocore_ip protocore_ip_from_v4_octets(embed_u8 a, embed_u8 b, embed_u8 c, embed_u8 d)
{
    protocore_ip ip;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &ip, .val = 0, .bytes = EMBED_SIZEOF(ip));
    ip.family = PROTOCORE_IP_V4;
    ip.bytes[0] = a;
    ip.bytes[1] = b;
    ip.bytes[2] = c;
    ip.bytes[3] = d;
    return ip;
}

protocore_ip protocore_ip_from_v6_bytes(const embed_u8 bytes[16])
{
    protocore_ip ip;
    ip.family = PROTOCORE_IP_V6;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip.bytes, .src = bytes, .bytes = 16);
    return ip;
}

embed_u32 protocore_ip_to_v4_be(const protocore_ip *ip)
{
    if (!ip)
    {
        return 0;
    }
    const embed_u8 *b = ip->bytes;
    if (ip->family == PROTOCORE_IP_V4)
    {
        return ((embed_u32)b[0] << 24) | ((embed_u32)b[1] << 16) | ((embed_u32)b[2] << 8) | b[3];
    }
    if (protocore_ip_is_v4_mapped(ip))
    {
        return ((embed_u32)b[12] << 24) | ((embed_u32)b[13] << 16) | ((embed_u32)b[14] << 8) | b[15];
    }
    return 0;
}

// The all-zero address of each family. An unspecified address compares equal to its first octets.
static const embed_u8 ip_unspecified_octets[16] = {0u};

embed_bool protocore_ip_unspecified_at(const protocore_ip *ip)
{
    if (!ip || ip->family == PROTOCORE_IP_NONE)
    {
        return EMBED_TRUE;
    }
    const embed_word n = ip->family == PROTOCORE_IP_V4 ? 4u : 16u;
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = ip->bytes, .other = ip_unspecified_octets, .bytes = n) == 0;
}

void protocore_ip_is_unspecified(const embed_u8 *work)
{
    (void)work;
    IpV.ok = protocore_ip_unspecified_at(IpV.args.ip);
}

embed_bool protocore_ip_prefix_match_at(const protocore_ip *addr, const protocore_ip *net, embed_u8 prefix_len)
{
    if (!addr || !net || addr->family != net->family)
    {
        return EMBED_FALSE;
    }
    const embed_word bits = ip_octets_of(addr->family) * 8u;
    if (bits == 0u || prefix_len > bits)
    {
        return EMBED_FALSE;
    }
    const embed_word whole = prefix_len / 8u; // bytes that must match exactly
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = addr->bytes, .other = net->bytes, .bytes = whole) != 0)
    {
        return EMBED_FALSE;
    }
    const unsigned rem = prefix_len % 8u; // leftover high bits in the next byte
    if (rem == 0u)
    {
        return EMBED_TRUE;
    }
    // Explicit cast keeps the high rem bits of the octet, which rem below 8 holds within 8 bits
    const embed_u8 prefix_mask = (embed_u8)(0xFFu << (8u - rem));
    return (embed_bool)((addr->bytes[whole] & prefix_mask) == (net->bytes[whole] & prefix_mask));
}

void protocore_ip_prefix_match(const embed_u8 *work)
{
    (void)work;
    IpV.ok = protocore_ip_prefix_match_at(IpV.args.ip, IpV.args.b, IpV.args.prefix_len);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
IpVars IpV;
