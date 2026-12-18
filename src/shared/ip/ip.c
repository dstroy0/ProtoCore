// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip.c
 * @brief protocore_ip implementation: RFC 4291 text parsing, RFC 5952 canonical formatting, scope
 *        classification. Pure, hand-rolled (no stdlib parsing), host-identical.
 *
 * The public entry points (protocore_ip_parse / protocore_ip_format / protocore_ip_classify) are thin: the work is
 * split into single-purpose static helpers below - one per concern (parse a hextet, assemble the
 * 16 bytes, find the zero run to compress, classify one family).
 */

#include "shared/ip/ip.h"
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

/** Parse the dotted-quad in s[0, len) into out[4]. Rejects empty octets, > 3 digits, or > 255. */
static embed_bool parse_v4(const char *s, size_t len, uint8_t out[4])
{
    int oct = 0;
    int val = -1;
    int digits = 0;
    for (size_t i = 0; i < len; i++)
    {
        char c = s[i];
        if (c == '.') // octet separator: commit the octet in progress
        {
            if (digits == 0 || oct >= 3)
            {
                return EMBED_FALSE;
            }
            out[oct++] = (uint8_t)val;
            val = -1;
            digits = 0;
        }
        else if (c >= '0' && c <= '9')
        {
            if (digits >= 3)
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
    out[3] = (uint8_t)val;
    return EMBED_TRUE;
}

/** Parse one 1-4 digit IPv6 hextet in s[0, len) into *out. False if empty / too long / non-hex. */
static embed_bool parse_hextet(const char *s, size_t len, uint16_t *out)
{
    if (len == 0 || len > 4)
    {
        return EMBED_FALSE;
    }
    int v = 0;
    for (size_t i = 0; i < len; i++)
    {
        int h = hexval(s[i]);
        if (h < 0)
        {
            return EMBED_FALSE;
        }
        v = (v << 4) | h;
    }
    *out = (uint16_t)v;
    return EMBED_TRUE;
}

/**
 * Place the @p nhead hextets that preceded "::" and the @p ntail that followed it into the 16
 * output bytes (big-endian), zero-filling the gap the "::" stands for: head fills from the left,
 * tail from the right.
 */
static void assemble_v6(const uint16_t *head, int nhead, const uint16_t *tail, int ntail, uint8_t out[16])
{
    uint16_t g[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g, .val = 0, .bytes = sizeof(g));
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
        out[2 * k] = (uint8_t)(g[k] >> 8);
        out[2 * k + 1] = (uint8_t)(g[k] & 0xFF);
    }
}

/**
 * Parse an IPv6 text address (RFC 4291 §2.2) into out[16].
 *
 * The address is up to eight 16-bit hextets separated by ':'. A single "::" may stand in for one
 * or more all-zero hextets: the groups before it fill a head list from the left, those after fill
 * a tail list from the right, and assemble_v6() zero-fills the middle. The last token may be a
 * dotted-quad (an embedded IPv4 tail such as ::ffff:1.2.3.4), which expands to two hextets.
 */
static embed_bool parse_v6(const char *s, size_t len, uint8_t out[16])
{
    uint16_t head[8];
    uint16_t tail[8];
    int nhead = 0;
    int ntail = 0;
    embed_bool seen_dc = EMBED_FALSE; // have we passed the "::" yet?
    uint16_t *cur = head;             // the list currently being filled (head, then tail after "::")
    int *ncur = &nhead;

    size_t i = 0;
    // len >= 1 is never false here: the only caller (protocore_ip_parse) rejects an empty string before
    // calling parse_v6, and colon (which gates this call) requires at least one ':' character.
    if (len >= 1 && s[0] == ':')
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
        const size_t j = colon ? (size_t)(colon - s) : len;
        const size_t tlen = j - i;
        const embed_bool has_dot = EMBED_CALL(memor.chr, MemoriaCfg, .src = s + i, .bytes = tlen, .val = '.') != NULL;

        if (has_dot) // embedded IPv4 -> two hextets; it must be the final token
        {
            uint8_t q[4];
            if (!parse_v4(s + i, tlen, q) || *ncur > 6 || j != len)
            {
                return EMBED_FALSE;
            }
            cur[(*ncur)++] = (uint16_t)((q[0] << 8) | q[1]);
            cur[(*ncur)++] = (uint16_t)((q[2] << 8) | q[3]);
            break;
        }

        uint16_t hx;
        if (!parse_hextet(s + i, tlen, &hx) || *ncur >= 8)
        {
            return EMBED_FALSE;
        }
        cur[(*ncur)++] = hx;
        i = j;

        // Consume the separator: "::" switches us to the tail list, a single ":" just continues.
        const embed_bool double_colon = i + 1 < len && s[i + 1] == ':';
        if (double_colon && seen_dc)
        {
            return EMBED_FALSE; // only one "::" is allowed
        }
        if (double_colon)
        {
            seen_dc = EMBED_TRUE;
            cur = tail;
            ncur = &ntail;
            i += 2; // at a trailing "::" this reaches len, and the loop stops
        }
        else if (i < len) // single ':'
        {
            i += 1;
            if (i == len)
            {
                return EMBED_FALSE; // a trailing lone ':' is illegal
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
static size_t put_u8(uint8_t v, char *o)
{
    size_t n = 0;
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
static size_t format_v4(const uint8_t *b, char *out, size_t cap)
{
    char tmp[16];
    size_t n = 0;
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
static size_t put_hex16(uint16_t v, char *o)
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
    return (size_t)n;
}

/**
 * Find the longest run of >= 2 zero hextets to compress to "::" (leftmost wins a tie,
 * RFC 5952 §4.2.3). Writes the run start to *start (-1 if none qualifies) and its length to *len.
 */
static void longest_zero_run(const uint16_t g[8], int *start, int *len)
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
static embed_bool is_v4_mapped_bytes(const uint8_t *b)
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
static protocore_ip_scope classify_v4(const uint8_t *b)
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
static protocore_ip_scope classify_v6(const uint8_t *b)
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

void protocore_ip_parse(const uint8_t *work)
{
    (void)work;
    const char *s = IpV.args.text;
    protocore_ip *out = IpV.args.out;

    if (!s || !out)
    {
        IpV.ok = EMBED_FALSE;
        return;
    }
    // A ':' means it is v6; a '.' (and no ':') means v4. Bound the scan to a legal length.
    size_t len = 0;
    embed_bool colon = EMBED_FALSE;
    embed_bool dot = EMBED_FALSE;
    while (s[len])
    {
        if (s[len] == ':')
        {
            colon = EMBED_TRUE;
        }
        else if (s[len] == '.')
        {
            dot = EMBED_TRUE;
        }
        if (++len > 45)
        {
            IpV.ok = EMBED_FALSE;
            return; // longer than any legal textual address
        }
    }
    if (len == 0)
    {
        IpV.ok = EMBED_FALSE;
        return;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = out->bytes, .val = 0, .bytes = 16);
    if (colon)
    {
        if (!parse_v6(s, len, out->bytes))
        {
            IpV.ok = EMBED_FALSE;
            return;
        }
        out->family = PROTOCORE_IP_V6;
        IpV.ok = EMBED_TRUE;
        return;
    }
    if (dot)
    {
        if (!parse_v4(s, len, out->bytes))
        {
            IpV.ok = EMBED_FALSE;
            return;
        }
        out->family = PROTOCORE_IP_V4;
        IpV.ok = EMBED_TRUE;
        return;
    }
    IpV.ok = EMBED_FALSE;
}

void protocore_ip_format(const uint8_t *work)
{
    (void)work;
    const protocore_ip *ip = IpV.args.ip;
    char *out = IpV.args.buf;
    const size_t cap = IpV.args.cap;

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
        size_t tn = format_v4(ip->bytes + 12, tail, sizeof(tail));
        // tn == 0 is never true here: tail is a fixed 16 bytes, and the longest possible v4 text
        // ("255.255.255.255", 15 chars + NUL) always fits. Thus format_v4 can't fail on this call.
        if (tn == 0 || 7 + tn + 1 > cap)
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

    uint16_t g[8];
    for (int k = 0; k < 8; k++)
    {
        g[k] = (uint16_t)((ip->bytes[2 * k] << 8) | ip->bytes[2 * k + 1]);
    }

    int zs;
    int zl;
    longest_zero_run(g, &zs, &zl);

    // Emit the hextets, replacing the [zs, zs+zl) run with "::" (inet_ntop6-style colon placement).
    char tmp[PROTOCORE_IP_STR_MAX];
    size_t n = 0;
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
        tmp[n++] = ':'; // the run reached the end: close the trailing "::"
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

void protocore_ip_classify(const uint8_t *work)
{
    (void)work;
    IpV.scope = classify_of(IpV.args.ip);
}

// The octets of an address of @p family: 4 for IPv4, 16 for IPv6, and 0 for PROTOCORE_IP_NONE.
static size_t ip_octets_of(IpFamily family)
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
    const size_t n = ip_octets_of(a->family);
    if (n == 0u)
    {
        return EMBED_TRUE; // both the same non-address family (PROTOCORE_IP_NONE)
    }
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = a->bytes, .other = b->bytes, .bytes = n) == 0;
}

void protocore_ip_equal(const uint8_t *work)
{
    (void)work;
    IpV.ok = protocore_ip_equal_at(IpV.args.ip, IpV.args.b);
}

protocore_ip protocore_ip_from_v4_octets(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    protocore_ip ip;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &ip, .val = 0, .bytes = sizeof(ip));
    ip.family = PROTOCORE_IP_V4;
    ip.bytes[0] = a;
    ip.bytes[1] = b;
    ip.bytes[2] = c;
    ip.bytes[3] = d;
    return ip;
}

protocore_ip protocore_ip_from_v6_bytes(const uint8_t bytes[16])
{
    protocore_ip ip;
    ip.family = PROTOCORE_IP_V6;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip.bytes, .src = bytes, .bytes = 16);
    return ip;
}

uint32_t protocore_ip_to_v4_be(const protocore_ip *ip)
{
    if (!ip)
    {
        return 0;
    }
    const uint8_t *b = ip->bytes;
    if (ip->family == PROTOCORE_IP_V4)
    {
        return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
    }
    if (protocore_ip_is_v4_mapped(ip))
    {
        return ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) | ((uint32_t)b[14] << 8) | b[15];
    }
    return 0;
}

// The all-zero address of each family. An unspecified address compares equal to its first octets.
static const uint8_t ip_unspecified_octets[16] = {0u};

embed_bool protocore_ip_unspecified_at(const protocore_ip *ip)
{
    if (!ip || ip->family == PROTOCORE_IP_NONE)
    {
        return EMBED_TRUE;
    }
    const size_t n = ip->family == PROTOCORE_IP_V4 ? 4u : 16u;
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = ip->bytes, .other = ip_unspecified_octets, .bytes = n) == 0;
}

void protocore_ip_is_unspecified(const uint8_t *work)
{
    (void)work;
    IpV.ok = protocore_ip_unspecified_at(IpV.args.ip);
}

embed_bool protocore_ip_prefix_match_at(const protocore_ip *addr, const protocore_ip *net, uint8_t prefix_len)
{
    if (!addr || !net || addr->family != net->family)
    {
        return EMBED_FALSE;
    }
    const size_t bits = ip_octets_of(addr->family) * 8u;
    if (bits == 0u || prefix_len > bits)
    {
        return EMBED_FALSE;
    }
    const size_t whole = prefix_len / 8u; // bytes that must match exactly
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
    const uint8_t prefix_mask = (uint8_t)(0xFFu << (8u - rem));
    return (embed_bool)((addr->bytes[whole] & prefix_mask) == (net->bytes[whole] & prefix_mask));
}

void protocore_ip_prefix_match(const uint8_t *work)
{
    (void)work;
    IpV.ok = protocore_ip_prefix_match_at(IpV.args.ip, IpV.args.b, IpV.args.prefix_len);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
IpVars IpV;
