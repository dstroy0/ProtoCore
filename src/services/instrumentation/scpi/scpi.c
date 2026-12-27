// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file scpi.c
 * @brief SCPI / IEEE 488.2 instrument-control codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SCPI

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h" // the one frame engine
#include "services/instrumentation/scpi/scpi.h"
#include "transformo/transformo.h" // muto: decimal digits to a double

EMBED_BEGIN_DECLS

// A response value is one number. 10 significant digits is the SCPI NR2/NR3 rendering.
static const mmgr_field SCPI_REAL[] = {{MMGR_FK_G, 10, 0, EMBED_NULL}, MMGR_END};

// ── small helpers ──────────────────────────────────────────────────────────────────────────────

// Case-insensitive equality of two byte ranges, where b is not empty.
static embed_bool ieq(const char *a, embed_word alen, const char *b, embed_word blen)
{
    return alen == blen &&
           EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = a, .other = b, .cap = blen, .ci = EMBED_TRUE);
}

static embed_bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

// ── common commands ────────────────────────────────────────────────────────────────────────────

const char *protocore_scpi_common(ScpiCommon c)
{
    switch (c)
    {
    case SCPI_CLS:
        return "*CLS";
    case SCPI_ESE:
        return "*ESE";
    case SCPI_ESE_Q:
        return "*ESE?";
    case SCPI_ESR_Q:
        return "*ESR?";
    case SCPI_IDN_Q:
        return "*IDN?";
    case SCPI_OPC:
        return "*OPC";
    case SCPI_OPC_Q:
        return "*OPC?";
    case SCPI_RST:
        return "*RST";
    case SCPI_SRE:
        return "*SRE";
    case SCPI_SRE_Q:
        return "*SRE?";
    case SCPI_STB_Q:
        return "*STB?";
    case SCPI_TST_Q:
        return "*TST?";
    case SCPI_WAI:
        return "*WAI";
    }
    return "";
}

// ── command builder ────────────────────────────────────────────────────────────────────────────

embed_word protocore_scpi_build(char *buf, embed_word cap, const char *header, const char *const *args, embed_word argc)
{
    if (!buf || !header || (argc && !args))
    {
        return 0;
    }
    embed_word hlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = header, .cap = cap);
    if (hlen == 0 || hlen >= cap)
    {
        return 0;
    }

    embed_word p = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = header, .bytes = hlen);
    p = hlen;
    for (embed_word i = 0; i < argc; i++)
    {
        if (!args[i])
        {
            return 0;
        }
        char sep = (i == 0) ? ' ' : ',';
        embed_word alen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = args[i], .cap = cap);
        if (p + 1 + alen + 1 >= cap) // sep + arg + the '\n' at the end + NUL
        {
            return 0;
        }
        buf[p++] = sep;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = args[i], .bytes = alen);
        p += alen;
    }
    if (p + 1 >= cap) // room for '\n' + NUL
    {
        return 0;
    }
    buf[p++] = '\n';
    buf[p] = '\0';
    return p;
}

embed_word protocore_scpi_fmt_real(char *buf, embed_word cap, double v)
{
    if (!buf || cap == 0)
    {
        return 0;
    }
    // %g renders NR2 (fixed) or NR3 (scientific) and drops each 0 at the end. SCPI has the same forms.
    // The frame's own contract is this function's contract: bytes written, or 0 with buf emptied.
    return EMBED_CALL(numer.build, NumerosCfg, .out = buf, .cap = cap, .spec = SCPI_REAL,
                      .vals = (const mmgr_fval[]){MMGR_VG(v)}, .nvals = 1);
}

// ── response parsers ───────────────────────────────────────────────────────────────────────────

// A number while its digits come in: the mantissa, its decimal exponent, and what no longer fits the mantissa.
typedef struct
{
    embed_u64 mant;   ///< the digits that fit 64 bits
    embed_iword ex;   ///< decimal places that the mantissa is away from the value
    embed_iword lost; ///< not 0 when a dropped digit was not 0, and the conversion then rounds it
    embed_bool any;   ///< the number has a digit
} ScpiDecimal;

// Take the digit run at s[*i] into the number, and move *i past it. A digit of the fraction moves the exponent down.
static void scan_digits(const char *s, embed_word len, embed_word *i, ScpiDecimal *number, embed_bool fraction)
{
    while (*i < len && is_digit(s[*i]))
    {
        const embed_bool taken = EMBED_CALL(muto.take, TransformoCfg, .mant = &number->mant, .digit = s[*i]);
        if (taken && fraction)
        {
            number->ex--;
        }
        if (!taken)
        {
            number->ex += fraction ? 0 : 1;
            number->lost |= s[*i] - '0';
        }
        number->any = EMBED_TRUE;
        (*i)++;
    }
}

// Optional E[+-]ddd suffix. Absent is not an error; false only for an E with no digits. The value stops to grow at
// MMGR_MUTO_EXP_LIMIT, where each double is 0 or infinity already.
static embed_bool scan_exponent(const char *s, embed_word len, embed_word *i, ScpiDecimal *number)
{
    if (*i >= len || (s[*i] != 'e' && s[*i] != 'E'))
    {
        return EMBED_TRUE;
    }
    (*i)++;
    embed_bool neg = EMBED_FALSE;
    if (*i < len && (s[*i] == '+' || s[*i] == '-'))
    {
        neg = (s[*i] == '-');
        (*i)++;
    }
    const embed_word first = *i;
    embed_iword exp = 0;
    while (*i < len && is_digit(s[*i]))
    {
        if (exp < MMGR_MUTO_EXP_LIMIT)
        {
            exp = exp * 10 + (s[*i] - '0');
        }
        (*i)++;
    }
    number->ex += neg ? -exp : exp;
    return *i != first;
}

embed_bool protocore_scpi_parse_number(const char *s, embed_word len, double *out)
{
    if (!s || !out || len == 0)
    {
        return EMBED_FALSE;
    }
    embed_word i = 0;
    embed_bool neg = EMBED_FALSE;
    if (s[i] == '+' || s[i] == '-')
    {
        neg = (s[i] == '-');
        i++;
    }
    ScpiDecimal number = {0};
    scan_digits(s, len, &i, &number, EMBED_FALSE);
    if (i < len && s[i] == '.')
    {
        i++;
        scan_digits(s, len, &i, &number, EMBED_TRUE);
    }
    // A number has a digit on one side of the point.
    if (!number.any || !scan_exponent(s, len, &i, &number))
    {
        return EMBED_FALSE;
    }
    if (i != len) // text after the number: the field is no number
    {
        return EMBED_FALSE;
    }

    *out =
        EMBED_CALL(muto.scale, TransformoCfg, .mant = &number.mant, .ex = number.ex, .rest = number.lost, .neg = neg);
    return EMBED_TRUE;
}

embed_bool protocore_scpi_parse_bool(const char *s, embed_word len, embed_bool *out)
{
    if (!s || !out || len == 0)
    {
        return EMBED_FALSE;
    }
    if (len == 1 && s[0] == '1')
    {
        *out = EMBED_TRUE;
        return EMBED_TRUE;
    }
    if (len == 1 && s[0] == '0')
    {
        *out = EMBED_FALSE;
        return EMBED_TRUE;
    }
    if (ieq(s, len, "ON", 2))
    {
        *out = EMBED_TRUE;
        return EMBED_TRUE;
    }
    if (ieq(s, len, "OFF", 3))
    {
        *out = EMBED_FALSE;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

embed_word protocore_scpi_parse_string(const char *s, embed_word len, char *out, embed_word cap)
{
    if (!s || !out || cap == 0 || len < 2)
    {
        return 0;
    }
    char q = s[0];
    if ((q != '"' && q != '\'') || s[len - 1] != q)
    {
        return 0;
    }
    embed_word o = 0;
    embed_word i = 1;
    while (i + 1 < len)
    {
        embed_word adv = 1;
        if (s[i] == q)
        {
            // a doubled quote inside is one literal quote; anything else is a malformed close
            if (i + 2 < len && s[i + 1] == q)
            {
                adv = 2; // step over the pair, and write one quote below
            }
            else
            {
                return 0;
            }
        }
        if (o + 1 >= cap) // leave room for the NUL
        {
            return 0;
        }
        out[o++] = s[i];
        i += adv;
    }
    out[o] = '\0';
    return o;
}

embed_bool protocore_scpi_parse_block(const embed_u8 *buf, embed_word len, const embed_u8 **data, embed_word *data_len,
                                      embed_word *consumed)
{
    if (!buf || !data || !data_len || !consumed || len < 2 || buf[0] != '#')
    {
        return EMBED_FALSE;
    }
    char n = (char)buf[1];
    if (n == '0') // indefinite: #0<data><NL with EOI> - data runs to the final newline
    {
        if (len < 3 || buf[len - 1] != '\n')
        {
            return EMBED_FALSE;
        }
        *data = buf + 2;
        *data_len = len - 3; // drop the "#0" in front and the NL at the end
        *consumed = len;
        return EMBED_TRUE;
    }
    if (n < '1' || n > '9') // definite: one digit from 1 to 9 gives the width of the length
    {
        return EMBED_FALSE;
    }
    embed_word ndig = (embed_word)(n - '0');
    if (len < 2 + ndig)
    {
        return EMBED_FALSE;
    }
    embed_word dlen = 0;
    for (embed_word i = 0; i < ndig; i++)
    {
        char c = (char)buf[2 + i];
        if (!is_digit(c))
        {
            return EMBED_FALSE;
        }
        dlen = dlen * 10 + (embed_word)(c - '0');
    }
    embed_word start = 2 + ndig;
    if (start + dlen > len)
    {
        return EMBED_FALSE;
    }
    *data = buf + start;
    *data_len = dlen;
    *consumed = start + dlen;
    return EMBED_TRUE;
}

// ── IEEE 488.2 / SCPI status model ─────────────────────────────────────────────────────────────

// The standard SCPI error/event messages (SCPI-99 Vol 2, "Error and Event Handling"). The table has
// the common standard numbers only. Another number gives "", and the application supplies its text.
typedef struct
{
    embed_i16 number;
    const char *msg;
} ScpiStdMsg;
static const ScpiStdMsg SCPI_STD[] = {
    {0, "No error"},
    // -1xx Command errors (ESR bit CME)
    {-100, "Command error"},
    {-101, "Invalid character"},
    {-102, "Syntax error"},
    {-103, "Invalid separator"},
    {-104, "Data type error"},
    {-108, "Parameter not allowed"},
    {-109, "Missing parameter"},
    {-110, "Command header error"},
    {-111, "Header separator error"},
    {-112, "Program mnemonic too long"},
    {-113, "Undefined header"},
    {-114, "Header suffix out of range"},
    {-120, "Numeric data error"},
    {-128, "Numeric data not allowed"},
    {-148, "Character data not allowed"},
    {-150, "String data error"},
    {-158, "String data not allowed"},
    {-168, "Block data not allowed"},
    // -2xx Execution errors (ESR bit EXE)
    {-200, "Execution error"},
    {-220, "Parameter error"},
    {-221, "Settings conflict"},
    {-222, "Data out of range"},
    {-223, "Too much data"},
    {-224, "Illegal parameter value"},
    {-230, "Data corrupt or stale"},
    {-240, "Hardware error"},
    {-241, "Hardware missing"},
    // -3xx Device-specific errors (ESR bit DDE)
    {-300, "Device-specific error"},
    {-310, "System error"},
    {-311, "Memory error"},
    {-313, "Calibration memory lost"},
    {-314, "Save/recall memory lost"},
    {-315, "Configuration memory lost"},
    {-321, "Out of memory"},
    {-330, "Self-test failed"},
    {-350, "Queue overflow"},
    {-360, "Communication error"},
    {-363, "Input buffer overrun"},
    // -4xx Query errors (ESR bit QYE)
    {-400, "Query error"},
    {-410, "Query INTERRUPTED"},
    {-420, "Query UNTERMINATED"},
    {-430, "Query DEADLOCKED"},
    {-440, "Query UNTERMINATED after indefinite response"},
};

const char *protocore_scpi_std_error(embed_i16 number)
{
    for (embed_word i = 0; i < EMBED_SIZEOF(SCPI_STD) / EMBED_SIZEOF(SCPI_STD[0]); i++)
    {
        if (SCPI_STD[i].number == number)
        {
            return SCPI_STD[i].msg;
        }
    }
    return "";
}

void protocore_scpi_status_init(ScpiStatus *s)
{
    if (!s)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = EMBED_SIZEOF(*s));
}

void protocore_scpi_event(ScpiStatus *s, embed_u8 esr_bits)
{
    if (s)
    {
        s->esr |= esr_bits;
    }
}

// Give the ESR bit that an error/event number latches. SCPI-99 Vol 2 sec 21.8 gives the ranges of the classes:
//
// ```
//   -1xx CME   -2xx EXE   -3xx DDE   -4xx QYE   -5xx PON   -6xx URQ   -7xx RQC   -8xx OPC
// ```
//
// A positive number belongs to the device, and it is DDE. The caller takes 0, the number of no error, before this.
static embed_u8 esr_bit_for(embed_i16 number)
{
    if (number > 0)
    {
        return SCPI_ESR_DDE;
    }
    if (number > -200)
    {
        return SCPI_ESR_CME;
    }
    if (number > -300)
    {
        return SCPI_ESR_EXE;
    }
    if (number > -400)
    {
        return SCPI_ESR_DDE;
    }
    if (number > -500)
    {
        return SCPI_ESR_QYE;
    }
    if (number > -600)
    {
        return SCPI_ESR_PON;
    }
    if (number > -700)
    {
        return SCPI_ESR_URQ;
    }
    if (number > -800)
    {
        return SCPI_ESR_RQC;
    }
    if (number > -900)
    {
        return SCPI_ESR_OPC;
    }
    return 0;
}

void protocore_scpi_push_error(ScpiStatus *s, embed_i16 number, const char *msg)
{
    if (!s || number == 0)
    {
        return;
    }
    if (!msg)
    {
        msg = protocore_scpi_std_error(number);
    }
    s->esr |= esr_bit_for(number);
    if (s->count >= PROTOCORE_SCPI_ERR_QUEUE)
    {
        // Overflow: the most recent entry becomes -350 "Queue overflow" (SCPI rule); latch DDE.
        embed_u8 tail = (embed_u8)((s->head + s->count - 1) % PROTOCORE_SCPI_ERR_QUEUE);
        s->queue[tail].number = -350;
        s->queue[tail].msg = protocore_scpi_std_error(-350);
        s->esr |= SCPI_ESR_DDE;
        return;
    }
    embed_u8 slot = (embed_u8)((s->head + s->count) % PROTOCORE_SCPI_ERR_QUEUE);
    s->queue[slot].number = number;
    s->queue[slot].msg = msg;
    s->count++;
}

embed_bool protocore_scpi_pop_error(ScpiStatus *s, ScpiError *out)
{
    if (!out)
    {
        return EMBED_FALSE;
    }
    if (!s || s->count == 0)
    {
        out->number = 0;
        out->msg = "No error";
        return EMBED_FALSE;
    }
    *out = s->queue[s->head];
    s->head = (embed_u8)((s->head + 1) % PROTOCORE_SCPI_ERR_QUEUE);
    s->count--;
    return EMBED_TRUE;
}

embed_u8 protocore_scpi_stb(const ScpiStatus *s)
{
    if (!s)
    {
        return 0;
    }
    embed_u8 stb = (embed_u8)(s->summary & (SCPI_STB_QSB | SCPI_STB_MAV | SCPI_STB_OSB));
    if (s->count)
    {
        stb |= SCPI_STB_EAV;
    }
    if (s->esr & s->ese)
    {
        stb |= SCPI_STB_ESB;
    }
    // MSS = OR of (STB & SRE) over every bit except bit 6 (it cannot summarize itself).
    if (stb & s->sre & (embed_u8)~SCPI_STB_MSS)
    {
        stb |= SCPI_STB_MSS;
    }
    return stb;
}

void protocore_scpi_cls(ScpiStatus *s)
{
    if (!s)
    {
        return;
    }
    s->esr = 0;
    s->head = 0;
    s->count = 0;
}

// ── SCPI short/long-form header matcher ────────────────────────────────────────────────────────

// The most that a numeric suffix can be. No instrument has a channel past it, and the value stays inside an int.
#define SCPI_SUFFIX_MAX 65535

// Parse a decimal numeric suffix; empty defaults to 1 (SCPI numeric-suffix rule). -1 on a non-digit, and on a suffix
// past SCPI_SUFFIX_MAX.
static embed_i32 suffix_val(const char *s, embed_word len)
{
    if (len == 0)
    {
        return 1;
    }
    embed_i32 v = 0;
    for (embed_word i = 0; i < len; i++)
    {
        if (!is_digit(s[i]))
        {
            return -1;
        }
        v = v * 10 + (s[i] - '0');
        if (v > SCPI_SUFFIX_MAX)
        {
            return -1;
        }
    }
    return v;
}

// The octets of a node in front of its numeric suffix.
static embed_word mnemonic_len(const char *node, embed_word len)
{
    return EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = node, .cap = len, .other = "0123456789");
}

// Match one header node: input [i,ilen) vs pattern [p,plen) (uppercase run = short form).
static embed_bool match_node(const char *i, embed_word ilen, const char *p, embed_word plen)
{
    const embed_word palpha = mnemonic_len(p, plen);
    const embed_word pshort =
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = p, .cap = palpha, .other = "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    const embed_word ialpha = mnemonic_len(i, ilen);
    // The input must equal the short form OR the whole long form (case-insensitive). An empty node equals neither.
    if (ialpha == 0 || (!ieq(i, ialpha, p, pshort) && !ieq(i, ialpha, p, palpha)))
    {
        return EMBED_FALSE;
    }
    // The numeric suffix is the rest of each node, and an omitted one is 1.
    const embed_i32 iv = suffix_val(i + ialpha, ilen - ialpha);
    return iv >= 0 && iv == suffix_val(p + palpha, plen - palpha);
}

embed_bool protocore_scpi_match(const char *input, embed_word input_len, const char *pattern)
{
    if (!input || !pattern)
    {
        return EMBED_FALSE;
    }
    // clip the input to its header (everything before the first space)
    const char *ip = input;
    embed_word irem = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = input, .cap = input_len, .other = " ");

    // common command: match the whole token case-insensitively
    if (pattern[0] == '*')
    {
        return ieq(ip, irem, pattern, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = pattern, .cap = 64));
    }

    // a leading ':' on the input is an absolute-root anchor - skip it
    if (irem && ip[0] == ':')
    {
        ip++;
        irem--;
    }

    embed_word prem = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = pattern, .cap = 256);
    const char *pp = pattern;

    // reconcile the query '?' suffix: both must have it or neither
    embed_bool pq = prem && pp[prem - 1] == '?';
    embed_bool iq = irem && ip[irem - 1] == '?';
    if (pq != iq)
    {
        return EMBED_FALSE;
    }
    if (pq)
    {
        prem--;
        irem--;
    }

    // walk the ':'-separated nodes in lockstep
    while (EMBED_TRUE)
    {
        const embed_word pn = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = pp, .cap = prem, .other = ":");
        const embed_word in = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = ip, .cap = irem, .other = ":");
        if (!match_node(ip, in, pp, pn))
        {
            return EMBED_FALSE;
        }
        // advance past this node (and its ':' if present)
        embed_bool p_more = pn < prem;
        embed_bool i_more = in < irem;
        if (p_more != i_more) // different depth
        {
            return EMBED_FALSE;
        }
        if (!p_more) // both exhausted -> full match
        {
            return EMBED_TRUE;
        }
        pp += pn + 1;
        prem -= pn + 1;
        ip += in + 1;
        irem -= in + 1;
    }
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SCPI
