// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file regex.c
 * @brief Bounded regex route matcher for PC (used by on_regex() routes).
 *
 * The matcher goes along one pattern. A pattern has literals, '.', quantifiers, character classes and escapes. It has
 * no groups and no alternation. RE_MAX_STEPS is the limit of the steps, and a match past it fails closed. Thus the time
 * of a match has a bound. The matcher uses no heap. The route dispatcher calls regex_match() of protocore.h.
 *
 * No function calls itself. Thus the path of a request has no effect on the depth of the stack. Each place to go back
 * to takes one character of the path. Thus a cell of MAX_PATH_LEN places holds all of them.
 */

#include "protocore.h" // PROTOCORE_ENABLE_HTTP_ROUTE

#if PROTOCORE_ENABLE_HTTP_ROUTE

#include "server/core/worker/worker.h" // the plain pool: the temporary cell of a match

// ---------------------------------------------------------------------------
// Bounded regex route matcher (see on_regex()).
//
// Supported: literals, '.', the quantifiers '*' '+' '?', and character classes [..] and [^..] with ranges such as a-z.
// The escapes are '\\' in front of a literal, and \d \w \s \D \W \S.
// ---------------------------------------------------------------------------

// One place to go back to: the rest of the pattern, and the text that it must match.
typedef struct
{
    const char *pat;
    const char *text;
} RePlace;
EMBED_STATIC_ASSERT((MAX_PATH_LEN * EMBED_SIZEOF(RePlace)) + PROTOCORE_CELL_COST <= PROTOCORE_PLAIN_WORK_REGEX,
                    "PROTOCORE_PLAIN_WORK_REGEX must cover the places of a match");

// One match on its way.
typedef struct
{
    const char *pat;    // The next atom.
    const char *text;   // The next character.
    RePlace *kept;      // The places to go back to.
    embed_word count;   // The number of these places.
    embed_bool repeats; // The atom has '*' or '+', and it takes more characters.
} ReRun;

typedef enum
{
    RE_GOES_ON,
    RE_MATCH,
    RE_NO_MATCH,
} ReResult;

// Byte length of the atom at p: an escape (\x), a class ([...]), or one char.
static embed_word re_atom_len(const char *p)
{
    if (*p == '\\')
    {
        return p[1] ? 2 : 1;
    }
    if (*p == '[')
    {
        const char *q = p + 1;
        if (*q == '^')
        {
            q++;
        }
        if (*q == ']') // a ']' right after '[' (or '[^') is a literal member
        {
            q++;
        }
        while (*q && *q != ']')
        {
            if (*q == '\\' && q[1])
            {
                q += 2;
            }
            else
            {
                q++;
            }
        }
        return (embed_word)((*q == ']' ? q + 1 : q) - p);
    }
    return 1;
}

static embed_bool re_class_member(char lo, char hi, char ch)
{
    return ch >= lo && ch <= hi;
}

// Read one class atom at *q, and move q past it. An escape has 2 bytes, and each other atom has 1.
static char re_read_atom(const char **q, const char *end)
{
    const char *p = *q;
    if (*p == '\\' && (p + 1) < end)
    {
        char c = p[1];
        *q = p + 2;
        return c;
    }
    char c = *p;
    *q = p + 1;
    return c;
}

// Match a backslash-escape class (\d \D \w \W \s \S) or an escaped literal against ch.
static embed_bool re_match_escape(char e, char ch)
{
    switch (e)
    {
    case 'd':
        return ch >= '0' && ch <= '9';
    case 'D':
        return !(ch >= '0' && ch <= '9');
    case 'w':
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_';
    case 'W':
        return !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_');
    case 's':
        return ch == ' ' || ch == '\t';
    case 'S':
        return !(ch == ' ' || ch == '\t');
    default:
        return ch == e; // escaped literal (\. \* \\ ...)
    }
}

// Match a '[...]' character class (optional '^' negation, a-z ranges) at [p, p+len) against ch.
static embed_bool re_match_class(const char *p, embed_word len, char ch)
{
    const char *q = p + 1;
    const char *end = p + len - 1; // points at the closing ']'
    embed_bool neg = EMBED_FALSE;
    if (q < end && *q == '^')
    {
        neg = EMBED_TRUE;
        q++;
    }
    embed_bool m = EMBED_FALSE;
    while (q < end)
    {
        char lo = re_read_atom(&q, end);
        // The q[1] != ']' arm below is never false, and coverage leaves this line out. re_atom_len ends the class at
        // the first ']' with no escape. If q[1] is that ']', then q + 1 == end, and the test of (q + 1) < end ends the
        // condition first.
        if (q < end && *q == '-' && (q + 1) < end && q[1] != ']')
        {
            q++; // consume '-'
            char hi = re_read_atom(&q, end);
            m = re_class_member(lo, hi, ch) || m;
        }
        else if (ch == lo)
        {
            m = EMBED_TRUE;
        }
    }
    return neg ? !m : m;
}

// Does the atom [p, p+len) match the single character ch (ch != '\0')?
static embed_bool re_atom_matches(const char *p, embed_word len, char ch)
{
    if (ch == '\0')
    {
        return EMBED_FALSE;
    }
    if (*p == '\\')
    {
        return re_match_escape(p[1], ch);
    }
    if (*p == '.')
    {
        return EMBED_TRUE;
    }
    if (*p == '[')
    {
        return re_match_class(p, len, ch);
    }
    return ch == *p; // literal
}

// Keep the place where the pattern goes on without the character that the atom takes now. A full cell ends the match.
static embed_bool re_keep(ReRun *run, const char *rest)
{
    if (run->count == MAX_PATH_LEN)
    {
        return EMBED_FALSE;
    }
    run->kept[run->count].pat = rest;
    run->kept[run->count].text = run->text;
    run->count++;
    return EMBED_TRUE;
}

// Go back to the last place that the run kept.
static ReResult re_back(ReRun *run)
{
    if (run->count == 0u)
    {
        return RE_NO_MATCH;
    }
    run->count--;
    run->pat = run->kept[run->count].pat;
    run->text = run->kept[run->count].text;
    run->repeats = EMBED_FALSE;
    return RE_GOES_ON;
}

// Do one step of the match: one more turn of a repeated atom, or the start of the next atom.
static ReResult re_step(ReRun *run)
{
    if (*run->pat == '\0')
    {
        return *run->text == '\0' ? RE_MATCH : re_back(run); // full-match: pattern and text end together
    }
    const embed_word al = re_atom_len(run->pat);
    const char quant = run->pat[al];
    const char *const rest = (quant == '*' || quant == '+' || quant == '?') ? run->pat + al + 1 : run->pat + al;
    if (quant == '*' && !run->repeats)
    {
        run->repeats = EMBED_TRUE;
        return RE_GOES_ON;
    }
    const embed_bool takes = re_atom_matches(run->pat, al, *run->text);
    if (run->repeats || quant == '?')
    {
        // The atom takes the character when it can. The place behind the atom stays as the other way.
        if (takes && !re_keep(run, rest))
        {
            return RE_NO_MATCH;
        }
        if (!takes || quant == '?')
        {
            run->pat = rest;
            run->repeats = EMBED_FALSE;
        }
        run->text += takes ? 1 : 0;
        return RE_GOES_ON;
    }
    if (!takes)
    {
        return re_back(run);
    }
    run->text++;
    if (quant == '+')
    {
        run->repeats = EMBED_TRUE;
        return RE_GOES_ON;
    }
    run->pat = rest;
    return RE_GOES_ON;
}

// Whole-path regex match (implicitly anchored at both ends). External linkage (declared in protocore.h): the route
// dispatcher calls it. The places to go back to are in a temporary cell, and the call gives the cell back before it
// returns. With a pool that has no room, no path matches.
embed_bool regex_match(const char *pattern, const char *path)
{
    ReRun run = {.pat = pattern, .text = path, .count = 0u, .repeats = EMBED_FALSE};
    run.kept = (RePlace *)protocore_plain_guard()->temporary_buf_alloc(MAX_PATH_LEN * EMBED_SIZEOF(RePlace),
                                                                       protocore_plain_owner());
    if (!run.kept)
    {
        return EMBED_FALSE;
    }
    ReResult result = RE_GOES_ON;
    for (embed_u32 step = 0u; step < RE_MAX_STEPS; step++)
    {
        result = re_step(&run);
        if (result != RE_GOES_ON)
        {
            break;
        }
    }
    protocore_plain_guard()->buf_release(run.kept, protocore_plain_owner());
    return (embed_bool)(result == RE_MATCH);
}

#endif // PROTOCORE_ENABLE_HTTP_ROUTE
