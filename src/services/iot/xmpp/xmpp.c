// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file xmpp.c
 * @brief The XMPP stanza codec: the RFC 6120 sec 8 builders and the XML 1.0 sec 3.1 start-tag reads.
 *
 * Every builder starts a run, appends its literals and its escaped members through one bounded
 * cursor, and terminates it. The cursor is ns->n and the run's verdict is ns->ok, latched false the
 * first time an append will not fit. Thus an over-long stanza reports 0 octets instead of a truncated
 * one.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_XMPP

#include "services/iot/xmpp/xmpp.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len / cellul.starts: the bounded length and the attribute-name match
#include "memoria_operor/memoria_operor.h" // memor.cpy: a literal and an entity move whole

EMBED_BEGIN_DECLS

// RFC 6120 sec 8.1: the common attribute names, and RFC 6120 sec 4.7 the stream header's two.
#define PROTOCORE_XMPP_ATTR_TO "to"
#define PROTOCORE_XMPP_ATTR_FROM "from"
#define PROTOCORE_XMPP_ATTR_TYPE "type"
#define PROTOCORE_XMPP_ATTR_ID "id"

// XML 1.0 sec 3.1: what closes a start-tag (production [40]) and an empty-element tag ([44]).
#define PROTOCORE_XMPP_TAG_END ">"
#define PROTOCORE_XMPP_EMPTY_END "/>"

// XML 1.0 sec 4.6: how many predefined entities there are.
#define PROTOCORE_XMPP_ENTITY_COUNT 5

/** @brief One predefined entity of XML 1.0 sec 4.6. */
typedef struct
{
    char ch;            ///< the character the entity stands for
    const char *entity; ///< the entity reference written in its place
} XmppEntity;

// XML 1.0 sec 4.6: amp, lt, gt, apos and quot, the only entity references RFC 6120 sec 11.1 leaves
// an XMPP stream.
static const XmppEntity s_entities[PROTOCORE_XMPP_ENTITY_COUNT] = {
    {'&', "&amp;"}, {'<', "&lt;"}, {'>', "&gt;"}, {'\'', "&apos;"}, {'"', "&quot;"},
};

// XML 1.0 sec 2.3 production [3]: S is one or more of space, tab, carriage return and line feed.
static embed_bool xml_space(char c)
{
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
    {
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// The entity reference XML 1.0 sec 4.6 gives for c, or EMBED_NULL when c stands as itself.
static const char *entity_of(char c)
{
    for (embed_word i = 0; i < PROTOCORE_XMPP_ENTITY_COUNT; i++)
    {
        if (s_entities[i].ch == c)
        {
            return s_entities[i].entity;
        }
    }
    return EMBED_NULL;
}

// Open a run at the head of the caller's buffer. A missing buffer or no room fails it here.
static void start(const embed_u8 *work)
{
    (void)work;
    XmppV.n = 0;
    XmppV.ok = EMBED_TRUE;
    if (XmppV.out.buf == EMBED_NULL || XmppV.out.cap == 0)
    {
        XmppV.ok = EMBED_FALSE;
    }
}

// Terminate the run, or report nothing written.
static void finish(const embed_u8 *work)
{
    (void)work;
    if (!XmppV.ok)
    {
        XmppV.n = 0;
        return;
    }
    XmppV.out.buf[XmppV.n] = '\0';
}

// Append one octet, keeping room for the terminator.
static void put_char(const embed_u8 *work, char c)
{
    (void)work;
    if (!XmppV.ok)
    {
        return;
    }
    if (XmppV.n + 1 >= XmppV.out.cap)
    {
        XmppV.ok = EMBED_FALSE;
        return;
    }
    XmppV.out.buf[XmppV.n] = c;
    XmppV.n++;
}

// Append a NUL-terminated run, keeping room for the terminator.
static void put(const embed_u8 *work, const char *s)
{
    (void)work;
    if (!XmppV.ok)
    {
        return;
    }
    const embed_word cap = XmppV.out.cap;
    const embed_word sl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = cap);
    if (XmppV.n + sl >= cap)
    {
        XmppV.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = XmppV.out.buf + XmppV.n, .src = s, .bytes = sl);
    XmppV.n += sl;
}

// Append len octets of s, each character carrying an entity written as that entity instead.
static void put_escaped(const embed_u8 *work, const char *s, embed_word len)
{
    if (!XmppV.ok || s == EMBED_NULL)
    {
        return;
    }
    for (embed_word i = 0; i < len; i++)
    {
        const char *rep = entity_of(s[i]);
        if (rep == EMBED_NULL)
        {
            put_char(work, s[i]);
        }
        else
        {
            put(work, rep);
        }
    }
}

// Append one attribute specification, `S Name Eq AttValue` (XML 1.0 sec 3.1 production [41]), with
// the value escaped and double quotes as its delimiter. A EMBED_NULL value leaves the attribute out.
static void put_attr(const embed_u8 *work, const char *name, const char *value)
{
    if (value == EMBED_NULL)
    {
        return;
    }
    put_char(work, ' ');
    put(work, name);
    put_char(work, '=');
    put_char(work, '"');
    put_escaped(work, value, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = XmppV.out.cap));
    put_char(work, '"');
}

// Write text.in into out with the XML 1.0 sec 4.6 entities substituted.
void protocore_xmpp_escape(const embed_u8 *work)
{
    start(work);
    if (XmppV.text.in == EMBED_NULL)
    {
        XmppV.ok = EMBED_FALSE;
    }
    put_escaped(work, XmppV.text.in, XmppV.text.len);
    finish(work);
}

// Build the initial stream header (RFC 6120 sec 4.2), preceded by the XML declaration RFC 6120
// sec 11.5 asks for, with 'jabber:client' as the content namespace (sec 4.8.3) and version '1.0'
// (sec 4.7.5).
void protocore_xmpp_stream_open(const embed_u8 *work)
{
    start(work);
    put(work, "<?xml version='1.0'?><stream:stream");
    put_attr(work, PROTOCORE_XMPP_ATTR_FROM, XmppV.stream.from);
    put_attr(work, PROTOCORE_XMPP_ATTR_TO, XmppV.stream.to);
    put(work, " xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>");
    finish(work);
}

// Build a `<message/>` (RFC 6120 sec 8.2.1) carrying the `<body/>` of RFC 6121 sec 5.2.3.
void protocore_xmpp_message(const embed_u8 *work)
{
    start(work);
    put(work, "<message");
    put_attr(work, PROTOCORE_XMPP_ATTR_TO, XmppV.common.to);
    put_attr(work, PROTOCORE_XMPP_ATTR_FROM, XmppV.common.from);
    put_attr(work, PROTOCORE_XMPP_ATTR_TYPE, XmppV.common.type);
    put(work, PROTOCORE_XMPP_TAG_END);
    if (XmppV.child.body != EMBED_NULL)
    {
        put(work, "<body>");
        put_escaped(work, XmppV.child.body,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = XmppV.child.body, .cap = XmppV.out.cap));
        put(work, "</body>");
    }
    put(work, "</message>");
    finish(work);
}

// Build a `<presence/>` (RFC 6120 sec 8.2.2) as an empty-element tag. A EMBED_NULL type signals available
// (RFC 6121 sec 4.7.1).
void protocore_xmpp_presence(const embed_u8 *work)
{
    start(work);
    put(work, "<presence");
    put_attr(work, PROTOCORE_XMPP_ATTR_TYPE, XmppV.common.type);
    put(work, PROTOCORE_XMPP_EMPTY_END);
    finish(work);
}

// Build an `<iq/>` (RFC 6120 sec 8.2.3) around the extension element of sec 8.4, which is already
// XML and goes in as it stands.
void protocore_xmpp_iq(const embed_u8 *work)
{
    start(work);
    put(work, "<iq");
    put_attr(work, PROTOCORE_XMPP_ATTR_TYPE, XmppV.common.type);
    put_attr(work, PROTOCORE_XMPP_ATTR_ID, XmppV.common.id);
    put(work, PROTOCORE_XMPP_TAG_END);
    if (XmppV.child.extension != EMBED_NULL)
    {
        put(work, XmppV.child.extension);
    }
    put(work, "</iq>");
    finish(work);
}

// Read the Name of the first start-tag in stanza.xml, the element's type (XML 1.0 sec 3.1).
void protocore_xmpp_stanza_name(const embed_u8 *work)
{
    start(work);
    const char *xml = XmppV.stanza.xml;
    const embed_word len = XmppV.stanza.len;
    if (xml == EMBED_NULL)
    {
        XmppV.ok = EMBED_FALSE;
    }
    if (!XmppV.ok)
    {
        finish(work);
        return;
    }

    // A '<' opens a start-tag only when what follows is a Name: '<?' opens a processing instruction
    // (sec 2.6), '<!' a comment or a declaration (sec 2.5, sec 2.8), and '</' an end-tag (sec 3.1).
    embed_word i = 0;
    embed_bool found = EMBED_FALSE;
    while (i + 1 < len && !found)
    {
        if (xml[i] == '<' && xml[i + 1] != '?' && xml[i + 1] != '!' && xml[i + 1] != '/')
        {
            found = EMBED_TRUE;
        }
        else
        {
            i++;
        }
    }
    if (!found)
    {
        XmppV.ok = EMBED_FALSE;
        finish(work);
        return;
    }

    // Production [40] and [44]: the Name runs from just past '<' to the S, the '/' or the '>' that
    // ends it.
    embed_word j = i + 1;
    while (j < len && !xml_space(xml[j]) && xml[j] != '>' && xml[j] != '/')
    {
        put_char(work, xml[j]);
        j++;
    }
    finish(work);
}

// Read the attribute value stanza.attr names out of the start-tag of stanza.xml, as the raw octets
// between the delimiters (XML 1.0 sec 3.1).
void protocore_xmpp_attr(const embed_u8 *work)
{
    start(work);
    const char *xml = XmppV.stanza.xml;
    const embed_word len = XmppV.stanza.len;
    const char *name = XmppV.stanza.attr;
    if (xml == EMBED_NULL || name == EMBED_NULL)
    {
        XmppV.ok = EMBED_FALSE;
    }
    if (!XmppV.ok)
    {
        finish(work);
        return;
    }
    const embed_word nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = len);

    // An attribute specification belongs to the start-tag, which ends at its '>'.
    embed_word end = 0;
    while (end < len && xml[end] != '>')
    {
        end++;
    }

    // Production [40] puts S in front of every attribute specification and production [41] puts Eq
    // straight after its Name. Thus a name that is only the tail of another one never matches.
    embed_word i = 0;
    embed_bool found = EMBED_FALSE;
    while (i + nl + 2 < end && !found)
    {
        embed_bool sep = EMBED_FALSE;
        if (i == 0)
        {
            sep = EMBED_TRUE;
        }
        else if (xml_space(xml[i - 1]))
        {
            sep = EMBED_TRUE;
        }
        if (sep &&
            EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = xml + i, .other = name, .cap = nl + 1,
                       .ci = EMBED_FALSE) &&
            xml[i + nl] == '=')
        {
            found = EMBED_TRUE;
        }
        else
        {
            i++;
        }
    }
    if (!found)
    {
        XmppV.ok = EMBED_FALSE;
        finish(work);
        return;
    }

    // Production [10] AttValue: the value is delimited by a pair of '"' or a pair of '\''.
    const char q = xml[i + nl + 1];
    if (q != '"' && q != '\'')
    {
        XmppV.ok = EMBED_FALSE;
        finish(work);
        return;
    }
    embed_word j = i + nl + 2;
    while (j < end && xml[j] != q)
    {
        put_char(work, xml[j]);
        j++;
    }
    finish(work);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
XmppVars XmppV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_XMPP
