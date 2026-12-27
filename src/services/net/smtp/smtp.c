// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file smtp.c
 * @brief The client half of one SMTP session (RFC 5321) - implementation. See smtp.h for the model.
 *
 * The call ::SmtpNs::run is the dialogue. Its steps are the 220 reply, EHLO, an optional STARTTLS, an optional AUTH,
 * MAIL / RCPT / DATA, and QUIT. Every octet goes through the seam in ::SmtpNs::transport. The call ::SmtpNs::send binds
 * that seam to ::TcpClient. When the security says so, it also binds the seam to the client TLS session.
 */

#include "services/net/smtp/smtp.h"
#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded length this library uses
#include "protocore_config.h"
#include "server/clock/clock.h"        // protocore_millis, pcdelay
#include "server/core/worker/worker.h" // The persistent end that holds the key material of this module.
#include "verba_scribo/verba_scribo.h" // verba_scribo frame builder

#if PROTOCORE_ENABLE_SMTP

#include "network_drivers/presentation/codec/base64/base64.h" // Base64.encode: RFC 4648 sec 4

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h" // TcpClient: the outbound transport
#endif

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

// Reply codes this client acts on (RFC 5321 sec 4.2.3, RFC 4954 sec 6, RFC 3207 sec 4).
#define SMTP_REPLY_SERVICE_READY 220 // <domain> Service ready, and STARTTLS ready to start TLS
#define SMTP_REPLY_OK 250            // Requested mail action okay, completed
#define SMTP_REPLY_WILL_FORWARD 251  // User not local. Will forward to <forward-path>
#define SMTP_REPLY_START_INPUT 354   // Start mail input; end with <CRLF>.<CRLF>
#define SMTP_REPLY_AUTH_OK 235       // Authentication Succeeded
#define SMTP_REPLY_AUTH_CONTINUE 334 // server challenge, base64 in the text part

// The EHLO keyword whose presence decides whether the client can upgrade the channel (RFC 3207 sec 3).
#define SMTP_KEYWORD_STARTTLS "STARTTLS"

// The Domain the EHLO argument carries when the caller names none (RFC 5321 sec 4.1.1.1).
#define SMTP_DEFAULT_CLIENT_NAME "protocore"

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** @brief The one live channel: its transport connection, its read deadline, and the name of its server. */
typedef struct
{
    int cid;            ///< the ::TcpClient connection that this session uses
    embed_u32 deadline; ///< the protocore_millis() value the current read gives up at
    const char *host;   ///< the server name, which the server proves in a TLS handshake
} SmtpChannel;

/**
 * @brief The module's compile-time storage: the live channel and every fixed buffer.
 *
 * All of it BSS. Thus a session costs no heap and nothing large lands on a task stack.
 */
struct SmtpStorage
{
    SmtpChannel chan;                     ///< the transport the seam implementations move octets over
    char line[PROTOCORE_SMTP_LINE_MAX];   ///< one command line, CRLF included (RFC 5321 sec 4.5.3.1.4: 512 octets)
    char b64[PROTOCORE_SMTP_LINE_MAX];    ///< one base64 AUTH client response plus its CRLF (RFC 4954 sec 4)
    char reply[PROTOCORE_SMTP_REPLY_MAX]; ///< one reply, continuation lines included (RFC 5321 sec 4.5.3.1.5)
    char content[PROTOCORE_SMTP_MSG_MAX]; ///< the assembled message and its end of mail data indication
    int code;                             ///< the code the last complete reply carried
    embed_bool keyword_seen;              ///< the last EHLO reply advertised the keyword that the probe looked for
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SMTP_OFF_CTX 0u
EMBED_STATIC_ASSERT(SMTP_OFF_CTX + EMBED_SIZEOF(struct SmtpStorage) <= PROTOCORE_SMTP_BORROW,
                    "PROTOCORE_SMTP_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SMTP_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SmtpStorage *)(const void *)((w) + SMTP_OFF_CTX),                              \
        default: (struct SmtpStorage *)(void *)((w) + SMTP_OFF_CTX))

// ---------------------------------------------------------------------------
// Reply parsing (RFC 5321 sec 4.2)
// ---------------------------------------------------------------------------

// Is buf[0..len) a complete reply? RFC 5321 sec 4.2 gives this grammar:
//
// ```
// Reply-line = *( Reply-code "-" [ textstring ] CRLF ) Reply-code [ SP textstring ] CRLF
// ```
//
// Thus continuation lines carry '-' after the code, and the final line carries SP or nothing. On a
// complete reply, write the three digits to *code and return true.
static embed_bool reply_complete(const char *buf, embed_word len, int *code)
{
    embed_word start = 0;
    for (embed_word i = 0; i + 1 < len; i++)
    {
        if (buf[i] != '\r' || buf[i + 1] != '\n')
        {
            continue;
        }
        embed_word line_len = i - start; // excludes the CRLF
        if (line_len >= 3 && buf[start] >= '0' && buf[start] <= '9' && buf[start + 1] >= '0' && buf[start + 1] <= '9' &&
            buf[start + 2] >= '0' && buf[start + 2] <= '9')
        {
            embed_bool final_line = (line_len == 3) || buf[start + 3] == ' ';
            if (final_line)
            {
                *code = (buf[start] - '0') * 100 + (buf[start + 1] - '0') * 10 + (buf[start + 2] - '0');
                return EMBED_TRUE;
            }
        }
        start = i + 2; // the next line begins after the CRLF
    }
    return EMBED_FALSE; // no final line yet - the reply needs more octets
}

// Case-insensitive compare of @p n octets. RFC 5321 sec 4.1.1.1: a client can write EHLO keywords in upper, lower, or
// mixed case. The receiver MUST recognize them without regard to case.
static embed_bool keyword_ieq(const char *a, const char *b, embed_word n)
{
    for (embed_word i = 0; i < n; i++)
    {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
        {
            ca = (char)(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z')
        {
            cb = (char)(cb - 'A' + 'a');
        }
        if (ca != cb)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Does @p keyword appear as a whole ehlo-keyword of its own? RFC 5321 sec 4.1.1.1 gives this
// grammar, one line for each reply line after the code and its separator:
//
// ```
// ehlo-line = ehlo-keyword *( SP ehlo-param )
// ```
//
// Thus the keyword starts at offset 4 and ends at a space or the CRLF. A whole match stops
// "STARTTLSX" from reading as STARTTLS.
static embed_bool ehlo_has_keyword(const char *buf, embed_word len, const char *keyword)
{
    embed_word wlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = keyword,
                                 .cap = len + 1); // a whole keyword cannot outrun the reply that carries it
    embed_word start = 0;
    for (embed_word i = 0; i + 1 < len; i++)
    {
        if (buf[i] != '\r' || buf[i + 1] != '\n')
        {
            continue;
        }
        embed_word line_len = i - start; // excludes the CRLF
        if (line_len > 4)                // three digits, the separator, and at least one keyword character
        {
            const char *kw = buf + start + 4;
            embed_word klen = line_len - 4;
            if (klen >= wlen && keyword_ieq(kw, keyword, wlen) && (klen == wlen || kw[wlen] == ' '))
            {
                return EMBED_TRUE;
            }
        }
        start = i + 2;
    }
    return EMBED_FALSE;
}

// ---------------------------------------------------------------------------
// The dialogue (RFC 5321 sec 3)
// ---------------------------------------------------------------------------

// Publish one session's outcome on the handle.
static void finish(const embed_u8 *work, SmtpResult r)
{
    SmtpV.result = r;
    SmtpV.ok = (r == SMTP_OK);
    SmtpV.code = (embed_i16)SMTP_CTX(work)->code;
}

// Write a whole command line; true only when every octet went out.
static embed_bool send_line(const embed_u8 *work, const char *line)
{
    (void)work;
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = line, .cap = PROTOCORE_SMTP_LINE_MAX + 1);
    return n == 0 || SmtpV.transport.send(SmtpV.transport.ctx, (const embed_u8 *)line, n) == (int)n;
}

// Read one reply, continuation lines included, into store->reply and record its code. With
// @p keyword given, store->keyword_seen reports whether that ehlo-keyword appeared.
static SmtpResult read_reply(embed_u8 *work, const char *keyword)
{
    embed_word len = 0;
    for (;;)
    {
        if (reply_complete(SMTP_CTX(work)->reply, len, &SMTP_CTX(work)->code))
        {
            if (keyword)
            {
                SMTP_CTX(work)->keyword_seen = ehlo_has_keyword(SMTP_CTX(work)->reply, len, keyword);
            }
            return SMTP_OK;
        }
        if (len >= EMBED_SIZEOF(SMTP_CTX(work)->reply))
        {
            return SMTP_ERR_OVERFLOW;
        }
        int n = SmtpV.transport.recv(SmtpV.transport.ctx, (embed_u8 *)SMTP_CTX(work)->reply + len,
                                     EMBED_SIZEOF(SMTP_CTX(work)->reply) - len);
        if (n <= 0)
        {
            return SMTP_ERR_IO;
        }
        len += (embed_word)n;
    }
}

// Send one CRLF-terminated command and read its reply. RFC 5321 sec 4.2: every command generates
// exactly one reply. The code lands in store->code.
static SmtpResult command(embed_u8 *work, const char *line)
{
    if (!send_line(work, line))
    {
        return SMTP_ERR_IO;
    }
    return read_reply(work, EMBED_NULL);
}

// Send @p line and require reply code @p want; report @p bad for any other code.
static SmtpResult command_expect(embed_u8 *work, const char *line, int want, SmtpResult bad)
{
    SmtpResult r = command(work, line);
    if (r != SMTP_OK)
    {
        return r;
    }
    return (SMTP_CTX(work)->code == want) ? SMTP_OK : bad;
}

// The 220 reply, then EHLO. RFC 5321 sec 3.1 and sec 3.2: the server opens with a 220 reply, and the client answers
// with EHLO. EHLO requests the list of extensions that the server supports. The command stays in store->line, which the
// STARTTLS path sends again verbatim.
static SmtpResult initiate_session(embed_u8 *work)
{
    SmtpResult r = read_reply(work, EMBED_NULL);
    if (r != SMTP_OK)
    {
        return SMTP_ERR_IO;
    }
    if (SMTP_CTX(work)->code != SMTP_REPLY_SERVICE_READY)
    {
        return SMTP_ERR_PROTOCOL;
    }

    const char *client_name = SmtpV.session.client_name;
    char *const sb_out = SMTP_CTX(work)->line;
    const embed_word sb_cap = EMBED_SIZEOF(SMTP_CTX(work)->line);
    embed_word sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sb_cap, .at = sb, .text = "EHLO ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sb_cap, .at = sb,
                    .text = (client_name && client_name[0]) ? client_name : SMTP_DEFAULT_CLIENT_NAME);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = sb_cap, .at = sb, .text = "\r\n");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_out, .cap = sb_cap, .at = sb);
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = sb_out, .cap = sb_cap, .at = sb))
    {
        return SMTP_ERR_OVERFLOW;
    }
    if (!send_line(work, SMTP_CTX(work)->line))
    {
        return SMTP_ERR_IO;
    }
    if (read_reply(work, SMTP_KEYWORD_STARTTLS) != SMTP_OK)
    {
        return SMTP_ERR_IO;
    }
    return (SMTP_CTX(work)->code == SMTP_REPLY_OK) ? SMTP_OK : SMTP_ERR_PROTOCOL;
}

// STARTTLS (RFC 3207 sec 4): the 220, the handshake, then the session starts over.
static SmtpResult upgrade_starttls(embed_u8 *work)
{
    // RFC 3207 sec 3: the keyword is how a server states that it can negotiate TLS. Without it, the exchange stops
    // here, and AUTH credentials do not go over a cleartext channel.
    if (!SMTP_CTX(work)->keyword_seen)
    {
        return SMTP_ERR_NO_STARTTLS;
    }
    if (!SmtpV.transport.starttls)
    {
        return SMTP_ERR_ARG; // asked to upgrade with no way to do it
    }
    SmtpResult r = command_expect(work, "STARTTLS\r\n", SMTP_REPLY_SERVICE_READY, SMTP_ERR_TLS);
    if (r != SMTP_OK)
    {
        return r;
    }
    if (!SmtpV.transport.starttls(SmtpV.transport.ctx))
    {
        return SMTP_ERR_TLS;
    }
    // RFC 3207 sec 4.2: the protocol goes back to its initial state. The client MUST discard any knowledge from the
    // server that did not come from the TLS negotiation. Thus EHLO goes out again, and the encrypted reply is the
    // extension list that counts.
    return command_expect(work, SMTP_CTX(work)->line, SMTP_REPLY_OK, SMTP_ERR_PROTOCOL);
}

// One client response of the AUTH exchange: base64 of @p secret on a line of its own
// (RFC 4954 sec 4; RFC 4648 sec 4 is the encoding). The reply code lands in store->code.
static SmtpResult auth_response(embed_u8 *work, const char *secret)
{
    embed_word slen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = secret, .cap = EMBED_SIZEOF(SMTP_CTX(work)->b64));
    embed_word elen = ((slen + 2) / 3) * 4; // base64 encodes three octets into four characters
    if (elen + 3 > EMBED_SIZEOF(SMTP_CTX(work)->b64))
    {
        return SMTP_ERR_OVERFLOW; // the encoding plus CRLF plus NUL must fit
    }
    Base64V.encode_args.src = (const embed_u8 *)secret;
    Base64V.encode_args.src_len = slen;
    Base64V.encode_args.dst = SMTP_CTX(work)->b64;
    Base64.encode(work);
    SMTP_CTX(work)->b64[elen] = '\r';
    SMTP_CTX(work)->b64[elen + 1] = '\n';
    SMTP_CTX(work)->b64[elen + 2] = '\0';
    return command(work, SMTP_CTX(work)->b64);
}

// AUTH LOGIN: the username, then the password, each one the answer to a 334 challenge, and 235 on success (RFC 4954 sec
// 4 and sec 6). No RFC defines LOGIN itself. Refer to the SmtpAuthArgs doc.
static SmtpResult authenticate(embed_u8 *work)
{
    SmtpResult r = command_expect(work, "AUTH LOGIN\r\n", SMTP_REPLY_AUTH_CONTINUE, SMTP_ERR_AUTH);
    if (r != SMTP_OK)
    {
        return r;
    }
    r = auth_response(work, SmtpV.auth.user);
    if (r != SMTP_OK)
    {
        return r;
    }
    if (SMTP_CTX(work)->code != SMTP_REPLY_AUTH_CONTINUE)
    {
        return SMTP_ERR_AUTH;
    }
    r = auth_response(work, SmtpV.auth.pass ? SmtpV.auth.pass : "");
    if (r != SMTP_OK)
    {
        return r;
    }
    return (SMTP_CTX(work)->code == SMTP_REPLY_AUTH_OK) ? SMTP_OK : SMTP_ERR_AUTH;
}

// Assemble what DATA carries into store->content. That is the RFC 5322 header fields, and the empty line that separates
// them from the body (sec 2.1). Then comes the body with every LF rewritten to CRLF, and the "<CRLF>.<CRLF>" end of
// mail data indication (RFC 5321 sec 4.1.1.4). RFC 5321 sec 4.5.2: before the client sends a line of mail text, it
// checks the first character. A leading period gets one more period in front of it. Returns the length, or a negative
// ::SmtpResult.
static int build_content(embed_u8 *work)
{
    char *out = SMTP_CTX(work)->content;
    const embed_word cap = EMBED_SIZEOF(SMTP_CTX(work)->content);

    embed_word sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = "From: <");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb,
                    .text = SmtpV.envelope.reverse_path);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = ">\r\nTo: <");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb,
                    .text = SmtpV.envelope.forward_path);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb, .text = ">\r\nSubject: ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb,
                    .text = SmtpV.content.subject ? SmtpV.content.subject : "");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb,
                    .text = "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n");
    embed_word n = EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb);
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = out, .cap = cap, .at = sb))
    {
        return SMTP_ERR_OVERFLOW;
    }

    const char *b = SmtpV.content.body ? SmtpV.content.body : "";
    embed_bool at_line_start = EMBED_TRUE;
    for (embed_word i = 0; b[i]; i++)
    {
        char c = b[i];
        if (c == '\r')
        {
            continue; // The loop drops CR, and LF becomes CRLF. Thus every line ends exactly once.
        }
        if (c == '\n')
        {
            if (n + 2 > cap)
            {
                return SMTP_ERR_OVERFLOW;
            }
            out[n++] = '\r';
            out[n++] = '\n';
            at_line_start = EMBED_TRUE;
            continue;
        }
        if (at_line_start && c == '.')
        {
            if (n + 1 > cap)
            {
                return SMTP_ERR_OVERFLOW;
            }
            out[n++] = '.'; // the inserted period of RFC 5321 sec 4.5.2
        }
        if (n + 1 > cap)
        {
            return SMTP_ERR_OVERFLOW;
        }
        out[n++] = c;
        at_line_start = EMBED_FALSE;
    }
    // RFC 5321 sec 4.1.1.4: the first CRLF of the end sequence also ends the final line of the message. The client MUST
    // NOT add an extra CRLF. The count n is past the fixed header section. Thus it always exceeds 2. The only CR above
    // comes from the LF rewrite, immediately before its LF. Thus the pair test reads a real line end.
    if (!(n >= 2 && out[n - 2] == '\r' && out[n - 1] == '\n'))
    {
        if (n + 2 > cap)
        {
            return SMTP_ERR_OVERFLOW;
        }
        out[n++] = '\r';
        out[n++] = '\n';
    }
    if (n + 3 > cap)
    {
        return SMTP_ERR_OVERFLOW;
    }
    out[n++] = '.';
    out[n++] = '\r';
    out[n++] = '\n';
    return (int)n;
}

// MAIL then RCPT, both built into store->line. RFC 5321 sec 4.1.1.2 gives MAIL the reverse-path and
// sec 4.1.1.3 gives RCPT the forward-path; sec 4.2.3 lists 251 as "User not local; will forward to
// <forward-path>", which accepts the recipient as surely as 250 does.
static SmtpResult mail_transaction(embed_u8 *work)
{
    char *const sb_mail_out = SMTP_CTX(work)->line;
    const embed_word sb_mail_cap = EMBED_SIZEOF(SMTP_CTX(work)->line);
    embed_word sb_mail = 0;
    sb_mail = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_mail_out, .cap = sb_mail_cap, .at = sb_mail,
                         .text = "MAIL FROM:<");
    sb_mail = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_mail_out, .cap = sb_mail_cap, .at = sb_mail,
                         .text = SmtpV.envelope.reverse_path);
    sb_mail = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_mail_out, .cap = sb_mail_cap, .at = sb_mail,
                         .text = ">\r\n");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_mail_out, .cap = sb_mail_cap, .at = sb_mail);
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = sb_mail_out, .cap = sb_mail_cap, .at = sb_mail))
    {
        return SMTP_ERR_OVERFLOW;
    }
    SmtpResult r = command_expect(work, SMTP_CTX(work)->line, SMTP_REPLY_OK, SMTP_ERR_PROTOCOL);
    if (r != SMTP_OK)
    {
        return r;
    }

    char *const sb_rcpt_out = SMTP_CTX(work)->line;
    const embed_word sb_rcpt_cap = EMBED_SIZEOF(SMTP_CTX(work)->line);
    embed_word sb_rcpt = 0;
    sb_rcpt = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_rcpt_out, .cap = sb_rcpt_cap, .at = sb_rcpt,
                         .text = "RCPT TO:<");
    sb_rcpt = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_rcpt_out, .cap = sb_rcpt_cap, .at = sb_rcpt,
                         .text = SmtpV.envelope.forward_path);
    sb_rcpt = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_rcpt_out, .cap = sb_rcpt_cap, .at = sb_rcpt,
                         .text = ">\r\n");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_rcpt_out, .cap = sb_rcpt_cap, .at = sb_rcpt);
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = sb_rcpt_out, .cap = sb_rcpt_cap, .at = sb_rcpt))
    {
        return SMTP_ERR_OVERFLOW;
    }
    r = command(work, SMTP_CTX(work)->line);
    if (r != SMTP_OK)
    {
        return r;
    }
    if (SMTP_CTX(work)->code != SMTP_REPLY_OK && SMTP_CTX(work)->code != SMTP_REPLY_WILL_FORWARD)
    {
        return SMTP_ERR_PROTOCOL;
    }
    return SMTP_OK;
}

// DATA, the assembled content, then the reply that accepts or refuses the message. RFC 5321 sec 4.1.1.4: the receiver
// normally sends 354 to DATA. It then treats the lines that follow as mail data. On the end of mail data indication, it
// MUST send an OK reply or a failure reply.
static SmtpResult data_transfer(embed_u8 *work)
{
    SmtpResult r = command_expect(work, "DATA\r\n", SMTP_REPLY_START_INPUT, SMTP_ERR_PROTOCOL);
    if (r != SMTP_OK)
    {
        return r;
    }
    int mlen = build_content(work);
    if (mlen < 0)
    {
        return (SmtpResult)mlen;
    }
    if (SmtpV.transport.send(SmtpV.transport.ctx, (const embed_u8 *)SMTP_CTX(work)->content, (embed_word)mlen) != mlen)
    {
        return SMTP_ERR_IO;
    }
    if (read_reply(work, EMBED_NULL) != SMTP_OK)
    {
        return SMTP_ERR_IO;
    }
    return (SMTP_CTX(work)->code == SMTP_REPLY_OK) ? SMTP_OK : SMTP_ERR_PROTOCOL;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_SMTP_BORROW persistent bytes
} SmtpOwnCtx;
static SmtpOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(smtp_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SMTP_BORROW));
LocusCarcerum(smtp_span_site, MMGR_MAXIMUM_SECURITY(smtp_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_smtp_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_secure_persist_from(&smtp_span_site.smtp_span_cells, PROTOCORE_SMTP_BORROW);
    }
    return s_own.span;
}

void protocore_smtp_run(embed_u8 *work)
{
    SMTP_CTX(work)->code = 0;
    SMTP_CTX(work)->keyword_seen = EMBED_FALSE;

    if (!SmtpV.transport.send || !SmtpV.transport.recv || !SmtpV.session.host || !SmtpV.envelope.reverse_path ||
        !SmtpV.envelope.reverse_path[0] || !SmtpV.envelope.forward_path || !SmtpV.envelope.forward_path[0])
    {
        finish(work, SMTP_ERR_ARG);
        return;
    }

    SmtpResult r = initiate_session(work);
    if (r != SMTP_OK)
    {
        finish(work, r);
        return;
    }

    if (SmtpV.session.security == SMTP_STARTTLS)
    {
        r = upgrade_starttls(work);
        if (r != SMTP_OK)
        {
            finish(work, r);
            return;
        }
    }

    if (SmtpV.auth.user && SmtpV.auth.user[0]) // RFC 4954 sec 4: AUTH runs only when named
    {
        r = authenticate(work);
        if (r != SMTP_OK)
        {
            finish(work, r);
            return;
        }
    }

    r = mail_transaction(work);
    if (r != SMTP_OK)
    {
        finish(work, r);
        return;
    }

    r = data_transfer(work);
    if (r != SMTP_OK)
    {
        finish(work, r);
        return;
    }

    // RFC 5321 sec 4.1.1.10: the sender MUST NOT close the channel until it sends QUIT and SHOULD
    // wait for the 221 reply. The message is already accepted, so that reply changes no outcome.
    (void)command(work, "QUIT\r\n");
    finish(work, SMTP_OK);
}

// ---------------------------------------------------------------------------
// The transport seam over ::TcpClient, plus the client TLS session for the two secure forms
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_NET_STACK

// The write of the seam. TcpClient clamps one send to 0xFFFF octets. Thus a longer buffer walks out in
// chunks and the call reports success only when all of it went.
static int wire_send(void *ctx, const embed_u8 *data, embed_word len)
{
    SmtpChannel *chan = (SmtpChannel *)ctx;
    embed_word sent = 0;
    while (sent < len)
    {
        embed_word chunk = len - sent;
        if (chunk > 0xFFFF)
        {
            chunk = 0xFFFF;
        }
        TcpClientV.cid = chan->cid;
        TcpClientV.io.data = data + sent;
        TcpClientV.io.len = chunk;
        TcpClient.send(protocore_tcp_client_span());
        if (!TcpClientV.ok)
        {
            return -1;
        }
        sent += chunk;
    }
    return (int)len;
}

// The time now. Clock.ms alone is the time of the last reading, and a wait on it does not end.
static embed_u32 now_ms(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

// The read of the seam. Each read sets a new deadline here. Thus PROTOCORE_SMTP_TIMEOUT_MS bounds one reply and not the
// whole session.
static int wire_recv(void *ctx, embed_u8 *buf, embed_word cap)
{
    SmtpChannel *chan = (SmtpChannel *)ctx;
    chan->deadline = now_ms() + PROTOCORE_SMTP_TIMEOUT_MS;
    while ((embed_i32)(chan->deadline - now_ms()) > 0)
    {
        TcpClientV.cid = chan->cid;
        TcpClientV.io.buf = buf;
        TcpClientV.io.cap = cap;
        TcpClient.read(protocore_tcp_client_span());
        if (TcpClientV.n > 0)
        {
            return (int)TcpClientV.n;
        }
        TcpClientV.cid = chan->cid;
        TcpClient.is_closed(protocore_tcp_client_span());
        if (TcpClientV.ok)
        {
            TcpClientV.cid = chan->cid;
            TcpClient.available(protocore_tcp_client_span());
            if (TcpClientV.n == 0)
            {
                return -1; // closed, and nothing left buffered to drain
            }
        }
        pcdelay(5);
    }
    return -1; // the reply never completed inside its budget
}

// Step the connection until it is up. False when it closed, or when its time ran out.
static embed_bool wire_up(const SmtpChannel *chan)
{
    for (;;)
    {
        TcpClientV.cid = chan->cid;
        TcpClient.connected(protocore_tcp_client_span());
        if (TcpClientV.ok)
        {
            return EMBED_TRUE;
        }
        TcpClientV.cid = chan->cid;
        TcpClient.is_closed(protocore_tcp_client_span());
        if (TcpClientV.ok || (embed_i32)(chan->deadline - now_ms()) <= 0)
        {
            return EMBED_FALSE;
        }
        pcdelay(5);
    }
}

// RFC 3207 sec 4: "After receiving a 220 response to a STARTTLS command, the client MUST start the TLS negotiation
// before giving any other SMTP commands."
//
// This is that negotiation. The TCP client then seals each later octet. Thus the
// engine uses the same two functions, and cannot write in the clear after the switch.
static embed_bool wire_starttls(void *ctx)
{
    SmtpChannel *const chan = (SmtpChannel *)ctx;
    chan->deadline = now_ms() + PROTOCORE_SMTP_TIMEOUT_MS;
    TcpClientV.cid = chan->cid;
    TcpClientV.dial.secure_name = chan->host;
    TcpClient.secure(protocore_tcp_client_span());
    return (embed_bool)(TcpClientV.ok && wire_up(chan));
}

// Dial the server, step the open to a connection, walk the session, close.
void protocore_smtp_send(embed_u8 *work)
{
    SMTP_CTX(work)->code = 0;
    if (!SmtpV.session.host)
    {
        finish(work, SMTP_ERR_ARG);
        return;
    }

    // RFC 8314 sec 3.3: with implicit TLS, the handshake comes before the first octet of SMTP.
    const embed_bool implicit_tls = (embed_bool)(SmtpV.session.security == SMTP_TLS);
    SmtpChannel *chan = &SMTP_CTX(work)->chan;
    chan->deadline = now_ms() + PROTOCORE_SMTP_TIMEOUT_MS;

    // The name of the server resolves first, a step at a time, inside the same budget. Then the dial opens the
    // connection to the address.
    for (;;)
    {
        DialV.dial.host = SmtpV.session.host;
        DialV.dial.port = SmtpV.session.port;
        DialV.dial.timeout_ms = PROTOCORE_SMTP_TIMEOUT_MS;
        DialV.dial.secure = implicit_tls;
        Dial.open(protocore_tcp_client_span());
        if (DialV.state != PROTOCORE_DNS_BUSY)
        {
            break;
        }
        if ((embed_i32)(chan->deadline - now_ms()) <= 0)
        {
            finish(work, SMTP_ERR_CONNECT);
            return;
        }
        pcdelay(5);
    }
    if (DialV.i32 < 0)
    {
        finish(work, DialV.i32 == PROTOCORE_TCP_CLIENT_NO_TLS ? SMTP_ERR_TLS : SMTP_ERR_CONNECT);
        return;
    }
    chan->cid = DialV.i32;
    chan->host = SmtpV.session.host;

    // The call open() takes a connection entry and sends the connect. The connection exists only when connected() says
    // so. Thus this step goes on until it lands, closes, or runs out of budget. A TCP connection that came up, and
    // still ends here, failed its TLS handshake.
    if (!wire_up(chan))
    {
        TcpClientV.cid = chan->cid;
        TcpClient.opened(protocore_tcp_client_span());
        const embed_bool in_handshake = (embed_bool)(implicit_tls && TcpClientV.ok);
        TcpClientV.cid = chan->cid;
        TcpClient.close(protocore_tcp_client_span());
        finish(work, in_handshake ? SMTP_ERR_TLS : SMTP_ERR_CONNECT);
        return;
    }

    SmtpV.transport.ctx = chan;
    SmtpV.transport.send = wire_send;
    SmtpV.transport.recv = wire_recv;
    SmtpV.transport.starttls = wire_starttls;
    protocore_smtp_run(work);

    TcpClientV.cid = chan->cid;
    TcpClient.close(protocore_tcp_client_span());
    chan->cid = -1;
}

#else // the build has no outbound transport: run() over a caller's seam still works, send() cannot dial.

void protocore_smtp_send(embed_u8 *work) // NOSONAR(c:S995): the network arm writes through it
{
    finish(work, SMTP_ERR_CONNECT);
}

#endif // PROTOCORE_HAS_NET_STACK

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SmtpVars SmtpV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SMTP
