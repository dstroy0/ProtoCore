// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include "services/net/smtp/smtp.h"

#include <unity.h>

#define REPLY_MAX 12
#define SENT_MAX 8192

typedef struct
{
    const char *replies[REPLY_MAX];
    embed_word reply_n;
    embed_word idx;
    char sent[SENT_MAX];
    embed_word sent_len;
    embed_bool dribble;
    embed_word dribble_pos;
    const char *fail_send_prefix;
    int upgrades;
    embed_bool upgrade_ok;
} Mock;

static void mock_init(Mock *m)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (m), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*m)));
    m->upgrade_ok = EMBED_TRUE;
}

static void mock_replies(Mock *m, const char *const *r, embed_word n)
{
    TEST_ASSERT_TRUE(n <= REPLY_MAX);
    for (embed_word i = 0; i < n; i++)
    {
        m->replies[i] = r[i];
    }
    m->reply_n = n;
}

static embed_bool mock_starttls(void *c)
{
    Mock *m = (Mock *)c;
    m->upgrades++;
    return m->upgrade_ok;
}

static int mock_send(void *c, const embed_u8 *d, embed_word n)
{
    Mock *m = (Mock *)c;
    if (m->fail_send_prefix)
    {
        embed_word pn = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (m->fail_send_prefix), .cap = MMGR_CARCER_MAX);
        if (n >= pn &&
            ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (d), .other = (m->fail_send_prefix), .bytes = (pn))) == 0)
        {
            return (int)n - 1;
        }
    }
    TEST_ASSERT_TRUE(m->sent_len + n < SENT_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (m->sent + m->sent_len), .src = (d), .bytes = (n));
    m->sent_len += n;
    m->sent[m->sent_len] = '\0';
    return (int)n;
}

static int mock_recv(void *c, embed_u8 *b, embed_word cap)
{
    Mock *m = (Mock *)c;
    if (m->idx >= m->reply_n)
    {
        return -1;
    }
    const char *r = m->replies[m->idx];
    embed_word rlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX);
    if (m->dribble)
    {
        if (m->dribble_pos >= rlen)
        {
            m->idx++;
            m->dribble_pos = 0;
            if (m->idx >= m->reply_n)
            {
                return -1;
            }
        }
        b[0] = (embed_u8)m->replies[m->idx][m->dribble_pos++];
        if (m->dribble_pos >=
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (m->replies[m->idx]), .cap = MMGR_CARCER_MAX))
        {
            m->idx++;
            m->dribble_pos = 0;
        }
        return 1;
    }
    embed_word n = rlen < cap ? rlen : cap;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b), .src = (r), .bytes = (n));
    m->idx++;
    return (int)n;
}

static const char *const HAPPY[] = {"220 mail.example.net ESMTP\r\n",
                                    "250-mail.example.net\r\n250 OK\r\n",
                                    "250 2.1.0 Ok\r\n",
                                    "250 2.1.5 Ok\r\n",
                                    "354 End data with <CR><LF>.<CR><LF>\r\n",
                                    "250 2.0.0 Ok: queued\r\n",
                                    "221 2.0.0 Bye\r\n"};
#define HAPPY_N (EMBED_SIZEOF(HAPPY) / EMBED_SIZEOF(HAPPY[0]))

static void mock_happy(Mock *m)
{
    mock_init(m);
    mock_replies(m, HAPPY, HAPPY_N);
}

// The two records this suite was written against, and the one call that seats them. SmtpNs groups
// its arguments by concern instead. Thus the fields land on session, auth, envelope and content.
typedef struct
{
    const char *host;
    embed_u16 port;
    SmtpSecurity security;
    const char *user;
    const char *pass;
    const char *from;
    const char *helo;
} SmtpConfig;

typedef struct
{
    const char *to;
    const char *subject;
    const char *body;
} SmtpMessage;

static void seat(const SmtpConfig *c, const SmtpMessage *m, SmtpSendFn send, SmtpRecvFn recv, SmtpStartTlsFn starttls,
                 void *ctx)
{
    SmtpV.session.host = c->host;
    SmtpV.session.port = c->port;
    SmtpV.session.security = c->security;
    SmtpV.session.client_name = c->helo;
    SmtpV.auth.user = c->user;
    SmtpV.auth.pass = c->pass;
    SmtpV.envelope.reverse_path = c->from;
    SmtpV.envelope.forward_path = m->to;
    SmtpV.content.subject = m->subject;
    SmtpV.content.body = m->body;
    SmtpV.transport.send = send;
    SmtpV.transport.recv = recv;
    SmtpV.transport.starttls = starttls;
    SmtpV.transport.ctx = ctx;
}

// Walk the session over the seam the caller supplies.
static SmtpResult smtp_run(const SmtpConfig *c, const SmtpMessage *m, SmtpSendFn send, SmtpRecvFn recv,
                           SmtpStartTlsFn starttls, void *ctx)
{
    if (!c || !m)
    {
        return SMTP_ERR_ARG; // the flat call validated its two records before reading either
    }
    seat(c, m, send, recv, starttls, ctx);
    Smtp.run(protocore_smtp_span());
    return SmtpV.result;
}

// The entry that opens its own transport instead of taking one.
static SmtpResult smtp_send(const SmtpConfig *c, const SmtpMessage *m)
{
    if (!c || !m)
    {
        return SMTP_ERR_ARG;
    }
    seat(c, m, EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL);
    Smtp.send(protocore_smtp_span());
    return SmtpV.result;
}

static SmtpConfig base_cfg(void)
{
    SmtpConfig c;
    c.host = "mail.example.net";
    c.port = 25;
    c.security = SMTP_PLAIN;
    c.user = EMBED_NULL;
    c.pass = EMBED_NULL;
    c.from = "device@example.net";
    c.helo = "esp32";
    return c;
}
static SmtpMessage base_msg(void)
{
    SmtpMessage m;
    m.to = "ops@example.net";
    m.subject = "Alert";
    m.body = "sensor tripped";
    return m;
}

#define SENT(m, s)                                                                                                     \
    (((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = ((m).sent), .cap = MMGR_CARCER_MAX,       \
                                        .other = ((s)), .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL)

void setUp(void)
{
}
void tearDown(void)
{
}

void test_happy_path_no_auth(void)
{
    Mock m;
    mock_happy(&m);
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));

    TEST_ASSERT_TRUE(SENT(m, "EHLO esp32\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "MAIL FROM:<device@example.net>\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "RCPT TO:<ops@example.net>\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "DATA\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "QUIT\r\n"));

    TEST_ASSERT_TRUE(SENT(m, "Subject: Alert\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "To: <ops@example.net>\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "sensor tripped\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "\r\n.\r\n"));

    TEST_ASSERT_FALSE(SENT(m, "AUTH"));
}

void test_auth_login(void)
{
    static const char *const r[] = {"220 ESMTP\r\n",    "250 OK\r\n", "334 VXNlcm5hbWU6\r\n", "334 UGFzc3dvcmQ6\r\n",
                                    "235 2.7.0 Ok\r\n", "250 Ok\r\n", "250 Ok\r\n",           "354 go\r\n",
                                    "250 queued\r\n",   "221 Bye\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    SmtpConfig c = base_cfg();
    c.user = "user";
    c.pass = "pass";
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_TRUE(SENT(m, "AUTH LOGIN\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "dXNlcg==\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "cGFzcw==\r\n"));
}

void test_auth_rejected(void)
{
    static const char *const r[] = {"220 ESMTP\r\n", "250 OK\r\n", "334 x\r\n", "334 y\r\n",
                                    "535 5.7.8 auth failed\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    SmtpConfig c = base_cfg();
    c.user = "user";
    c.pass = "wrong";
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_AUTH, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_greeting_not_ready(void)
{
    static const char *const r[] = {"554 no service\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, 1);
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_PROTOCOL, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_rcpt_rejected(void)
{
    static const char *const r[] = {"220 ESMTP\r\n", "250 OK\r\n", "250 Ok\r\n", "550 5.1.1 no such user\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_PROTOCOL, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_data_refused(void)
{
    static const char *const r[] = {"220 ESMTP\r\n", "250 OK\r\n", "250 Ok\r\n", "250 Ok\r\n", "451 try later\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_PROTOCOL, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_dot_stuffing(void)
{
    Mock m;
    mock_happy(&m);
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    msg.body = "line1\n.hidden\n..two dots\nlast";
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_TRUE(SENT(m, "..hidden\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "...two dots\r\n"));
    TEST_ASSERT_TRUE(SENT(m, "last\r\n.\r\n"));
}

void test_multiline_reply_and_lf_body(void)
{
    Mock m;
    mock_happy(&m);
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    msg.body = "a\nb";
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_TRUE(SENT(m, "a\r\nb\r\n"));
}

void test_partial_reads_dribble(void)
{
    Mock m;
    mock_happy(&m);
    m.dribble = EMBED_TRUE;
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_missing_required_arg(void)
{
    Mock m;
    mock_happy(&m);
    SmtpConfig c = base_cfg();
    c.from = "";
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_io_error_when_server_hangs(void)
{
    Mock m;
    mock_init(&m);
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

static SmtpResult dialogue(const char *const *replies, embed_word n, SmtpConfig c, SmtpMessage msg)
{
    static Mock m;
    mock_init(&m);
    mock_replies(&m, replies, n);
    return smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m);
}

#define DIALOGUE(cfg, msg, ...)                                                                                        \
    dialogue((const char *[]){__VA_ARGS__},                                                                            \
             EMBED_SIZEOF(((const char *[]){__VA_ARGS__})) / EMBED_SIZEOF(const char *), (cfg), (msg))

void test_reply_buffer_overflow(void)
{
    static char huge[1024];
    huge[0] = '\0';
    embed_word n = 0;
    while (n < 600)
    {
        const char *line = "250-continuation\r\n";
        embed_word l = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (huge + n), .src = (line), .bytes = (l));
        n += l;
    }
    huge[n] = '\0';
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, DIALOGUE(base_cfg(), base_msg(), huge));
}

void test_command_send_fails(void)
{
    static const char *const r[] = {"220 ESMTP\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, 1);
    m.fail_send_prefix = "EHLO";
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_body_send_fails(void)
{
    static const char *const r[] = {"220 ESMTP\r\n", "250 OK\r\n", "250 Ok\r\n", "250 Ok\r\n", "354 go\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    m.fail_send_prefix = "From:";
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_auth_secret_too_long(void)
{
    SmtpConfig c = base_cfg();
    static char longuser[401];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (longuser), .val = (embed_u8)('u'), .bytes = (EMBED_SIZEOF(longuser) - 1));
    longuser[EMBED_SIZEOF(longuser) - 1] = '\0';
    c.user = longuser;
    c.pass = "pw";
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_OVERFLOW, DIALOGUE(c, base_msg(), "220 ESMTP\r\n", "250 OK\r\n", "334 x\r\n"));
}

void test_io_error_at_each_step(void)
{
    SmtpConfig c = base_cfg();
    SmtpConfig cu = base_cfg();
    cu.user = "user";
    cu.pass = "pass";
    SmtpMessage msg = base_msg();

    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, DIALOGUE(c, msg, "220 x\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, DIALOGUE(c, msg, "220 x\r\n", "250 OK\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, DIALOGUE(cu, msg, "220 x\r\n", "250 OK\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, DIALOGUE(cu, msg, "220 x\r\n", "250 OK\r\n", "334 a\r\n", "334 b\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, DIALOGUE(c, msg, "220 x\r\n", "250 OK\r\n", "250 Ok\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, DIALOGUE(c, msg, "220 x\r\n", "250 OK\r\n", "250 Ok\r\n", "250 Ok\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO,
                          DIALOGUE(c, msg, "220 x\r\n", "250 OK\r\n", "250 Ok\r\n", "250 Ok\r\n", "354 go\r\n"));
}

void test_protocol_error_at_each_step(void)
{
    SmtpConfig c = base_cfg();
    SmtpConfig cu = base_cfg();
    cu.user = "user";
    cu.pass = "pass";
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_PROTOCOL, DIALOGUE(c, msg, "220 x\r\n", "500 no ehlo\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_AUTH, DIALOGUE(cu, msg, "220 x\r\n", "250 OK\r\n", "500 no auth\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_AUTH, DIALOGUE(cu, msg, "220 x\r\n", "250 OK\r\n", "334 a\r\n", "500 bad user\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_PROTOCOL, DIALOGUE(c, msg, "220 x\r\n", "250 OK\r\n", "550 denied\r\n"));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_PROTOCOL, DIALOGUE(c, msg, "220 x\r\n", "250 OK\r\n", "250 Ok\r\n", "250 Ok\r\n",
                                                      "354 go\r\n", "451 rejected\r\n"));
}

void test_command_line_overflows(void)
{
    static char big[301];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('z'), .bytes = (EMBED_SIZEOF(big) - 1));
    big[EMBED_SIZEOF(big) - 1] = '\0';

    SmtpConfig ch = base_cfg();
    ch.helo = big;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_OVERFLOW, DIALOGUE(ch, base_msg(), "220 x\r\n"));

    SmtpConfig cf = base_cfg();
    cf.from = big;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_OVERFLOW, DIALOGUE(cf, base_msg(), "220 x\r\n", "250 OK\r\n"));

    SmtpMessage mt = base_msg();
    mt.to = big;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_OVERFLOW, DIALOGUE(base_cfg(), mt, "220 x\r\n", "250 OK\r\n", "250 Ok\r\n"));
}

void test_message_header_overflow(void)
{
    static char bigsub[2101];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (bigsub), .val = (embed_u8)('S'), .bytes = (EMBED_SIZEOF(bigsub) - 1));
    bigsub[EMBED_SIZEOF(bigsub) - 1] = '\0';
    SmtpMessage msg = base_msg();
    msg.subject = bigsub;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_OVERFLOW, DIALOGUE(base_cfg(), msg, "220 x\r\n", "250 OK\r\n", "250 Ok\r\n",
                                                      "250 Ok\r\n", "354 go\r\n"));
}

void test_cr_in_body_dropped(void)
{
    Mock m;
    mock_happy(&m);
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    msg.body = "x\r\ny";
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_TRUE(SENT(m, "x\r\ny\r\n"));
}

void test_build_message_boundary_overflows(void)
{
    static const char *const to_data[] = {"220 x\r\n", "250 OK\r\n", "250 Ok\r\n", "250 Ok\r\n", "354 go\r\n"};
    static const char *const suffixes[] = {"", "\n", "\n."};
    static char body[2070];
    embed_bool saw_overflow = EMBED_FALSE;
    for (embed_word L = 1850; L <= 2060; L++)
    {
        for (unsigned s = 0; s < EMBED_SIZEOF(suffixes) / EMBED_SIZEOF(suffixes[0]); s++)
        {
            embed_word sl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (suffixes[s]), .cap = MMGR_CARCER_MAX);
            TEST_ASSERT_TRUE(L + sl < EMBED_SIZEOF(body));
            EMBED_CALL(memor.set, MemoriaCfg, .dst = (body), .val = (embed_u8)('x'), .bytes = (L));
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (body + L), .src = (suffixes[s]), .bytes = (sl));
            body[L + sl] = '\0';
            SmtpMessage msg = base_msg();
            msg.body = body;
            SmtpResult r = dialogue(to_data, EMBED_SIZEOF(to_data) / EMBED_SIZEOF(to_data[0]), base_cfg(), msg);
            TEST_ASSERT_NOT_EQUAL(SMTP_OK, r);
            if (r == SMTP_ERR_OVERFLOW)
            {
                saw_overflow = EMBED_TRUE;
            }
        }
    }
    TEST_ASSERT_TRUE(saw_overflow);
}

void test_host_smtp_send_stub(void)
{
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_CONNECT, smtp_send(&c, &msg));
}

static const char *const STARTTLS_SCRIPT[] = {"220 mail.example.net ESMTP\r\n",
                                              "250-mail.example.net\r\n250-STARTTLS\r\n250 OK\r\n",
                                              "220 2.0.0 Ready to start TLS\r\n",
                                              "250-mail.example.net\r\n250 OK\r\n",
                                              "250 2.1.0 Ok\r\n",
                                              "250 2.1.5 Ok\r\n",
                                              "354 End data with <CR><LF>.<CR><LF>\r\n",
                                              "250 2.0.0 Ok: queued\r\n",
                                              "221 2.0.0 Bye\r\n"};

static void starttls_mock(Mock *m)
{
    mock_init(m);
    mock_replies(m, STARTTLS_SCRIPT, EMBED_SIZEOF(STARTTLS_SCRIPT) / EMBED_SIZEOF(STARTTLS_SCRIPT[0]));
}

void test_starttls_upgrades_and_reissues_ehlo(void)
{
    Mock m;
    starttls_mock(&m);
    SmtpConfig c = base_cfg();
    c.port = 587;
    c.security = SMTP_STARTTLS;
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, mock_starttls, &m));
    TEST_ASSERT_EQUAL_INT(1, m.upgrades);
    TEST_ASSERT_TRUE(SENT(m, "STARTTLS\r\n"));

    const char *first =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (m.sent), .cap = MMGR_CARCER_MAX,
                                           .other = ("EHLO"), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(first);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (first + 1), .cap = MMGR_CARCER_MAX,
                                           .other = ("EHLO"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_TRUE(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (m.sent), .cap = MMGR_CARCER_MAX,
                                           .other = ("STARTTLS\r\n"), .other_cap = MMGR_CARCER_MAX)) <
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (m.sent), .cap = MMGR_CARCER_MAX,
                                           .other = ("MAIL FROM"), .other_cap = MMGR_CARCER_MAX)));
}

void test_starttls_not_advertised_fails_before_auth(void)
{

    static const char *const r[] = {"220 mail.example.net ESMTP\r\n", "250-mail.example.net\r\n250 OK\r\n",
                                    "221 2.0.0 Bye\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    SmtpConfig c = base_cfg();
    c.port = 587;
    c.security = SMTP_STARTTLS;
    c.user = "device";
    c.pass = "hunter2";
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_NO_STARTTLS, smtp_run(&c, &msg, mock_send, mock_recv, mock_starttls, &m));
    TEST_ASSERT_EQUAL_INT(0, m.upgrades);
    TEST_ASSERT_FALSE(SENT(m, "AUTH"));
    TEST_ASSERT_FALSE(SENT(m, "aHVudGVyMg=="));
    TEST_ASSERT_FALSE(SENT(m, "MAIL FROM"));
}

void test_starttls_partial_keyword_is_not_a_match(void)
{

    static const char *const r[] = {"220 mail.example.net ESMTP\r\n",
                                    "250-mail.example.net\r\n250-STARTTLSX\r\n250 OK\r\n", "221 2.0.0 Bye\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    SmtpConfig c = base_cfg();
    c.port = 587;
    c.security = SMTP_STARTTLS;
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_NO_STARTTLS, smtp_run(&c, &msg, mock_send, mock_recv, mock_starttls, &m));
}

void test_starttls_capability_match_is_case_insensitive(void)
{
    Mock m;
    starttls_mock(&m);
    m.replies[1] = "250-mail.example.net\r\n250-StartTls\r\n250 OK\r\n";
    SmtpConfig c = base_cfg();
    c.port = 587;
    c.security = SMTP_STARTTLS;
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, mock_starttls, &m));
    TEST_ASSERT_EQUAL_INT(1, m.upgrades);
}

void test_starttls_server_refuses_the_upgrade(void)
{
    Mock m;
    starttls_mock(&m);
    m.replies[2] = "454 4.7.0 TLS not available right now\r\n";
    SmtpConfig c = base_cfg();
    c.port = 587;
    c.security = SMTP_STARTTLS;
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_TLS, smtp_run(&c, &msg, mock_send, mock_recv, mock_starttls, &m));
    TEST_ASSERT_EQUAL_INT(0, m.upgrades);
}

void test_starttls_handshake_failure_aborts(void)
{
    Mock m;
    starttls_mock(&m);
    m.upgrade_ok = EMBED_FALSE;
    SmtpConfig c = base_cfg();
    c.port = 587;
    c.security = SMTP_STARTTLS;
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_TLS, smtp_run(&c, &msg, mock_send, mock_recv, mock_starttls, &m));
    TEST_ASSERT_EQUAL_INT(1, m.upgrades);
    TEST_ASSERT_FALSE(SENT(m, "MAIL FROM"));
}

void test_starttls_without_an_upgrade_callback_is_an_arg_error(void)
{
    Mock m;
    starttls_mock(&m);
    SmtpConfig c = base_cfg();
    c.port = 587;
    c.security = SMTP_STARTTLS;
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_plain_ignores_an_advertised_starttls(void)
{

    static const char *const r[] = {"220 mail.example.net ESMTP\r\n",
                                    "250-mail.example.net\r\n250-STARTTLS\r\n250 OK\r\n",
                                    "250 2.1.0 Ok\r\n",
                                    "250 2.1.5 Ok\r\n",
                                    "354 End data with <CR><LF>.<CR><LF>\r\n",
                                    "250 2.0.0 Ok: queued\r\n",
                                    "221 2.0.0 Bye\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, mock_starttls, &m));
    TEST_ASSERT_EQUAL_INT(0, m.upgrades);
    TEST_ASSERT_FALSE(SENT(m, "STARTTLS\r\n"));
}

void test_reply_parser_skips_malformed_lines(void)
{
    static const char *const junk[] = {
        "ab\r\n", "+ab\r\n", "Zab\r\n", "2 b\r\n", "2Zb\r\n", "22 \r\n", "22Z\r\n", "22\rx\r\n",
    };
    for (unsigned i = 0; i < EMBED_SIZEOF(junk) / EMBED_SIZEOF(junk[0]); i++)
    {
        static char greeting[64];
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(greeting),
                         .cap = (embed_word)(EMBED_SIZEOF(greeting)),
                         .spec = (const mmgr_field[]){MMGR_STR,
                                                      {MMGR_FK_LIT, 0u,
                                                       (embed_u16)(EMBED_SIZEOF("220 mail.example.net ESMTP\r\n") - 1u),
                                                       "220 mail.example.net ESMTP\r\n"},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(junk[i]))}, .nvals = 1u));
        Mock m;
        mock_happy(&m);
        m.replies[0] = greeting;
        SmtpConfig c = base_cfg();
        SmtpMessage msg = base_msg();
        TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
    }
}

void test_reply_bare_three_digit_line_is_final(void)
{
    Mock m;
    mock_happy(&m);
    m.replies[0] = "220\r\n";
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_ehlo_capability_scan_edges(void)
{
    static const char *const ehlo_replies[] = {
        "250-\r\n250-STARTTLS\r\n250 OK\r\n",
        "250-a\rb\r\n250-STARTTLS\r\n250 OK\r\n",
        "250-STARTTLS FOO\r\n250 OK\r\n",
        "250-8BITMIME\r\n250-STARTTLS\r\n250 OK\r\n",
    };
    for (unsigned i = 0; i < EMBED_SIZEOF(ehlo_replies) / EMBED_SIZEOF(ehlo_replies[0]); i++)
    {
        Mock m;
        starttls_mock(&m);
        m.replies[1] = ehlo_replies[i];
        SmtpConfig c = base_cfg();
        c.port = 587;
        c.security = SMTP_STARTTLS;
        SmtpMessage msg = base_msg();
        TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, mock_starttls, &m));
        TEST_ASSERT_EQUAL_INT(1, m.upgrades);
    }
}

void test_null_optional_fields(void)
{
    for (int variant = 0; variant < 2; variant++)
    {
        Mock m;
        mock_happy(&m);
        SmtpConfig c = base_cfg();
        c.helo = variant ? "" : EMBED_NULL;
        SmtpMessage msg = base_msg();
        msg.subject = EMBED_NULL;
        msg.body = EMBED_NULL;
        TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
        // A caller that names no Domain gets SMTP_DEFAULT_CLIENT_NAME (RFC 5321 sec 4.1.1.1).
        TEST_ASSERT_TRUE(SENT(m, "EHLO protocore\r\n"));
        TEST_ASSERT_TRUE(SENT(m, "Subject: \r\n"));
        TEST_ASSERT_TRUE(SENT(m, "\r\n\r\n.\r\n"));
    }
}

void test_null_password_sends_empty_secret(void)
{
    static const char *const r[] = {"220 ESMTP\r\n",  "250 OK\r\n", "334 VXNlcm5hbWU6\r\n", "334 UGFzc3dvcmQ6\r\n",
                                    "235 Ok\r\n",     "250 Ok\r\n", "250 Ok\r\n",           "354 go\r\n",
                                    "250 queued\r\n", "221 Bye\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    SmtpConfig c = base_cfg();
    c.user = "user";
    c.pass = EMBED_NULL;
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_TRUE(SENT(m, "dXNlcg==\r\n"));
    TEST_ASSERT_FALSE(SENT(m, "AUTH LOGIN\r\n\r\n"));
}

void test_empty_user_skips_auth(void)
{
    Mock m;
    mock_happy(&m);
    SmtpConfig c = base_cfg();
    c.user = "";
    c.pass = "pw";
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_FALSE(SENT(m, "AUTH"));
}

void test_arg_validation_rejects_each_missing_field(void)
{
    Mock m;
    mock_happy(&m);
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();

    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(EMBED_NULL, &msg, mock_send, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&c, EMBED_NULL, mock_send, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&c, &msg, EMBED_NULL, mock_recv, EMBED_NULL, &m));
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&c, &msg, mock_send, EMBED_NULL, EMBED_NULL, &m));

    SmtpConfig nohost = base_cfg();
    nohost.host = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&nohost, &msg, mock_send, mock_recv, EMBED_NULL, &m));

    SmtpConfig nofrom = base_cfg();
    nofrom.from = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&nofrom, &msg, mock_send, mock_recv, EMBED_NULL, &m));

    SmtpMessage noto = base_msg();
    noto.to = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&c, &noto, mock_send, mock_recv, EMBED_NULL, &m));

    SmtpMessage emptyto = base_msg();
    emptyto.to = "";
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_ARG, smtp_run(&c, &emptyto, mock_send, mock_recv, EMBED_NULL, &m));

    TEST_ASSERT_EQUAL_size_t(0, m.sent_len);
}

void test_rcpt_251_is_accepted(void)
{
    Mock m;
    mock_happy(&m);
    m.replies[3] = "251 User not local; will forward\r\n";
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_OK, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}

void test_command_helper_send_failure(void)
{
    static const char *const r[] = {"220 ESMTP\r\n", "250 OK\r\n"};
    Mock m;
    mock_init(&m);
    mock_replies(&m, r, EMBED_SIZEOF(r) / EMBED_SIZEOF(r[0]));
    m.fail_send_prefix = "MAIL FROM";
    SmtpConfig c = base_cfg();
    SmtpMessage msg = base_msg();
    TEST_ASSERT_EQUAL_INT(SMTP_ERR_IO, smtp_run(&c, &msg, mock_send, mock_recv, EMBED_NULL, &m));
}
