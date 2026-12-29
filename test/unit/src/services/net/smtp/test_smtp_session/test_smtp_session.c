// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for one mail session of the SMTP client (services/net/smtp/smtp.h) over a stack.
//
// The peer of the host link is the mail server. Each case takes one step away from it: the open, its first line, or an
// answer in the middle. The client must come back with an error inside its time limit, and it must not wait for ever.

#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "services/net/smtp/smtp.h"

#include <unity.h>

#define SERVER_PORT 2525u
#define SERVER "192.0.2.2"

// The answers of the server in their order, and the octets on the wire at the last one. EMBED_NULL in place of an
// answer is the end of the connection.
static const char *const *g_answers;
static embed_word g_answer_count;
static embed_word g_next;
static embed_word g_seen;
static embed_bool g_no_room; ///< the client has no room for a line when it gets the first answer

// The server gives its first line at the open. It then gives one answer for each new line of the client.
static void server_answers(void)
{
    host_peer_pump();
    const int conn = host_peer_conn_to(SERVER_PORT);
    const embed_bool turn = (embed_bool)(g_next == 0u || tcp_captured_len() > g_seen);
    if (conn < 0 || g_next >= g_answer_count || !turn)
    {
        return;
    }
    g_seen = tcp_captured_len();
    const char *const answer = g_answers[g_next];
    g_next++;
    if (answer == EMBED_NULL)
    {
        host_peer_close(conn);
        return;
    }
    (void)host_peer_send(conn, answer, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = answer, .cap = MMGR_CARCER_MAX));
    if (g_no_room)
    {
        TEST_ASSERT_TRUE(host_peer_room(host_peer_stack_pcb(conn), 4u));
    }
}

static void clients_close(void)
{
    for (int cid = 0; cid < PROTOCORE_CLIENT_CONNS; cid++)
    {
        TcpClientV.cid = cid;
        TcpClient.close(protocore_tcp_client_span());
    }
}

void setUp(void)
{
    set_millis(0);
    clients_close();
    host_peer_begin();
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_ACCEPT);
    tcp_capture_reset();
    g_answers = EMBED_NULL;
    g_answer_count = 0u;
    g_next = 0u;
    g_seen = 0u;
    g_no_room = EMBED_FALSE;
    protocore_net_host_on_wait = server_answers;
    SmtpV.session = (SmtpSessionArgs){.host = SERVER, .port = SERVER_PORT, .client_name = "client.example.com"};
    SmtpV.auth = (SmtpAuthArgs){0};
    SmtpV.envelope = (SmtpEnvelopeArgs){.reverse_path = "a@example.com", .forward_path = "b@example.com"};
    SmtpV.content = (SmtpContentArgs){.subject = "s", .body = "hello"};
}

void tearDown(void)
{
    protocore_net_host_on_wait = EMBED_NULL;
    clients_close();
}

static embed_i32 sends(void)
{
    Smtp.send(protocore_smtp_span());
    return (embed_i32)SmtpV.result;
}

void test_a_message_goes_to_the_server(void)
{
    static const char *const ANSWERS[] = {
        "220 mail.example.com\r\n",
        "250 mail.example.com\r\n",
        "250 ok\r\n",
        "250 ok\r\n",
        "354 go on\r\n",
        "250 ok\r\n",
        "221 bye\r\n",
    };
    g_answers = ANSWERS;
    g_answer_count = EMBED_SIZEOF(ANSWERS) / EMBED_SIZEOF(ANSWERS[0]);
    TEST_ASSERT_EQUAL_INT32((embed_i32)SMTP_OK, sends());
    TEST_ASSERT_TRUE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = (const char *)tcp_captured(),
                                .cap = tcp_captured_len(), .other = "RCPT TO:<b@example.com>\r\n",
                                .other_cap = MMGR_CARCER_MAX));
}

// The server takes the connection and says nothing. The limit of the session ends the wait.
void test_a_server_that_says_nothing_ends_in_time(void)
{
    TEST_ASSERT_TRUE(sends() != (embed_i32)SMTP_OK);
    TEST_ASSERT_UINT32_WITHIN(1000u, PROTOCORE_SMTP_TIMEOUT_MS, millis());
}

void test_a_server_that_stops_in_the_middle_ends_in_time(void)
{
    static const char *const ANSWERS[] = {"220 mail.example.com\r\n", "250 mail.example.com\r\n"};
    g_answers = ANSWERS;
    g_answer_count = EMBED_SIZEOF(ANSWERS) / EMBED_SIZEOF(ANSWERS[0]);
    TEST_ASSERT_TRUE(sends() != (embed_i32)SMTP_OK);
    TEST_ASSERT_UINT32_WITHIN(1000u, PROTOCORE_SMTP_TIMEOUT_MS, millis());
}

void test_a_server_that_does_not_open(void)
{
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_REFUSE);
    TEST_ASSERT_EQUAL_INT32((embed_i32)SMTP_ERR_CONNECT, sends());
    host_peer_syn_answer(SERVER_PORT, HOST_PEER_SYN_DROP);
    TEST_ASSERT_EQUAL_INT32((embed_i32)SMTP_ERR_CONNECT, sends());
}

// No DNS server is there. Thus the name does not resolve inside the limit.
void test_a_name_that_does_not_resolve(void)
{
    SmtpV.session.host = "mail.test";
    TEST_ASSERT_EQUAL_INT32((embed_i32)SMTP_ERR_CONNECT, sends());
}

void test_a_session_that_cannot_start(void)
{
    SmtpV.session.host = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT32((embed_i32)SMTP_ERR_ARG, sends());
    SmtpV.session.host = SERVER;
    SmtpV.session.security = SMTP_TLS;
    TEST_ASSERT_EQUAL_INT32((embed_i32)SMTP_ERR_TLS, sends());
}

// The server ends the connection in place of an answer. The client learns it from the end, and does not wait for its
// limit.
void test_a_server_that_closes_ends_the_session_at_once(void)
{
    static const char *const ANSWERS[] = {"220 mail.example.com\r\n", EMBED_NULL};
    g_answers = ANSWERS;
    g_answer_count = EMBED_SIZEOF(ANSWERS) / EMBED_SIZEOF(ANSWERS[0]);
    TEST_ASSERT_TRUE(sends() != (embed_i32)SMTP_OK);
    TEST_ASSERT_TRUE(millis() < PROTOCORE_SMTP_TIMEOUT_MS / 2u);

    static const char *const NO_ANSWER[] = {EMBED_NULL};
    setUp();
    g_answers = NO_ANSWER;
    g_answer_count = 1u;
    TEST_ASSERT_TRUE(sends() != (embed_i32)SMTP_OK);
    TEST_ASSERT_TRUE(millis() < PROTOCORE_SMTP_TIMEOUT_MS / 2u);
}

// The transport has no room for a whole line. Thus no part of it goes out, and the session ends.
void test_a_line_with_no_room_ends_the_session(void)
{
    static const char *const ANSWERS[] = {"220 mail.example.com\r\n"};
    g_answers = ANSWERS;
    g_answer_count = 1u;
    g_no_room = EMBED_TRUE;
    TEST_ASSERT_TRUE(sends() != (embed_i32)SMTP_OK);
    TEST_ASSERT_FALSE(EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = (const char *)tcp_captured(),
                                 .cap = tcp_captured_len() + 1u, .other = "EHLO", .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(millis() < PROTOCORE_SMTP_TIMEOUT_MS / 2u);
}

// Each client connection is in use. The session then has none to open.
void test_no_free_connection_is_a_connect_error(void)
{
    for (int taken = 0; taken < PROTOCORE_CLIENT_CONNS; taken++)
    {
        DialV.dial.host = SERVER;
        DialV.dial.port = SERVER_PORT;
        DialV.dial.timeout_ms = 1000u;
        DialV.dial.secure = EMBED_FALSE;
        Dial.open(protocore_tcp_client_span());
        TEST_ASSERT_TRUE(DialV.i32 >= 0);
    }
    TEST_ASSERT_EQUAL_INT32((embed_i32)SMTP_ERR_CONNECT, sends());
}
