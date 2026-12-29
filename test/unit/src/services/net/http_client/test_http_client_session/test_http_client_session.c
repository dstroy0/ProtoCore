// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for one exchange of the HTTP client (services/net/http_client/http_client.h) over a stack.
//
// The peer of the host link is the origin server. It captures the request on the wire, and answers it with the armed
// response and a FIN. RFC 9112 sec 6.3 item 8 then ends the body at the close. Each other case takes one step of the
// exchange away: the name, the open, the send or the answer.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "services/net/http_client/http_client.h"

#include <unity.h>

#define ORIGIN_PORT 8080u

#define ORIGIN "http://192.0.2.2:8080"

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
    protocore_net_host_reply_reset();
    clients_close();
    host_peer_begin();
    host_peer_syn_answer(ORIGIN_PORT, HOST_PEER_SYN_ACCEPT);
    HttpClientV.request = (HttpRequestArgs){0};
}

void tearDown(void)
{
    protocore_net_host_reply_reset();
    clients_close();
}

static embed_i32 get(const char *url)
{
    HttpClientV.target.url = url;
    HttpClient.get(protocore_http_client_span());
    return HttpClientV.status;
}

static embed_bool sent(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = tcp_captured_len() + 1u, .other = text,
                      .other_cap = 256u);
}

void test_a_get_brings_the_body_of_the_origin(void)
{
    static const char REPLY[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    protocore_net_host_arm_reply(REPLY, EMBED_SIZEOF(REPLY) - 1u);
    TEST_ASSERT_EQUAL_INT32(200, get(ORIGIN "/a?b=1"));
    TEST_ASSERT_EQUAL_size_t(5u, HttpClientV.body_len);
    TEST_ASSERT_FALSE(HttpClientV.incomplete);
    TEST_ASSERT_EQUAL_MEMORY("hello", HttpClientV.body, 5u);
    TEST_ASSERT_TRUE(sent("GET /a?b=1 HTTP/1.1\r\nHost: 192.0.2.2:8080\r\n"));
    TEST_ASSERT_FALSE(sent("Content-Length"));
}

void test_a_post_carries_its_content(void)
{
    static const char REPLY[] = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n";
    static const embed_u8 CONTENT[] = "k=v";
    protocore_net_host_arm_reply(REPLY, EMBED_SIZEOF(REPLY) - 1u);
    HttpClientV.target.url = ORIGIN "/form";
    HttpClientV.request.content_type = "text/plain";
    HttpClientV.request.body = CONTENT;
    HttpClientV.request.body_len = EMBED_SIZEOF(CONTENT) - 1u;
    HttpClient.post(protocore_http_client_span());
    TEST_ASSERT_EQUAL_INT32(201, HttpClientV.status);
    TEST_ASSERT_TRUE(sent("POST /form HTTP/1.1\r\n"));
    TEST_ASSERT_TRUE(sent("Content-Type: text/plain\r\nContent-Length: 3\r\n"));
    TEST_ASSERT_TRUE(sent("\r\n\r\nk=v"));
}

// The exchange opens no connection for a target or a request that it cannot send.
void test_a_request_that_cannot_go_opens_no_connection(void)
{
    static char type[1000];
    static const embed_u8 CONTENT[] = "k=v";
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_URL, get("ftp://192.0.2.2/a"));
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_TLS, get("https://192.0.2.2/a"));

    EMBED_CALL(memor.set, MemoriaCfg, .dst = type, .val = (embed_u8)'t', .bytes = EMBED_SIZEOF(type) - 1u);
    HttpClientV.target.url = ORIGIN "/form";
    HttpClientV.request.content_type = type;
    HttpClientV.request.body = CONTENT;
    HttpClientV.request.body_len = EMBED_SIZEOF(CONTENT) - 1u;
    HttpClient.post(protocore_http_client_span());
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_URL, HttpClientV.status);
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
}

void test_an_origin_that_does_not_open_gives_its_error(void)
{
    host_peer_syn_answer(ORIGIN_PORT, HOST_PEER_SYN_REFUSE);
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_CONNECT, get(ORIGIN "/"));
    TEST_ASSERT_NULL(HttpClientV.body);
    host_peer_syn_answer(ORIGIN_PORT, HOST_PEER_SYN_DROP);
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_TIMEOUT, get(ORIGIN "/"));
}

// No DNS server is there. Thus the name does not resolve inside the deadline.
void test_a_name_that_does_not_resolve_gives_an_error(void)
{
    TEST_ASSERT_TRUE(get("http://origin.test:8080/") < 0);
    TEST_ASSERT_NULL(HttpClientV.body);
}

// Each client connection is in use. The exchange then has none to open.
void test_no_free_connection_is_a_connect_error(void)
{
    for (int k = 0; k < PROTOCORE_CLIENT_CONNS; k++)
    {
        DialV.dial.host = "192.0.2.2";
        DialV.dial.port = ORIGIN_PORT;
        DialV.dial.timeout_ms = 1000u;
        Dial.open(protocore_tcp_client_span());
        TEST_ASSERT_TRUE(DialV.i32 >= 0);
    }
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_CONNECT, get(ORIGIN "/"));
}

void test_an_origin_that_does_not_answer_is_a_timeout(void)
{
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_TIMEOUT, get(ORIGIN "/"));
    TEST_ASSERT_TRUE(sent("GET / HTTP/1.1\r\n"));
    TEST_ASSERT_NULL(HttpClientV.body);
}

void test_an_answer_that_is_not_http_is_a_response_error(void)
{
    static const char REPLY[] = "220 mail.example.com ESMTP\r\n\r\n";
    protocore_net_host_arm_reply(REPLY, EMBED_SIZEOF(REPLY) - 1u);
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_RESPONSE, get(ORIGIN "/"));
    TEST_ASSERT_NULL(HttpClientV.body);
}

// The message buffer bounds the answer. The caller gets the octets that fit, and the exchange does not write past them.
void test_an_answer_past_the_buffer_stops_at_its_end(void)
{
    static const char HEAD[] = "HTTP/1.1 200 OK\r\n\r\n";
    static char reply[PROTOCORE_HTTP_CLIENT_BUF_SIZE + 500u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = reply, .val = (embed_u8)'z', .bytes = EMBED_SIZEOF(reply));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = reply, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD) - 1u);
    protocore_net_host_arm_reply(reply, EMBED_SIZEOF(reply));
    TEST_ASSERT_EQUAL_INT32(200, get(ORIGIN "/"));
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_HTTP_CLIENT_BUF_SIZE - (EMBED_SIZEOF(HEAD) - 1u), HttpClientV.body_len);
    TEST_ASSERT_TRUE(HttpClientV.incomplete);
}

static void no_room(void)
{
    host_peer_pump();
    const int conn = host_peer_conn_to(ORIGIN_PORT);
    if (conn >= 0)
    {
        TEST_ASSERT_TRUE(host_peer_room(host_peer_stack_pcb(conn), 4u));
    }
}

// The transport has no room for the whole request. Thus no part of it goes out.
void test_a_request_with_no_room_is_a_send_error(void)
{
    tcp_capture_reset();
    protocore_net_host_on_wait = no_room;
    const embed_i32 status = get(ORIGIN "/");
    protocore_net_host_on_wait = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT32((embed_i32)HTTP_CLIENT_ERR_SEND, status);
    TEST_ASSERT_NULL(HttpClientV.body);
    TEST_ASSERT_FALSE(sent("GET"));
}
