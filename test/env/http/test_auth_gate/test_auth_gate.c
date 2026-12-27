// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The authentication gate of the HTTP dispatcher (network_drivers/presentation/http/http.c). The build has the lockout
// of auth_lockout.c and the proxy rules of forwarded_trust.c. Each case sends whole requests through the server.
//
// The lockout counts wrong credentials. A request with no credentials is the first request of each browser, and the
// answer to it is the 401 challenge. Thus that request does not count.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "server/security/auth_lockout/auth_lockout.h"
#include "server/security/forwarded_trust/forwarded_trust.h"

#include "rx_feed.h"
#include <unity.h>

#define GOOD "Authorization: Basic dXNlcjpwYXNz\r\n"      // user:pass
#define WRONG "Authorization: Basic dXNlcjp3cm9uZw==\r\n" // user:wrong

static embed_u32 s_answers; // how many times the handler ran

static void handle_ok(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    s_answers++;
    send_text(slot_id, 200, "text/plain", "OK");
}

void setUp(void)
{
    protocore_server_reset();
    AuthLockout.reset(protocore_auth_lockout_span());
    ForwardedTrust.reset(protocore_forwarded_trust_span());
    set_millis(1000);
    s_answers = 0u;
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        // Explicit cast stores the index of the entry, which is below MAX_CONNS, in its octet
        conn_pool[i].id = (embed_u8)i;
    }
    Ws.init(protocore_ws_span());
    Sse.init(protocore_sse_span());
    on_http_auth("/a", HTTP_GET, handle_ok, "Realm", "user", "pass", EMBED_FALSE);
}

void tearDown(void)
{
    tcp_capture_disable();
}

// Sends GET /a with the field lines @p fields on a new connection. True when the answer holds @p expect.
static embed_bool answer_has(const char *fields, const char *expect)
{
    conn_pool[0] = (TcpConn){0};
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    conn_pool[0].last_activity_ms = millis();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
    push_str(0, "GET /a HTTP/1.1\r\n");
    push_str(0, fields);
    push_str(0, "\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    return (embed_bool)(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                                   .other = expect, .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE) != EMBED_NULL);
}

// Sends as many wrong passwords as the lockout permits. Each one gets the challenge.
static void spend_the_attempts(const char *fields)
{
    for (embed_u32 i = 0u; i < PROTOCORE_AUTH_LOCKOUT_THRESHOLD; i++)
    {
        TEST_ASSERT_TRUE(answer_has(fields, "401 Unauthorized"));
    }
}

void test_wrong_passwords_lock_the_address_for_a_time(void)
{
    spend_the_attempts(WRONG);
    TEST_ASSERT_TRUE(answer_has(GOOD, "429 Too Many Requests"));
    TEST_ASSERT_TRUE(answer_has(GOOD, "Retry-After: 1\r\n"));
    TEST_ASSERT_EQUAL_UINT32(0u, s_answers); // the gate does not check the good password in that time

    set_millis(1000 + PROTOCORE_AUTH_LOCKOUT_BASE_MS);
    TEST_ASSERT_TRUE(answer_has(GOOD, "200 OK"));
    TEST_ASSERT_EQUAL_UINT32(1u, s_answers);
}

void test_a_good_password_clears_the_count(void)
{
    for (embed_u32 round = 0u; round < 2u; round++)
    {
        for (embed_u32 i = 1u; i < PROTOCORE_AUTH_LOCKOUT_THRESHOLD; i++)
        {
            TEST_ASSERT_TRUE(answer_has(WRONG, "401 Unauthorized"));
        }
        TEST_ASSERT_TRUE(answer_has(GOOD, "200 OK"));
    }
}

void test_a_request_with_no_credentials_does_not_count(void)
{
    for (embed_u32 i = 0u; i < PROTOCORE_AUTH_LOCKOUT_THRESHOLD * 2u; i++)
    {
        TEST_ASSERT_TRUE(answer_has("", "401 Unauthorized"));
    }
    TEST_ASSERT_TRUE(answer_has(GOOD, "200 OK"));
}

// The header table of a request has a bound. Credentials past that bound are an attempt all the same.
void test_credentials_past_the_header_table_count(void)
{
    TEST_ASSERT_EQUAL_INT(8, MAX_HEADERS);
    static const char LATE[] = "A: 1\r\nB: 1\r\nC: 1\r\nD: 1\r\nE: 1\r\nF: 1\r\nG: 1\r\nH: 1\r\n" WRONG;
    spend_the_attempts(LATE);
    TEST_ASSERT_TRUE(answer_has(GOOD, "429 Too Many Requests"));
}

void test_an_empty_credentials_field_counts(void)
{
    spend_the_attempts("Authorization:\r\n");
    TEST_ASSERT_TRUE(answer_has(GOOD, "429 Too Many Requests"));
}

// A proxy that the application trusts gives the address of the client. Thus the lock holds that client alone.
void test_a_trusted_proxy_gives_the_address_of_the_client(void)
{
    ForwardedTrustV.add_cidr_args.cidr = "0.0.0.0/0";
    ForwardedTrust.add_cidr(protocore_forwarded_trust_span());
    TEST_ASSERT_TRUE(ForwardedTrustV.ok);
    spend_the_attempts("X-Forwarded-For: 203.0.113.7\r\n" WRONG);
    TEST_ASSERT_TRUE(answer_has("X-Forwarded-For: 203.0.113.7\r\n" GOOD, "429 Too Many Requests"));
    TEST_ASSERT_TRUE(answer_has("X-Forwarded-For: 203.0.113.8\r\n" GOOD, "200 OK"));
    TEST_ASSERT_TRUE(answer_has(GOOD, "200 OK"));
}

// With no trusted proxy, the header is only a claim of the client. Thus it moves no attempt to another address.
void test_a_direct_client_cannot_give_another_address(void)
{
    TEST_ASSERT_TRUE(answer_has("X-Forwarded-For: 203.0.113.1\r\n" WRONG, "401 Unauthorized"));
    for (embed_u32 i = 1u; i < PROTOCORE_AUTH_LOCKOUT_THRESHOLD; i++)
    {
        TEST_ASSERT_TRUE(answer_has("X-Forwarded-For: 203.0.113.2\r\n" WRONG, "401 Unauthorized"));
    }
    TEST_ASSERT_TRUE(answer_has("X-Forwarded-For: 203.0.113.3\r\n" GOOD, "429 Too Many Requests"));
}
