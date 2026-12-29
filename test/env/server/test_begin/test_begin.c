// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the start and the stop of the server (protocore/protocore.c). A start that fails must leave the server
// as it was. If not, each try of a sketch takes one more entry of the listener table, and the last try finds no entry.
// The other cases have a start with a configuration, and the worker task that runs the pipeline.

#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/presentation/http/auth/auth.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "rx_feed.h"
#include "server/core/worker/worker.h"

#include <unity.h>

static unsigned g_calls;

static void count_handler(embed_u8 slot, HttpReq *request)
{
    (void)request;
    g_calls++;
    send_text(slot, 200, "text/plain", "ok");
}

static void set_flag(void *arg)
{
    *(embed_bool *)arg = EMBED_TRUE;
}

void setUp(void)
{
    protocore_server_reset();
    protocore_platform_host_tasks_reset();
    g_calls = 0u;
}

void tearDown(void)
{
    stop();
    protocore_platform_host_tasks_reset();
    tcp_capture_disable();
}

// The listeners that take connections.
static unsigned listeners_open(void)
{
    unsigned open = 0u;
    for (embed_word at = 0u; at < MAX_LISTENERS; at++)
    {
        open += listener_pool[at].active ? 1u : 0u;
    }
    return open;
}

// A sketch tries its start again until the network lets it. Each try that fails gives its entry back.
void test_a_start_that_fails_can_be_tried_again(void)
{
    for (unsigned attempt = 0u; attempt < MAX_LISTENERS + 2u; attempt++)
    {
        mock_queue_create_fail_once();
        TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_LISTEN_FAILED, begin_http(8080u, EMBED_NULL));
        TEST_ASSERT_EQUAL_UINT(0u, listeners_open());
    }
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_NO_LISTENERS, proto_begin(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(8080u, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT(1u, listeners_open());
}

// The second of two ports fails. The first one closes again, and both stay on the list of the sketch. Thus the next
// start opens both.
void test_a_start_opens_each_port_or_none(void)
{
    TEST_ASSERT_EQUAL_INT32(0, listen(8080u, PROTO_HTTP));
    TEST_ASSERT_EQUAL_INT32(1, listen(8080u, PROTO_HTTP)); // the port has an owner: the listener before it
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_ERR_LISTEN_FAILED, proto_begin(EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT(0u, listeners_open());
}

// The idle limit of the configuration is the limit of the pool. With no configuration the build gives it.
void test_the_idle_limit_of_the_configuration(void)
{
    static const WebServerConfig CONFIG = {.conn_timeout_ms = 1234u};
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(8080u, &CONFIG));
    TEST_ASSERT_EQUAL_UINT32(1234u, SessionV.conn_timeout_ms);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, restart(EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(CONN_TIMEOUT_MS, SessionV.conn_timeout_ms);
}

// An SSH session is quiet while its user reads. Thus an SSH port has a limit of its own.
void test_an_ssh_port_has_its_own_idle_limit(void)
{
    TEST_ASSERT_EQUAL_INT32(0, listen(8022u, PROTO_SSH));
    TEST_ASSERT_EQUAL_INT32(1, listen(8080u, PROTO_HTTP));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, proto_begin(EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_IDLE_MS, listener_pool[0].idle_ms);
    TEST_ASSERT_EQUAL_UINT32(0u, listener_pool[1].idle_ms);
}

// A start makes a new secret for the Digest nonces. A nonce from before it has no value.
void test_a_start_ends_the_nonces_from_before(void)
{
    char nonce[48];
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(8080u, EMBED_NULL));
    AuthV.nonce_args.out = nonce;
    AuthV.nonce_args.cap = EMBED_SIZEOF(nonce);
    Auth.mint_nonce(protocore_http_auth_span());
    AuthV.nonce_args.nonce = nonce;
    Auth.verify_nonce(protocore_http_auth_span());
    TEST_ASSERT_TRUE(AuthV.ok);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, restart(EMBED_NULL));
    Auth.verify_nonce(protocore_http_auth_span());
    TEST_ASSERT_FALSE(AuthV.ok);
}

// While the worker task runs the pipeline, a call of handle() does nothing. The task gives the request its answer.
void test_the_worker_task_runs_the_pipeline(void)
{
    on_http("/", HTTP_GET, count_handler);
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(8080u, EMBED_NULL));
    conn_pool[0].id = 0u;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    conn_pool[0].last_activity_ms = millis();
    push_str(0, "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
    TEST_ASSERT_TRUE(protocore_platform_host_tasks_run_all() > 0);
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
}

// A deferred call goes to the worker of its connection. A connection past the table has no worker.
void test_a_deferred_call_needs_a_connection(void)
{
    embed_bool flag = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(8080u, EMBED_NULL));
    TEST_ASSERT_FALSE(defer(MAX_CONNS, set_flag, &flag));
    TEST_ASSERT_TRUE(defer(0u, set_flag, &flag));
    TEST_ASSERT_TRUE(protocore_platform_host_tasks_run_all() > 0);
    TEST_ASSERT_TRUE(flag);
}

// A full route table takes no route of any kind, and the routes before it stay.
void test_a_full_route_table_takes_no_route(void)
{
    for (int at = 0; at < MAX_ROUTES; at++)
    {
        on_http("/kept", HTTP_GET, count_handler);
    }
    on_http("/more", HTTP_GET, count_handler);
    on_http_iface("/more", HTTP_GET, count_handler, PROTOCORE_IF_ANY);
    on_regex("/more", HTTP_GET, count_handler);
    on_http_auth("/more", HTTP_GET, count_handler, "realm", "user", "pass", EMBED_FALSE);
    for (int at = 0; at < MAX_ROUTES; at++)
    {
        const HttpRoute *const route = HttpRoutes.at(protocore_http_route_span(), (embed_u8)at); // Explicit cast: small
        TEST_ASSERT_NOT_NULL(route);
        TEST_ASSERT_EQUAL_STRING("/kept", route->path);
    }
}
