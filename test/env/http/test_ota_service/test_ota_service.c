// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the update route (server/update/ota_service). Whoever gets an octet into the image owns the device
// after the restart. Thus the cases ask one question again and again: whose octets are in the image, and who can end
// it.
//
// Each client has its own connection of the host stack, and the clients take turns. The updater of the host counts the
// octets that it got, and tells whether an image is open and whether one ended.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "host_platform.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "server/update/ota_service/ota_service.h"

#include <unity.h>

#define PORT 8080u
#define HALF 600u ///< the octets of one half of an image, more than the parser holds back
EMBED_STATIC_ASSERT(HALF > BODY_BUF_SIZE, "a half must fill the buffer of the parser");

static embed_u8 g_work[16]; // the borrow an entry takes; OtaService never reads it
static embed_u8 g_image[HALF];

// "admin:s3cret" in the form of RFC 7617 sec 2
#define RIGHT "Authorization: Basic YWRtaW46czNjcmV0\r\n"
#define HEAD(credentials_) "POST /update HTTP/1.1\r\nHost: h\r\n" credentials_ "Content-Length: 1200\r\n\r\n"

static void pass(void)
{
    host_peer_pump();
    service_once(0);
    host_peer_pump();
}

static embed_bool begin_with(const char *path, const char *user, const char *password)
{
    OtaServiceV.args = (OtaServiceArgs){.path = path, .user = user, .pass = password};
    OtaService.begin(g_work);
    return OtaServiceV.ok;
}

void setUp(void)
{
    protocore_server_reset();
    protocore_host_platform_reset();
    protocore_host_restart_reset();
    host_peer_begin();
    TEST_ASSERT_TRUE(begin_with("/update", "admin", "s3cret"));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, begin_http(PORT, EMBED_NULL));
}

void tearDown(void)
{
    stop();
    protocore_platform_host_tasks_reset();
}

static int client(void)
{
    const int connection = host_peer_connect(PORT);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, connection);
    pass();
    return connection;
}

// Send @p text on @p connection. The capture then has what the server says to it.
static void says(int connection, const char *text)
{
    const embed_word length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX);
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_UINT(length, host_peer_send(connection, text, length));
    pass();
    pass();
}

static void sends_half(int connection)
{
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_UINT(HALF, host_peer_send(connection, g_image, HALF));
    pass();
    pass();
}

static embed_bool answered(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = (const char *)tcp_captured(), .cap = tcp_captured_len() + 1u,
                      .other = text, .other_cap = MMGR_CARCER_MAX);
}

// The whole of an update by one client.
static void updates(int connection)
{
    says(connection, HEAD(RIGHT));
    sends_half(connection);
    sends_half(connection);
}

void test_an_update_with_the_right_credentials(void)
{
    updates(client());
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT32(2u * HALF, protocore_host_ota_bytes());
    TEST_ASSERT_TRUE(protocore_host_ota_ended());
    TEST_ASSERT_EQUAL_UINT32(1u, protocore_host_restart_count());
}

// The rows have no header, another scheme, a part that is wrong at its end, and a part that is short. Then they have no
// colon, two empty parts, and a password with an octet of zero behind the right one. No octet of them gets to the
// image.
//
// RFC 9110 sec 15.5.2: "The server generating a 401 response MUST send a WWW-Authenticate header field".
void test_each_wrong_credential_is_refused(void)
{
    static const char *const HEADS[] = {
        HEAD(""),
        HEAD("Authorization: Bearer YWRtaW46czNjcmV0\r\n"),
        HEAD("Authorization: Basic YWRtaW46czNjcmVU\r\n"),
        HEAD("Authorization: Basic YWRtaU46czNjcmV0\r\n"),
        HEAD("Authorization: Basic YWRtaW46czNjcmU=\r\n"),
        HEAD("Authorization: Basic YWRtaTpzM2NyZXQ=\r\n"),
        HEAD("Authorization: Basic YWRtaW4=\r\n"),
        HEAD("Authorization: Basic Og==\r\n"),
        HEAD("Authorization: Basic YWRtaW46czNjcmV0AHg=\r\n"),
        HEAD("Authorization: Basic ****\r\n"),
    };
    for (embed_word at = 0u; at < EMBED_SIZEOF(HEADS) / EMBED_SIZEOF(HEADS[0]); at++)
    {
        const int connection = client();
        says(connection, HEADS[at]);
        TEST_ASSERT_FALSE_MESSAGE(protocore_host_ota_open(), HEADS[at]);
        sends_half(connection);
        sends_half(connection);
        TEST_ASSERT_TRUE_MESSAGE(answered("HTTP/1.1 401 "), HEADS[at]);
        TEST_ASSERT_TRUE(answered("WWW-Authenticate: Basic realm=\"update\"\r\n"));
        host_peer_close(connection);
        pass();
    }
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_ota_bytes());
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_restart_count());
}

// RFC 9110 sec 11.1: the scheme of the credentials is case-insensitive.
void test_the_scheme_in_another_case(void)
{
    const int connection = client();
    says(connection, HEAD("Authorization: basic YWRtaW46czNjcmV0\r\n"));
    TEST_ASSERT_TRUE(protocore_host_ota_open());
}

// An intruder with no credentials sends a body while an update runs. Its octets do not get into the image, and the end
// of its request does not end the image.
void test_an_intruder_beside_an_update(void)
{
    const int owner = client();
    const int intruder = client();
    says(owner, HEAD(RIGHT));
    sends_half(owner);
    const embed_u32 owned = protocore_host_ota_bytes();
    TEST_ASSERT_TRUE(owned > 0u);
    says(intruder, HEAD(""));
    sends_half(intruder);
    sends_half(intruder);
    TEST_ASSERT_EQUAL_UINT32(owned, protocore_host_ota_bytes());
    TEST_ASSERT_TRUE(answered("HTTP/1.1 401 "));
    TEST_ASSERT_TRUE(protocore_host_ota_open());
    TEST_ASSERT_FALSE(protocore_host_ota_ended());
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_restart_count());
    sends_half(owner);
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT32(2u * HALF, protocore_host_ota_bytes());
}

// The intruder starts first and waits. The update opens the image, and the rest of the body of the intruder comes then.
void test_an_intruder_that_waits_for_an_update(void)
{
    const int intruder = client();
    const int owner = client();
    says(intruder, HEAD(""));
    says(owner, HEAD(RIGHT));
    TEST_ASSERT_TRUE(protocore_host_ota_open());
    sends_half(intruder);
    sends_half(intruder);
    TEST_ASSERT_TRUE(answered("HTTP/1.1 401 "));
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_ota_bytes());
    TEST_ASSERT_TRUE(protocore_host_ota_open());
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_restart_count());
}

// Two clients have the right credentials. The second one gets a 503, and the first one goes on.
void test_a_second_update_waits_its_turn(void)
{
    const int first = client();
    const int second = client();
    says(first, HEAD(RIGHT));
    sends_half(first);
    const embed_u32 owned = protocore_host_ota_bytes();
    TEST_ASSERT_TRUE(owned > 0u);
    updates(second);
    TEST_ASSERT_TRUE(answered("HTTP/1.1 503 "));
    TEST_ASSERT_EQUAL_UINT32(owned, protocore_host_ota_bytes());
    sends_half(first);
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT32(2u * HALF, protocore_host_ota_bytes());
}

// The connection ends in the middle of the body. The image goes with it, and the next update starts a new one.
void test_a_lost_connection_drops_its_image(void)
{
    const int lost = client();
    says(lost, HEAD(RIGHT));
    sends_half(lost);
    TEST_ASSERT_TRUE(protocore_host_ota_open());
    const int other = client();
    says(other, HEAD(""));
    host_peer_reset(other);
    pass();
    TEST_ASSERT_TRUE_MESSAGE(protocore_host_ota_open(), "the end of another connection drops nothing");
    host_peer_reset(lost);
    pass();
    TEST_ASSERT_FALSE(protocore_host_ota_open());
    TEST_ASSERT_FALSE(protocore_host_ota_ended());
    updates(client());
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT32(2u * HALF, protocore_host_ota_bytes());
}

// The whole image comes, and the connection ends in the same moment. No handler runs, and nobody ends the image. The
// next update drops it.
void test_a_client_that_leaves_behind_its_last_octet(void)
{
    const int lost = client();
    says(lost, HEAD(RIGHT));
    sends_half(lost);
    TEST_ASSERT_EQUAL_UINT(HALF, host_peer_send(lost, g_image, HALF));
    host_peer_reset(lost);
    pass();
    TEST_ASSERT_FALSE(protocore_host_ota_ended());
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_restart_count());
    updates(client());
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT32(2u * HALF, protocore_host_ota_bytes());
}

// The flash refuses the open, a write or the end. The device does not start again, and the next update works.
void test_each_refusal_of_the_flash(void)
{
    static void (*const FAULTS[])(void) = {protocore_host_ota_refuse_next_begin, protocore_host_ota_fail_next_write,
                                           protocore_host_ota_fail_next_end};
    static const char *const ANSWERS[] = {"HTTP/1.1 503 ", "HTTP/1.1 400 ", "HTTP/1.1 400 "};
    for (embed_word at = 0u; at < EMBED_SIZEOF(FAULTS) / EMBED_SIZEOF(FAULTS[0]); at++)
    {
        FAULTS[at]();
        const int connection = client();
        updates(connection);
        TEST_ASSERT_TRUE_MESSAGE(answered(ANSWERS[at]), ANSWERS[at]);
        TEST_ASSERT_FALSE(protocore_host_ota_open());
        TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_restart_count());
        host_peer_close(connection);
        pass();
    }
    updates(client());
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 "));
    TEST_ASSERT_EQUAL_UINT32(1u, protocore_host_restart_count());
}

// A request with no body, another method and another path open no image.
void test_a_request_that_is_no_update(void)
{
    static const char *const REQUESTS[] = {
        "POST /update HTTP/1.1\r\nHost: h\r\n" RIGHT "Content-Length: 0\r\n\r\n",
        "PUT /update HTTP/1.1\r\nHost: h\r\n" RIGHT "Content-Length: 1\r\n\r\nx",
        "POST /other HTTP/1.1\r\nHost: h\r\n" RIGHT "Content-Length: 1\r\n\r\nx",
    };
    static const char *const ANSWERS[] = {"HTTP/1.1 400 ", "HTTP/1.1 405 ", "HTTP/1.1 404 "};
    for (embed_word at = 0u; at < EMBED_SIZEOF(REQUESTS) / EMBED_SIZEOF(REQUESTS[0]); at++)
    {
        const int connection = client();
        says(connection, REQUESTS[at]);
        TEST_ASSERT_TRUE_MESSAGE(answered(ANSWERS[at]), ANSWERS[at]);
        TEST_ASSERT_FALSE(protocore_host_ota_open());
        host_peer_close(connection);
        pass();
    }
}

// A route with no user, no password or a cut one would let each client in, or keep its owner out. Thus it does not
// start.
void test_a_route_needs_whole_credentials(void)
{
    static char large[MAX_AUTH_LEN + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = large, .val = (embed_u8)'a', .bytes = MAX_AUTH_LEN);
    protocore_server_reset();
    TEST_ASSERT_FALSE(begin_with("/update", EMBED_NULL, "s3cret"));
    TEST_ASSERT_FALSE(begin_with("/update", "", "s3cret"));
    TEST_ASSERT_FALSE(begin_with("/update", "admin", EMBED_NULL));
    TEST_ASSERT_FALSE(begin_with("/update", "admin", ""));
    TEST_ASSERT_FALSE(begin_with("/update", large, "s3cret"));
    TEST_ASSERT_FALSE(begin_with("/update", "admin", large));
    TEST_ASSERT_FALSE(begin_with("/update", "ad:min", "s3cret"));
    TEST_ASSERT_FALSE(begin_with(EMBED_NULL, "admin", "s3cret"));
    TEST_ASSERT_EQUAL_UINT8(0u, HttpRoutes.count(protocore_http_route_span()));
    large[MAX_AUTH_LEN - 1u] = '\0';
    TEST_ASSERT_TRUE(begin_with("/update", large, "s3cret"));
    TEST_ASSERT_EQUAL_UINT8(1u, HttpRoutes.count(protocore_http_route_span()));
}
