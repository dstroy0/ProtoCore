// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "src/sha256.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static embed_u8 tw[4096];

static embed_bool handler_called = EMBED_FALSE;
static embed_u8 handler_slot = 0xFF;

static void handle_ok(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    handler_called = EMBED_TRUE;
    handler_slot = slot_id;
    send_text(slot_id, 200, "text/plain", "OK");
}

void setUp()
{
    protocore_server_reset();
    handler_called = EMBED_FALSE;
    handler_slot = 0xFF;

    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (embed_u8)i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].proto = PROTO_HTTP;
        conn_pool[i].pcb = protocore_net_host_pcb();
        HttpConnV.slot = i;
        HttpConn.reset(protocore_http_conn_span());
    }
    Ws.init(protocore_ws_span());
    Sse.init(protocore_sse_span());

    tcp_capture_reset();
}

void tearDown()
{
    tcp_capture_disable();
}

static void feed_and_handle(embed_u8 slot, const char *req_str)
{
    push_str(slot, req_str);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

void test_unprotected_route_fires_handler()
{
    on_http("/open", HTTP_GET, handle_ok);
    feed_and_handle(0, "GET /open HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
}

void test_protected_route_no_header_returns_401()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);
    feed_and_handle(0, "GET /admin HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_TRUE(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401 Unauthorized"),
                                                        .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL);
}

void test_protected_route_wrong_password_returns_401()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);

    feed_and_handle(0, "GET /admin HTTP/1.1\r\n"
                       "Authorization: Basic dXNlcjp3cm9uZw==\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_TRUE(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                        .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL);
}

void test_protected_route_wrong_username_returns_401()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);

    feed_and_handle(0, "GET /admin HTTP/1.1\r\n"
                       "Authorization: Basic YWRtaW46cGFzcw==\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_TRUE(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                        .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL);
}

void test_protected_route_valid_credentials_fires_handler()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);

    feed_and_handle(0, "GET /admin HTTP/1.1\r\n"
                       "Authorization: Basic dXNlcjpwYXNz\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_TRUE(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                        .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL);
}

void test_401_includes_www_authenticate_header()
{
    on_http_auth("/secret", HTTP_GET, handle_ok, "MyRealm", "u", "p", EMBED_FALSE);
    feed_and_handle(0, "GET /secret HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("WWW-Authenticate: Basic realm=\"MyRealm\""), .other_cap = MMGR_CARCER_MAX)));
}

void test_non_basic_scheme_returns_401()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);
    feed_and_handle(0, "GET /admin HTTP/1.1\r\n"
                       "Authorization: Bearer some_token\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_TRUE(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                        .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL);
}

void test_credentials_without_colon_returns_401()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);

    feed_and_handle(0, "GET /admin HTTP/1.1\r\n"
                       "Authorization: Basic bm9jb2xvbg==\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_TRUE(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                        .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL);
}

void test_protected_and_unprotected_routes_coexist()
{
    on_http("/public", HTTP_GET, handle_ok);
    on_http_auth("/private", HTTP_GET, handle_ok, "Priv", "u", "p", EMBED_FALSE);

    feed_and_handle(0, "GET /public HTTP/1.1\r\n\r\n");
    TEST_ASSERT_TRUE(handler_called);
    handler_called = EMBED_FALSE;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[1].state, .value = CONN_ACTIVE);
    conn_pool[1].proto = PROTO_HTTP;
    conn_pool[1].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 1;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();

    feed_and_handle(1, "GET /private HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_TRUE(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                        .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL);
}

void test_auth_route_returns_404_for_wrong_path()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);
    feed_and_handle(0, "GET /other HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_TRUE(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("404"),
                                                        .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL);
}

void test_auth_checked_per_method()
{

    on_http_auth("/upload", HTTP_POST, handle_ok, "Upload", "u", "p", EMBED_FALSE);
    feed_and_handle(0, "GET /upload HTTP/1.1\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("405"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                        .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("Allow: POST"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void stress_auth_50_valid_requests()
{
    on_http_auth("/s", HTTP_GET, handle_ok, "R", "u", "p", EMBED_FALSE);

    const char *req = "GET /s HTTP/1.1\r\n"
                      "Authorization: Basic dTpw\r\n\r\n";

    for (int i = 0; i < 50; i++)
    {
        embed_u8 slot = (embed_u8)(i % MAX_CONNS);
        conn_pool[slot] = (TcpConn){0};
        conn_pool[slot].id = slot;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
                   .value = CONN_ACTIVE);
        conn_pool[slot].proto = PROTO_HTTP;
        conn_pool[slot].pcb = protocore_net_host_pcb();
        HttpConnV.slot = slot;
        HttpConn.reset(protocore_http_conn_span());

        handler_called = EMBED_FALSE;
        push_str(slot, req);
        HttpConnV.slot = slot;
        HttpConn.parse(protocore_http_conn_span());
        handle();
        TEST_ASSERT_TRUE_MESSAGE(handler_called, "handler not called with valid creds");
    }
}

void stress_auth_50_invalid_requests()
{
    on_http_auth("/s", HTTP_GET, handle_ok, "R", "u", "p", EMBED_FALSE);
    const char *req = "GET /s HTTP/1.1\r\n"
                      "Authorization: Basic d3Jvbmc6Y3JlZHM=\r\n\r\n";

    for (int i = 0; i < 50; i++)
    {
        embed_u8 slot = (embed_u8)(i % MAX_CONNS);
        conn_pool[slot] = (TcpConn){0};
        conn_pool[slot].id = slot;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
                   .value = CONN_ACTIVE);
        conn_pool[slot].proto = PROTO_HTTP;
        conn_pool[slot].pcb = protocore_net_host_pcb();
        HttpConnV.slot = slot;
        HttpConn.reset(protocore_http_conn_span());

        handler_called = EMBED_FALSE;
        push_str(slot, req);
        HttpConnV.slot = slot;
        HttpConn.parse(protocore_http_conn_span());
        handle();
        TEST_ASSERT_FALSE_MESSAGE(handler_called, "handler called with bad creds");
    }
}

static void rearm(embed_u8 slot)
{
    conn_pool[slot] = (TcpConn){0};
    conn_pool[slot].id = slot;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[slot].state,
               .value = CONN_ACTIVE);
    conn_pool[slot].proto = PROTO_HTTP;
    conn_pool[slot].pcb = protocore_net_host_pcb();
    HttpConnV.slot = slot;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
}

void test_basic_auth_same_length_wrong_credentials()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);

    feed_and_handle(0, "GET /admin HTTP/1.1\r\n"
                       "Authorization: Basic eHNlcjpwYXNz\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm(0);
    feed_and_handle(0, "GET /admin HTTP/1.1\r\n"
                       "Authorization: Basic dXNlcjp4YXNz\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_basic_auth_invalid_base64_rejected()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);
    feed_and_handle(0, "GET /admin HTTP/1.1\r\n"
                       "Authorization: Basic ****\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_unauth_challenge_cors_and_head()
{
    set_cors("*");
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);

    feed_and_handle(0, "GET /admin HTTP/1.1\r\n\r\n");
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Access-Control-Allow-Origin: *\r\n"), .other_cap = MMGR_CARCER_MAX)));

    rearm(0);
    feed_and_handle(0, "HEAD /admin HTTP/1.1\r\n\r\n");
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("401"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("Content-Length: 12\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n\r\nUnauthorized"), .other_cap = MMGR_CARCER_MAX)));
}

void test_unauth_challenge_on_dead_connection()
{
    on_http_auth("/admin", HTTP_GET, handle_ok, "Admin", "user", "pass", EMBED_FALSE);
    push_str(0, "GET /admin HTTP/1.1\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    conn_pool[0].pcb = EMBED_NULL;
    tcp_capture_reset();
    handle();
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
    TEST_ASSERT_EQUAL(PARSE_METHOD, http_pool[0].parse_state);
}

static const char *kDUser = "admin";
static const char *kDRealm = "secure area";
static const char *kDPass = "s3cret";

static void sha256_hex_str(const char *s, char out[65])
{
    embed_u8 d[IDEMIP_SHA256_LEN];
    sha256.begin(tw);
    sha256.take(tw, (const embed_u8 *)s, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = d, .at = sha256.finish(tw), .size = (embed_word)IDEMIP_SHA256_LEN);
    static const char *hx = "0123456789abcdef";
    for (int i = 0; i < IDEMIP_SHA256_LEN; i++)
    {
        out[i * 2] = hx[d[i] >> 4];
        out[i * 2 + 1] = hx[d[i] & 0x0f];
    }
    out[64] = '\0';
}

static embed_bool grab_nonce(const char *resp, char *out, embed_word n)
{
    const char *p =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = MMGR_CARCER_MAX,
                                           .other = ("nonce=\""), .other_cap = MMGR_CARCER_MAX));
    if (!p)
    {
        return EMBED_FALSE;
    }
    p += 7;
    const char *e = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (p), .cap = MMGR_CARCER_MAX,
                                                       .byte = (embed_u8)('"')));
    if (!e)
    {
        return EMBED_FALSE;
    }
    embed_word len = (embed_word)(e - p);
    if (len > n - 1)
    {
        len = n - 1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (p), .bytes = (len));
    out[len] = '\0';
    return EMBED_TRUE;
}

static void digest_response(const char *uri, const char *nonce, char out[65])
{
    char buf[256];
    char ha1[65];
    char ha2[65];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)),
                     .spec = (const mmgr_field[]){MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kDUser)), MMGR_VSTR((const char *)(kDRealm)),
                                                 MMGR_VSTR((const char *)(kDPass))},
                     .nvals = 3u));
    sha256_hex_str(buf, ha1);
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)),
        .spec =
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET:") - 1u), "GET:"}, MMGR_STR, MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(uri))}, .nvals = 1u));
    sha256_hex_str(buf, ha2);
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)),
                     .spec =
                         (const mmgr_field[]){MMGR_STR,
                                              {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                              MMGR_STR,
                                              {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":00000001:abc:auth:") - 1u),
                                               ":00000001:abc:auth:"},
                                              MMGR_STR,
                                              MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(ha1)), MMGR_VSTR((const char *)(nonce)),
                                                 MMGR_VSTR((const char *)(ha2))},
                     .nvals = 3u));
    sha256_hex_str(buf, out);
}

static void digest_challenge(char *nonce, embed_word n)
{
    rearm(0);
    feed_and_handle(0, "GET /d HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(grab_nonce(tcp_captured(), nonce, n));
}

void test_digest_field_parser_boundaries()
{
    on_http_auth("/d", HTTP_GET, handle_ok, kDRealm, kDUser, kDPass, EMBED_TRUE);
    char nonce[48];
    digest_challenge(nonce, EMBED_SIZEOF(nonce));

    char req[700];

    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",realm=\"") - 1u), "\",realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",nonce=\"") - 1u), "\",nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\",uri=\"/d\",qop=auth,nc=00000001,cnonce=\"abc\",response=\"") - 1u),
                 "\",uri=\"/d\",qop=auth,nc=00000001,cnonce=\"abc\",response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kDUser)), MMGR_VSTR((const char *)(kDRealm)),
                                    MMGR_VSTR((const char *)(nonce)), MMGR_VSTR((const char *)("00"))},
        .nvals = 4u));
    rearm(0);
    feed_and_handle(0, req);
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm(0);
    feed_and_handle(0, "GET /d HTTP/1.1\r\nHost: x\r\n"
                       "Authorization: Digest username =\"admin\", nonce=\"x\"\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm(0);
    feed_and_handle(0, "GET /d HTTP/1.1\r\nHost: x\r\n"
                       "Authorization: Digest username=\"admin\r\n\r\n");
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_digest_token_values_and_truncation()
{
    on_http_auth("/d", HTTP_GET, handle_ok, kDRealm, kDUser, kDPass, EMBED_TRUE);
    char nonce[48];
    digest_challenge(nonce, EMBED_SIZEOF(nonce));

    char req[700];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/d\", qop=auth nc=00000001 cnonce=abc response=deadbeef\r\n\r\n") -
                             1u),
                 "\", uri=\"/d\", qop=auth nc=00000001 cnonce=abc response=deadbeef\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kDUser)), MMGR_VSTR((const char *)(kDRealm)),
                                    MMGR_VSTR((const char *)(nonce))},
        .nvals = 3u));
    rearm(0);
    feed_and_handle(0, req);
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/d\", qop=\"authauthauthauthauthauthauthauthauth\", nc=00000001, "
                                          "cnonce=\"abc\", response=\"00\"\r\n\r\n") -
                             1u),
                 "\", uri=\"/d\", qop=\"authauthauthauthauthauthauthauthauth\", nc=00000001, cnonce=\"abc\", "
                 "response=\"00\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kDUser)), MMGR_VSTR((const char *)(kDRealm)),
                                    MMGR_VSTR((const char *)(nonce))},
        .nvals = 3u));
    rearm(0);
    feed_and_handle(0, req);
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_digest_nonce_shape_and_mac()
{
    on_http_auth("/d", HTTP_GET, handle_ok, kDRealm, kDUser, kDPass, EMBED_TRUE);

    static const char *bad_nonces[] = {
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "zzzzzzzz.00112233445566778899aabbccddeeff",
        "00000000.00000000000000000000000000000000",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(bad_nonces) / EMBED_SIZEOF(bad_nonces[0]); i++)
    {
        char req[700];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
            .spec =
                (const mmgr_field[]){
                    {MMGR_FK_LIT, 0u,
                     (embed_u16)(EMBED_SIZEOF("GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                     "GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                    MMGR_STR,
                    {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                    MMGR_STR,
                    {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                    MMGR_STR,
                    {MMGR_FK_LIT, 0u,
                     (embed_u16)(EMBED_SIZEOF(
                                     "\", uri=\"/d\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"00\"\r\n\r\n") -
                                 1u),
                     "\", uri=\"/d\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"00\"\r\n\r\n"},
                    MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kDUser)), MMGR_VSTR((const char *)(kDRealm)),
                                        MMGR_VSTR((const char *)(bad_nonces[i]))},
            .nvals = 3u));
        rearm(0);
        feed_and_handle(0, req);
        TEST_ASSERT_FALSE_MESSAGE(handler_called, bad_nonces[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                               .other_cap = MMGR_CARCER_MAX)),
            bad_nonces[i]);
    }
}

void test_digest_missing_field_rejected()
{
    on_http_auth("/d", HTTP_GET, handle_ok, kDRealm, kDUser, kDPass, EMBED_TRUE);
    char nonce[48];
    digest_challenge(nonce, EMBED_SIZEOF(nonce));

    static const char *omit[] = {"username", "nonce", "uri", "qop", "nc", "cnonce", "response"};
    for (embed_word i = 0; i < EMBED_SIZEOF(omit) / EMBED_SIZEOF(omit[0]); i++)
    {
        char hdr[700];
        int n = ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(hdr), .cap = (embed_word)(EMBED_SIZEOF(hdr)),
            .spec =
                (const mmgr_field[]){
                    {MMGR_FK_LIT, 0u,
                     (embed_u16)(EMBED_SIZEOF("GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest ") - 1u),
                     "GET /d HTTP/1.1\r\nHost: x\r\nAuthorization: Digest "},
                    MMGR_END},
            .vals = EMBED_NULL, .nvals = 0u));
        const char *fields[7][2] = {{"username", kDUser}, {"nonce", nonce},  {"uri", "/d"},     {"qop", "auth"},
                                    {"nc", "00000001"},   {"cnonce", "abc"}, {"response", "00"}};
        embed_bool first = EMBED_TRUE;
        for (embed_word f = 0; f < 7; f++)
        {
            if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (fields[f][0]), .other = (omit[i]),
                             .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
            {
                continue;
            }
            n += ((int)EMBED_CALL(
                numer.build, NumerosCfg, .out = (char *)(hdr + n),
                .cap = (embed_word)(EMBED_SIZEOF(hdr) - (embed_word)n),
                .spec = (const mmgr_field[]){MMGR_STR,
                                             MMGR_STR,
                                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("=\"") - 1u), "=\""},
                                             MMGR_STR,
                                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"") - 1u), "\""},
                                             MMGR_END},
                .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(first ? "" : ", ")),
                                            MMGR_VSTR((const char *)(fields[f][0])),
                                            MMGR_VSTR((const char *)(fields[f][1]))},
                .nvals = 3u));
            first = EMBED_FALSE;
        }
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(hdr + n), .cap = (embed_word)(EMBED_SIZEOF(hdr) - (embed_word)n),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                         MMGR_END},
            .vals = EMBED_NULL, .nvals = 0u));

        rearm(0);
        feed_and_handle(0, hdr);
        TEST_ASSERT_FALSE_MESSAGE(handler_called, omit[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                               .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                               .other_cap = MMGR_CARCER_MAX)),
            omit[i]);
    }
}

void test_digest_uri_includes_query_string()
{
    on_http_auth("/d", HTTP_GET, handle_ok, kDRealm, kDUser, kDPass, EMBED_TRUE);
    char nonce[48];
    rearm(0);
    feed_and_handle(0, "GET /d?a=1 HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(grab_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));

    char resp[65];
    char req[700];

    digest_response("/d", nonce, resp);
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /d?a=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /d?a=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/d\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"") - 1u),
                 "\", uri=\"/d\", qop=auth, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kDUser)), MMGR_VSTR((const char *)(kDRealm)),
                                    MMGR_VSTR((const char *)(nonce)), MMGR_VSTR((const char *)(resp))},
        .nvals = 4u));
    rearm(0);
    feed_and_handle(0, req);
    TEST_ASSERT_FALSE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    digest_response("/d?a=1", nonce, resp);
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /d?a=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /d?a=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/d?a=1\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", uri=\"/d?a=1\", qop=auth, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kDUser)), MMGR_VSTR((const char *)(kDRealm)),
                                    MMGR_VSTR((const char *)(nonce)), MMGR_VSTR((const char *)(resp))},
        .nvals = 4u));
    rearm(0);
    feed_and_handle(0, req);
    TEST_ASSERT_TRUE(handler_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

int main()
{
    UNITY_BEGIN();

    RUN_TEST(test_unprotected_route_fires_handler);
    RUN_TEST(test_protected_route_no_header_returns_401);
    RUN_TEST(test_protected_route_wrong_password_returns_401);
    RUN_TEST(test_protected_route_wrong_username_returns_401);
    RUN_TEST(test_protected_route_valid_credentials_fires_handler);
    RUN_TEST(test_401_includes_www_authenticate_header);
    RUN_TEST(test_non_basic_scheme_returns_401);
    RUN_TEST(test_credentials_without_colon_returns_401);
    RUN_TEST(test_protected_and_unprotected_routes_coexist);
    RUN_TEST(test_auth_route_returns_404_for_wrong_path);
    RUN_TEST(test_auth_checked_per_method);

    RUN_TEST(test_basic_auth_same_length_wrong_credentials);
    RUN_TEST(test_basic_auth_invalid_base64_rejected);
    RUN_TEST(test_unauth_challenge_cors_and_head);
    RUN_TEST(test_unauth_challenge_on_dead_connection);

    RUN_TEST(test_digest_field_parser_boundaries);
    RUN_TEST(test_digest_token_values_and_truncation);
    RUN_TEST(test_digest_nonce_shape_and_mac);
    RUN_TEST(test_digest_missing_field_rejected);
    RUN_TEST(test_digest_uri_includes_query_string);

    RUN_TEST(stress_auth_50_valid_requests);
    RUN_TEST(stress_auth_50_invalid_requests);

    return UNITY_END();
}
