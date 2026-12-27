// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "server/clock/clock.h"
#include "server/security/auth_lockout/auth_lockout.h"
#include "src/sha256.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static embed_u8 tw[4096];

static embed_u32 g_fake_ms = 0;
static embed_u32 fake_clock()
{
    return g_fake_ms;
}

static embed_bool g_called;

static const char *kUser = "admin";
static const char *kRealm = "secure area";
static const char *kPass = "s3cret";

static void h_secure(embed_u8 slot, HttpReq *req)
{
    (void)req;
    g_called = EMBED_TRUE;
    send_text(slot, 200, "text/plain", "secret");
}

static void sha256_hex(const char *s, char out[65])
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

static embed_bool extract_nonce(const char *resp, char *out, embed_word n)
{
    const char *p =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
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

static void compute_response(const char *user, const char *realm, const char *pass, const char *method, const char *uri,
                             const char *nonce, const char *nc, const char *cnonce, char out[65])
{
    char buf[256], ha1[65], ha2[65];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)),
                     .spec = (const mmgr_field[]){MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(user)), MMGR_VSTR((const char *)(realm)),
                                                 MMGR_VSTR((const char *)(pass))},
                     .nvals = 3u));
    sha256_hex(buf, ha1);
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)),
                     .spec =
                         (const mmgr_field[]){
                             MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"}, MMGR_STR, MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(method)), MMGR_VSTR((const char *)(uri))},
                     .nvals = 2u));
    sha256_hex(buf, ha2);
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)),
                     .spec = (const mmgr_field[]){MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
                                                  MMGR_STR,
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(ha1)), MMGR_VSTR((const char *)(nonce)),
                                                 MMGR_VSTR((const char *)(nc)), MMGR_VSTR((const char *)(cnonce)),
                                                 MMGR_VSTR((const char *)("auth")), MMGR_VSTR((const char *)(ha2))},
                     .nvals = 6u));
    sha256_hex(buf, out);
}

void setUp()
{
    protocore_server_reset();
    AuthLockout.reset(protocore_auth_lockout_span()); // each case starts with no failed attempt
    g_called = EMBED_FALSE;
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
    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 0;
    Clock.set_ms(Clock.internal);
}

static void rearm_slot(embed_u8 slot)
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

static void feed_and_handle(embed_u8 slot, const char *req_str)
{
    push_str(slot, req_str);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

void test_challenge_is_digest_sha256()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);
    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    const char *resp = tcp_captured();
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("401"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("WWW-Authenticate: Digest"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("algorithm=SHA-256"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("qop=\"auth\""), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("nonce=\""), .other_cap = MMGR_CARCER_MAX)));
}

void test_valid_digest_authenticates()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);

    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    char nonce[48];
    TEST_ASSERT_TRUE(extract_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));

    char resp[65];
    compute_response(kUser, kRealm, kPass, "GET", "/secure", nonce, "00000001", "abc", resp);

    char authreq[640];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kUser)), MMGR_VSTR((const char *)(kRealm)),
                                    MMGR_VSTR((const char *)(nonce)), MMGR_VSTR((const char *)(resp))},
        .nvals = 4u));

    rearm_slot(0);
    feed_and_handle(0, authreq);
    TEST_ASSERT_TRUE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("secret"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_wrong_password_rejected()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);

    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    char nonce[48];
    TEST_ASSERT_TRUE(extract_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));

    char resp[65];
    compute_response(kUser, kRealm, "wrongpass", "GET", "/secure", nonce, "00000001", "abc", resp);

    char authreq[640];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kUser)), MMGR_VSTR((const char *)(kRealm)),
                                    MMGR_VSTR((const char *)(nonce)), MMGR_VSTR((const char *)(resp))},
        .nvals = 4u));

    rearm_slot(0);
    feed_and_handle(0, authreq);
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_bad_nonce_rejected()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);

    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");

    char resp[65];
    compute_response(kUser, kRealm, kPass, "GET", "/secure", "deadbeefdeadbeefdeadbeefdeadbeef", "00000001", "abc",
                     resp);

    char authreq[640];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", nonce=\"deadbeefdeadbeefdeadbeefdeadbeef\", uri=\"/secure\", qop=auth, "
                                          "nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", nonce=\"deadbeefdeadbeefdeadbeefdeadbeef\", uri=\"/secure\", qop=auth, nc=00000001, "
                 "cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kUser)), MMGR_VSTR((const char *)(kRealm)),
                                    MMGR_VSTR((const char *)(resp))},
        .nvals = 3u));

    rearm_slot(0);
    feed_and_handle(0, authreq);
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_wrong_username_rejected()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);
    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    char nonce[48];
    TEST_ASSERT_TRUE(extract_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));

    char resp[65];
    compute_response("attacker", kRealm, kPass, "GET", "/secure", nonce, "00000001", "abc", resp);
    char authreq[640];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF(
                                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"attacker\", "
                                 "realm=\"") -
                             1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"attacker\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kRealm)), MMGR_VSTR((const char *)(nonce)),
                                    MMGR_VSTR((const char *)(resp))},
        .nvals = 3u));
    rearm_slot(0);
    feed_and_handle(0, authreq);
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_wrong_qop_rejected()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);
    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    char nonce[48];
    TEST_ASSERT_TRUE(extract_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));

    char resp[65];
    compute_response(kUser, kRealm, kPass, "GET", "/secure", nonce, "00000001", "abc", resp);
    char authreq[640];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF(
                                 "\", uri=\"/secure\", qop=auth-int, nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", uri=\"/secure\", qop=auth-int, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kUser)), MMGR_VSTR((const char *)(kRealm)),
                                    MMGR_VSTR((const char *)(nonce)), MMGR_VSTR((const char *)(resp))},
        .nvals = 4u));
    rearm_slot(0);
    feed_and_handle(0, authreq);
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_missing_response_field_rejected()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);
    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    char nonce[48];
    TEST_ASSERT_TRUE(extract_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));

    char authreq[640];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\"\r\n\r\n") - 1u),
                 "\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kUser)), MMGR_VSTR((const char *)(kRealm)),
                                    MMGR_VSTR((const char *)(nonce))},
        .nvals = 3u));
    rearm_slot(0);
    feed_and_handle(0, authreq);
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_basic_scheme_on_digest_route_rejected()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);

    char authreq[256];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF(
                                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWRtaW46czNjcmV0\r\n\r\n") -
                             1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWRtaW46czNjcmV0\r\n\r\n"},
                MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    feed_and_handle(0, authreq);
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_uri_mismatch_rejected()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);
    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    char nonce[48];
    TEST_ASSERT_TRUE(extract_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));

    char resp[65];
    compute_response(kUser, kRealm, kPass, "GET", "/other", nonce, "00000001", "abc", resp);
    char authreq[640];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/other\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", uri=\"/other\", qop=auth, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kUser)), MMGR_VSTR((const char *)(kRealm)),
                                    MMGR_VSTR((const char *)(nonce)), MMGR_VSTR((const char *)(resp))},
        .nvals = 4u));
    rearm_slot(0);
    feed_and_handle(0, authreq);
    TEST_ASSERT_FALSE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("401"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_nonce_is_stateless_timestamped()
{
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);
    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    char nonce[48];
    TEST_ASSERT_TRUE(extract_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));
    TEST_ASSERT_EQUAL_UINT(41,
                           (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (nonce), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_CHAR('.', nonce[8]);
    for (int i = 0; i < 41; i++)
    {
        if (i == 8)
        {
            continue;
        }
        char ch = nonce[i];
        embed_bool is_hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        TEST_ASSERT_TRUE(is_hex);
    }
}

void test_stale_nonce_triggers_transparent_retry()
{
    Clock.src.fn = fake_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    g_fake_ms = 0;
    protocore_server_reset();
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);

    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    char nonce[48];
    TEST_ASSERT_TRUE(extract_nonce(tcp_captured(), nonce, EMBED_SIZEOF(nonce)));

    g_fake_ms = PROTOCORE_DIGEST_NONCE_LIFETIME_MS + 1;
    char resp[65];
    compute_response(kUser, kRealm, kPass, "GET", "/secure", nonce, "00000001", "abc", resp);
    char authreq[640];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kUser)), MMGR_VSTR((const char *)(kRealm)),
                                    MMGR_VSTR((const char *)(nonce)), MMGR_VSTR((const char *)(resp))},
        .nvals = 4u));
    rearm_slot(0);
    conn_pool[0].last_activity_ms = g_fake_ms;
    feed_and_handle(0, authreq);
    TEST_ASSERT_FALSE(g_called);
    const char *chal = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (chal), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("401"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (chal), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("stale=true"), .other_cap = MMGR_CARCER_MAX)));

    char nonce2[48];
    TEST_ASSERT_TRUE(extract_nonce(chal, nonce2, EMBED_SIZEOF(nonce2)));
    compute_response(kUser, kRealm, kPass, "GET", "/secure", nonce2, "00000001", "abc", resp);
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(authreq), .cap = (embed_word)(EMBED_SIZEOF(authreq)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"") - 1u),
                 "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", realm=\"") - 1u), "\", realm=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\", nonce=\"") - 1u), "\", nonce=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\"") -
                             1u),
                 "\", uri=\"/secure\", qop=auth, nc=00000001, cnonce=\"abc\", response=\""},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"\r\n\r\n") - 1u), "\"\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(kUser)), MMGR_VSTR((const char *)(kRealm)),
                                    MMGR_VSTR((const char *)(nonce2)), MMGR_VSTR((const char *)(resp))},
        .nvals = 4u));
    rearm_slot(0);
    conn_pool[0].last_activity_ms = g_fake_ms;
    feed_and_handle(0, authreq);
    TEST_ASSERT_TRUE(g_called);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("200 OK"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

static embed_bool answer_has(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                      .other = text, .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE);
}

// RFC 6585 sec 4: after PROTOCORE_AUTH_LOCKOUT_THRESHOLD wrong attempts, the address gets a 429 with the time to wait,
// and no credential of it counts. When that time is over, the address gets the challenge again.
void test_too_many_wrong_attempts_get_a_429()
{
    static const char WRONG[] = "GET /secure HTTP/1.1\r\nHost: x\r\nAuthorization: Digest username=\"admin\"\r\n\r\n";
    Clock.src.fn = fake_clock;
    Clock.src.ticks_per_second = 1000;
    g_fake_ms = 1000;
    Clock.set_ms(Clock.internal);
    on_http_auth("/secure", HTTP_GET, h_secure, kRealm, kUser, kPass, EMBED_TRUE);
    for (unsigned i = 0; i < PROTOCORE_AUTH_LOCKOUT_THRESHOLD; i++)
    {
        rearm_slot(0);
        conn_pool[0].last_activity_ms = g_fake_ms;
        push_str(0, WRONG);
        HttpConnV.slot = 0;
        HttpConn.parse(protocore_http_conn_span());
        if ((i & 1u) != 0u)
        {
            http_pool[0].authorization[0] = 0; // an HTTP/2 request has its fields in the header table only
        }
        handle();
        TEST_ASSERT_TRUE(answer_has(" 401 "));
    }
    rearm_slot(0);
    conn_pool[0].last_activity_ms = g_fake_ms;
    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(answer_has("HTTP/1.1 429 Too Many Requests\r\n"));
    TEST_ASSERT_TRUE(answer_has("Retry-After: 1\r\n"));
    TEST_ASSERT_FALSE(answer_has("nonce="));
    TEST_ASSERT_FALSE(g_called);

    g_fake_ms += PROTOCORE_AUTH_LOCKOUT_BASE_MS;
    Clock.set_ms(Clock.internal);
    rearm_slot(0);
    conn_pool[0].last_activity_ms = g_fake_ms;
    feed_and_handle(0, "GET /secure HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(answer_has(" 401 "));
}
