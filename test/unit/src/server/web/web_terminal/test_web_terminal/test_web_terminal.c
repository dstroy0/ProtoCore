// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "server/web/web_terminal/web_terminal.h"

#include "rx_feed.h"
#include <unity.h>

static char g_cmd[64];
static embed_u8 g_cmd_client;

static void on_cmd(const char *line, embed_u8 client_id)
{
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(g_cmd), .cap = (embed_word)(EMBED_SIZEOF(g_cmd)),
                     .spec = (const mmgr_field[]){MMGR_STR, MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(line))}, .nvals = 1u));
    g_cmd_client = client_id;
}

static embed_word build_frame(embed_u8 *dst, WsOpcode opcode, const embed_u8 *payload, embed_u16 len)
{
    embed_word pos = 0;
    dst[pos++] = 0x80u | (embed_u8)opcode;
    dst[pos++] = 0x80u | (embed_u8)len;
    dst[pos++] = 0;
    dst[pos++] = 0;
    dst[pos++] = 0;
    dst[pos++] = 0;
    if (payload && len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (dst + pos), .src = (payload), .bytes = (len));
        pos += len;
    }
    return pos;
}

static embed_bool g_skip_begin = EMBED_FALSE;

void setUp()
{
    protocore_server_reset();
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
    g_cmd[0] = '\0';
    g_cmd_client = 0xFF;
    WebTerminalV.begin_args.path = "/terminal";
    WebTerminal.begin(protocore_web_terminal_span());
    if (g_skip_begin)
    {
        return;
    }
    WebTerminalV.on_command_args.cb = on_cmd;
    WebTerminal.on_command(protocore_web_terminal_span());
}

void tearDown()
{
    tcp_capture_disable();
}

static embed_u8 do_handshake(embed_u8 slot)
{
    push_str(slot, "GET /terminal/ws HTTP/1.1\r\nHost: x\r\n"
                   "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                   "Sec-WebSocket-Version: 13\r\n\r\n");
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    WsV.slot = slot;
    Ws.find(protocore_ws_span());
    WsConn *ws = WsV.found;
    return ws ? ws->ws_id : 0xFF;
}

void test_serves_terminal_page()
{
    push_str(0, "GET /terminal HTTP/1.1\r\nHost: x\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("200 OK"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("text/html"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("PC Terminal"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("#080c08"), .other_cap = MMGR_CARCER_MAX)));
}

void test_ws_upgrade_tracks_client()
{
    WebTerminal.client_count(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_UINT(0, WebTerminalV.value);
    embed_u8 wid = do_handshake(0);
    TEST_ASSERT_NOT_EQUAL(0xFF, wid);
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("101 Switching Protocols"), .other_cap = MMGR_CARCER_MAX)));
    WebTerminal.client_count(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_UINT(1, WebTerminalV.value);
}

void test_ws_upgrade_requires_connection_token()
{
    push_str(0, "GET /terminal/ws HTTP/1.1\r\nHost: x\r\n"
                "Upgrade: websocket\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("400"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_ws_upgrade_rejects_bad_key_length()
{
    push_str(0, "GET /terminal/ws HTTP/1.1\r\nHost: x\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Key: c2hvcnQ=\r\nSec-WebSocket-Version: 13\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("400"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_command_delivered_to_callback()
{
    embed_u8 wid = do_handshake(0);
    embed_u8 frame[32];
    embed_word n = build_frame(frame, WS_OP_TEXT, (const embed_u8 *)"reboot", 6);
    push_bytes(0, frame, n);
    handle();
    TEST_ASSERT_EQUAL_STRING("reboot", g_cmd);
    TEST_ASSERT_EQUAL_UINT(wid, g_cmd_client);
}

void test_broadcast_reaches_client()
{
    do_handshake(0);
    tcp_capture_reset();
    WebTerminalV.print_args.s = "hello browser";
    WebTerminal.print(protocore_web_terminal_span());
    const char *r = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("hello browser"), .other_cap = MMGR_CARCER_MAX)));
}

void test_printf_broadcast()
{
    do_handshake(0);
    tcp_capture_reset();
    static const mmgr_field COUNT[] = {{MMGR_FK_LIT, 0, 6, "count="}, MMGR_U32, MMGR_END};
    char out[32];
    EMBED_CALL(numer.build, NumerosCfg, .out = out, .cap = EMBED_SIZEOF(out), .spec = COUNT,
               .vals = (const mmgr_fval[]){MMGR_VU32(7u)}, .nvals = 1);
    WebTerminalV.print_args.s = out;
    WebTerminal.print(protocore_web_terminal_span());
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("count=7"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_no_broadcast_without_clients()
{

    tcp_capture_reset();
    WebTerminalV.print_args.s = "nobody home";
    WebTerminal.print(protocore_web_terminal_span());
    WebTerminal.client_count(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_UINT(0, WebTerminalV.value);
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("nobody home"),
                                                        .other_cap = MMGR_CARCER_MAX)));
}

void test_close_clears_client()
{
    do_handshake(0);
    WebTerminal.client_count(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_UINT(1, WebTerminalV.value);
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    WsConn *ws = WsV.found;
    ws->parse_state = WS_CLOSED;
    handle();
    WebTerminal.client_count(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_UINT(0, WebTerminalV.value);
}

static const char *get_path(embed_u8 slot, const char *path)
{
    char req[128];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("GET ") - 1u), "GET "},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\nHost: x\r\n\r\n") - 1u),
                                      " HTTP/1.1\r\nHost: x\r\n\r\n"},
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(path))}, .nvals = 1u));
    push_str(slot, req);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    return tcp_captured();
}

void test_api_inert_before_begin()
{
    WebTerminal.client_count(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_UINT(0, WebTerminalV.value);
    tcp_capture_reset();
    WebTerminalV.print_args.s = "early";
    WebTerminal.print(protocore_web_terminal_span());
    WebTerminalV.println_args.s = "early";
    WebTerminal.println(protocore_web_terminal_span());
    static const mmgr_field EARLY[] = {{MMGR_FK_LIT, 0, 6, "early "}, MMGR_U32, MMGR_END};
    char out[32];
    EMBED_CALL(numer.build, NumerosCfg, .out = out, .cap = EMBED_SIZEOF(out), .spec = EARLY,
               .vals = (const mmgr_fval[]){MMGR_VU32(1u)}, .nvals = 1);
    WebTerminalV.print_args.s = out;
    WebTerminal.print(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_size_t(
        0, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP));
}

void test_println_appends_newline()
{
    do_handshake(0);
    tcp_capture_reset();
    WebTerminalV.println_args.s = "line one";
    WebTerminal.println(protocore_web_terminal_span());
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("line one\n"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    tcp_capture_reset();
    WebTerminalV.println_args.s = EMBED_NULL;
    WebTerminal.println(protocore_web_terminal_span());
    const char *r = tcp_captured();
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP);
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_HEX8('\n', (embed_u8)r[n - 1]);
}

void test_print_null_is_ignored()
{
    do_handshake(0);
    tcp_capture_reset();
    WebTerminalV.print_args.s = EMBED_NULL;
    WebTerminal.print(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_size_t(
        0, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP));
}

void test_begin_defaults_path_when_missing()
{
    protocore_server_reset();
    WebTerminalV.begin_args.path = EMBED_NULL;
    WebTerminal.begin(protocore_web_terminal_span());
    tcp_capture_reset();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg,
                                                            .src = (get_path(0, "/terminal")), .cap = MMGR_CARCER_MAX,
                                                            .other = ("PC Terminal"), .other_cap = MMGR_CARCER_MAX)));

    protocore_server_reset();
    // The reset aborted the connection that the entries share. Thus entry 1 takes a fresh one.
    conn_pool[1].pcb = protocore_net_host_pcb();
    WebTerminalV.begin_args.path = "";
    WebTerminal.begin(protocore_web_terminal_span());
    tcp_capture_reset();
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg,
                                                            .src = (get_path(1, "/terminal")), .cap = MMGR_CARCER_MAX,
                                                            .other = ("PC Terminal"), .other_cap = MMGR_CARCER_MAX)));
}

void test_message_without_callback()
{
    do_handshake(0);
    WebTerminalV.on_command_args.cb = EMBED_NULL;
    WebTerminal.on_command(protocore_web_terminal_span());
    embed_u8 frame[32];
    embed_word n = build_frame(frame, WS_OP_TEXT, (const embed_u8 *)"ignored", 7);
    push_bytes(0, frame, n);
    handle();
    TEST_ASSERT_EQUAL_STRING("", g_cmd);
}

void test_stale_client_slot_is_skipped()
{
    do_handshake(0);
    WebTerminal.client_count(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_UINT(1, WebTerminalV.value);
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->active = EMBED_FALSE;
    WebTerminal.client_count(protocore_web_terminal_span());
    TEST_ASSERT_EQUAL_UINT(0, WebTerminalV.value);
    tcp_capture_reset();
    WebTerminalV.print_args.s = "ghost";
    WebTerminal.print(protocore_web_terminal_span());
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("ghost"),
                                                        .other_cap = MMGR_CARCER_MAX)));
}

int main()
{
    UNITY_BEGIN();
    g_skip_begin = EMBED_TRUE;
    RUN_TEST(test_api_inert_before_begin);
    g_skip_begin = EMBED_FALSE;
    RUN_TEST(test_serves_terminal_page);
    RUN_TEST(test_ws_upgrade_tracks_client);
    RUN_TEST(test_ws_upgrade_requires_connection_token);
    RUN_TEST(test_ws_upgrade_rejects_bad_key_length);
    RUN_TEST(test_command_delivered_to_callback);
    RUN_TEST(test_broadcast_reaches_client);
    RUN_TEST(test_printf_broadcast);
    RUN_TEST(test_no_broadcast_without_clients);
    RUN_TEST(test_close_clears_client);
    RUN_TEST(test_println_appends_newline);
    RUN_TEST(test_print_null_is_ignored);
    RUN_TEST(test_begin_defaults_path_when_missing);
    RUN_TEST(test_message_without_callback);
    RUN_TEST(test_stale_client_slot_is_skipped);
    return UNITY_END();
}
