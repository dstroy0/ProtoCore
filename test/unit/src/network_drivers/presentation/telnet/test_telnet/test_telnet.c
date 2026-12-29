// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/presentation/telnet/telnet.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "numeros_scribo/numeros_scribo.h"
#include "server/core/proto_handler/proto_handler.h"

#include "rx_feed.h"
#include <unity.h>

#define IAC 255
#define WILL 251
#define WONT 252
#define DO 253
#define DONT 254
#define OPT_ECHO 1
#define OPT_SGA 3

static char g_last_cmd[TELNET_BUF_SIZE];
static int g_cmd_count;

static void cmd_cb(const char *line, embed_u8 id)
{
    (void)id;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_last_cmd), .src = (line), .cap = (EMBED_SIZEOF(g_last_cmd)));
    g_last_cmd[EMBED_SIZEOF(g_last_cmd) - 1] = '\0';
    g_cmd_count++;
}

void setUp()
{
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (embed_u8)i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].pcb = protocore_net_host_pcb();
        conn_pool[i].proto = PROTO_TELNET;
    }
    g_last_cmd[0] = '\0';
    g_cmd_count = 0;
    TelnetV.cb = cmd_cb;
    Telnet.on_command(protocore_telnet_span());
    tcp_capture_reset();
}

void tearDown()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.close(protocore_telnet_span());
    tcp_capture_disable();
}

void test_accept_negotiates_echo_and_sga()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    const embed_u8 *out = (const embed_u8 *)tcp_captured();

    const embed_u8 neg[6] = {IAC, WILL, OPT_ECHO, IAC, WILL, OPT_SGA};
    const char greet[] = "PC Telnet ready\r\n> ";
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(neg) + EMBED_SIZEOF(greet) - 1, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(neg, out, EMBED_SIZEOF(neg));
    TEST_ASSERT_EQUAL_MEMORY(greet, out + EMBED_SIZEOF(neg), EMBED_SIZEOF(greet) - 1);
    Telnet.client_count(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT8(1, TelnetV.u8);
}

void test_line_echoed_and_dispatched()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    push_str(0, "hello\n");
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("hello", g_last_cmd);
    TEST_ASSERT_EQUAL_INT(1, g_cmd_count);

    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("hello"), .other_cap = MMGR_CARCER_MAX)));
}

void test_backspace_first_line()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    push_str(0, "ab\x08\n");
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("a", g_last_cmd);
}

void test_iac_will_gets_dont()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[3] = {IAC, WILL, 24};
    push_bytes(0, seq, 3);
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    const embed_u8 *out = (const embed_u8 *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT(3, tcp_captured_len());
    const embed_u8 expect[3] = {IAC, DONT, 24};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expect, out, 3);
}

void test_iac_do_unsupported_gets_wont()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[3] = {IAC, DO, 31};
    push_bytes(0, seq, 3);
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    const embed_u8 *out = (const embed_u8 *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT(3, tcp_captured_len());
    const embed_u8 expect[3] = {IAC, WONT, 31};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expect, out, 3);
}

void test_iac_do_echo_is_silent()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[3] = {IAC, DO, OPT_ECHO};
    push_bytes(0, seq, 3);
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());
}

void test_iac_stripped_from_data()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();

    const embed_u8 seq[] = {'a', IAC, 241, 'b', '\n'};
    push_bytes(0, seq, EMBED_SIZEOF(seq));
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("ab", g_last_cmd);
}

void test_print_broadcast()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    TelnetV.out.text = "hi there";
    Telnet.println(protocore_telnet_span());
    const char *out = tcp_captured();
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("hi there"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

void test_unknown_slot_is_noop()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    TelnetV.slot = (embed_u8)(1);
    Telnet.rx(protocore_telnet_span());
    TelnetV.slot = (embed_u8)(1);
    Telnet.close(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());
    Telnet.client_count(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT8(1, TelnetV.u8);
}

void test_cr_and_control_ignored()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[] = {'a', '\r', 0x01, 'b', '\n'};
    push_bytes(0, seq, EMBED_SIZEOF(seq));
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("ab", g_last_cmd);
}

void test_cr_nul_dispatches_line()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    g_last_cmd[0] = '\0';
    const embed_u8 seq[] = {'h', 'i', '\r', 0x00};
    push_bytes(0, seq, EMBED_SIZEOF(seq));
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("hi", g_last_cmd);
}

void test_iac_escaped_literal()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[] = {'x', IAC, IAC, '\n'};
    push_bytes(0, seq, EMBED_SIZEOF(seq));
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT8('x', (embed_u8)g_last_cmd[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, (embed_u8)g_last_cmd[1]);
    TEST_ASSERT_EQUAL_UINT8(0, (embed_u8)g_last_cmd[2]);
}

void test_subnegotiation_consumed()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[] = {IAC, 250, 24, 'a', 'b', IAC, 240, 'h', 'i', '\n'};
    push_bytes(0, seq, EMBED_SIZEOF(seq));
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("hi", g_last_cmd);
}

void test_subnegotiation_bare_se_does_not_inject()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[] = {IAC, 250, 24, 'a', 240, 'X', IAC, 240, 'h', 'i', '\n'};
    push_bytes(0, seq, EMBED_SIZEOF(seq));
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("hi", g_last_cmd);
}

void test_accept_no_capacity()
{
    for (embed_u8 s = 0; s < MAX_TELNET_CONNS; s++)
    {
        TelnetV.slot = (embed_u8)(s);
        Telnet.accept(protocore_telnet_span());
    }
    Telnet.client_count(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT8(MAX_TELNET_CONNS, TelnetV.u8);
    TelnetV.slot = (embed_u8)(MAX_TELNET_CONNS);
    Telnet.accept(protocore_telnet_span());
    Telnet.client_count(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT8(MAX_TELNET_CONNS, TelnetV.u8);
    for (embed_u8 s = 0; s < MAX_TELNET_CONNS; s++)
    {
        TelnetV.slot = (embed_u8)(s);
        Telnet.close(protocore_telnet_span());
    }
}

void test_output_escaping_and_printf()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    TelnetV.out.text = "a\xff"
                       "b";
    Telnet.print(protocore_telnet_span());
    const embed_u8 *out = (const embed_u8 *)tcp_captured();
    const embed_u8 expect[] = {'a', 0xFF, 0xFF, 'b'};
    TEST_ASSERT_EQUAL_UINT(4, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expect, out, 4);

    tcp_capture_reset();
    static const mmgr_field NEQ[] = {{MMGR_FK_LIT, 0, 2, "n="}, MMGR_U32, MMGR_END};
    TelnetV.out.spec = NEQ;
    TelnetV.out.val = (const mmgr_fval[]){MMGR_VU32(7u)};
    TelnetV.out.nv = 1;
    Telnet.frame(protocore_telnet_span());
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("n=7"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_inactive_conn_sends_nothing()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    conn_pool[0].pcb = EMBED_NULL;
    tcp_capture_reset();
    TelnetV.out.text = "\xff";
    Telnet.print(protocore_telnet_span());
    push_str(0, "x\n");
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());
    TEST_ASSERT_EQUAL_STRING("x", g_last_cmd);
}

void test_iac_wont_and_dont_are_silent()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 wont[3] = {IAC, WONT, 24};
    push_bytes(0, wont, 3);
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());

    const embed_u8 dont[3] = {IAC, DONT, 24};
    push_bytes(0, dont, 3);
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());
}

void test_iac_do_sga_is_silent()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[3] = {IAC, DO, OPT_SGA};
    push_bytes(0, seq, 3);
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());
}

void test_line_no_cmd_cb_is_noop()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    TelnetV.cb = EMBED_NULL;
    Telnet.on_command(protocore_telnet_span());
    tcp_capture_reset();
    push_str(0, "hello\n");
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_INT(0, g_cmd_count);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("> "),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_backspace_del_and_empty_noop()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    const embed_u8 seq[] = {0x08, 'a', 0x7F, '\n'};
    push_bytes(0, seq, EMBED_SIZEOF(seq));
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("", g_last_cmd);
}

// Counts the line, and asks the pool for the bytes that wait, as an application can.
static void pool_query_cb(const char *line, embed_u8 id)
{
    (void)line;
    (void)id;
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    g_cmd_count++;
}

// Counts the line, and ends the connection.
static void end_cb(const char *line, embed_u8 id)
{
    (void)line;
    (void)id;
    TelnetV.slot = 0;
    Telnet.close(protocore_telnet_span());
    g_cmd_count++;
}

void test_each_line_of_a_segment_goes_to_the_handler()
{
    TelnetV.cb = pool_query_cb;
    Telnet.on_command(protocore_telnet_span());
    TelnetV.slot = 0;
    Telnet.accept(protocore_telnet_span());
    push_str(0, "one\ntwo\nthree\n");
    TelnetV.slot = 0;
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_INT(3, g_cmd_count);
}

void test_a_handler_that_ends_the_connection_gets_no_more_lines()
{
    TelnetV.cb = end_cb;
    Telnet.on_command(protocore_telnet_span());
    TelnetV.slot = 0;
    Telnet.accept(protocore_telnet_span());
    push_str(0, "exit\nmore\n");
    TelnetV.slot = 0;
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_INT(1, g_cmd_count);
}

void test_a_segment_longer_than_one_piece_is_read_whole()
{
    TelnetV.slot = 0;
    Telnet.accept(protocore_telnet_span());
    for (embed_word sent = 0; sent < 2u * PROTOCORE_TELNET_RX_CHUNK; sent += EMBED_SIZEOF("line\n") - 1u)
    {
        push_str(0, "line\n");
    }
    push_str(0, "last\n");
    TelnetV.slot = 0;
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("last", g_last_cmd);
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_size_t(0, ConnPoolV.n);
}

void test_line_buffer_overflow_truncates()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());
    tcp_capture_reset();
    embed_u8 seq[TELNET_BUF_SIZE + 10];
    for (int i = 0; i < TELNET_BUF_SIZE + 9; i++)
    {
        seq[i] = 'a';
    }
    seq[TELNET_BUF_SIZE + 9] = '\n';
    push_bytes(0, seq, EMBED_SIZEOF(seq));
    TelnetV.slot = (embed_u8)(0);
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(TELNET_BUF_SIZE - 1,
                           EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_last_cmd), .cap = MMGR_CARCER_MAX));
}

void test_print_println_null_and_printf_empty()
{
    TelnetV.slot = (embed_u8)(0);
    Telnet.accept(protocore_telnet_span());

    tcp_capture_reset();
    TelnetV.out.text = EMBED_NULL;
    Telnet.print(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());

    tcp_capture_reset();
    TelnetV.out.text = "";
    Telnet.print(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());

    tcp_capture_reset();
    TelnetV.out.text = EMBED_NULL;
    Telnet.println(protocore_telnet_span());
    TEST_ASSERT_EQUAL_STRING("\r\n", tcp_captured());

    tcp_capture_reset();
    static const mmgr_field EMPTY[] = {MMGR_END};
    TelnetV.out.spec = EMPTY;
    TelnetV.out.val = EMBED_NULL;
    TelnetV.out.nv = 0;
    Telnet.frame(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(0, tcp_captured_len());
}

void test_protocore_handler_accessor()
{
    // The three arms are trampolines: the dispatcher gives them a connection index, and they turn that into the
    // namespace call. Thus an arm is not the entry itself, and the case checks that each has the effect of its entry.
    const ProtoHandler *h = (Telnet.proto_handler(protocore_telnet_span()), TelnetV.handler);
    TEST_ASSERT_NOT_NULL(h);
    TEST_ASSERT_NOT_NULL(h->on_accept);
    TEST_ASSERT_NOT_NULL(h->on_data);
    TEST_ASSERT_NOT_NULL(h->on_close);
    TEST_ASSERT_NULL(h->on_poll);

    tcp_capture_reset();
    h->on_accept(0);
    const embed_word via_handler = tcp_captured_len();
    TelnetV.slot = 0;
    Telnet.close(protocore_telnet_span());

    tcp_capture_reset();
    TelnetV.slot = 0;
    Telnet.accept(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT(tcp_captured_len(), via_handler);
}

// RFC 854: LF or NUL follows a CR. Another octet behind a CR is data of the same line.
void test_a_cr_with_another_octet_ends_no_line()
{
    TelnetV.slot = 0;
    Telnet.accept(protocore_telnet_span());
    push_str(0, "a\rb");
    TelnetV.slot = 0;
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_INT(0, g_cmd_count);
    push_str(0, "\r\n");
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_INT(1, g_cmd_count);
    TEST_ASSERT_EQUAL_STRING("ab", g_last_cmd);
}

// RFC 855: IAC IAC in a subnegotiation is one octet of its data. Only IAC SE ends it.
void test_a_doubled_iac_ends_no_subnegotiation()
{
    static const embed_u8 SEQUENCE[] = {IAC, 250, 24, IAC, IAC, 'x', '\n', IAC, 240, 'y', '\n'};
    TelnetV.slot = 0;
    Telnet.accept(protocore_telnet_span());
    push_bytes(0, SEQUENCE, EMBED_SIZEOF(SEQUENCE));
    TelnetV.slot = 0;
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_INT(1, g_cmd_count);
    TEST_ASSERT_EQUAL_STRING("y", g_last_cmd);
}

// The handler ends the connection on the last octet of a whole piece. The walk then reads no next piece.
void test_a_handler_that_ends_the_connection_at_the_end_of_a_piece()
{
    TelnetV.cb = end_cb;
    Telnet.on_command(protocore_telnet_span());
    TelnetV.slot = 0;
    Telnet.accept(protocore_telnet_span());
    for (embed_word sent = 0u; sent < PROTOCORE_TELNET_RX_CHUNK - 1u; sent++)
    {
        push_str(0, "x");
    }
    push_str(0, "\nmore\n");
    TelnetV.slot = 0;
    Telnet.rx(protocore_telnet_span());
    TEST_ASSERT_EQUAL_INT(1, g_cmd_count);
}

// The data arm and the close arm of the session layer do what the two entries do.
void test_the_session_layer_gives_data_and_the_close()
{
    Telnet.proto_handler(protocore_telnet_span());
    const ProtoHandler *const handler = TelnetV.handler;
    handler->on_accept(0);
    push_str(0, "hello\n");
    handler->on_data(0);
    TEST_ASSERT_EQUAL_STRING("hello", g_last_cmd);
    handler->on_close(0);
    Telnet.client_count(protocore_telnet_span());
    TEST_ASSERT_EQUAL_UINT8(0, TelnetV.u8);
}
