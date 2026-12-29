// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The data path of a TLS connection in the presentation layer. The handshake comes first. Then the protocol that ALPN
// selected gets each octet: HTTP/2, or HTTP/1.1. This suite takes the place of TLS, and owns the two ends of the wire.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "host_peer.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http2/h2_frame/h2_frame.h"
#include "network_drivers/presentation/http/http2/h2_server/h2_server.h"
#include "network_drivers/presentation/presentation.h"
#include "network_drivers/session/session.h"
#include "network_drivers/tls/tls.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "server/core/proto_handler/proto_handler.h"

#include <unity.h>

#define WIRE_MAX 1024u
#define SLOT 0u

static embed_u8 g_in[WIRE_MAX];
static embed_word g_in_len;
static embed_word g_in_off;
static embed_u8 g_out[WIRE_MAX];
static embed_word g_out_len;
static int g_handshake; // what the handshake gives: 1 for its end, 0 for more octets, -1 for a failure
static embed_bool g_established;
static embed_bool g_read_fails;
static embed_bool g_write_fails;
static const char *g_alpn;
static unsigned g_alpn_reads;
static TlsConn g_tls;

TlsConn *protocore_tls_conn_at(embed_u8 slot)
{
    (void)slot;
    return &g_tls;
}

const char *protocore_tls_alpn(embed_u8 slot)
{
    (void)slot;
    g_alpn_reads++;
    return g_alpn;
}

embed_bool protocore_tls_established(embed_u8 slot)
{
    (void)slot;
    return g_established;
}

int protocore_tls_handshake(embed_u8 slot)
{
    (void)slot;
    g_established = (embed_bool)(g_handshake > 0);
    return g_handshake;
}

int protocore_tls_read(embed_u8 slot, embed_u8 *buf, embed_word len)
{
    (void)slot;
    if (g_read_fails)
    {
        return -1;
    }
    const embed_word left = g_in_len - g_in_off;
    const embed_word take = left < len ? left : len;
    if (take > 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = g_in + g_in_off, .bytes = take);
    }
    g_in_off += take;
    return (int)take; // explicit cast: WIRE_MAX bounds the count
}

void protocore_tls_unread(embed_u8 slot, embed_word count)
{
    (void)slot;
    g_in_off -= count;
}

int protocore_tls_write(embed_u8 slot, const void *data, embed_word len)
{
    (void)slot;
    if (g_write_fails)
    {
        return -1;
    }
    TEST_ASSERT_TRUE(g_out_len + len <= WIRE_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_out + g_out_len, .src = data, .bytes = len);
    g_out_len += len;
    return (int)len; // explicit cast: WIRE_MAX bounds the count
}

void protocore_tls_conn_free(embed_u8 slot)
{
    (void)slot;
}

static void arrives(const void *octets, embed_word length)
{
    TEST_ASSERT_TRUE(g_in_len + length <= WIRE_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_in + g_in_len, .src = octets, .bytes = length);
    g_in_len += length;
}

static void data_event(void)
{
    HttpConn.proto_handler(protocore_http_conn_span());
    HttpConnV.handler->on_data(SLOT);
}

static embed_bool connection_is_open(void)
{
    return (embed_bool)(EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                                   .word = &conn_pool[SLOT].state) == CONN_ACTIVE);
}

// Whether the output has a frame of this type.
static embed_bool frame_went_out(embed_u8 type)
{
    for (embed_word at = 0u; at + H2_FRAME_HEADER_LEN <= g_out_len;)
    {
        H2FrameV.parse_args.buf = g_out + at;
        H2FrameV.parse_args.len = H2_FRAME_HEADER_LEN;
        H2Frame.parse_header(EMBED_NULL);
        if (H2FrameV.header.type == type)
        {
            return EMBED_TRUE;
        }
        at += H2_FRAME_HEADER_LEN + H2FrameV.header.length;
    }
    return EMBED_FALSE;
}

void setUp(void)
{
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    protocore_net_host_reset();
    conn_pool[SLOT].pcb = protocore_net_host_pcb();
    conn_pool[SLOT].tls = 1u;
    ConnPoolV.slot = SLOT;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
    g_in_len = 0u;
    g_in_off = 0u;
    g_out_len = 0u;
    g_handshake = 1;
    g_established = EMBED_FALSE;
    g_read_fails = EMBED_FALSE;
    g_write_fails = EMBED_FALSE;
    g_alpn = "h2";
    g_alpn_reads = 0u;
    g_tls.state = TLS_CONN_DONE;
    HttpConn.proto_handler(protocore_http_conn_span());
    HttpConnV.handler->on_accept(SLOT);
}

void tearDown(void)
{
}

// The handshake takes the first octets. With more of them to come, no protocol runs. A failure ends the connection.
void test_no_protocol_runs_before_the_end_of_the_handshake(void)
{
    g_handshake = 0;
    data_event();
    TEST_ASSERT_TRUE(connection_is_open());
    TEST_ASSERT_EQUAL_UINT(0u, g_alpn_reads);
    TEST_ASSERT_EQUAL_UINT8(0u, http_h2[SLOT]);
    g_handshake = -1;
    data_event();
    TEST_ASSERT_FALSE(connection_is_open());
}

// RFC 9113 sec 3.2: a client that selects "h2" with ALPN gets HTTP/2. The engine sends its SETTINGS, takes a request,
// and frames each answer. The check of ALPN runs one time for a connection.
void test_alpn_h2_starts_the_engine(void)
{
    static const embed_u8 SETTINGS[H2_FRAME_HEADER_LEN] = {0, 0, 0, H2_SETTINGS, 0, 0, 0, 0, 0};
    // The indexed fields of RFC 7541 Appendix A: ":method: GET", ":scheme: https" and ":path: /".
    static const embed_u8 HEADERS[H2_FRAME_HEADER_LEN + 3u] = {
        0, 0, 3, H2_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 0, 0, 0, 1, 0x82, 0x87, 0x84};
    arrives(H2_PREFACE, H2_PREFACE_LEN);
    arrives(SETTINGS, EMBED_SIZEOF(SETTINGS));
    data_event();
    TEST_ASSERT_EQUAL_UINT8(1u, http_h2[SLOT]);
    TEST_ASSERT_EQUAL_PTR(&protocore_h2_resp_sink, http_resp_sink[SLOT]);
    TEST_ASSERT_TRUE(frame_went_out(H2_SETTINGS));
    arrives(HEADERS, EMBED_SIZEOF(HEADERS));
    data_event();
    TEST_ASSERT_EQUAL_UINT(1u, g_alpn_reads);
    TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[SLOT].parse_state);
    TEST_ASSERT_EQUAL_STRING("GET", http_pool[SLOT].method);
    TEST_ASSERT_TRUE(connection_is_open());
    // The next connection on this entry is HTTP/1.1 until its own ALPN.
    HttpConnV.handler->on_accept(SLOT);
    TEST_ASSERT_EQUAL_UINT8(0u, http_h2[SLOT]);
    TEST_ASSERT_NULL(http_resp_sink[SLOT]);
}

// RFC 9113 sec 5.4.1: "After sending the GOAWAY frame for an error condition, the endpoint MUST close the TCP
// connection."
void test_a_connection_error_of_http2_closes_the_connection(void)
{
    arrives("GET / HTTP/1.1\r\n\r\n", 18u); // no preface of HTTP/2
    data_event();
    TEST_ASSERT_TRUE(frame_went_out(H2_GOAWAY));
    TEST_ASSERT_FALSE(connection_is_open());
}

// A frame that TLS does not take leaves the two ends out of step. Thus the connection closes.
void test_a_frame_that_cannot_go_out_closes_the_connection(void)
{
    g_write_fails = EMBED_TRUE;
    data_event();
    TEST_ASSERT_EQUAL_INT(TLS_CONN_FAILED, (int)g_tls.state);
    TEST_ASSERT_FALSE(connection_is_open());
}

// Another protocol, and no protocol at all, are HTTP/1.1. The octets behind a request stay for the next one, and a
// record that does not open ends the connection.
void test_each_other_protocol_is_http1(void)
{
    static const char REQUEST[] = "GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b";
    static const char *const NAMES[2] = {"http/1.1", EMBED_NULL};
    for (unsigned at = 0u; at < 2u; at++)
    {
        setUp();
        g_alpn = NAMES[at];
        arrives(REQUEST, EMBED_SIZEOF(REQUEST) - 1u);
        data_event();
        TEST_ASSERT_EQUAL_UINT8(0u, http_h2[SLOT]);
        TEST_ASSERT_NULL(http_resp_sink[SLOT]);
        TEST_ASSERT_EQUAL_INT(PARSE_COMPLETE, (int)http_pool[SLOT].parse_state);
        TEST_ASSERT_EQUAL_STRING("/a", http_pool[SLOT].path);
        TEST_ASSERT_EQUAL_UINT(6u, g_in_len - g_in_off);
        data_event(); // the request waits for its answer
        TEST_ASSERT_EQUAL_UINT(6u, g_in_len - g_in_off);
        HttpConnV.slot = SLOT;
        HttpConn.reset(protocore_http_conn_span());
        g_read_fails = EMBED_TRUE;
        data_event();
        TEST_ASSERT_FALSE(connection_is_open());
    }
}

// The end of a TLS connection gives its context back, and the request state is new.
void test_a_close_event_clears_the_request(void)
{
    http_pool[SLOT].parse_state = PARSE_COMPLETE;
    HttpConnV.handler->on_close(SLOT);
    TEST_ASSERT_EQUAL_INT(PARSE_METHOD, (int)http_pool[SLOT].parse_state);
}
