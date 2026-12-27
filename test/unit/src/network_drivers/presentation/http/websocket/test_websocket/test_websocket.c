// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/base64/base64.h"
#include "network_drivers/presentation/http/websocket/websocket.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "src/sha1.h"

#include "rx_feed.h"
#include <unity.h>

static uint8_t inflate_work[16]; // the borrow an entry takes; Inflate never reads it

static uint8_t base64_work[16]; // the borrow an entry takes; Base64 never reads it

EMBED_ALIGN(IDEMIP_ALIGN) static uint8_t tw[4096]; // the borrow every namespace call in this suite runs out of

// The SHA-1 digest of a whole message
static void sha1_of(const uint8_t *msg, embed_word len, uint8_t *out)
{
    sha1.begin(tw);
    sha1.take(tw, msg, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = sha1.finish(tw), .bytes = IDEMIP_SHA1_LEN);
}

#if PROTOCORE_ENABLE_WS_DEFLATE
#include "network_drivers/presentation/codec/deflate/deflate/deflate.h"
#include "network_drivers/presentation/codec/inflate/inflate.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "server/core/worker/worker.h"

// The largest single scratch allocation the plaintext arena will still serve.
//
// capacity() is the arena's nominal extent and used() counts only the scratch end, but the arena
// also carries every persistent borrow the modules took at startup - so neither figure, nor their
// difference, is what is allocatable. A bisection finds the real one. Each take in it goes back at
// once, and the bisection makes no assumption about how much the modules took.
static embed_word ws_scratch_available(void)
{
    embed_word lo = 0;
    embed_word hi = protocore_plain_guard()->buf_available();
    while (lo < hi)
    {
        embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *p = protocore_plain_guard()->temporary_buf_alloc(mid, protocore_plain_owner());
        protocore_plain_guard()->buf_release(p, protocore_plain_owner());
        if (p != NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}
#endif

static embed_word build_frame(uint8_t *dst, WsOpcode opcode, embed_bool fin, const uint8_t *payload,
                              uint16_t payload_len, embed_bool masked)
{
    embed_word pos = 0;
    dst[pos++] = (fin ? 0x80u : 0x00u) | (uint8_t)opcode;

    uint8_t mask_bit = masked ? 0x80u : 0x00u;
    if (payload_len <= 125)
    {
        dst[pos++] = mask_bit | (uint8_t)payload_len;
    }
    else
    {
        dst[pos++] = mask_bit | 126u;
        dst[pos++] = (uint8_t)(payload_len >> 8);
        dst[pos++] = (uint8_t)(payload_len);
    }

    if (masked)
    {
        dst[pos++] = 0;
        dst[pos++] = 0;
        dst[pos++] = 0;
        dst[pos++] = 0;
    }

    if (payload && payload_len > 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (dst + pos), .src = (payload), .bytes = (payload_len));
        pos += payload_len;
    }
    return pos;
}

void setUp()
{
    Ws.init(protocore_ws_span());
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (uint8_t)i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].pcb = protocore_net_host_pcb();
    }
}

void tearDown()
{
}

void test_sha1_empty_string()
{
    uint8_t digest[IDEMIP_SHA1_LEN];
    sha1_of((const uint8_t *)"", 0, digest);
    const uint8_t expected[IDEMIP_SHA1_LEN] = {0xDA, 0x39, 0xA3, 0xEE, 0x5E, 0x6B, 0x4B, 0x0D, 0x32, 0x55,
                                               0xBF, 0xEF, 0x95, 0x60, 0x18, 0x90, 0xAF, 0xD8, 0x07, 0x09};
    TEST_ASSERT_EQUAL_MEMORY(expected, digest, IDEMIP_SHA1_LEN);
}

void test_sha1_abc()
{
    uint8_t digest[IDEMIP_SHA1_LEN];
    sha1_of((const uint8_t *)"abc", 3, digest);
    const uint8_t expected[IDEMIP_SHA1_LEN] = {0xA9, 0x99, 0x3E, 0x36, 0x47, 0x06, 0x81, 0x6A, 0xBA, 0x3E,
                                               0x25, 0x71, 0x78, 0x50, 0xC2, 0x6C, 0x9C, 0xD0, 0xD8, 0x9D};
    TEST_ASSERT_EQUAL_MEMORY(expected, digest, IDEMIP_SHA1_LEN);
}

void test_sha1_rfc6455_handshake_key()
{

    const char *input = "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    uint8_t digest[IDEMIP_SHA1_LEN];
    sha1_of((const uint8_t *)input, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (input), .cap = MMGR_CARCER_MAX),
            digest);

    const uint8_t expected[IDEMIP_SHA1_LEN] = {0xB3, 0x7A, 0x4F, 0x2C, 0xC0, 0x62, 0x4F, 0x16, 0x90, 0xF6,
                                               0x46, 0x06, 0xCF, 0x38, 0x59, 0x45, 0xB2, 0xBE, 0xC4, 0xEA};
    TEST_ASSERT_EQUAL_MEMORY(expected, digest, IDEMIP_SHA1_LEN);
}

void test_sha1_different_inputs_different_digests()
{
    uint8_t d1[IDEMIP_SHA1_LEN], d2[IDEMIP_SHA1_LEN];
    sha1_of((const uint8_t *)"abc", 3, d1);
    sha1_of((const uint8_t *)"abd", 3, d2);
    TEST_ASSERT_NOT_EQUAL(
        0, ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (d1), .other = (d2), .bytes = (IDEMIP_SHA1_LEN))));
}

void test_base64_encode_one_byte()
{
    const uint8_t src[] = {0x4D};
    char out[8] = {0};
    Base64V.encode_args.src = src;
    Base64V.encode_args.src_len = 1;
    Base64V.encode_args.dst = out;
    Base64.encode(base64_work);
    TEST_ASSERT_EQUAL_STRING("TQ==", out);
}

void test_base64_encode_two_bytes()
{
    const uint8_t src[] = {0x4D, 0x61};
    char out[8] = {0};
    Base64V.encode_args.src = src;
    Base64V.encode_args.src_len = 2;
    Base64V.encode_args.dst = out;
    Base64.encode(base64_work);
    TEST_ASSERT_EQUAL_STRING("TWE=", out);
}

void test_base64_encode_three_bytes()
{
    const uint8_t src[] = {0x4D, 0x61, 0x6E};
    char out[8] = {0};
    Base64V.encode_args.src = src;
    Base64V.encode_args.src_len = 3;
    Base64V.encode_args.dst = out;
    Base64.encode(base64_work);
    TEST_ASSERT_EQUAL_STRING("TWFu", out);
}

void test_base64_encode_ws_accept_key()
{
    const uint8_t digest[IDEMIP_SHA1_LEN] = {0xB3, 0x7A, 0x4F, 0x2C, 0xC0, 0x62, 0x4F, 0x16, 0x90, 0xF6,
                                             0x46, 0x06, 0xCF, 0x38, 0x59, 0x45, 0xB2, 0xBE, 0xC4, 0xEA};
    char out[32] = {0};
    Base64V.encode_args.src = digest;
    Base64V.encode_args.src_len = IDEMIP_SHA1_LEN;
    Base64V.encode_args.dst = out;
    Base64.encode(base64_work);
    TEST_ASSERT_EQUAL_STRING("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", out);
}

void test_base64_decode_one_byte()
{
    uint8_t dst[4] = {0};
    Base64V.decode_args.src = "TQ==";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    embed_word n = Base64V.n;
    TEST_ASSERT_EQUAL(1, (int)n);
    TEST_ASSERT_EQUAL(0x4D, (int)dst[0]);
}

void test_base64_decode_two_bytes()
{
    uint8_t dst[4] = {0};
    Base64V.decode_args.src = "TWE=";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    embed_word n = Base64V.n;
    TEST_ASSERT_EQUAL(2, (int)n);
    TEST_ASSERT_EQUAL(0x4D, (int)dst[0]);
    TEST_ASSERT_EQUAL(0x61, (int)dst[1]);
}

void test_base64_decode_three_bytes()
{
    uint8_t dst[4] = {0};
    Base64V.decode_args.src = "TWFu";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    embed_word n = Base64V.n;
    TEST_ASSERT_EQUAL(3, (int)n);
    TEST_ASSERT_EQUAL(0x4D, (int)dst[0]);
    TEST_ASSERT_EQUAL(0x61, (int)dst[1]);
    TEST_ASSERT_EQUAL(0x6E, (int)dst[2]);
}

void test_base64_decode_ws_accept_key()
{
    uint8_t dst[IDEMIP_SHA1_LEN + 4] = {0};
    Base64V.decode_args.src = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    embed_word n = Base64V.n;
    TEST_ASSERT_EQUAL(IDEMIP_SHA1_LEN, (int)n);
    const uint8_t expected[IDEMIP_SHA1_LEN] = {0xB3, 0x7A, 0x4F, 0x2C, 0xC0, 0x62, 0x4F, 0x16, 0x90, 0xF6,
                                               0x46, 0x06, 0xCF, 0x38, 0x59, 0x45, 0xB2, 0xBE, 0xC4, 0xEA};
    TEST_ASSERT_EQUAL_MEMORY(expected, dst, IDEMIP_SHA1_LEN);
}

void test_base64_round_trip()
{
    const uint8_t src[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98};
    char encoded[24] = {0};
    uint8_t decoded[16] = {0};
    Base64V.encode_args.src = src;
    Base64V.encode_args.src_len = sizeof(src);
    Base64V.encode_args.dst = encoded;
    Base64.encode(base64_work);
    Base64V.decode_args.src = encoded;
    Base64V.decode_args.dst = decoded;
    Base64V.decode_args.dst_cap = sizeof(decoded);
    Base64.decode(base64_work);
    embed_word n = Base64V.n;
    TEST_ASSERT_EQUAL((int)sizeof(src), (int)n);
    TEST_ASSERT_EQUAL_MEMORY(src, decoded, sizeof(src));
}

void test_base64_decode_rejects_misplaced_padding()
{
    uint8_t dst[8] = {0};
    Base64V.decode_args.src = "A=BC";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL(0, (int)Base64V.n);
    Base64V.decode_args.src = "AB=C";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL(0, (int)Base64V.n);
    Base64V.decode_args.src = "=BCD";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL(0, (int)Base64V.n);
    Base64V.decode_args.src = "TWE=TWFu";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL(0, (int)Base64V.n);
    Base64V.decode_args.src = "TWF";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL(0, (int)Base64V.n);

    Base64V.decode_args.src = "TQ==";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL(1, (int)Base64V.n);
    Base64V.decode_args.src = "TWE=";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL(2, (int)Base64V.n);
}

void test_base64_decode_respects_capacity()
{

    uint8_t dst[2] = {0};
    Base64V.decode_args.src = "TWFu";
    Base64V.decode_args.dst = dst;
    Base64V.decode_args.dst_cap = sizeof(dst);
    Base64.decode(base64_work);
    embed_word n = Base64V.n;
    TEST_ASSERT_EQUAL(0, (int)n);

    uint8_t dst3[3] = {0};
    Base64V.decode_args.src = "TWFu";
    Base64V.decode_args.dst = dst3;
    Base64V.decode_args.dst_cap = sizeof(dst3);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL(3, (int)Base64V.n);
}

void test_ws_pool_size()
{
    TEST_ASSERT_EQUAL(2, MAX_WS_CONNS);
}

void test_ws_ids_match_indices_after_init()
{
    for (int i = 0; i < MAX_WS_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(i, (int)ws_pool[i].ws_id);
    }
}

void test_ws_all_inactive_after_init()
{
    for (int i = 0; i < MAX_WS_CONNS; i++)
    {
        TEST_ASSERT_FALSE(ws_pool[i].active);
    }
}

void test_ws_alloc_returns_non_null()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    TEST_ASSERT_NOT_NULL(WsV.found);
}

void test_ws_alloc_sets_active()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_TRUE(ws->active);
}

void test_ws_alloc_sets_slot_id()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_EQUAL(0, (int)ws->slot_id);
}

void test_ws_alloc_sets_parse_state_header1()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_EQUAL(WS_HEADER1, ws->parse_state);
}

void test_ws_alloc_pool_full_returns_null()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    TEST_ASSERT_NOT_NULL(WsV.found);
    WsV.slot = 1;
    Ws.alloc(protocore_ws_span());
    TEST_ASSERT_NOT_NULL(WsV.found);
    WsV.slot = 2;
    Ws.alloc(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
}

void test_ws_active_reflects_pool_state()
{
    WsV.ws_id = 0;
    Ws.active(protocore_ws_span());
    TEST_ASSERT_FALSE(WsV.ok);
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsV.ws_id = 0;
    Ws.active(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    WsV.ws_id = (uint8_t)MAX_WS_CONNS;
    Ws.active(protocore_ws_span());
    TEST_ASSERT_FALSE(WsV.ok);
}

void test_ws_payload_returns_buf_or_null()
{
    WsV.ws_id = 0;
    Ws.payload_of(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.text);
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    WsV.ws_id = 0;
    Ws.payload_of(protocore_ws_span());
    TEST_ASSERT_EQUAL_PTR((const char *)ws->buf, WsV.text);
    WsV.ws_id = (uint8_t)MAX_WS_CONNS;
    Ws.payload_of(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.text);
}

void test_ws_find_returns_correct_conn()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *allocated = WsV.found;
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    WsConn *found = WsV.found;
    TEST_ASSERT_NOT_NULL(found);
    TEST_ASSERT_EQUAL_PTR(allocated, found);
}

void test_ws_find_returns_null_when_empty()
{
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
}

void test_ws_find_returns_null_for_different_slot()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 1;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
}

void test_ws_find_after_both_slots_allocated()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 1;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NOT_NULL(WsV.found);
    WsV.slot = 1;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NOT_NULL(WsV.found);
}

void test_ws_free_deactivates_slot()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 0;
    Ws.free(protocore_ws_span());
    TEST_ASSERT_FALSE(ws_pool[0].active);
}

void test_ws_free_restores_ws_id()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 0;
    Ws.free(protocore_ws_span());
    TEST_ASSERT_EQUAL(0, (int)ws_pool[0].ws_id);
}

void test_ws_free_makes_slot_findable_as_null()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 0;
    Ws.free(protocore_ws_span());
    WsV.slot = 0;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
}

void test_ws_free_nop_on_unallocated()
{
    WsV.slot = 2;
    Ws.free(protocore_ws_span());
    TEST_ASSERT_FALSE(ws_pool[0].active);
    TEST_ASSERT_FALSE(ws_pool[1].active);
    TEST_PASS();
}

void test_ws_free_skips_active_slot_with_different_id()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 1;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 1;
    Ws.free(protocore_ws_span());
    TEST_ASSERT_TRUE(ws_pool[0].active);
    WsV.slot = 1;
    Ws.find(protocore_ws_span());
    TEST_ASSERT_NULL(WsV.found);
}

void test_ws_alloc_after_free_succeeds()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsV.slot = 0;
    Ws.free(protocore_ws_span());
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    TEST_ASSERT_TRUE(ws->active);
    TEST_ASSERT_EQUAL(0, (int)ws->slot_id);
}

// RFC 6455 sec 6.2: "Incoming data MUST be parsed as WebSocket frames as defined in Section 5.2."
void test_ws_parse_text_frame_sets_ready()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const uint8_t payload[] = {'H', 'i'};
    uint8_t frame[12];
    embed_word flen = build_frame(frame, WS_OP_TEXT, EMBED_TRUE, payload, 2, EMBED_TRUE);
    push_bytes(0, frame, flen);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
}

// RFC 6455 sec 5.4: "Clients and servers MUST support receiving both fragmented and unfragmented messages."
void test_ws_parse_payload_stored_correctly()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const char *text = "Hello";
    uint8_t frame[16];
    embed_word flen = build_frame(
        frame, WS_OP_TEXT, EMBED_TRUE, (const uint8_t *)text,
        (uint16_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX), EMBED_TRUE);
    push_bytes(0, frame, flen);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL(5, (int)ws->payload_len);
    TEST_ASSERT_EQUAL_STRING("Hello", (const char *)ws->buf);
}

void test_ws_parse_binary_frame_sets_ready()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const uint8_t payload[] = {0x01, 0x02, 0x03};
    uint8_t frame[16];
    embed_word flen = build_frame(frame, WS_OP_BINARY, EMBED_TRUE, payload, 3, EMBED_TRUE);
    push_bytes(0, frame, flen);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL(WS_OP_BINARY, ws->opcode);
    TEST_ASSERT_EQUAL(3, (int)ws->payload_len);
    TEST_ASSERT_EQUAL(0x01, (int)ws->buf[0]);
    TEST_ASSERT_EQUAL(0x02, (int)ws->buf[1]);
    TEST_ASSERT_EQUAL(0x03, (int)ws->buf[2]);
}

// RFC 6455 sec 5.1: "The server MUST close the connection upon receiving a frame that is not masked."
void test_ws_parse_zero_length_unmasked_frame()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[2] = {0x81, 0x00};
    push_bytes(0, frame, 2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

void test_ws_parse_zero_length_masked_frame()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[6] = {0x81, 0x80, 0x00, 0x00, 0x00, 0x00};
    push_bytes(0, frame, 6);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL(0, (int)ws->payload_len);
}

// RFC 6455 sec 5.1: "The server MUST close the connection upon receiving a frame that is not masked."
void test_ws_reject_unmasked_data_frame()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[5] = {0x81, 0x03, 'a', 'b', 'c'};
    push_bytes(0, frame, 5);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 5.2: "If an unknown opcode is received, the receiving endpoint MUST _Fail the WebSocket Connection_."
void test_ws_reject_reserved_opcode()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[2] = {0x83, 0x80};
    push_bytes(0, frame, 2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 5.5: "All control frames MUST have a payload length of 125 bytes or less and MUST NOT be fragmented."
//
// RFC 6455 sec 5.4: "Control frames themselves MUST NOT be fragmented."
void test_ws_reject_fragmented_control_frame()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[2] = {0x09, 0x80};
    push_bytes(0, frame, 2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 5.5: "All control frames MUST have a payload length of 125 bytes or less and MUST NOT be fragmented."
void test_ws_reject_oversized_control_frame()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[2] = {0x89, (uint8_t)(0x80u | 126u)};
    push_bytes(0, frame, 2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

void test_ws_parse_16bit_length_frame()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    static uint8_t payload[130];
    for (int i = 0; i < 130; i++)
    {
        payload[i] = (uint8_t)(i & 0xFF);
    }

    static uint8_t frame[142];
    embed_word flen = build_frame(frame, WS_OP_BINARY, EMBED_TRUE, payload, 130, EMBED_TRUE);

    push_bytes(0, frame, flen);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL(130, (int)ws->payload_len);
    TEST_ASSERT_EQUAL(0, (int)ws->buf[0]);
    TEST_ASSERT_EQUAL(129 & 0xFF, (int)ws->buf[129]);
}

// RFC 6455 sec 5.2: "If a nonzero value is received and none of the negotiated extensions defines the meaning of such a
// nonzero value, the receiving endpoint MUST _Fail the WebSocket Connection_."
void test_ws_parse_rsv1_set_closes_protocol()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[2] = {0xC1, 0x00};
    push_bytes(0, frame, 2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 5.2: "If a nonzero value is received and none of the negotiated extensions defines the meaning of such a
// nonzero value, the receiving endpoint MUST _Fail the WebSocket Connection_."
//
// RFC 6455 sec 5.2: "MUST be 0 unless an extension is negotiated that defines meanings for non-zero values."
void test_ws_parse_rsv2_set_closes_protocol()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[2] = {0xA1, 0x00};
    push_bytes(0, frame, 2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 5.2: "If a nonzero value is received and none of the negotiated extensions defines the meaning of such a
// nonzero value, the receiving endpoint MUST _Fail the WebSocket Connection_."
void test_ws_parse_rsv3_set_closes_protocol()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[2] = {0x91, 0x00};
    push_bytes(0, frame, 2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 10.4: "Implementations that have implementation- and/or platform-specific limitations regarding the
// frame size or total message size after reassembly from multiple frames MUST protect themselves against exceeding
// those limits."
void test_ws_parse_64bit_length_closes_too_big()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[10] = {0x81, 0xFF, 0, 0, 0, 0, 0, 0, 0, 1};
    push_bytes(0, frame, sizeof(frame));
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 10.4: "Implementations that have implementation- and/or platform-specific limitations regarding the
// frame size or total message size after reassembly from multiple frames MUST protect themselves against exceeding
// those limits."
void test_ws_parse_oversized_16bit_length_closes_too_big()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    uint16_t big_len = (uint16_t)WS_FRAME_SIZE + 1;
    uint8_t frame[4] = {0x81, 0xFE, (uint8_t)(big_len >> 8), (uint8_t)(big_len)};
    push_bytes(0, frame, sizeof(frame));
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

void test_ws_fragment_start_waits_for_continuation()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[8] = {0x01, 0x82, 0, 0, 0, 0, 'H', 'i'};
    push_bytes(0, frame, sizeof(frame));
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_NOT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_NOT_EQUAL(WS_ERROR, ws->parse_state);
    TEST_ASSERT_TRUE(ws->fragmenting);
}

// RFC 6455 sec 5.4: "Clients and servers MUST support receiving both fragmented and unfragmented messages."
void test_ws_fragmented_message_reassembled()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    uint8_t f1[16], f2[16];
    embed_word n1 = build_frame(f1, WS_OP_TEXT, EMBED_FALSE, (const uint8_t *)"He", 2, EMBED_TRUE);
    embed_word n2 = build_frame(f2, WS_OP_CONTINUATION, EMBED_TRUE, (const uint8_t *)"llo", 3, EMBED_TRUE);

    push_bytes(0, f1, n1);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_TRUE(ws->fragmenting);

    push_bytes(0, f2, n2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL(WS_OP_TEXT, ws->opcode);
    TEST_ASSERT_EQUAL(5, (int)ws->payload_len);
    TEST_ASSERT_EQUAL_MEMORY("Hello", ws->buf, 5);
}

// RFC 6455 sec 5.4: "An endpoint MUST be capable of handling control frames in the middle of a fragmented message."
void test_ws_control_frame_interleaved_in_fragments()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    uint8_t f1[16], pf[16], f2[16];
    embed_word n1 = build_frame(f1, WS_OP_TEXT, EMBED_FALSE, (const uint8_t *)"He", 2, EMBED_TRUE);
    embed_word np = build_frame(pf, WS_OP_PING, EMBED_TRUE, (const uint8_t *)"x", 1, EMBED_TRUE);
    embed_word n2 = build_frame(f2, WS_OP_CONTINUATION, EMBED_TRUE, (const uint8_t *)"llo", 3, EMBED_TRUE);

    push_bytes(0, f1, n1);
    push_bytes(0, pf, np);
    push_bytes(0, f2, n2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL(WS_OP_TEXT, ws->opcode);
    TEST_ASSERT_EQUAL(5, (int)ws->payload_len);
    TEST_ASSERT_EQUAL_MEMORY("Hello", ws->buf, 5);
}

// RFC 6455 sec 10.4: "Implementations that have implementation- and/or platform-specific limitations regarding the
// frame size or total message size after reassembly from multiple frames MUST protect themselves against exceeding
// those limits."
void test_ws_fragment_accumulation_overflow_rejected()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    static uint8_t payload[WS_FRAME_SIZE];
    static uint8_t frame[WS_FRAME_SIZE + 8];
    for (int i = 0; i < WS_FRAME_SIZE; i++)
    {
        payload[i] = (uint8_t)(i & 0xFF);
    }

    embed_word n1 = build_frame(frame, WS_OP_TEXT, EMBED_FALSE, payload, (uint16_t)WS_FRAME_SIZE, EMBED_TRUE);
    push_bytes(0, frame, n1);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_TRUE(ws->fragmenting);
    TEST_ASSERT_NOT_EQUAL(WS_ERROR, ws->parse_state);

    uint8_t one = 'x';
    embed_word n2 = build_frame(frame, WS_OP_CONTINUATION, EMBED_TRUE, &one, 1, EMBED_TRUE);
    push_bytes(0, frame, n2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 5.4: "The fragments of one message MUST NOT be interleaved between the fragments of another message
// unless an extension has been negotiated that can interpret the interleaving."
void test_ws_continuation_without_start_rejected()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[8] = {0x80, 0x82, 0, 0, 0, 0, 'H', 'i'};
    push_bytes(0, frame, sizeof(frame));
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

// RFC 6455 sec 5.4: "The fragments of one message MUST NOT be interleaved between the fragments of another message
// unless an extension has been negotiated that can interpret the interleaving."
void test_ws_new_data_frame_during_fragmentation_rejected()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    uint8_t f1[16], f2[16];
    embed_word n1 = build_frame(f1, WS_OP_TEXT, EMBED_FALSE, (const uint8_t *)"He", 2, EMBED_TRUE);

    embed_word n2 = build_frame(f2, WS_OP_TEXT, EMBED_TRUE, (const uint8_t *)"llo", 3, EMBED_TRUE);
    push_bytes(0, f1, n1);
    push_bytes(0, f2, n2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

void test_ws_parse_ping_auto_pong_resets_frame()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[10] = {0x89, 0x84, 0, 0, 0, 0, 'p', 'i', 'n', 'g'};
    push_bytes(0, frame, sizeof(frame));
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());

    TEST_ASSERT_EQUAL(WS_HEADER1, ws->parse_state);
}

void test_ws_parse_pong_silently_ignored()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[8] = {0x8A, 0x82, 0, 0, 0, 0, 0, 0};
    push_bytes(0, frame, sizeof(frame));
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_HEADER1, ws->parse_state);
}

void test_ws_parse_close_marks_ws_closed()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[8] = {0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE8};
    push_bytes(0, frame, sizeof(frame));
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_CLOSED, ws->parse_state);
}

// The server sent a Close frame with this code, and it takes no more frames.
static void close_code_is(uint16_t code)
{
    const uint8_t *const wire = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_size_t(4u, tcp_captured_len());
    TEST_ASSERT_EQUAL_HEX8(0x88, wire[0]);
    TEST_ASSERT_EQUAL_HEX8(0x02, wire[1]);
    TEST_ASSERT_EQUAL_UINT16(code, (uint16_t)((wire[2] << 8) | wire[3]));
}

// RFC 6455 sec 5.5.1: "If there is a body, the first two bytes of the body MUST be a 2-byte unsigned integer (in
// network byte order) representing a status code with value /code/ defined in Section 7.4."
//
// RFC 6455 sec 5.5.1: "If an endpoint receives a Close frame and did not previously send a Close frame, the endpoint
// MUST send a Close frame in response."
//
// RFC 6455 sec 7.4.1: "1005 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
//
// RFC 6455 sec 7.4.1: "1006 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
//
// RFC 6455 sec 7.4.1: "1015 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
void test_ws_close_answer_has_the_code_of_the_body(void)
{
    static const struct
    {
        uint8_t body[5];
        uint8_t length;
        uint16_t answer;
    } CASES[] = {
        {{0}, 0u, 1000u},
        {{0x03, 0xE9}, 2u, 1001u},                // 1001 goes back
        {{0x0F, 0xA0, 'b', 'y', 'e'}, 5u, 4000u}, // a code of an application
        {{0x03}, 1u, 1002u},                      // half a code
        {{0x03, 0xE7}, 2u, 1002u},                // 999
        {{0x03, 0xED}, 2u, 1002u},                // 1005
        {{0x03, 0xEE}, 2u, 1002u},                // 1006
        {{0x03, 0xF7}, 2u, 1002u},                // 1015
        {{0x13, 0x88}, 2u, 1002u},                // 5000
        {{0x03, 0xE8, 0xC3, 0x28}, 4u, 1007u},    // a reason that is not UTF-8
    };
    for (embed_word index = 0u; index < sizeof(CASES) / sizeof(CASES[0]); index++)
    {
        Ws.init(protocore_ws_span());
        WsV.slot = 0;
        Ws.alloc(protocore_ws_span());
        WsConn *ws = WsV.found;
        uint8_t frame[16];
        const embed_word whole =
            build_frame(frame, WS_OP_CLOSE, EMBED_TRUE, CASES[index].body, CASES[index].length, EMBED_TRUE);
        tcp_capture_reset();
        push_bytes(0, frame, whole);
        WsV.conn = ws;
        Ws.parse(protocore_ws_span());
        TEST_ASSERT_EQUAL(WS_CLOSED, ws->parse_state);
        close_code_is(CASES[index].answer);
    }
    tcp_capture_disable();
}

void test_ws_parse_stops_at_frame_ready()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const uint8_t p[] = {'A'};
    uint8_t f1[8], f2[8];
    embed_word l1 = build_frame(f1, WS_OP_TEXT, EMBED_TRUE, p, 1, EMBED_TRUE);
    embed_word l2 = build_frame(f2, WS_OP_TEXT, EMBED_TRUE, p, 1, EMBED_TRUE);

    push_bytes(0, f1, l1);
    push_bytes(0, f2, l2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());

    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
}

// RFC 6455 sec 7.1.7: "An endpoint MUST NOT continue to attempt to process data (including a responding Close frame)
// from the remote endpoint after being instructed to _Fail the WebSocket Connection_."
void test_ws_parse_stops_after_close()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    uint8_t close_frame[8] = {0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE8};
    const uint8_t p[] = {'z'};
    uint8_t next[8];
    embed_word nlen = build_frame(next, WS_OP_TEXT, EMBED_TRUE, p, 1, EMBED_TRUE);

    push_bytes(0, close_frame, sizeof(close_frame));
    push_bytes(0, next, nlen);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());

    TEST_ASSERT_EQUAL(WS_CLOSED, ws->parse_state);
}

void test_ws_reset_frame_clears_fields()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    ws->parse_state = WS_FRAME_READY;
    ws->payload_len = 10;
    ws->payload_idx = 10;
    ws->fin = EMBED_TRUE;
    ws->masked = EMBED_TRUE;
    ws->mask_key[0] = 0xAB;
    ws->buf[0] = 'X';
    ws->len64_count = 5;

    WsV.conn = ws;
    Ws.reset_frame(protocore_ws_span());

    TEST_ASSERT_EQUAL(WS_HEADER1, ws->parse_state);
    TEST_ASSERT_EQUAL(0, (int)ws->payload_len);
    TEST_ASSERT_EQUAL(0, (int)ws->payload_idx);
    TEST_ASSERT_FALSE(ws->fin);
    TEST_ASSERT_FALSE(ws->masked);
    TEST_ASSERT_EQUAL(0, (int)ws->mask_key[0]);
    TEST_ASSERT_EQUAL('\0', (char)ws->buf[0]);
}

void test_ws_feed_byte_unknown_parse_state_is_nop()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    ws->parse_state = (WsParseState)99;
    ws->payload_idx = 0;
    WsV.conn = ws;
    WsV.byte = 0x42;
    Ws.feed_byte(protocore_ws_span());
    TEST_ASSERT_EQUAL((WsParseState)99, ws->parse_state);
    TEST_ASSERT_EQUAL(0, (int)ws->payload_idx);
}

void test_ws_payload_ctl_buf_capacity_guard_direct()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    ws->opcode = WS_OP_PING;
    ws->parse_state = WS_PAYLOAD;
    ws->payload_len = 200;
    ws->payload_idx = sizeof(ws->ctl_buf) - 1;
    WsV.conn = ws;
    WsV.byte = 'X';
    Ws.feed_byte(protocore_ws_span());
    TEST_ASSERT_EQUAL(sizeof(ws->ctl_buf), (embed_word)ws->payload_idx);
    TEST_ASSERT_EQUAL('\0', (char)ws->ctl_buf[sizeof(ws->ctl_buf) - 1]);
}

void test_ws_payload_data_buf_capacity_guard_direct()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    ws->opcode = WS_OP_BINARY;
    ws->parse_state = WS_PAYLOAD;
    ws->msg_len = WS_FRAME_SIZE;
    ws->payload_len = 10;
    ws->payload_idx = 0;
    WsV.conn = ws;
    WsV.byte = 'Y';
    Ws.feed_byte(protocore_ws_span());
    TEST_ASSERT_EQUAL(1, (int)ws->payload_idx);
    TEST_ASSERT_EQUAL('\0', (char)ws->buf[WS_FRAME_SIZE]);
}

// RFC 6455 sec 6.2: "A server MUST remove masking for data frames received from a client as described in Section 5.3."
void test_ws_parse_mask_applied_correctly()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;

    uint8_t frame[8] = {0x81, 0x81, 0x37, 0xFA, 0x21, 0x3D, 0x7F};
    push_bytes(0, frame, sizeof(frame));
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL('H', (char)ws->buf[0]);
}

// RFC 6455 sec 8.1: "When an endpoint is to interpret a byte stream as UTF-8 but finds that the byte stream is not, in
// fact, a valid UTF-8 stream, that endpoint MUST _Fail the WebSocket Connection_."
void test_ws_text_invalid_utf8_rejected()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const uint8_t bad[] = {0xC3, 0x28};
    uint8_t frame[16];
    embed_word n = build_frame(frame, WS_OP_TEXT, EMBED_TRUE, bad, 2, EMBED_TRUE);
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

void test_ws_text_valid_utf8_accepted()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const uint8_t ok[] = {'h', 0xC3, 0xA9, 'l', 'l', 'o'};
    uint8_t frame[16];
    embed_word n = build_frame(frame, WS_OP_TEXT, EMBED_TRUE, ok, (uint16_t)sizeof(ok), EMBED_TRUE);
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL((int)sizeof(ok), (int)ws->payload_len);
}

void test_ws_binary_arbitrary_bytes_accepted()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const uint8_t bin[] = {0xFF, 0xFE, 0x00, 0xC3, 0x28};
    uint8_t frame[16];
    embed_word n = build_frame(frame, WS_OP_BINARY, EMBED_TRUE, bin, (uint16_t)sizeof(bin), EMBED_TRUE);
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
}

void stress_ws_parse_reset_100_cycles()
{
    const char *text = "test";
    uint8_t frame[12];
    embed_word flen = build_frame(frame, WS_OP_TEXT, EMBED_TRUE, (const uint8_t *)text, 4, EMBED_TRUE);
    for (int i = 0; i < 100; i++)
    {
        WsV.slot = 0;
        Ws.alloc(protocore_ws_span());
        WsConn *ws = WsV.found;
        TEST_ASSERT_NOT_NULL_MESSAGE(ws, "alloc failed");
        push_bytes(0, frame, flen);
        WsV.conn = ws;
        Ws.parse(protocore_ws_span());
        TEST_ASSERT_EQUAL_MESSAGE(WS_FRAME_READY, ws->parse_state, "not FRAME_READY");
        TEST_ASSERT_EQUAL_STRING_MESSAGE(text, (const char *)ws->buf, "payload mismatch");
        WsV.slot = 0;
        Ws.free(protocore_ws_span());
        rx_reset(&conn_pool[0]);
    }
}

void stress_ws_alloc_free_pool_cycle()
{
    for (int cycle = 0; cycle < 50; cycle++)
    {
        WsV.slot = 0;
        Ws.alloc(protocore_ws_span());
        WsConn *w0 = WsV.found;
        WsV.slot = 1;
        Ws.alloc(protocore_ws_span());
        WsConn *w1 = WsV.found;
        TEST_ASSERT_NOT_NULL(w0);
        TEST_ASSERT_NOT_NULL(w1);
        WsV.slot = 2;
        Ws.alloc(protocore_ws_span());
        TEST_ASSERT_NULL(WsV.found);

        WsV.slot = 0;
        Ws.free(protocore_ws_span());
        WsV.slot = 0;
        Ws.alloc(protocore_ws_span());
        WsConn *w0b = WsV.found;
        TEST_ASSERT_NOT_NULL(w0b);
        TEST_ASSERT_EQUAL(0, (int)w0b->slot_id);

        WsV.slot = 0;
        Ws.free(protocore_ws_span());
        WsV.slot = 1;
        Ws.free(protocore_ws_span());
        TEST_ASSERT_FALSE(ws_pool[0].active);
        TEST_ASSERT_FALSE(ws_pool[1].active);
    }
}

void stress_ws_parse_incremental_byte_by_byte()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const char *text = "Incremental";
    uint8_t frame[20];
    embed_word flen = build_frame(
        frame, WS_OP_TEXT, EMBED_TRUE, (const uint8_t *)text,
        (uint16_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX), EMBED_TRUE);
    for (embed_word i = 0; i < flen; i++)
    {
        push_bytes(0, &frame[i], 1);
        WsV.conn = ws;
        Ws.parse(protocore_ws_span());
        if (i < flen - 1)
        {
            TEST_ASSERT_NOT_EQUAL_MESSAGE(WS_ERROR, ws->parse_state, "WS_ERROR during valid incremental parse");
        }
    }
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL_STRING(text, (const char *)ws->buf);
}

void stress_ws_parse_max_payload()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    static uint8_t payload[WS_FRAME_SIZE];
    static uint8_t frame[WS_FRAME_SIZE + 8];

    for (int i = 0; i < WS_FRAME_SIZE; i++)
    {
        payload[i] = (uint8_t)(i & 0xFF);
    }

    embed_word flen = build_frame(frame, WS_OP_BINARY, EMBED_TRUE, payload, (uint16_t)WS_FRAME_SIZE, EMBED_TRUE);
    push_bytes(0, frame, flen);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());

    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL((int)WS_FRAME_SIZE, (int)ws->payload_len);
    TEST_ASSERT_EQUAL(0, (int)ws->buf[0]);
    TEST_ASSERT_EQUAL((int)((WS_FRAME_SIZE - 1) & 0xFF), (int)ws->buf[WS_FRAME_SIZE - 1]);
    TEST_ASSERT_EQUAL('\0', (char)ws->buf[WS_FRAME_SIZE]);
}

void stress_ws_parse_two_consecutive_frames()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    const char *t1 = "first";
    const char *t2 = "second";
    uint8_t f1[16], f2[16];
    embed_word l1 =
        build_frame(f1, WS_OP_TEXT, EMBED_TRUE, (const uint8_t *)t1,
                    (uint16_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (t1), .cap = MMGR_CARCER_MAX), EMBED_TRUE);
    embed_word l2 =
        build_frame(f2, WS_OP_TEXT, EMBED_TRUE, (const uint8_t *)t2,
                    (uint16_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (t2), .cap = MMGR_CARCER_MAX), EMBED_TRUE);

    push_bytes(0, f1, l1);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL_STRING(t1, (const char *)ws->buf);

    WsV.conn = ws;
    Ws.reset_frame(protocore_ws_span());
    push_bytes(0, f2, l2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL_STRING(t2, (const char *)ws->buf);
}

#if PROTOCORE_ENABLE_WS_DEFLATE

void test_ws_permessage_deflate_inbound()
{

    static const uint8_t comp[] = {242, 72, 205, 201, 201, 215, 81, 8, 207, 47, 202, 73, 81, 4, 0};
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;

    uint8_t frame[64];
    embed_word n = build_frame(frame, WS_OP_TEXT, EMBED_TRUE, comp, (uint16_t)sizeof(comp), EMBED_TRUE);
    frame[0] |= 0x40;

    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_EQUAL_size_t(13, ws->msg_len);
    TEST_ASSERT_EQUAL_STRING("Hello, World!", (const char *)ws->buf);
}

void test_ws_rsv1_without_negotiation_closes()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_FALSE;
    uint8_t frame[16];
    embed_word n = build_frame(frame, WS_OP_TEXT, EMBED_TRUE, (const uint8_t *)"x", 1, EMBED_TRUE);
    frame[0] |= 0x40;
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

void test_ws_permessage_deflate_outbound()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;

    const char *msg = "The quick brown fox. The quick brown fox. The quick brown fox.";
    uint16_t mlen = (uint16_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (msg), .cap = MMGR_CARCER_MAX);

    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_TEXT;
    WsV.frame.payload = (const uint8_t *)msg;
    WsV.frame.len = mlen;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    tcp_capture_disable();

    const uint8_t *sent = (const uint8_t *)tcp_captured();
    embed_word sent_len = tcp_captured_len();
    TEST_ASSERT_TRUE(sent_len >= 2);

    TEST_ASSERT_EQUAL_UINT8(0x80 | 0x40 | (uint8_t)WS_OP_TEXT, sent[0]);
    uint16_t plen = sent[1] & 0x7F;
    embed_word hdr = 2;
    if (plen == 126)
    {
        plen = (uint16_t)((sent[2] << 8) | sent[3]);
        hdr = 4;
    }
    TEST_ASSERT_TRUE(plen < mlen);
    TEST_ASSERT_EQUAL_size_t(hdr + plen, sent_len);

    uint8_t comp[256];
    TEST_ASSERT_TRUE(plen + 4 <= sizeof(comp));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (comp), .src = (sent + hdr), .bytes = (plen));
    comp[plen] = 0x00;
    comp[plen + 1] = 0x00;
    comp[plen + 2] = 0xff;
    comp[plen + 3] = 0xff;

    uint8_t out[256];
    uint8_t scr[INFLATE_SCRATCH_SIZE];
    embed_word out_len = 0;
    InflateV.raw_args.src = comp;
    InflateV.raw_args.src_len = plen + 4;
    InflateV.raw_args.dst = out;
    InflateV.raw_args.dst_cap = sizeof(out);
    InflateV.raw_args.out_len = &out_len;
    InflateV.raw_args.scratch = scr;
    InflateV.raw_args.scratch_len = sizeof(scr);
    Inflate.raw(inflate_work);
    int rc = (int)InflateV.value;
    TEST_ASSERT_EQUAL_INT(INFLATE_OK, rc);
    TEST_ASSERT_EQUAL_size_t(mlen, out_len);
    TEST_ASSERT_EQUAL_MEMORY(msg, out, mlen);
}

void test_ws_outbound_incompressible_not_flagged()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;

    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_TEXT;
    WsV.frame.payload = (const uint8_t *)"x";
    WsV.frame.len = 1;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    tcp_capture_disable();
    const uint8_t *sent = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT8(0x80 | (uint8_t)WS_OP_TEXT, sent[0]);
    TEST_ASSERT_EQUAL_UINT8(1, sent[1] & 0x7F);
    TEST_ASSERT_EQUAL_UINT8('x', sent[2]);

    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_PONG;
    WsV.frame.payload = (const uint8_t *)"AAAAAAAAAAAAAAAA";
    WsV.frame.len = 16;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    tcp_capture_disable();
    sent = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT8(0x80 | (uint8_t)WS_OP_PONG, sent[0]);
}

void test_ws_deflate_inflate_error_closes()
{
    static const uint8_t garbage[] = {0xFF, 0xFF, 0xFF};
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;
    uint8_t frame[32];
    embed_word n = build_frame(frame, WS_OP_BINARY, EMBED_TRUE, garbage, (uint16_t)sizeof(garbage), EMBED_TRUE);
    frame[0] |= 0x40;
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

void test_ws_permessage_deflate_inflate_overflow_closes()
{
    static const uint8_t comp[] = {114, 116, 28, 5, 163, 128, 250, 0, 0};
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;

    uint8_t frame[32];
    embed_word n = build_frame(frame, WS_OP_BINARY, EMBED_TRUE, comp, (uint16_t)sizeof(comp), EMBED_TRUE);
    frame[0] |= 0x40;
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

void test_ws_permessage_deflate_scratch_exhausted_closes()
{
    static const uint8_t comp[] = {242, 72, 205, 201, 201, 215, 81, 8, 207, 47, 202, 73, 81, 4, 0};
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;

    void *hog = protocore_plain_guard()->temporary_buf_alloc(ws_scratch_available(), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);

    uint8_t frame[32];
    embed_word n = build_frame(frame, WS_OP_BINARY, EMBED_TRUE, comp, (uint16_t)sizeof(comp), EMBED_TRUE);
    frame[0] |= 0x40;
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);

    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
}

static void feed_compressed_with_arena_leaving(embed_word leave)
{
    static const uint8_t comp[] = {242, 72, 205, 201, 201, 215, 81, 8, 207, 47, 202, 73, 81, 4, 0};
    rx_reset(&conn_pool[0]);
    WsV.slot = 0;
    Ws.free(protocore_ws_span());
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;

    void *hog = protocore_plain_guard()->temporary_buf_alloc(ws_scratch_available() - leave, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);

    uint8_t frame[32];
    embed_word n = build_frame(frame, WS_OP_BINARY, EMBED_TRUE, comp, (uint16_t)sizeof(comp), EMBED_TRUE);
    frame[0] |= 0x40;
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
}

void test_ws_permessage_deflate_partial_scratch_failures()
{
    feed_compressed_with_arena_leaving(19 + 100);
    feed_compressed_with_arena_leaving(19 + 512 + 16);
}

void test_ws_pmd_negotiated_uncompressed_frame_accepted()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;
    const char *text = "plain";
    uint8_t frame[16];
    embed_word n = build_frame(frame, WS_OP_TEXT, EMBED_TRUE, (const uint8_t *)text,
                               (uint16_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX),
                               EMBED_TRUE);
    push_bytes(0, frame, n);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_FRAME_READY, ws->parse_state);
    TEST_ASSERT_FALSE(ws->msg_compressed);
    TEST_ASSERT_EQUAL_STRING("plain", (const char *)ws->buf);
}

void test_ws_outbound_binary_and_scratch_starved()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());

    static uint8_t bin[64];
    for (int i = 0; i < 64; i++)
    {
        bin[i] = (uint8_t)(i & 1);
    }
    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = bin;
    WsV.frame.len = sizeof(bin);
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    const uint8_t *s = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT8(0x80 | 0x40 | (uint8_t)WS_OP_BINARY, s[0]);
    tcp_capture_disable();

    void *hog = protocore_plain_guard()->temporary_buf_alloc(ws_scratch_available(), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = bin;
    WsV.frame.len = sizeof(bin);
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    s = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT8(0x80 | (uint8_t)WS_OP_BINARY, s[0]);
    tcp_capture_disable();

    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    hog = protocore_plain_guard()->temporary_buf_alloc(ws_scratch_available() - (DEFLATE_SCRATCH_SIZE + 8),
                                                       protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = bin;
    WsV.frame.len = sizeof(bin);
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    s = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT8(0x80 | (uint8_t)WS_OP_BINARY, s[0]);
    tcp_capture_disable();
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
}

void test_ws_outbound_pmd_zero_len_and_control()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());

    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_TEXT;
    WsV.frame.payload = NULL;
    WsV.frame.len = 0;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    tcp_capture_disable();

    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_PING;
    WsV.frame.payload = (const uint8_t *)"AAAA";
    WsV.frame.len = 4;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    tcp_capture_disable();
}

void test_ws_pmd_continuation_with_rsv1_rejected()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
    ws->pmd = EMBED_TRUE;

    uint8_t f1[16];
    embed_word n1 = build_frame(f1, WS_OP_TEXT, EMBED_FALSE, (const uint8_t *)"He", 2, EMBED_TRUE);
    push_bytes(0, f1, n1);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_TRUE(ws->fragmenting);

    uint8_t f2[16];
    embed_word n2 = build_frame(f2, WS_OP_CONTINUATION, EMBED_TRUE, (const uint8_t *)"llo", 3, EMBED_TRUE);
    f2[0] |= 0x40;
    push_bytes(0, f2, n2);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_ERROR, ws->parse_state);
}

#endif

// RFC 6455 sec 6.1: "The FIN bit (frame-fin) of the last frame containing the data MUST be set to 1 as defined in
// Section 5.2."
//
// RFC 6455 sec 6.1: "The opcode (frame-opcode) of the first frame containing the data MUST be set to the appropriate
// value from Section 5.2 for data that is to be interpreted by the recipient as text or binary data."
//
// RFC 6455 sec 5.4: "the type for all fragments in a message MUST be either text, binary, or one of the reserved
// opcodes."
void test_ws_outbound_fragmentation()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    TEST_ASSERT_NOT_NULL(ws);
#if PROTOCORE_ENABLE_WS_DEFLATE
    ws->pmd = EMBED_FALSE;
#endif
    const uint8_t msg[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

    WsV.frag_size = 4;
    Ws.set_frag_size(protocore_ws_span());
    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = msg;
    WsV.frame.len = sizeof(msg);
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    tcp_capture_disable();
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());

    const uint8_t *s = (const uint8_t *)tcp_captured();

    TEST_ASSERT_EQUAL_size_t(3 * 2 + 10, tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8(WS_OP_BINARY, s[0]);
    TEST_ASSERT_EQUAL_UINT8(4, s[1]);
    TEST_ASSERT_EQUAL_UINT8(1, s[2]);
    TEST_ASSERT_EQUAL_UINT8(WS_OP_CONTINUATION, s[6]);
    TEST_ASSERT_EQUAL_UINT8(4, s[7]);
    TEST_ASSERT_EQUAL_UINT8(5, s[8]);
    TEST_ASSERT_EQUAL_UINT8(0x80 | (uint8_t)WS_OP_CONTINUATION, s[12]);
    TEST_ASSERT_EQUAL_UINT8(2, s[13]);
    TEST_ASSERT_EQUAL_UINT8(9, s[14]);
    TEST_ASSERT_EQUAL_UINT8(10, s[15]);

    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = msg;
    WsV.frame.len = sizeof(msg);
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    tcp_capture_disable();
    s = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT8(0x80 | (uint8_t)WS_OP_BINARY, s[0]);
    TEST_ASSERT_EQUAL_UINT8(10, s[1]);
}

void test_ws_send_frame_paths_and_parse_guard()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());
    uint8_t payload[200];
    for (int i = 0; i < 200; i++)
    {
        payload[i] = (uint8_t)i;
    }

    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = payload;
    WsV.frame.len = 200;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    const uint8_t *sent = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT8(126, sent[1]);
    TEST_ASSERT_EQUAL_UINT8(0, sent[2]);
    TEST_ASSERT_EQUAL_UINT8(200, sent[3]);
    tcp_capture_disable();

    WsV.frag_size = 64;
    Ws.set_frag_size(protocore_ws_span());
    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_TEXT;
    WsV.frame.payload = payload;
    WsV.frame.len = 200;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    TEST_ASSERT_TRUE(tcp_captured_len() > 200);
    tcp_capture_disable();
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
               .value = CONN_CLOSING);
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_TEXT;
    WsV.frame.payload = payload;
    WsV.frame.len = 10;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_FALSE(WsV.ok);
    WsV.conn = ws;
    Ws.parse(protocore_ws_span());
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
}

void test_ws_send_frame_header_write_failure()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());
    tcp_capture_reset();
    // The peer holds its ACKs back, and the stack has no room left: the header does not fit.
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, 0u));
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_TEXT;
    WsV.frame.payload = (const uint8_t *)"hi";
    WsV.frame.len = 2;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_FALSE(WsV.ok);
    tcp_capture_disable();
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
}

void test_ws_send_frame_payload_write_failure()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());
    tcp_capture_reset();
    // The peer holds its ACKs back, and the stack has room for the 2-octet header alone: the payload does not fit.
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, 2u));
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_TEXT;
    WsV.frame.payload = (const uint8_t *)"hi";
    WsV.frame.len = 2;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_FALSE(WsV.ok);
    tcp_capture_disable();
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
}

void test_ws_send_frame_zero_length_payload()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());
    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_PONG;
    WsV.frame.payload = NULL;
    WsV.frame.len = 0;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    TEST_ASSERT_EQUAL_size_t(2, tcp_captured_len());
    tcp_capture_disable();
}

void test_ws_send_frame_null_payload_with_nonzero_length()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());
    tcp_capture_reset();
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_PING;
    WsV.frame.payload = NULL;
    WsV.frame.len = 5;
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    TEST_ASSERT_EQUAL_size_t(2, tcp_captured_len());
    tcp_capture_disable();
}

// RFC 6455 sec 5.1: "A server MUST NOT mask any frames that it sends to the client."
//
// RFC 6455 sec 6.1: "An endpoint MUST encapsulate the /data/ in a WebSocket frame as defined in Section 5.2."
void test_ws_send_frame_fits_within_frag_size_single_frame()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    WsV.frag_size = 100;
    Ws.set_frag_size(protocore_ws_span());
    tcp_capture_reset();
    const uint8_t msg[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = msg;
    WsV.frame.len = sizeof(msg);
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_TRUE(WsV.ok);
    const uint8_t *s = (const uint8_t *)tcp_captured();
    TEST_ASSERT_EQUAL_UINT8(0x80 | (uint8_t)WS_OP_BINARY, s[0]);
    TEST_ASSERT_EQUAL_UINT8(10, s[1]);
    tcp_capture_disable();
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());
}

void test_ws_send_frame_fragmentation_mid_send_failure()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    WsV.frag_size = 4;
    Ws.set_frag_size(protocore_ws_span());
    const uint8_t msg[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    tcp_capture_reset();
    // The peer holds its ACKs back, and the stack has room for the first fragment alone, its header and 4 octets. The
    // second fragment does not fit.
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, 6u));
    WsV.conn = ws;
    WsV.frame.opcode = WS_OP_BINARY;
    WsV.frame.payload = msg;
    WsV.frame.len = sizeof(msg);
    Ws.send_frame(protocore_ws_span());
    TEST_ASSERT_FALSE(WsV.ok);
    tcp_capture_disable();
    host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
    WsV.frag_size = 0;
    Ws.set_frag_size(protocore_ws_span());
}

void test_ws_close_when_conn_inactive_skips_flush()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
               .value = CONN_CLOSING);
    WsV.conn = ws;
    WsV.frame.code = WS_CLOSE_NORMAL;
    Ws.close(protocore_ws_span());
    TEST_ASSERT_EQUAL(WS_CLOSED, ws->parse_state);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
}

void test_ws_ping_flush_skipped_when_conn_inactive()
{
    WsV.slot = 0;
    Ws.alloc(protocore_ws_span());
    WsConn *ws = WsV.found;
    uint8_t frame[6] = {0x89, 0x80, 0, 0, 0, 0};
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
               .value = CONN_CLOSING);
    for (embed_word i = 0; i < sizeof(frame); i++)
    {
        WsV.conn = ws;
        WsV.byte = frame[i];
        Ws.feed_byte(protocore_ws_span());
    }
    TEST_ASSERT_EQUAL(WS_HEADER1, ws->parse_state);
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
}

int main()
{
    UNITY_BEGIN();

    RUN_TEST(test_sha1_empty_string);
    RUN_TEST(test_sha1_abc);
    RUN_TEST(test_sha1_rfc6455_handshake_key);
    RUN_TEST(test_sha1_different_inputs_different_digests);

    RUN_TEST(test_base64_encode_one_byte);
    RUN_TEST(test_base64_encode_two_bytes);
    RUN_TEST(test_base64_encode_three_bytes);
    RUN_TEST(test_base64_encode_ws_accept_key);
    RUN_TEST(test_base64_decode_one_byte);
    RUN_TEST(test_base64_decode_two_bytes);
    RUN_TEST(test_base64_decode_three_bytes);
    RUN_TEST(test_base64_decode_ws_accept_key);
    RUN_TEST(test_base64_decode_rejects_misplaced_padding);
    RUN_TEST(test_base64_decode_respects_capacity);
    RUN_TEST(test_base64_round_trip);

    RUN_TEST(test_ws_pool_size);
    RUN_TEST(test_ws_ids_match_indices_after_init);
    RUN_TEST(test_ws_all_inactive_after_init);
    RUN_TEST(test_ws_alloc_returns_non_null);
    RUN_TEST(test_ws_alloc_sets_active);
    RUN_TEST(test_ws_alloc_sets_slot_id);
    RUN_TEST(test_ws_alloc_sets_parse_state_header1);
    RUN_TEST(test_ws_alloc_pool_full_returns_null);
    RUN_TEST(test_ws_active_reflects_pool_state);
    RUN_TEST(test_ws_payload_returns_buf_or_null);
    RUN_TEST(test_ws_find_returns_correct_conn);
    RUN_TEST(test_ws_find_returns_null_when_empty);
    RUN_TEST(test_ws_find_returns_null_for_different_slot);
    RUN_TEST(test_ws_find_after_both_slots_allocated);
    RUN_TEST(test_ws_free_deactivates_slot);
    RUN_TEST(test_ws_free_restores_ws_id);
    RUN_TEST(test_ws_free_makes_slot_findable_as_null);
    RUN_TEST(test_ws_free_nop_on_unallocated);
    RUN_TEST(test_ws_free_skips_active_slot_with_different_id);
    RUN_TEST(test_ws_alloc_after_free_succeeds);

    RUN_TEST(test_ws_parse_text_frame_sets_ready);
    RUN_TEST(test_ws_parse_payload_stored_correctly);
    RUN_TEST(test_ws_parse_binary_frame_sets_ready);
    RUN_TEST(test_ws_parse_zero_length_unmasked_frame);
    RUN_TEST(test_ws_parse_zero_length_masked_frame);
    RUN_TEST(test_ws_reject_unmasked_data_frame);
    RUN_TEST(test_ws_reject_reserved_opcode);
    RUN_TEST(test_ws_reject_fragmented_control_frame);
    RUN_TEST(test_ws_reject_oversized_control_frame);
    RUN_TEST(test_ws_parse_16bit_length_frame);
    RUN_TEST(test_ws_parse_rsv1_set_closes_protocol);
    RUN_TEST(test_ws_parse_rsv2_set_closes_protocol);
    RUN_TEST(test_ws_parse_rsv3_set_closes_protocol);
    RUN_TEST(test_ws_parse_64bit_length_closes_too_big);
    RUN_TEST(test_ws_parse_oversized_16bit_length_closes_too_big);
    RUN_TEST(test_ws_fragment_start_waits_for_continuation);
    RUN_TEST(test_ws_fragmented_message_reassembled);
    RUN_TEST(test_ws_control_frame_interleaved_in_fragments);
    RUN_TEST(test_ws_fragment_accumulation_overflow_rejected);
    RUN_TEST(test_ws_continuation_without_start_rejected);
    RUN_TEST(test_ws_new_data_frame_during_fragmentation_rejected);
    RUN_TEST(test_ws_parse_ping_auto_pong_resets_frame);
    RUN_TEST(test_ws_parse_pong_silently_ignored);
    RUN_TEST(test_ws_parse_close_marks_ws_closed);
    RUN_TEST(test_ws_close_answer_has_the_code_of_the_body);
    RUN_TEST(test_ws_parse_stops_at_frame_ready);
    RUN_TEST(test_ws_parse_stops_after_close);
    RUN_TEST(test_ws_reset_frame_clears_fields);
    RUN_TEST(test_ws_feed_byte_unknown_parse_state_is_nop);
    RUN_TEST(test_ws_payload_ctl_buf_capacity_guard_direct);
    RUN_TEST(test_ws_payload_data_buf_capacity_guard_direct);
    RUN_TEST(test_ws_parse_mask_applied_correctly);
    RUN_TEST(test_ws_text_invalid_utf8_rejected);
    RUN_TEST(test_ws_text_valid_utf8_accepted);
    RUN_TEST(test_ws_binary_arbitrary_bytes_accepted);
#if PROTOCORE_ENABLE_WS_DEFLATE
    RUN_TEST(test_ws_permessage_deflate_inbound);
    RUN_TEST(test_ws_rsv1_without_negotiation_closes);
    RUN_TEST(test_ws_permessage_deflate_outbound);
    RUN_TEST(test_ws_deflate_inflate_error_closes);
    RUN_TEST(test_ws_outbound_incompressible_not_flagged);
    RUN_TEST(test_ws_permessage_deflate_inflate_overflow_closes);
    RUN_TEST(test_ws_permessage_deflate_scratch_exhausted_closes);
    RUN_TEST(test_ws_permessage_deflate_partial_scratch_failures);
    RUN_TEST(test_ws_pmd_negotiated_uncompressed_frame_accepted);
    RUN_TEST(test_ws_outbound_binary_and_scratch_starved);
    RUN_TEST(test_ws_outbound_pmd_zero_len_and_control);
    RUN_TEST(test_ws_pmd_continuation_with_rsv1_rejected);
#endif

    RUN_TEST(test_ws_outbound_fragmentation);

    RUN_TEST(stress_ws_parse_reset_100_cycles);
    RUN_TEST(stress_ws_alloc_free_pool_cycle);
    RUN_TEST(stress_ws_parse_incremental_byte_by_byte);
    RUN_TEST(stress_ws_parse_max_payload);
    RUN_TEST(stress_ws_parse_two_consecutive_frames);

    RUN_TEST(test_ws_send_frame_paths_and_parse_guard);
    RUN_TEST(test_ws_send_frame_header_write_failure);
    RUN_TEST(test_ws_send_frame_payload_write_failure);
    RUN_TEST(test_ws_send_frame_zero_length_payload);
    RUN_TEST(test_ws_send_frame_null_payload_with_nonzero_length);
    RUN_TEST(test_ws_send_frame_fits_within_frag_size_single_frame);
    RUN_TEST(test_ws_send_frame_fragmentation_mid_send_failure);
    RUN_TEST(test_ws_close_when_conn_inactive_skips_flush);
    RUN_TEST(test_ws_ping_flush_skipped_when_conn_inactive);
    return UNITY_END();
}
