// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the WebSocket client codec (services/net/ws_client/ws_client.h).
//
// Two cases carry this module, and both are octet sequences RFC 6455 prints verbatim.
// test_rfc6455_accept_for_the_published_key reproduces the sec 1.3 worked example: the key
// "dGhlIHNhbXBsZSBub25jZQ==" yields "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", and a client that computes any
// other value rejects every conforming server. test_rfc6455_masked_text_frame reproduces the sec
// 5.7 example frame 0x81 0x85 0x37 0xfa 0x21 0x3d 0x7f 0x9f 0x4d 0x51 0x58, which fixes the FIN and
// opcode bits, the MASK bit, the Masking-key placement and the sec 5.3 transformation together.
//
// The extended payload length cases below are the sec 5.7 256-octet and 64 KiB frames.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // the secure pool that a case fills
#include "services/net/ws_client/ws_client.h"

#include <unity.h>

// The borrow the entries take. Without the state this module keeps behind PROTOCORE_HAS_NET_STACK it has no
// span, and EMBED_NULL is what a short pool hands over too, which every entry already refuses on.
static embed_u8 *ws_client_work(void)
{
#if PROTOCORE_HAS_NET_STACK
    return protocore_ws_client_span();
#else
    return EMBED_NULL;
#endif
}

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_accept[PROTOCORE_WS_ACCEPT_CAP];

static const char *accept_for(const char *key, char *out, embed_word cap)
{
    WsClientV.handshake.key = key;
    WsClientV.handshake.accept = out;
    WsClientV.handshake.accept_cap = cap;
    WsClient.accept_for_key(ws_client_work());
    return out;
}

static embed_word build_handshake(embed_u8 *out, embed_word cap, const char *host, const char *resource,
                                  const char *key, const char *subprotocol)
{
    WsClientV.handshake.host = host;
    WsClientV.handshake.resource_name = resource;
    WsClientV.handshake.key = key;
    WsClientV.handshake.subprotocol = subprotocol;
    WsClientV.buf.out = out;
    WsClientV.buf.cap = cap;
    WsClient.build_opening_handshake(ws_client_work());
    return WsClientV.n;
}

// The handshake's accept member is both written by the computation and read by the check. Thus it is
// a writable buffer: a case that supplies its own expected value copies it in here first.
static char g_expect[64];

static embed_bool check_response(const char *response, const char *accept)
{
    WsClientV.buf.in = (const embed_u8 *)response;
    WsClientV.buf.avail = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (response), .cap = MMGR_CARCER_MAX);
    if (accept)
    {
        embed_word i = 0;
        for (; accept[i] && i + 1 < EMBED_SIZEOF(g_expect); i++)
        {
            g_expect[i] = accept[i];
        }
        g_expect[i] = '\0';
    }
    WsClientV.handshake.accept = accept ? g_expect : EMBED_NULL;
    WsClient.check_server_handshake(ws_client_work());
    return WsClientV.ok;
}

static embed_word build_frame(embed_u8 *out, embed_word cap, embed_u8 opcode, const embed_u8 *payload, embed_word len,
                              const embed_u8 *mask)
{
    WsClientV.buf.out = out;
    WsClientV.buf.cap = cap;
    WsClientV.frame.opcode = opcode;
    WsClientV.frame.payload = payload;
    WsClientV.frame.payload_len = len;
    WsClientV.frame.masking_key = mask;
    WsClient.build_frame(ws_client_work());
    return WsClientV.n;
}

static embed_bool parse_frame(const embed_u8 *in, embed_word avail)
{
    WsClientV.buf.in = in;
    WsClientV.buf.avail = avail;
    WsClient.parse_frame(ws_client_work());
    return WsClientV.ok;
}

// RFC 6455 sec 1.3: "the |Sec-WebSocket-Key| header field had the value 'dGhlIHNhbXBsZSBub25jZQ==',
// the server would concatenate ... '258EAFA5-E914-47DA-95CA-C5AB0DC85B11' ... the base64 encoding
// of [the SHA-1] is 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='."
void test_rfc6455_accept_for_the_published_key(void)
{
    TEST_ASSERT_EQUAL_STRING("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
                             accept_for("dGhlIHNhbXBsZSBub25jZQ==", g_accept, EMBED_SIZEOF(g_accept)));

    // 28 base64 characters: SHA-1 is 20 octets and RFC 4648 sec 4 encodes 20 octets as 28,
    // the last two of them padding.
    TEST_ASSERT_EQUAL_size_t(28, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_accept), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_CHAR('=', g_accept[27]);

    // A different key gives a different accept: the key is what the digest is over.
    char other[PROTOCORE_WS_ACCEPT_CAP];
    (void)accept_for("x3JJHMbDL1EzLkh9GBhXDw==", other, EMBED_SIZEOF(other));
    TEST_ASSERT_EQUAL_size_t(28, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (other), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (other), .other = ("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
                                  .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) != 0);
}

// RFC 6455 sec 4.1: the client's opening handshake is a GET on the /resource name/ with a Host
// field, an Upgrade field of "websocket", a Connection field of "Upgrade", the |Sec-WebSocket-Key|
// and |Sec-WebSocket-Version| 13, ending with the empty line that ends any HTTP message header
// (RFC 9112 sec 2.1).
//
// RFC 6455 sec 4.1: "The method of the request MUST be GET, and the HTTP version MUST be at least 1.1."
//
// RFC 6455 sec 4.1: "The request MUST contain an |Upgrade| header field whose value MUST include the"
//
// RFC 6455 sec 4.1: "The request MUST contain a |Connection| header field whose value MUST include the"
//
// RFC 6455 sec 4.1: "The request MUST include a header field with the name |Sec-WebSocket-Key|."
//
// RFC 6455 sec 4.1: "The value of this header field MUST be 13."
//
// RFC 6455 sec 4.1: "The handshake MUST be a valid HTTP request as specified by [RFC2616]."
//
// RFC 6455 sec 4.1: "part of the request MUST match the /resource name/ defined in Section 3 (a relative URI)"
//
// RFC 6455 sec 4.1: "The request MUST include a header field with the name |Sec-WebSocket-Version|."
void test_rfc6455_opening_handshake_fields(void)
{
    embed_u8 buf[256];
    const embed_word n =
        build_handshake(buf, EMBED_SIZEOF(buf), "example.com", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", EMBED_NULL);
    TEST_ASSERT_TRUE(n > 0);
    buf[n] = '\0';
    const char *s = (const char *)buf;

    TEST_ASSERT_EQUAL_INT(0, (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (s), .other = ("GET /chat HTTP/1.1\r\n"),
                                         .cap = (20), .ci = EMBED_FALSE) < (embed_word)(20)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX,
                                           .other = ("\r\nHost: example.com\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX,
                                           .other = ("\r\nUpgrade: websocket\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX,
                                           .other = ("\r\nConnection: Upgrade\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX,
        .other = ("\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX,
        .other = ("\r\nSec-WebSocket-Version: 13\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)));
    // The empty line is the last thing in the request.
    TEST_ASSERT_EQUAL_INT(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (s + n - 4), .other = ("\r\n\r\n"),
                                          .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)));
}

// True when the head of a request has a |Sec-WebSocket-Extensions| field. A field name has no case (RFC 9110 sec 5.1).
static embed_bool offers_an_extension(const char *head)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = head, .cap = MMGR_CARCER_MAX,
                      .other = "\r\nSec-WebSocket-Extensions:", .other_cap = MMGR_CARCER_MAX, .ci = EMBED_TRUE);
}

// RFC 6455 sec 9.1: a client that wants an extension names it in |Sec-WebSocket-Extensions|. This client names none,
// with a subprotocol and without one.
void test_the_client_offers_no_extension(void)
{
    static const char *const PROTOCOLS[3] = {EMBED_NULL, "", "wamp.2.json"};
    embed_u8 buf[256];
    for (embed_word i = 0u; i < 3u; i++)
    {
        const embed_word n =
            build_handshake(buf, EMBED_SIZEOF(buf), "example.com", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", PROTOCOLS[i]);
        TEST_ASSERT_TRUE(n > 0u);
        buf[n] = '\0';
        TEST_ASSERT_FALSE(offers_an_extension((const char *)buf));
    }
}

// The check of the case above finds an offer where a request has one, in each case of its letters.
void test_an_offer_of_an_extension_is_found(void)
{
    TEST_ASSERT_TRUE(
        offers_an_extension("GET / HTTP/1.1\r\nHost: h\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"));
    TEST_ASSERT_TRUE(offers_an_extension("GET / HTTP/1.1\r\nsec-websocket-extensions: x\r\n\r\n"));
}

// RFC 6455 sec 4.1: |Sec-WebSocket-Protocol| is optional and is sent only when the client requests
// a subprotocol. A pointer to an empty string names none.
void test_subprotocol_is_offered_only_when_named(void)
{
    embed_u8 buf[256];
    embed_word n =
        build_handshake(buf, EMBED_SIZEOF(buf), "router.example", "/ws", "dGhlIHNhbXBsZSBub25jZQ==", "wamp.2.json");
    TEST_ASSERT_TRUE(n > 0);
    buf[n] = '\0';
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = ((const char *)buf), .cap = MMGR_CARCER_MAX,
        .other = ("\r\nSec-WebSocket-Protocol: wamp.2.json\r\n"), .other_cap = MMGR_CARCER_MAX)));

    n = build_handshake(buf, EMBED_SIZEOF(buf), "example.com", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", EMBED_NULL);
    buf[n] = '\0';
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = ((const char *)buf),
                                                        .cap = MMGR_CARCER_MAX, .other = ("Sec-WebSocket-Protocol"),
                                                        .other_cap = MMGR_CARCER_MAX)));

    n = build_handshake(buf, EMBED_SIZEOF(buf), "example.com", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", "");
    buf[n] = '\0';
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = ((const char *)buf),
                                                        .cap = MMGR_CARCER_MAX, .other = ("Sec-WebSocket-Protocol"),
                                                        .other_cap = MMGR_CARCER_MAX)));
}

// RFC 6455 sec 4.1: the client must fail the connection unless the response is 101 and its
// |Sec-WebSocket-Accept| equals the value computed from the key it sent.
//
// RFC 6455 sec 4.1: "The client MUST validate the server's response as follows"
//
// RFC 6455 sec 4.1: "If the server's response does not conform to the requirements for the server's handshake as
// defined in this section and in Section 4.2.2, the client MUST _Fail the WebSocket Connection_."
void test_rfc6455_server_handshake_is_verified(void)
{
    static const char *const GOOD = "HTTP/1.1 101 Switching Protocols\r\n"
                                    "Upgrade: websocket\r\n"
                                    "Connection: Upgrade\r\n"
                                    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    TEST_ASSERT_TRUE(check_response(GOOD, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    // One character different: same length. Thus only the comparison itself separates them.
    static const char *const WRONG = "HTTP/1.1 101 Switching Protocols\r\n"
                                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                     "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOx=\r\n\r\n";
    TEST_ASSERT_FALSE(check_response(WRONG, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    // A shorter value is not a prefix match either.
    static const char *const SHORT = "HTTP/1.1 101 Switching Protocols\r\n"
                                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                     "Sec-WebSocket-Accept: s3pPLMBiTxaQ\r\n\r\n";
    TEST_ASSERT_FALSE(check_response(SHORT, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    // Any status other than 101 fails the connection, and so does a 101 with no Accept field.
    TEST_ASSERT_FALSE(check_response("HTTP/1.1 400 Bad Request\r\n\r\n", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    TEST_ASSERT_FALSE(check_response("HTTP/1.0 100 Continue\r\n\r\n", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    TEST_ASSERT_FALSE(check_response("HTTP/1.1 101 OK\r\nUpgrade: websocket\r\n\r\n", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    // RFC 9110 sec 5.1: field names are case-insensitive, and RFC 9112 sec 5 allows optional
    // whitespace between the colon and the value.
    static const char *const TABBED = "HTTP/1.1 101 Switching Protocols\r\n"
                                      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                      "sec-websocket-accept:\ts3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    TEST_ASSERT_TRUE(check_response(TABBED, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    // A longer field name that merely starts with the one being looked for is a different field.
    static const char *const PREFIX = "HTTP/1.1 101 Switching Protocols\r\n"
                                      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                      "Sec-WebSocket-Accept-Extra: bogus\r\n"
                                      "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    TEST_ASSERT_TRUE(check_response(PREFIX, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
}

// RFC 6455 sec 5.7: "A single-frame masked text message ...
//     0x81 0x85 0x37 0xfa 0x21 0x3d 0x7f 0x9f 0x4d 0x51 0x58 (contains 'Hello')"
//
// 0x81 = FIN set, opcode 1 (Text). 0x85 = MASK set, Payload len 5. Then the Masking-key, then
// sec 5.3's transformation, octet i XORed with key octet i modulo 4:
//
// ```
//   'H' 0x48 ^ 0x37 = 0x7f   'e' 0x65 ^ 0xfa = 0x9f   'l' 0x6c ^ 0x21 = 0x4d
//   'l' 0x6c ^ 0x3d = 0x51   'o' 0x6f ^ 0x37 = 0x58
// ```
//
// RFC 6455 sec 5.3: "A masked frame MUST have the field frame-masked set to 1, as defined in Section 5.2."
//
// RFC 6455 sec 5.1: "a client MUST mask all frames that it sends to the server"
//
// RFC 6455 sec 6.1: "An endpoint MUST encapsulate the /data/ in a WebSocket frame as defined in Section 5.2."
//
// RFC 6455 sec 6.1: "The opcode (frame-opcode) of the first frame containing the data MUST be set to the appropriate
// value from Section 5.2 for data that is to be interpreted by the recipient as text or binary data."
void test_rfc6455_masked_text_frame(void)
{
    static const embed_u8 MASK[4] = {0x37, 0xfa, 0x21, 0x3d};
    static const embed_u8 WANT[] = {0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58};
    embed_u8 buf[32];
    const embed_word n = build_frame(buf, EMBED_SIZEOF(buf), (embed_u8)WSC_OP_TEXT, (const embed_u8 *)"Hello", 5, MASK);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));
}

// RFC 6455 sec 5.7: "A single-frame unmasked text message ...
//     0x81 0x05 0x48 0x65 0x6c 0x6c 0x6f (contains 'Hello')"
// A server frame carries no Masking-key (sec 5.1). Thus Payload data starts at octet 2.
void test_rfc6455_parse_unmasked_text_frame(void)
{
    static const embed_u8 FRAME[] = {0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f};
    TEST_ASSERT_TRUE(parse_frame(FRAME, EMBED_SIZEOF(FRAME)));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)WSC_OP_TEXT, WsClientV.frame.opcode);
    TEST_ASSERT_TRUE(WsClientV.frame.fin);
    TEST_ASSERT_EQUAL_size_t(2, WsClientV.frame.payload_off);
    TEST_ASSERT_EQUAL_size_t(5, WsClientV.frame.payload_len);
    TEST_ASSERT_EQUAL_size_t(7, WsClientV.frame.consumed);
    TEST_ASSERT_EQUAL_MEMORY("Hello", FRAME + WsClientV.frame.payload_off, 5);
}

// RFC 6455 sec 5.7: "A fragmented unmasked text message ...
//     0x01 0x03 0x48 0x65 0x6c (contains 'Hel')
//     0x80 0x02 0x6c 0x6f (contains 'lo')"
// sec 5.4: the first fragment carries the message's opcode with FIN clear, and the last carries
// opcode 0 (Continuation) with FIN set.
void test_rfc6455_fragmented_message(void)
{
    static const embed_u8 FIRST[] = {0x01, 0x03, 0x48, 0x65, 0x6c};
    TEST_ASSERT_TRUE(parse_frame(FIRST, EMBED_SIZEOF(FIRST)));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)WSC_OP_TEXT, WsClientV.frame.opcode);
    TEST_ASSERT_FALSE(WsClientV.frame.fin);
    TEST_ASSERT_EQUAL_size_t(3, WsClientV.frame.payload_len);
    TEST_ASSERT_EQUAL_size_t(5, WsClientV.frame.consumed);

    static const embed_u8 LAST[] = {0x80, 0x02, 0x6c, 0x6f};
    TEST_ASSERT_TRUE(parse_frame(LAST, EMBED_SIZEOF(LAST)));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)WSC_OP_CONT, WsClientV.frame.opcode);
    TEST_ASSERT_TRUE(WsClientV.frame.fin);
    TEST_ASSERT_EQUAL_size_t(2, WsClientV.frame.payload_len);
    TEST_ASSERT_EQUAL_size_t(4, WsClientV.frame.consumed);
}

// RFC 6455 sec 5.7: "Unmasked Ping request and masked Ping response ...
//     0x89 0x05 0x48 0x65 0x6c 0x6c 0x6f
//     0x8a 0x85 0x37 0xfa 0x21 0x3d 0x7f 0x9f 0x4d 0x51 0x58"
// sec 5.5: control frames have opcode 0x8 (Close), 0x9 (Ping) or 0xA (Pong).
void test_rfc6455_control_frames(void)
{
    static const embed_u8 PING[] = {0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f};
    TEST_ASSERT_TRUE(parse_frame(PING, EMBED_SIZEOF(PING)));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)WSC_OP_PING, WsClientV.frame.opcode);
    TEST_ASSERT_TRUE(WsClientV.frame.fin);

    // This end builds the masked Pong that the RFC pairs with it for opcode 0xA.
    static const embed_u8 MASK[4] = {0x37, 0xfa, 0x21, 0x3d};
    static const embed_u8 PONG[] = {0x8a, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58};
    embed_u8 buf[32];
    const embed_word n = build_frame(buf, EMBED_SIZEOF(buf), (embed_u8)WSC_OP_PONG, (const embed_u8 *)"Hello", 5, MASK);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PONG), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PONG, buf, EMBED_SIZEOF(PONG));

    // A Close frame with no Application data: sec 5.5.1 allows an empty body.
    const embed_word c = build_frame(buf, EMBED_SIZEOF(buf), (embed_u8)WSC_OP_CLOSE, EMBED_NULL, 0, MASK);
    TEST_ASSERT_EQUAL_size_t(6, c); // 2 header octets and the 4-octet Masking-key
    TEST_ASSERT_EQUAL_HEX8(0x88, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x80, buf[1]);
}

// RFC 6455 sec 5.2: a Payload len of 0 through 125 is the length itself; 126 means the next two
// octets are a 16-bit length; 127 means the next eight are a 64-bit one, most significant octet
// first. The boundary is what the sizes below straddle.
//
// RFC 6455 sec 5.2: "Note that in all cases, the minimal number of bytes MUST be used to encode the length"
void test_rfc6455_payload_length_forms(void)
{
    static const embed_u8 MASK[4] = {0, 0, 0, 0};
    static embed_u8 payload[126];
    embed_u8 buf[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (payload), .val = (embed_u8)('a'), .bytes = (EMBED_SIZEOF(payload)));

    // 125 octets: the last length that fits the 7-bit field.
    embed_word n = build_frame(buf, EMBED_SIZEOF(buf), (embed_u8)WSC_OP_BINARY, payload, 125, MASK);
    TEST_ASSERT_EQUAL_size_t(2 + 4 + 125, n);
    TEST_ASSERT_EQUAL_HEX8(0x82, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x80 | 125, buf[1]);

    // 126 octets: the first length that needs the 16-bit form.
    n = build_frame(buf, EMBED_SIZEOF(buf), (embed_u8)WSC_OP_BINARY, payload, 126, MASK);
    TEST_ASSERT_EQUAL_size_t(2 + 2 + 4 + 126, n);
    TEST_ASSERT_EQUAL_HEX8(0x80 | 126, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(126, buf[3]);
}

// RFC 6455 sec 5.7: "256 bytes binary message in a single unmasked frame
//     0x82 0x7E 0x0100 [256 bytes of binary data]"
// The client end sets MASK (sec 5.3). Thus its second octet is 0x80|0x7E; the two length octets are
// the RFC's 0x01 0x00.
static embed_u8 g_pl256[256];
void test_rfc6455_256_octet_frame(void)
{
    static const embed_u8 MASK[4] = {0, 0, 0, 0};
    static embed_u8 out[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_pl256), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(g_pl256)));
    const embed_word n =
        build_frame(out, EMBED_SIZEOF(out), (embed_u8)WSC_OP_BINARY, g_pl256, EMBED_SIZEOF(g_pl256), MASK);
    TEST_ASSERT_EQUAL_size_t(2 + 2 + 4 + 256, n);
    TEST_ASSERT_EQUAL_HEX8(0x82, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFE, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[3]);

    // The RFC's own unmasked form parses to the same 256 octets, four into the frame.
    static embed_u8 server[4 + 256];
    server[0] = 0x82;
    server[1] = 0x7E;
    server[2] = 0x01;
    server[3] = 0x00;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (server + 4), .val = (embed_u8)(0x5A), .bytes = (256));
    TEST_ASSERT_TRUE(parse_frame(server, EMBED_SIZEOF(server)));
    TEST_ASSERT_EQUAL_size_t(4, WsClientV.frame.payload_off);
    TEST_ASSERT_EQUAL_size_t(256, WsClientV.frame.payload_len);
    TEST_ASSERT_EQUAL_size_t(260, WsClientV.frame.consumed);
}

// RFC 6455 sec 5.7: "64KiB binary message in a single unmasked frame
//     0x82 0x7F 0x0000000000010000 [65536 bytes of binary data]"
static embed_u8 g_pl64k[65536];
static embed_u8 g_out64k[65536 + 14];
void test_rfc6455_64kib_frame(void)
{
    static const embed_u8 MASK[4] = {1, 2, 3, 4};
    static const embed_u8 LEN64[8] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_pl64k), .val = (embed_u8)(0x11), .bytes = (EMBED_SIZEOF(g_pl64k)));
    const embed_word n =
        build_frame(g_out64k, EMBED_SIZEOF(g_out64k), (embed_u8)WSC_OP_BINARY, g_pl64k, EMBED_SIZEOF(g_pl64k), MASK);
    TEST_ASSERT_EQUAL_size_t(2 + 8 + 4 + 65536, n);
    TEST_ASSERT_EQUAL_HEX8(0x82, g_out64k[0]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_out64k[1]); // MASK set, Payload len 127
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEN64, g_out64k + 2, 8);

    // Read back the server's unmasked form of the same message.
    g_out64k[0] = 0x82;
    g_out64k[1] = 0x7F;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_out64k + 2), .src = (LEN64), .bytes = (8));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out64k + 10), .val = (embed_u8)(0x11), .bytes = (65536));
    TEST_ASSERT_TRUE(parse_frame(g_out64k, 10 + 65536));
    TEST_ASSERT_EQUAL_size_t(10, WsClientV.frame.payload_off);
    TEST_ASSERT_EQUAL_size_t(65536, WsClientV.frame.payload_len);
    TEST_ASSERT_EQUAL_size_t(65546, WsClientV.frame.consumed);
}

// A frame is delivered only once all of it arrived: an announced length longer than what is
// present is refused, in the short form and in both extended forms.
void test_parse_refuses_an_incomplete_frame(void)
{
    static const embed_u8 SHORT[] = {0x81, 0x05, 'h', 'e'}; // says 5 octets, 2 present
    TEST_ASSERT_FALSE(parse_frame(SHORT, EMBED_SIZEOF(SHORT)));

    static const embed_u8 ONE[] = {0x81};
    TEST_ASSERT_FALSE(parse_frame(ONE, EMBED_SIZEOF(ONE))); // no Payload len octet at all
    TEST_ASSERT_FALSE(parse_frame(EMBED_NULL, 2));

    static const embed_u8 NO_LEN16[] = {0x82, 126}; // 16-bit length announced, absent
    TEST_ASSERT_FALSE(parse_frame(NO_LEN16, EMBED_SIZEOF(NO_LEN16)));

    static const embed_u8 NO_LEN64[] = {0x82, 127}; // 64-bit length announced, absent
    TEST_ASSERT_FALSE(parse_frame(NO_LEN64, EMBED_SIZEOF(NO_LEN64)));

    static const embed_u8 LEN64_NO_BODY[] = {0x82, 127, 0, 0, 0, 0, 0, 0, 0, 100};
    TEST_ASSERT_FALSE(parse_frame(LEN64_NO_BODY, EMBED_SIZEOF(LEN64_NO_BODY)));
}

// RFC 6455 sec 5.2 gives the 64-bit length its most significant bit as 0 and lets it name more
// octets than any buffer on a constrained part holds. Anything above 32 bits is refused rather
// than truncated into an embed_word.
void test_parse_refuses_an_oversized_payload_length(void)
{
    static const embed_u8 OVERSIZE[] = {0x82, 127, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0}; // 2^32
    TEST_ASSERT_FALSE(parse_frame(OVERSIZE, EMBED_SIZEOF(OVERSIZE)));
}

// RFC 6455 sec 5.1 says a server does not mask, but a frame that sets MASK still carries a
// 4-octet Masking-key. Thus Payload data starts four octets later.
void test_parse_stays_aligned_past_a_masking_key(void)
{
    static const embed_u8 MASKED[] = {0x81, 0x82, 0, 0, 0, 0, 'a', 'b'};
    TEST_ASSERT_TRUE(parse_frame(MASKED, EMBED_SIZEOF(MASKED)));
    TEST_ASSERT_EQUAL_size_t(6, WsClientV.frame.payload_off);
    TEST_ASSERT_EQUAL_size_t(2, WsClientV.frame.payload_len);
    TEST_ASSERT_EQUAL_size_t(8, WsClientV.frame.consumed);
}

// A frame is built whole or not at all: RFC 6455 sec 5.3 makes the Masking-key mandatory on this
// end, and a buffer that cannot hold header plus Payload data yields nothing.
void test_build_frame_fails_closed(void)
{
    static const embed_u8 MASK[4] = {1, 2, 3, 4};
    embed_u8 buf[16];
    TEST_ASSERT_EQUAL_size_t(
        0, build_frame(EMBED_NULL, EMBED_SIZEOF(buf), (embed_u8)WSC_OP_TEXT, (const embed_u8 *)"x", 1, MASK));
    TEST_ASSERT_EQUAL_size_t(
        0, build_frame(buf, EMBED_SIZEOF(buf), (embed_u8)WSC_OP_TEXT, (const embed_u8 *)"x", 1, EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0, build_frame(buf, 4, (embed_u8)WSC_OP_TEXT, (const embed_u8 *)"hello", 5, MASK));
    // Exactly enough room is enough: 2 header octets, the key, and the data.
    TEST_ASSERT_EQUAL_size_t(11, build_frame(buf, 11, (embed_u8)WSC_OP_TEXT, (const embed_u8 *)"hello", 5, MASK));
}

// The accept computation fails closed and not leaving a stale or partial value: no key, no
// destination, a destination too small for the 28 characters plus terminator, or a key so long it
// cannot be concatenated with the GUID.
void test_accept_for_key_fails_closed(void)
{
    char out[64];
    out[0] = 'x';
    TEST_ASSERT_EQUAL_STRING("", accept_for(EMBED_NULL, out, EMBED_SIZEOF(out)));

    (void)accept_for("key", EMBED_NULL, 10); // no destination to write
    (void)accept_for("key", out, 0);         // no room at all

    char small[PROTOCORE_WS_ACCEPT_CAP - 1];
    small[0] = 'x';
    TEST_ASSERT_EQUAL_STRING("", accept_for("dGhlIHNhbXBsZSBub25jZQ==", small, EMBED_SIZEOF(small)));

    char long_key[80];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (long_key), .val = (embed_u8)('a'), .bytes = (EMBED_SIZEOF(long_key) - 1));
    long_key[EMBED_SIZEOF(long_key) - 1] = '\0';
    out[0] = 'x';
    TEST_ASSERT_EQUAL_STRING("", accept_for(long_key, out, EMBED_SIZEOF(out)));
}

// The handshake needs all four of its terms and a buffer that holds the whole request; anything
// less writes nothing.
void test_build_handshake_fails_closed(void)
{
    embed_u8 out[256];
    TEST_ASSERT_EQUAL_size_t(0, build_handshake(EMBED_NULL, EMBED_SIZEOF(out), "h", "/", "k", EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0, build_handshake(out, EMBED_SIZEOF(out), EMBED_NULL, "/", "k", EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0, build_handshake(out, EMBED_SIZEOF(out), "h", EMBED_NULL, "k", EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0, build_handshake(out, EMBED_SIZEOF(out), "h", "/", EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0, build_handshake(out, 10, "host", "/path", "key", EMBED_NULL));
}

// RFC 6455 sec 4.1: "The components of the WebSocket URI passed into this algorithm (/host/, /port/, /resource name/,
// and /secure/ flag) MUST be valid according to the specification of WebSocket URIs specified in Section 3."
//
// RFC 6455 sec 3: "Fragment identifiers are meaningless in the context of WebSocket URIs and MUST NOT be used on these
// URIs."
//
// A part with a line end in it would put a field of its own into the request.
void test_a_request_with_a_bad_part_is_not_built(void)
{
    embed_u8 out[256];
    static const char *const HOSTS[] = {"", "a b", "h\r\nX: y", "h/p", "h\x80"};
    static const char *const PATHS[] = {"", "chat", "/a b", "/a#b", "/a\r\nX: y", "/\xC3\xA9"};
    for (embed_word index = 0u; index < EMBED_SIZEOF(HOSTS) / EMBED_SIZEOF(HOSTS[0]); index++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, build_handshake(out, EMBED_SIZEOF(out), HOSTS[index], "/", "k", EMBED_NULL));
    }
    for (embed_word index = 0u; index < EMBED_SIZEOF(PATHS) / EMBED_SIZEOF(PATHS[0]); index++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, build_handshake(out, EMBED_SIZEOF(out), "h", PATHS[index], "k", EMBED_NULL));
    }
    TEST_ASSERT_TRUE(build_handshake(out, EMBED_SIZEOF(out), "[2001:db8::1]", "/a%23b?c=d&e", "k", EMBED_NULL) != 0u);
}

// RFC 6455 sec 4.1: "The elements that comprise this value MUST be non-empty strings with characters in the range
// U+0021 to U+007E not including separator characters as defined in [RFC2616] and MUST all be unique strings."
void test_a_list_of_subprotocols_that_breaks_a_rule_is_not_sent(void)
{
    embed_u8 out[256];
    static const char *const LISTS[] = {"a,,b", "a,", ",a", "a b", "a;b", "a\r\nX: y", "chat, mqtt, chat", " "};
    for (embed_word index = 0u; index < EMBED_SIZEOF(LISTS) / EMBED_SIZEOF(LISTS[0]); index++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, build_handshake(out, EMBED_SIZEOF(out), "h", "/", "k", LISTS[index]));
    }
    TEST_ASSERT_TRUE(build_handshake(out, EMBED_SIZEOF(out), "h", "/", "k", "chat , mqtt,v12.stomp") != 0u);
}

// RFC 6455 sec 11.3.2: "the |Sec-WebSocket-Extensions| header field MUST NOT appear more than once in an HTTP
// response."
//
// RFC 6455 sec 11.3.3: "The |Sec-WebSocket-Accept| header MUST NOT appear more than once in an HTTP response."
//
// RFC 6455 sec 11.3.4: "the |Sec-WebSocket-Protocol| header field MUST NOT appear more than once in an HTTP
// response."
void test_rfc6455_an_answer_with_a_repeated_field_opens_nothing(void)
{
#define ANSWER "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
#define ACCEPT "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
    static const char KEY[] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    TEST_ASSERT_TRUE(check_response(ANSWER ACCEPT "\r\n", KEY));
    TEST_ASSERT_FALSE(check_response(ANSWER ACCEPT ACCEPT "\r\n", KEY));
    TEST_ASSERT_TRUE(check_response(ANSWER ACCEPT "Sec-WebSocket-Extensions:\r\n\r\n", KEY));
    TEST_ASSERT_FALSE(
        check_response(ANSWER ACCEPT "Sec-WebSocket-Extensions:\r\nSec-WebSocket-Extensions:\r\n\r\n", KEY));
    WsClientV.handshake.subprotocol = "chat";
    TEST_ASSERT_TRUE(check_response(ANSWER ACCEPT "Sec-WebSocket-Protocol: chat\r\n\r\n", KEY));
    TEST_ASSERT_FALSE(
        check_response(ANSWER ACCEPT "Sec-WebSocket-Protocol: chat\r\nSec-WebSocket-Protocol: chat\r\n\r\n", KEY));
    WsClientV.handshake.subprotocol = EMBED_NULL;
}

// check_server_handshake refuses what it cannot read: no octets, fewer than a status-line's worth,
// no line ending, or no accept value to compare against.
void test_check_server_handshake_fails_closed(void)
{
    WsClientV.buf.in = EMBED_NULL;
    WsClientV.buf.avail = 100;
    WsClientV.handshake.accept = g_accept;
    WsClient.check_server_handshake(ws_client_work());
    TEST_ASSERT_FALSE(WsClientV.ok);

    TEST_ASSERT_FALSE(check_response("abcd", "acc"));                        // shorter than "HTTP/1.1 101"
    TEST_ASSERT_FALSE(check_response("HTTP/1.1 101 Switching", "acc"));      // no line ending
    TEST_ASSERT_FALSE(check_response("HTTP/1.1 101 x\r\n\r\n", EMBED_NULL)); // nothing to compare against
    TEST_ASSERT_FALSE(check_response("HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept:   ", "x"));
}

// This build carries no transport. Thus every connection call answers no and none of them touches
// the codec's buffers.
void test_transport_reports_no_connection(void)
{
    WsClientV.msg.on_message = EMBED_NULL;
    WsClient.on_message(ws_client_work());

    WsClientV.handshake.host = "example.com";
    WsClientV.handshake.port = 80;
    WsClientV.handshake.secure = EMBED_FALSE;
    WsClientV.handshake.resource_name = "/";
    WsClient.connect(ws_client_work());
    TEST_ASSERT_FALSE(WsClientV.ok);

    WsClientV.msg.text = "hi";
    WsClient.send_text(ws_client_work());
    TEST_ASSERT_FALSE(WsClientV.ok);

    WsClientV.msg.data = (const embed_u8 *)"x";
    WsClientV.msg.len = 1;
    WsClient.send_binary(ws_client_work());
    TEST_ASSERT_FALSE(WsClientV.ok);

    WsClient.loop(ws_client_work());
    TEST_ASSERT_FALSE(WsClientV.ok);

    WsClient.connected(ws_client_work());
    TEST_ASSERT_FALSE(WsClientV.ok);

    WsClient.close(ws_client_work());
}

// The status line and the fields of an answer, one part wrong at a time (RFC 6455 sec 4.1).
void test_each_part_of_the_answer_counts(void)
{
#define TAIL "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
#define UPGRADE "Upgrade: websocket\r\n"
    static const char EXPECTED[] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    static const char *const GOOD[] = {
        "HTTP/1.1 101 Switching Protocols\r\n" UPGRADE "Connection: Upgrade\r\n" TAIL,
        "HTTP/1.1 101\r\n" UPGRADE "Connection: keep-alive\r\nno colon here\r\nConnection: x, upgrade\r\n" TAIL,
        "HTTP/1.1 101 \r\nConn: x\r\nAnother: x\r\n" UPGRADE "Connection: Upgrade\r\nConnection: x\r\n" TAIL,
    };
    static const char *const BAD[] = {
        "HTTP/1.1 1010 Other\r\n" UPGRADE "Connection: Upgrade\r\n" TAIL,
        "HTTP/1.1 101 x\r\nConnection: Upgrade\r\n" TAIL,
        "HTTP/1.1 101 x\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n" TAIL,
        "HTTP/1.1 101 x\r\n" UPGRADE UPGRADE "Connection: Upgrade\r\n" TAIL,
        "HTTP/1.1 101 x\r\nUpgrade:\r\nConnection: Upgrade\r\n" TAIL,
        "HTTP/1.1 101 x\r\n" UPGRADE TAIL,
        "HTTP/1.1 101 x\r\n" UPGRADE "Connection: close\r\nConnection: x\r\n" TAIL,
        "HTTP/1.1 101 x\r\n" UPGRADE "Connection: Upgrade",
    };
    for (embed_word at = 0u; at < EMBED_SIZEOF(GOOD) / EMBED_SIZEOF(GOOD[0]); at++)
    {
        TEST_ASSERT_TRUE_MESSAGE(check_response(GOOD[at], EXPECTED), GOOD[at]);
    }
    for (embed_word at = 0u; at < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); at++)
    {
        TEST_ASSERT_FALSE_MESSAGE(check_response(BAD[at], EXPECTED), BAD[at]);
    }
    // An accept value that is empty at the two ends proves nothing.
    TEST_ASSERT_FALSE(
        check_response("HTTP/1.1 101 x\r\n" UPGRADE "Connection: Upgrade\r\nSec-WebSocket-Accept:\r\n\r\n", ""));
#undef TAIL
#undef UPGRADE
}

// RFC 6455 sec 4.1: the Host has the port only when it is not the default one of its scheme.
void test_the_default_port_of_each_scheme(void)
{
    static const embed_u16 PORTS[4] = {80u, 443u, 443u, 80u};
    static embed_u8 out[512];
    for (unsigned at = 0u; at < 4u; at++)
    {
        WsClientV.handshake.secure = (embed_bool)(at == 1u || at == 3u);
        WsClientV.handshake.port = PORTS[at];
        const embed_word n =
            build_handshake(out, EMBED_SIZEOF(out), "h.example", "/", "dGhlIHNhbXBsZSBub25jZQ==", EMBED_NULL);
        TEST_ASSERT_TRUE(n > 0u);
        TEST_ASSERT_EQUAL_INT(at < 2u, EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = (const char *)out, .cap = n,
                                                  .other = "Host: h.example\r\n", .other_cap = MMGR_CARCER_MAX));
    }
    WsClientV.handshake.secure = EMBED_FALSE;
    WsClientV.handshake.port = 0u;
}

// With no room for the hash there is no accept value, and an old one does not stay.
void test_a_full_pool_gives_no_accept(void)
{
    char accept[PROTOCORE_WS_ACCEPT_CAP] = "old";
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 64u, protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(taken);
    (void)accept_for("dGhlIHNhbXBsZSBub25jZQ==", accept, EMBED_SIZEOF(accept));
    guard->buf_release(taken, protocore_secure_owner());
    TEST_ASSERT_EQUAL_STRING("", accept);
}

// An octet of the value zero ends the reader, and the fields behind it do not count.
void test_a_zero_octet_in_the_answer(void)
{
    static const char ANSWER_ZERO[] = "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nA: \0b\r\nConnection: Upgrade\r\n"
                                      "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    static char accept[] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    WsClientV.buf.in = (const embed_u8 *)ANSWER_ZERO;
    WsClientV.buf.avail = EMBED_SIZEOF(ANSWER_ZERO) - 1u;
    WsClientV.handshake.accept = accept;
    WsClient.check_server_handshake(ws_client_work());
    TEST_ASSERT_FALSE(WsClientV.ok);
}
