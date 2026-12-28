// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The parsers that read the octets of a peer, with input that nobody wrote. The first octet of an input selects the
// parser, and the rest is one message.
//
// Each message goes to the end of an array, with no octet behind it. Thus the address sanitizer stops at the first
// octet that a parser reads past its message. After each parse, the program reads each octet of the result. Thus a
// result that points to a wrong place stops too.
//
// The program has two uses. As a test it replays the seeds and a fixed set of changed seeds. With PROTOCORE_FUZZ, it is
// the harness of libFuzzer, which writes the inputs itself.

#include "cellularum_laboro/cellularum_laboro.h"
#include "crypto/x509/x509/x509.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dns_server/dns_server.h"
#include "network_drivers/presentation/http/http2/hpack/hpack.h"
#include "network_drivers/presentation/http/http3/qpack/qpack.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "services/iot/coap/coap/coap.h"
#include "services/net/http_client/http_client.h"
#include "shared/ip/ip.h"

#include <unity.h>

#define MESSAGE_MAX 2048u

// The address sanitizer guards the end of an object. Thus the message ends where this array ends.
static embed_u8 g_room[MESSAGE_MAX];
static char g_text[4096];
static embed_u8 g_out[1024];

void setUp(void)
{
}
void tearDown(void)
{
}

// Read each octet of a result.
static void touch(const void *at, embed_word len)
{
    static volatile embed_u32 kept;
    const embed_u8 *const octets = (const embed_u8 *)at; // explicit cast: a result is a run of octets
    embed_u32 sum = 0u;
    for (embed_word i = 0u; i < len; i++)
    {
        sum += octets[i];
    }
    kept = sum;
    (void)kept;
}

static embed_bool field(void *ctx, const char *name, embed_word name_len, const char *value, embed_word value_len)
{
    (void)ctx;
    touch(name, name_len);
    touch(value, value_len);
    return EMBED_TRUE;
}

static void http_request(const embed_u8 *message, embed_word len)
{
    HttpReq *const request = &http_pool[0];
    HttpParser.reset(protocore_http_parser_span(), request);
    for (embed_word i = 0u; i < len; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), request, message[i]);
    }
    TEST_ASSERT_LESS_OR_EQUAL(BODY_BUF_SIZE, request->body_len);
    TEST_ASSERT_LESS_OR_EQUAL(MAX_HEADERS, request->header_count);
    char value[32];
    embed_bool https = EMBED_FALSE;
    (void)HttpParser.get_cookie(protocore_http_parser_span(), request, "id", value, EMBED_SIZEOF(value));
    (void)HttpParser.forwarded_client(protocore_http_parser_span(), request, value, EMBED_SIZEOF(value), &https);
    (void)HttpParser.get_form(protocore_http_parser_span(), request, "k", value, EMBED_SIZEOF(value));
}

// The client changes the message in its place. Thus it gets the array itself.
static void http_response(embed_u8 *message, embed_word len)
{
    HttpClientV.message.buf = message;
    HttpClientV.message.len = len;
    HttpClientV.message.cut = EMBED_FALSE;
    HttpClientV.message.open = EMBED_FALSE;
    HttpClient.parse_response(protocore_http_client_span());
    if (HttpClientV.status > 0)
    {
        TEST_ASSERT_LESS_OR_EQUAL(len, HttpClientV.body_off);
        TEST_ASSERT_LESS_OR_EQUAL(len - HttpClientV.body_off, HttpClientV.body_len);
        touch(message + HttpClientV.body_off, HttpClientV.body_len);
    }
}

static void hpack_block(const embed_u8 *message, embed_word len)
{
    _Alignas(8) static embed_u8 table[PROTOCORE_HPACK_BORROW];
    HpackV.init_args.max_bytes = 0u;
    Hpack.dyn_init(table);
    // Two blocks of one connection share a table. Thus the second one can name what the first one put there.
    const embed_word half = len / 2u;
    HpackV.decode_args = (HpackDecodeArgs){
        .block = message, .len = half, .scratch = g_text, .scratch_cap = EMBED_SIZEOF(g_text), .emit = field};
    Hpack.decode(table);
    HpackV.decode_args.block = message + half;
    HpackV.decode_args.len = len - half;
    Hpack.decode(table);
}

static void qpack_section(const embed_u8 *message, embed_word len)
{
    (void)Qpack.decode(g_out, message, len, g_text, EMBED_SIZEOF(g_text), field, EMBED_NULL);
}

static void certificate(const embed_u8 *message, embed_word len)
{
    X509V.parse_args.der = message;
    X509V.parse_args.len = len;
    X509.parse(EMBED_NULL);
    if (X509V.ok)
    {
        const X509Cert cert = X509V.cert;
        touch(cert.subject.p, cert.subject.len);
        X509V.match_args = (X509MatchArgs){.cert = &cert, .host = "a.example.com"};
        X509.name_match(EMBED_NULL);
    }
}

static void coap_handler(const CoapRequest *request, CoapResponse *response)
{
    touch(request->payload, request->payload_len);
    response->code = (embed_u8)COAP_RSP_CONTENT; // explicit cast: a code has eight bits
    response->payload_len = 0u;
}

static void coap_message(const embed_u8 *message, embed_word len)
{
    CoapV.msg.req = message;
    CoapV.msg.req_len = len;
    CoapV.msg.resp = g_out;
    CoapV.msg.resp_cap = 128u;
    CoapV.exchange.src_ip = "192.0.2.1";
    CoapV.exchange.src_port = 5683u;
    Coap.process(protocore_coap_span());
    TEST_ASSERT_LESS_OR_EQUAL(128u, CoapV.n);
}

static embed_u32 resolve(const char *name)
{
    touch(name, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = 256u));
    return 0xC0000201u;
}

static void dns_query(const embed_u8 *message, embed_word len)
{
    DnsServerV.msg.query = message;
    DnsServerV.msg.qlen = len;
    DnsServerV.msg.out = g_out;
    DnsServerV.msg.out_cap = 512u;
    DnsServerV.ans.ttl = 60u;
    DnsServerV.ans.resolve = resolve;
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_LESS_OR_EQUAL(512u, DnsServerV.n);
}

static void address(const embed_u8 *message, embed_word len)
{
    const embed_word take = len < EMBED_SIZEOF(g_text) ? len : EMBED_SIZEOF(g_text) - 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_text, .src = message, .bytes = take);
    g_text[take] = '\0';
    protocore_ip ip;
    IpV.args.text = g_text;
    IpV.args.out = &ip;
    Ip.parse(EMBED_NULL);
}

// The parsers, in the order of the first octet.
#define PARSER_COUNT 8u

static void parse(embed_u8 which, const embed_u8 *data, embed_word len)
{
    const embed_word take = len < MESSAGE_MAX ? len : MESSAGE_MAX;
    embed_u8 *const message = g_room + (MESSAGE_MAX - take);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message, .src = data, .bytes = take);
    switch (which % PARSER_COUNT)
    {
    case 0u:
        http_request(message, take);
        break;
    case 1u:
        http_response(message, take);
        break;
    case 2u:
        hpack_block(message, take);
        break;
    case 3u:
        qpack_section(message, take);
        break;
    case 4u:
        certificate(message, take);
        break;
    case 5u:
        coap_message(message, take);
        break;
    case 6u:
        dns_query(message, take);
        break;
    default:
        address(message, take);
        break;
    }
}

static void begin(void)
{
    static embed_bool begun;
    if (!begun)
    {
        begun = EMBED_TRUE;
        CoapV.resource.path = "/a";
        CoapV.resource.methods = 0xFFu;
        CoapV.resource.handler = coap_handler;
        Coap.add_resource(protocore_coap_span());
    }
}

#ifdef PROTOCORE_FUZZ

// The entry of libFuzzer, which has its own main function.
int LLVMFuzzerTestOneInput(const embed_u8 *data, __SIZE_TYPE__ count)
{
    begin();
    if (count > 0u && count <= MESSAGE_MAX + 1u)
    {
        parse(data[0], data + 1, (embed_word)(count - 1u)); // explicit cast: the test above bounds the count
    }
    return 0;
}

#else

typedef struct
{
    embed_u8 which;
    const char *octets;
    embed_word len;
} Seed;

// One correct message or more for each parser. A text of C can hold a zero octet. Thus each seed has its length.
#define SEED(which_, octets_) {(which_), (octets_), EMBED_SIZEOF(octets_) - 1u}
static const Seed SEEDS[] = {
    SEED(0u, "GET /a?b=c HTTP/1.1\r\nHost: a.example:80\r\nCookie: id=1\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n"),
    SEED(0u, "POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3;x=\"y\"\r\nk=v\r\n0\r\nT: u\r\n\r\n"),
    SEED(0u, "PUT http://[::1]:8080/a HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nab"),
    SEED(1u, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
    SEED(1u, "HTTP/1.1 103 Early\r\nA: b\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: gzip,\r\n chunked\r\n\r\n"
             "5;a\r\nhello\r\n0\r\n\r\n"),
    SEED(2u, "\x82\x86\x84\x41\x0f\x77\x77\x77\x2e\x65\x78\x61\x6d\x70\x6c\x65\x2e\x63\x6f\x6d"
             "\x82\x86\x84\xbe\x58\x08\x6e\x6f\x2d\x63\x61\x63\x68\x65"),
    SEED(2u, "\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff"
             "\x3f\xe1\x1f\x40\x01\x61\x01\x62"),
    SEED(3u, "\x00\x00\xd1\xd7\x51\x0b\x2f\x69\x6e\x64\x65\x78\x2e\x68\x74\x6d\x6c\x23\x61\x62\x63\x01\x64"),
    SEED(4u, "\x30\x23\x30\x1c\xa0\x03\x02\x01\x02\x02\x01\x01\x30\x05\x06\x03\x2b\x65\x70\x30\x00\x30\x00\x30\x00"
             "\x30\x00\x30\x00\x30\x00\x03\x01\x00"),
    SEED(5u, "\x42\x01\x12\x34\xaa\xbb\xb1\x61\x11\x3c\x81\x32\xff\x68\x69"),
    SEED(5u, "\x40\x03\x00\x01\xb1\x61\xd1\x03\x0a\xff\x01\x02\x03\x04"),
    SEED(6u, "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03\x66\x6f\x6f\x03\x6c\x61\x6e\x00\x00\x01\x00\x01"),
    SEED(7u, "2001:db8::192.0.2.1"),
    SEED(7u, "192.0.2.255"),
};
#define SEED_COUNT (EMBED_SIZEOF(SEEDS) / EMBED_SIZEOF(SEEDS[0]))

static embed_u32 g_state = 0x2545F491u;

static embed_u32 draw(void)
{
    g_state ^= g_state << 13;
    g_state ^= g_state >> 17;
    g_state ^= g_state << 5;
    return g_state;
}

// Each seed, at each length up to its own one.
void test_each_seed_and_each_part_of_it(void)
{
    for (embed_word i = 0u; i < SEED_COUNT; i++)
    {
        for (embed_word len = 0u; len <= SEEDS[i].len; len++)
        {
            parse(SEEDS[i].which, (const embed_u8 *)SEEDS[i].octets, len); // explicit cast: a text as its octets
        }
    }
    TEST_ASSERT_GREATER_OR_EQUAL(PARSER_COUNT, SEED_COUNT);
}

// Seeds with some octets changed, taken out or put two times. The state of the draw starts at a constant. Thus each run
// has the same inputs.
void test_changed_seeds(void)
{
    static embed_u8 changed[MESSAGE_MAX];
    for (embed_u32 round = 0u; round < 20000u; round++)
    {
        const Seed *const seed = &SEEDS[draw() % SEED_COUNT];
        embed_word len = seed->len;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = changed, .src = seed->octets, .bytes = len);
        const embed_u32 changes = 1u + draw() % 6u;
        for (embed_u32 k = 0u; k < changes && len > 0u; k++)
        {
            const embed_word at = draw() % len;
            const embed_word left = len - at - 1u;
            switch (draw() % 4u)
            {
            case 0u:
                changed[at] = (embed_u8)draw(); // explicit cast: the low octet of the draw
                break;
            case 1u:
                changed[at] ^= (embed_u8)(1u << (draw() % 8u)); // explicit cast: one bit of an octet
                break;
            case 2u:
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = changed + at, .src = changed + at + 1u, .bytes = left);
                len--;
                break;
            default:
                if (len < MESSAGE_MAX)
                {
                    EMBED_CALL(memor.move_up, MemoriaCfg, .dst = changed + at + 1u, .src = changed + at,
                               .bytes = left + 1u);
                    len++;
                }
                break;
            }
        }
        parse(seed->which, changed, len);
    }
}

int main(void)
{
    begin();
    UNITY_BEGIN();
    RUN_TEST(test_each_seed_and_each_part_of_it);
    RUN_TEST(test_changed_seeds);
    return UNITY_END();
}

#endif // PROTOCORE_FUZZ
