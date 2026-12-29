// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "network_drivers/presentation/codec/json/json.h"
#include "network_drivers/presentation/http/http2/h2_frame/h2_frame.h"
#include "network_drivers/presentation/http/http2/hpack/hpack.h"
#include "network_drivers/presentation/http/http3/qpack/qpack.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "network_drivers/presentation/http/http3/quic_tp/quic_tp.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "services/iot/coap/coap/coap.h"
#include "services/iot/mqtt/mqtt/mqtt.h"
#include "services/iot/mqtt/mqtt_sn/mqtt_sn.h"
#include "services/net/http_client/http_client.h"
#include "services/net/snmp/snmp_agent/snmp_agent.h"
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

static void http_request(embed_u8 *message, embed_word len)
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

static void hpack_block(embed_u8 *message, embed_word len)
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

static void qpack_section(embed_u8 *message, embed_word len)
{
    (void)Qpack.decode(g_out, message, len, g_text, EMBED_SIZEOF(g_text), field, EMBED_NULL);
}

static void certificate(embed_u8 *message, embed_word len)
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

static void coap_message(embed_u8 *message, embed_word len)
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

static void dns_query(embed_u8 *message, embed_word len)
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

static void address(embed_u8 *message, embed_word len)
{
    const embed_word take = len < EMBED_SIZEOF(g_text) ? len : EMBED_SIZEOF(g_text) - 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_text, .src = message, .bytes = take);
    g_text[take] = '\0';
    protocore_ip ip;
    IpV.args.text = g_text;
    IpV.args.out = &ip;
    Ip.parse(EMBED_NULL);
}

// The text of a message, with its zero octet as the last octet of the array.
static const char *text_of(embed_u8 *message, embed_word len)
{
    if (len == MESSAGE_MAX)
    {
        message[len - 1u] = 0u;
        return (const char *)message; // explicit cast: the octets as a text
    }
    embed_u8 *const text = message - 1;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = text, .src = message, .bytes = len);
    text[len] = 0u;
    return (const char *)text; // explicit cast: the octets as a text
}

static void handshake_hello(const embed_u8 *message, embed_word len, embed_bool dtls)
{
    Tls13ClientHello client;
    Tls13MsgV.parse_client_hello_args =
        (Tls13MsgParseClientHelloArgs){.msg = message, .len = len, .out = &client, .dtls = dtls};
    Tls13Msg.parse_client_hello(EMBED_NULL);
    if (Tls13MsgV.ok)
    {
        touch(client.session_id, client.session_id_len);
        touch(client.alpn_list, client.alpn_list_len);
        touch(client.quic_tp, client.quic_tp_len);
        touch(client.sni, client.sni_len);
        touch(client.cookie, client.cookie_len);
        touch(client.conn_id, client.conn_id_len);
        touch(client.psk_identity, client.psk_identity_length);
        touch(client.psk_binder, client.psk_binder_length);
        TEST_ASSERT_LESS_OR_EQUAL(len, client.psk_binders_offset);
    }
    Tls13ServerHello server;
    Tls13MsgV.parse_server_hello_args =
        (Tls13MsgParseServerHelloArgs){.msg = message, .len = len, .out = &server, .dtls = dtls};
    Tls13Msg.parse_server_hello(EMBED_NULL);
    if (Tls13MsgV.ok)
    {
        touch(server.random, 32u);
        touch(server.session_id, server.session_id_len);
        touch(server.share, server.share_len);
        touch(server.cookie, server.cookie_len);
        touch(server.conn_id, server.conn_id_len);
    }
}

static void tls_handshake(embed_u8 *message, embed_word len)
{
    handshake_hello(message, len, EMBED_FALSE);
    handshake_hello(message, len, EMBED_TRUE);

    Tls13EncryptedExtensions extensions;
    Tls13MsgV.parse_encrypted_extensions_args =
        (Tls13MsgParseEncryptedExtensionsArgs){.msg = message, .len = len, .out = &extensions};
    Tls13Msg.parse_encrypted_extensions(EMBED_NULL);
    if (Tls13MsgV.ok)
    {
        touch(extensions.alpn, extensions.alpn_len);
    }

    const embed_u8 *view = EMBED_NULL;
    embed_word view_len = 0u;
    Tls13MsgV.parse_certificate_args =
        (Tls13MsgParseCertificateArgs){.msg = message, .len = len, .cert = &view, .cert_len = &view_len};
    Tls13Msg.parse_certificate(EMBED_NULL);
    if (Tls13MsgV.ok)
    {
        touch(view, view_len);
        touch(Tls13MsgV.parse_certificate_args.rest, Tls13MsgV.parse_certificate_args.rest_len);
    }

    embed_u16 scheme = 0u;
    Tls13MsgV.parse_cert_verify_args = (Tls13MsgParseCertVerifyArgs){
        .msg = message, .len = len, .scheme = &scheme, .sig = &view, .sig_len = &view_len};
    Tls13Msg.parse_cert_verify(EMBED_NULL);
    if (Tls13MsgV.ok)
    {
        touch(view, view_len);
    }

    Tls13MsgV.parse_finished_args =
        (Tls13MsgParseFinishedArgs){.msg = message, .len = len, .vd = &view, .verify_len = 32u};
    Tls13Msg.parse_finished(EMBED_NULL);
    if (Tls13MsgV.ok)
    {
        touch(view, 32u);
    }

    Tls13NewSessionTicket ticket;
    Tls13MsgV.parse_new_session_ticket_args =
        (Tls13MsgParseNewSessionTicketArgs){.msg = message, .len = len, .out = &ticket};
    Tls13Msg.parse_new_session_ticket(EMBED_NULL);
    if (Tls13MsgV.ok)
    {
        touch(ticket.nonce, ticket.nonce_length);
        touch(ticket.ticket, ticket.ticket_length);
    }
}

static void json_text(embed_u8 *message, embed_word len)
{
    static const char *const KEYS[] = {"a", "b", "c"};
    const char *const text = text_of(message, len);
    for (embed_word i = 0u; i < EMBED_SIZEOF(KEYS) / EMBED_SIZEOF(KEYS[0]); i++)
    {
        char value[16];
        long number = 0;
        double real = 0.0;
        embed_bool flag = EMBED_FALSE;
        JsonV.get_str_args =
            (JsonGetStrArgs){.json = text, .key = KEYS[i], .out = value, .out_cap = EMBED_SIZEOF(value)};
        Json.get_str(EMBED_NULL);
        if (JsonV.ok)
        {
            TEST_ASSERT_LESS_THAN(EMBED_SIZEOF(value),
                                  EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = EMBED_SIZEOF(value)));
        }
        JsonV.get_int_args = (JsonGetIntArgs){.json = text, .key = KEYS[i], .out = &number};
        Json.get_int(EMBED_NULL);
        JsonV.get_double_args = (JsonGetDoubleArgs){.json = text, .key = KEYS[i], .out = &real};
        Json.get_double(EMBED_NULL);
        JsonV.get_bool_args = (JsonGetBoolArgs){.json = text, .key = KEYS[i], .out = &flag};
        Json.get_bool(EMBED_NULL);
        JsonV.lacks_args = (JsonLacksArgs){.json = text, .key = KEYS[i]};
        Json.lacks(EMBED_NULL);
    }
}

static void h2_frame(embed_u8 *message, embed_word len)
{
    H2FrameV.parse_args = (H2FrameParseArgs){.buf = message, .len = len};
    H2Frame.parse_header(EMBED_NULL);
    if (H2FrameV.ok)
    {
        H2Settings settings;
        H2FrameV.settings_args = (H2FrameSettingsArgs){
            .payload = message + H2_FRAME_HEADER_LEN, .len = len - H2_FRAME_HEADER_LEN, .s = &settings};
        H2Frame.settings_defaults(EMBED_NULL);
        H2Frame.parse_settings(EMBED_NULL);
    }
}

static void quic_frames(embed_u8 *message, embed_word len)
{
    embed_word at = 0u;
    while (at < len)
    {
        QuicFrameHeader frame;
        const embed_word used = QuicFrame.parse(EMBED_NULL, message + at, len - at, &frame);
        if (used == 0u)
        {
            return;
        }
        TEST_ASSERT_LESS_OR_EQUAL(len - at, used);
        at += used;
        // explicit casts below: the frame is whole. Thus each length is at most the length of the message
        if (frame.type == 0x02u || frame.type == 0x03u)
        {
            touch(frame.ack.ranges, frame.ack.ranges_len);
        }
        else if (frame.type == 0x06u)
        {
            touch(frame.crypto.data, (embed_word)frame.crypto.length);
        }
        else if (frame.type >= 0x08u && frame.type <= 0x0Fu)
        {
            touch(frame.stream.data, (embed_word)frame.stream.length);
        }
        else if (frame.type == 0x1Au || frame.type == 0x1Bu)
        {
            touch(frame.path.data, PROTOCORE_QUIC_PATH_DATA_LEN);
        }
        else if (frame.type == 0x1Cu || frame.type == 0x1Du)
        {
            touch(frame.close.reason, (embed_word)frame.close.reason_len);
        }
    }
}

static void quic_packet(embed_u8 *message, embed_word len)
{
    QuicLongHeader header;
    if (QuicPacket.parse_long_header(EMBED_NULL, message, len, &header))
    {
        TEST_ASSERT_LESS_OR_EQUAL(len, header.hdr_len);
        TEST_ASSERT_LESS_OR_EQUAL(QUIC_MAX_CID_LEN, header.dcid_len);
        TEST_ASSERT_LESS_OR_EQUAL(QUIC_MAX_CID_LEN, header.scid_len);
    }
    QuicShortHeader small;
    if (QuicPacket.parse_short_header(EMBED_NULL, message, len, 8u, &small))
    {
        TEST_ASSERT_LESS_OR_EQUAL(len, small.hdr_len);
    }
}

static void quic_parameters(embed_u8 *message, embed_word len)
{
    QuicTransportParams parameters;
    if (QuicTp.parse(EMBED_NULL, message, len, &parameters))
    {
        TEST_ASSERT_LESS_OR_EQUAL(QUIC_MAX_CID_LEN, parameters.initial_scid_len);
        TEST_ASSERT_LESS_OR_EQUAL(QUIC_MAX_CID_LEN, parameters.original_dcid_len);
        TEST_ASSERT_LESS_OR_EQUAL(QUIC_MAX_CID_LEN, parameters.retry_scid_len);
    }
}

static void mqtt_packet(embed_u8 *message, embed_word len)
{
    MqttV.buf.in = message;
    MqttV.buf.avail = len;
    Mqtt.parse_fixed_header(EMBED_NULL);
    if (!MqttV.ok)
    {
        return;
    }
    TEST_ASSERT_LESS_OR_EQUAL(len, MqttV.n);
    MqttV.buf.in = message + MqttV.n;
    MqttV.buf.avail = len - MqttV.n;
    MqttV.message.topic_out = g_text;
    MqttV.message.topic_cap = 32u;
    Mqtt.parse_publish(EMBED_NULL);
    if (MqttV.ok)
    {
        TEST_ASSERT_LESS_THAN(32u, MqttV.message.topic_len);
        touch(MqttV.message.payload, MqttV.message.payload_len);
    }
    Mqtt.parse_ack(EMBED_NULL);
    Mqtt.parse_connack(EMBED_NULL);
    Mqtt.parse_suback(EMBED_NULL);
}

static void mqtt_sn_message(embed_u8 *message, embed_word len)
{
    MqttsnV.buf.in = message;
    MqttsnV.buf.avail = len;
    Mqttsn.parse_header(EMBED_NULL);
    if (!MqttsnV.ok)
    {
        return;
    }
    TEST_ASSERT_LESS_OR_EQUAL(len, MqttsnV.n);
    MqttsnV.buf.in = MqttsnV.header.variable;
    MqttsnV.buf.avail = MqttsnV.header.variable_len;
    Mqttsn.parse_connack(EMBED_NULL);
    Mqttsn.parse_regack(EMBED_NULL);
    Mqttsn.parse_puback(EMBED_NULL);
    Mqttsn.parse_suback(EMBED_NULL);
    Mqttsn.parse_publish(EMBED_NULL);
    if (MqttsnV.ok)
    {
        touch(MqttsnV.data.data, MqttsnV.data.data_len);
    }
    Mqttsn.parse_register(EMBED_NULL);
    if (MqttsnV.ok)
    {
        touch(MqttsnV.topic.topic_name, MqttsnV.topic.topic_name_len);
    }
}

static embed_bool snmp_take(const SnmpValue *in)
{
    touch(in->str, in->str_len);
    touch(in->oid, in->oid_len * EMBED_SIZEOF(in->oid[0]));
    return EMBED_TRUE;
}

static embed_bool snmp_give(SnmpValue *out)
{
    out->ival = 1;
    return EMBED_TRUE;
}

static void snmp_message(embed_u8 *message, embed_word len)
{
    SnmpAgentV.msg = (SnmpMsgArgs){.req = message, .req_len = len, .resp = g_out, .resp_cap = 256u};
    SnmpAgent.process(protocore_snmp_agent_span());
    TEST_ASSERT_LESS_OR_EQUAL(256u, SnmpAgentV.n);
}

typedef void (*Parser)(embed_u8 *message, embed_word len);

// The parsers. The first octet of an input is the index.
static const Parser PARSERS[] = {
    http_request, http_response,   hpack_block,   qpack_section,   certificate,  coap_message,
    dns_query,    address,         tls_handshake, json_text,       h2_frame,     quic_frames,
    quic_packet,  quic_parameters, mqtt_packet,   mqtt_sn_message, snmp_message,
};
#define PARSER_COUNT (EMBED_SIZEOF(PARSERS) / EMBED_SIZEOF(PARSERS[0]))

static void parse(embed_u8 which, const embed_u8 *data, embed_word len)
{
    const embed_word take = len < MESSAGE_MAX ? len : MESSAGE_MAX;
    embed_u8 *const message = g_room + (MESSAGE_MAX - take);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message, .src = data, .bytes = take);
    PARSERS[which % PARSER_COUNT](message, take);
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
        static const embed_u32 NAME[] = {1u, 3u, 6u, 1u, 4u, 1u, 1u};
        SnmpAgent.init(protocore_snmp_agent_span());
        SnmpAgentV.community.rw = "private";
        SnmpAgent.set_rw_community(protocore_snmp_agent_span());
        SnmpAgentV.object = (SnmpObjectArgs){.oid = NAME,
                                             .oid_len = EMBED_SIZEOF(NAME) / EMBED_SIZEOF(NAME[0]),
                                             .type = 2u,
                                             .getter = snmp_give,
                                             .setter = snmp_take};
        SnmpAgent.add_dynamic(protocore_snmp_agent_span());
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
    SEED(8u, "\x01\x00\x00\xd5\x03\x03\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13"
             "\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x00\x00\x04\x13\x01\x13\x02\x01\x00\x00\xa8\x00\x00\x00"
             "\x0e\x00\x0c\x00\x00\x09\x61\x2e\x65\x78\x61\x6d\x70\x6c\x65\x00\x2b\x00\x03\x02\x03\x04\x00\x0a\x00\x04"
             "\x00\x02\x00\x1d\x00\x0d\x00\x06\x00\x04\x08\x07\x04\x03\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20\x00\x01"
             "\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b"
             "\x1c\x1d\x1e\x1f\x00\x10\x00\x05\x00\x03\x02\x68\x33\x00\x39\x00\x04\x01\x02\x67\x10\x00\x13\x00\x03\x02"
             "\x00\x02\x00\x2d\x00\x02\x01\x01\x00\x29\x00\x31\x00\x0c\x00\x06\x74\x69\x63\x6b\x65\x74\x00\x00\x00\x00"
             "\x00\x21\x20\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16"
             "\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"),
    SEED(8u, "\x02\x00\x00\x5c\x03\x03\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13"
             "\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x00\x13\x01\x00\x00\x34\x00\x2b\x00\x02\x03\x04\x00\x33"
             "\x00\x24\x00\x1d\x00\x20\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13"
             "\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x00\x29\x00\x02\x00\x00"),
    SEED(8u, "\x08\x00\x00\x0b\x00\x09\x00\x10\x00\x05\x00\x03\x02\x68\x33"),
    SEED(8u, "\x0b\x00\x00\x18\x00\x00\x00\x14\x00\x00\x05\x30\x03\x02\x01\x01\x00\x00\x00\x00\x05\x30\x03\x02\x01\x01"
             "\x00\x00"),
    SEED(8u, "\x0f\x00\x00\x44\x08\x07\x00\x40\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11"
             "\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b"
             "\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"),
    SEED(8u, "\x14\x00\x00\x20\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15"
             "\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"),
    SEED(8u, "\x04\x00\x00\x14\x00\x00\x0e\x10\x01\x02\x03\x04\x01\x01\x00\x06\x74\x69\x63\x6b\x65\x74\x00\x00"),
    SEED(9u, "\x7b\x22\x61\x22\x3a\x22\x78\x5c\x75\x30\x30\x65\x39\x5c\x6e\x22\x2c\x22\x62\x22\x3a\x2d\x31\x32\x2e\x35"
             "\x65\x31\x2c\x22\x63\x22\x3a\x7b\x22\x61\x22\x3a\x5b\x31\x2c\x7b\x22\x62\x22\x3a\x74\x72\x75\x65\x7d\x5d"
             "\x7d\x2c\x22\x64\x22\x3a\x6e\x75\x6c\x6c\x7d"),
    SEED(9u, "\x7b\x22\x63\x22\x3a\x5b\x22\x61\x22\x2c\x7b\x7d\x5d\x2c\x22\x61\x22\x3a\x66\x61\x6c\x73\x65\x2c\x22\x62"
             "\x22\x3a\x39\x7d"),
    SEED(10u, "\x00\x00\x0c\x04\x00\x00\x00\x00\x00\x00\x01\x00\x00\x10\x00\x00\x04\x00\x01\x00\x00"),
    SEED(10u, "\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x01\x00"),
    SEED(11u, "\x00\x00\x01\x02\x05\x00\x01\x01\x00\x00\x06\x00\x03\x61\x62\x63\x0e\x04\x00\x02\x68\x69\x10\x40\xff"),
    SEED(11u, "\x1a\x01\x02\x03\x04\x05\x06\x07\x08\x04\x04\x05\x41\x01\x1c\x0a\x06\x02\x6e\x6f"),
    SEED(12u, "\xc3\x00\x00\x00\x01\x08\x01\x02\x03\x04\x05\x06\x07\x08\x04\x01\x02\x03\x04\x00\x41\x00\x01\x02"),
    SEED(12u, "\x41\x01\x02\x03\x04\x05\x06\x07\x08\xaa\xbb\xcc\xdd"),
    SEED(12u, "\x80\x00\x00\x00\x00\x01\x01\x01\x02\x00\x00\x00\x01"),
    SEED(13u, "\x01\x02\x67\x10\x04\x04\x80\x10\x00\x00\x0f\x04\x01\x02\x03\x04\x0e\x01\x04\x0c\x00\x0a\x01\x03"),
    SEED(14u, "\x32\x09\x00\x03\x61\x2f\x62\x00\x01\x68\x69"),
    SEED(14u, "\x20\x02\x01\x00"),
    SEED(14u, "\x90\x03\x00\x01\x01"),
    SEED(14u, "\x40\x02\x00\x01"),
    SEED(15u, "\x09\x0c\x20\x00\x01\x00\x02\x68\x69"),
    SEED(15u, "\x09\x0a\x00\x01\x00\x02\x61\x2f\x62"),
    SEED(15u, "\x03\x05\x00"),
    SEED(15u, "\x01\x00\x0b\x0c\x20\x00\x01\x00\x02\x68\x69"),
    SEED(16u, "\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0e"
              "\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"),
    SEED(16u, "\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa5\x19\x02\x01\x01\x02\x01\x00\x02\x01\x05\x30\x0e"
              "\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"),
    SEED(16u, "\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa5\x19\x02\x01\x01\x02\x01\x07\x02\x06"
              "\x02\x36\x00\x02\x03\x04\x30\x0e\x30\x0c\x06\x08\x86\x00\x01\x72\x01\x01\x01\x00\x01\x00"),
    SEED(16u, "\x30\x26\x02\x01\x00\x04\x07\x70\x72\x69\x76\x61\x74\x65\xa3\x18\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30"
              "\x0d\x30\x0b\x06\x06\x2b\x06\x01\x04\x01\x01\x02\x01\x07"),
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
