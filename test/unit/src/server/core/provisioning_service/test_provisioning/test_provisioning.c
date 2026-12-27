// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the captive-portal form reader (server/core/provisioning_service/provisioning_service.h).
//
// Two documents govern the body that this parses. RFC 1866 sec 8.2.1 defines application/x-www-form- urlencoded. A
// space becomes '+', and every other escaped character becomes "%HH" with its ASCII code. An '=' separates a name from
// its value, and an '&' separates the pairs.
//
// RFC 3986 sec 2.1 defines the triplet itself, pct-encoded = "%" HEXDIG HEXDIG. It states that the uppercase hex digits
// are equivalent to the lowercase ones.
//
// The main case is test_the_specs_own_worked_escapes. Both documents print an escape, and say what octet it stands for.
// They are RFC 3986's "%20" for the space and RFC 1866's "%0D%0A" for a line break. A decoder that reproduces those two
// decodes, and does not guess.

#include "server/core/provisioning_service/provisioning_service.h"

#include "network_drivers/physical/physical/physical.h"  // what begin() asked the radio for
#include "network_drivers/transport/udp/server/server.h" // the port the catch-all DNS bound
#include "ports/nvs.h"                                   // the store the save / load / clear paths use

#include "network_drivers/transport/tcp/common/common.h" // conn_pool: the connection a portal request arrives on
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h" // on_http, handle, HttpConn: the HTTP server the portal routes on
#include "rx_feed.h"   // push_str: the request bytes, the way the wire gives them

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_val[64];

// Read @p key out of @p body and return the decoded value. Thus each case reads as one assertion.
static const char *field(const char *body, const char *key)
{
    embed_bool prov_ok = Prov.form_field(protocore_provisioning_service_span(), body, key, g_val, EMBED_SIZEOF(g_val));
    TEST_ASSERT_TRUE_MESSAGE(prov_ok, key);
    return g_val;
}

// RFC 3986 sec 2.1: %20 is the percent form of the binary octet 00100000 (ABNF: %x20), which in US-ASCII is the space
// character (SP). RFC 1866 sec 8.2.1: a line break is a CR LF pair, i.e. `%0D%0A`.
void test_the_specs_own_worked_escapes(void)
{
    TEST_ASSERT_EQUAL_STRING("a b", field("ssid=a%20b", "ssid"));
    TEST_ASSERT_EQUAL_STRING("a\r\nb", field("note=a%0D%0Ab", "note"));
}

// RFC 1866 sec 8.2.1 rule 1: a `+` takes the place of each space character.
void test_plus_decodes_to_a_space(void)
{
    TEST_ASSERT_EQUAL_STRING("My AP", field("ssid=My+AP", "ssid"));
    TEST_ASSERT_EQUAL_STRING("   ", field("ssid=+++", "ssid"));
}

// RFC 3986 sec 2.1: the triplet holds the two hexadecimal digits of the numeric value of that octet. Each expectation
// below is that octet's US-ASCII code written in hex.
void test_a_triplet_is_the_octets_numeric_value(void)
{
    TEST_ASSERT_EQUAL_STRING("A", field("k=%41", "k"));           // 'A' is 0x41
    TEST_ASSERT_EQUAL_STRING("~", field("k=%7E", "k"));           // '~' is 0x7E
    TEST_ASSERT_EQUAL_STRING("%", field("k=%25", "k"));           // '%' is 0x25. Thus an escaped percent survives
    TEST_ASSERT_EQUAL_STRING("&", field("k=%26", "k"));           // '&' is 0x26, and it does not split the field
    TEST_ASSERT_EQUAL_STRING("=", field("k=%3D", "k"));           // '=' is 0x3D
    TEST_ASSERT_EQUAL_STRING("+", field("k=%2B", "k"));           // '+' is 0x2B. Thus a literal plus is not a space
    TEST_ASSERT_EQUAL_STRING("p@ss!", field("k=p%40ss%21", "k")); // '@' 0x40, '!' 0x21
}

// RFC 3986 sec 2.1: "The uppercase hexadecimal digits 'A' through 'F' are equivalent to the
// lowercase digits 'a' through 'f'".
void test_hex_digit_case_is_equivalent(void)
{
    TEST_ASSERT_EQUAL_STRING("/", field("k=%2F", "k"));
    TEST_ASSERT_EQUAL_STRING("/", field("k=%2f", "k"));
    TEST_ASSERT_EQUAL_STRING("\xEF", field("k=%eF", "k"));
}

// RFC 1866 sec 8.2.1 rule 2: "the name separated from the value by `=' and the pairs separated from
// each other by `&'". Reachable at the head, in the middle, and at the tail of the body.
void test_pairs_are_separated_by_ampersand(void)
{
    static const char *const BODY = "ssid=MyAP&psk=secret&chan=6";
    TEST_ASSERT_EQUAL_STRING("MyAP", field(BODY, "ssid"));
    TEST_ASSERT_EQUAL_STRING("secret", field(BODY, "psk"));
    TEST_ASSERT_EQUAL_STRING("6", field(BODY, "chan"));
}

// A field present with nothing after its '=' has the empty value. That is not the same answer as a field that is not
// there at all.
void test_an_empty_value_is_still_a_present_field(void)
{
    char v[8];
    embed_bool prov_ok =
        Prov.form_field(protocore_provisioning_service_span(), "ssid=&psk=x", "ssid", v, EMBED_SIZEOF(v));
    TEST_ASSERT_TRUE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("", v);
    embed_bool prov_ok2 = Prov.form_field(protocore_provisioning_service_span(), "ssid=x", "psk", v, EMBED_SIZEOF(v));
    TEST_ASSERT_FALSE(prov_ok2);
    TEST_ASSERT_EQUAL_STRING("", v);
}

// A name runs from the start of the body or from a '&' up to its '='. Thus a longer name that ends in the key is not
// that field. A longer name that starts with the key is not that field either.
void test_a_name_matches_only_a_whole_field(void)
{
    TEST_ASSERT_EQUAL_STRING("right", field("myssid=wrong&ssid=right", "ssid"));
    TEST_ASSERT_EQUAL_STRING("right", field("ssidx=wrong&ssid=right", "ssid"));
    TEST_ASSERT_EQUAL_STRING("right", field("xssid=wrong&ssid=right", "ssid"));
}

// RFC 3986 sec 2.1: pct-encoded = "%" HEXDIG HEXDIG. Anything else after a '%' is not a triplet. Thus the octets stay
// as they are, and do not become some other byte.
void test_an_incomplete_triplet_is_not_decoded(void)
{
    TEST_ASSERT_EQUAL_STRING("a%zzb", field("k=a%zzb", "k")); // neither digit is a HEXDIG
    TEST_ASSERT_EQUAL_STRING("a%4zb", field("k=a%4zb", "k")); // second digit is not a HEXDIG
    TEST_ASSERT_EQUAL_STRING("a%4", field("k=a%4", "k"));     // the body ends inside the triplet
    TEST_ASSERT_EQUAL_STRING("a%", field("k=a%", "k"));
}

// The destination bounds the value, and the call always terminates it. Thus a long passphrase truncates, and does not
// run past the buffer.
void test_the_value_is_bounded_and_terminated(void)
{
    char v[4];
    embed_bool prov_ok =
        Prov.form_field(protocore_provisioning_service_span(), "ssid=abcdef", "ssid", v, EMBED_SIZEOF(v));
    TEST_ASSERT_TRUE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("abc", v);
    TEST_ASSERT_EQUAL_size_t(3u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (v), .cap = MMGR_CARCER_MAX));

    char one[1];
    embed_bool prov_ok2 =
        Prov.form_field(protocore_provisioning_service_span(), "ssid=abcdef", "ssid", one, EMBED_SIZEOF(one));
    TEST_ASSERT_TRUE(prov_ok2);
    TEST_ASSERT_EQUAL_STRING("", one);
}

void test_null_arguments_and_zero_capacity_are_refused(void)
{
    char v[8];
    v[0] = 'x';
    embed_bool prov_ok = Prov.form_field(protocore_provisioning_service_span(), EMBED_NULL, "ssid", v, EMBED_SIZEOF(v));
    TEST_ASSERT_FALSE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("", v);
    embed_bool prov_ok2 =
        Prov.form_field(protocore_provisioning_service_span(), "ssid=x", EMBED_NULL, v, EMBED_SIZEOF(v));
    TEST_ASSERT_FALSE(prov_ok2);
    embed_bool prov_ok3 =
        Prov.form_field(protocore_provisioning_service_span(), "ssid=x", "ssid", EMBED_NULL, EMBED_SIZEOF(v));
    TEST_ASSERT_FALSE(prov_ok3);
    v[0] = 'x';
    embed_bool prov_ok4 = Prov.form_field(protocore_provisioning_service_span(), "ssid=x", "ssid", v, 0);
    TEST_ASSERT_FALSE(prov_ok4);
    TEST_ASSERT_EQUAL_CHAR('x', v[0]); // zero capacity writes nothing, not even a terminator
}

// An empty store reports no stored credentials, and empties both destinations. It does not leave the old bytes of the
// caller there. The case calls clear() first. Thus it does not depend on what ran before it.
void test_an_empty_credential_store_reports_nothing(void)
{
    Prov.clear(protocore_provisioning_service_span());
    char ssid[8] = "x";
    char psk[8] = "y";
    embed_bool prov_ok =
        Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), psk, EMBED_SIZEOF(psk));
    TEST_ASSERT_FALSE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("", ssid);
    TEST_ASSERT_EQUAL_STRING("", psk);
}

// The call writes through a destination only when it has both a pointer and room. Thus the call clears each of the two
// buffers independently of the other.
void test_load_writes_only_the_destinations_it_was_given(void)
{
    char psk[8] = "y";
    embed_bool prov_ok = Prov.load(protocore_provisioning_service_span(), EMBED_NULL, 8, psk, 0);
    TEST_ASSERT_FALSE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("y", psk);

    char ssid[8] = "z";
    embed_bool prov_ok2 = Prov.load(protocore_provisioning_service_span(), ssid, 0, EMBED_NULL, 8);
    TEST_ASSERT_FALSE(prov_ok2);
    TEST_ASSERT_EQUAL_STRING("z", ssid);
}

// ---------------------------------------------------------------------------
// The portal half
// ---------------------------------------------------------------------------
//
// The module keys on no vendor condition. Every seam it uses has a host arm: hal/nvs.h -> host_nvs.c,
// Physical.wifi_ap_* -> physical_mock.c, and protocore_platform_restart -> the host counter. Thus the host build runs
// the real code, and not a stub.

// What the save path stores is what the load path returns. The store is the same hal/nvs.h the
// ESP arm uses. Thus this is the round trip and not a stand-in for it.
void test_saved_credentials_load_back(void)
{
    Prov.clear(protocore_provisioning_service_span());
    TEST_ASSERT_TRUE(protocore_nvs_put_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_SSID, "some-network"));
    TEST_ASSERT_TRUE(protocore_nvs_put_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_PSK, "a secret"));

    char ssid[33] = {0};
    char psk[64] = {0};
    embed_bool prov_ok =
        Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), psk, EMBED_SIZEOF(psk));
    TEST_ASSERT_TRUE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("some-network", ssid);
    TEST_ASSERT_EQUAL_STRING("a secret", psk);

    // A caller that gives no passphrase place still gets the SSID.
    char ssid_only[33] = {0};
    TEST_ASSERT_TRUE(
        Prov.load(protocore_provisioning_service_span(), ssid_only, EMBED_SIZEOF(ssid_only), EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_STRING("some-network", ssid_only);

    // A passphrase place of capacity 0 stays as it is.
    char no_room[4] = "y";
    TEST_ASSERT_TRUE(Prov.load(protocore_provisioning_service_span(), ssid_only, EMBED_SIZEOF(ssid_only), no_room, 0));
    TEST_ASSERT_EQUAL_STRING("y", no_room);
}

// An open access point has no passphrase. Thus a stored SSID on its own is still a usable credential
// and the PSK destination comes back empty and not stale.
void test_an_ssid_without_a_passphrase_still_loads(void)
{
    Prov.clear(protocore_provisioning_service_span());
    TEST_ASSERT_TRUE(protocore_nvs_put_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_SSID, "open-ap"));

    char ssid[33] = {0};
    char psk[64] = "leftover";
    embed_bool prov_ok =
        Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), psk, EMBED_SIZEOF(psk));
    TEST_ASSERT_TRUE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("open-ap", ssid);
    TEST_ASSERT_EQUAL_STRING("", psk);
}

// The call clear() drops the namespace. Thus credentials that loaded a moment ago stop the load. This puts a device
// back into provisioning.
void test_clear_takes_the_credentials_away(void)
{
    TEST_ASSERT_TRUE(protocore_nvs_put_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_SSID, "some-network"));
    char ssid[33] = {0};
    embed_bool prov_ok = Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(prov_ok);

    Prov.clear(protocore_provisioning_service_span());
    embed_bool prov_ok2 = Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), EMBED_NULL, 0);
    TEST_ASSERT_FALSE(prov_ok2);
    TEST_ASSERT_EQUAL_STRING("", ssid);
}

// The call begin() brings the softAP up under the name from its arguments, and binds the catch-all DNS. The host arm of
// Physical records the AP of the request. Thus the name that reached the radio is assertable.
void test_begin_raises_the_softap_under_the_name_it_was_given(void)
{
    Prov.begin(protocore_provisioning_service_span(), "ProtoCore-Setup");
    TEST_ASSERT_EQUAL_STRING("ProtoCore-Setup", PhysicalV.wifi.ssid);
    TEST_ASSERT_NULL(PhysicalV.wifi.password); // a provisioning AP is open, or nobody can reach it
}

// The catch-all DNS binds UDP/53, and that bind is all of the hijack. A portal that bound anything else would send a
// client's queries to the real resolver, which the client cannot reach.
void test_begin_binds_the_catch_all_dns_on_port_53(void)
{
    Prov.begin(protocore_provisioning_service_span(), "ProtoCore-Setup");
    TEST_ASSERT_EQUAL_UINT16(53, UdpListenerV.port);
    TEST_ASSERT_NOT_NULL(UdpListenerV.bind.handler);
    TEST_ASSERT_NULL(UdpListenerV.bind.group_ip); // a catch-all, not a multicast join
}

// ---------------------------------------------------------------------------
// The catch-all DNS, over the UDP path of the stack (RFC 1035 sec 4.1)
// ---------------------------------------------------------------------------

#define PROV_CLIENT_PORT 40000u

// A query of one question for @p name, QTYPE A, QCLASS IN. @p rd sets RD.
static embed_word dns_query(embed_u8 *buf, embed_u16 id, const char *name, embed_bool rd)
{
    static const embed_u8 HEAD[12] = {0, 0, 0, 0, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD));
    buf[0] = (embed_u8)(id >> 8);
    buf[1] = (embed_u8)id;
    if (rd)
    {
        buf[2] = 0x01;
    }
    embed_word n = 12u;
    const char *p = name;
    while (*p)
    {
        const char *dot =
            EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = p, .cap = MMGR_CARCER_MAX, .byte = (embed_u8)'.');
        embed_word label = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = p, .cap = MMGR_CARCER_MAX);
        if (dot)
        {
            label = (embed_word)(dot - p);
        }
        buf[n++] = (embed_u8)label;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + n, .src = p, .bytes = label);
        n += label;
        p += label;
        if (*p == '.')
        {
            p++;
        }
    }
    buf[n++] = 0x00;
    static const embed_u8 TYPE_CLASS[4] = {0x00, 0x01, 0x00, 0x01};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + n, .src = TYPE_CLASS, .bytes = EMBED_SIZEOF(TYPE_CLASS));
    return n + EMBED_SIZEOF(TYPE_CLASS);
}

// The datagrams that the stack sent in reply to one query to port 53.
static embed_word dns_ask(const embed_u8 *q, embed_word qn)
{
    protocore_net_host_udp_reset();
    protocore_net_host_udp_deliver(53u, "192.168.4.2", PROV_CLIENT_PORT, q, (embed_u16)qn);
    UdpListener.poll(protocore_udp_listener_span());
    return protocore_net_host_udp_count();
}

static void portal_up(void)
{
    UdpListenerV.port = 53;
    UdpListener.close(protocore_udp_listener_span());
    Prov.begin(protocore_provisioning_service_span(), "ProtoCore-Setup");
}

// Each name resolves to the softAP address. The reply carries the ID and the question of the query. It sets QR and
// RA, and RD as the query set it. Its one answer has a pointer to the question name, TYPE A, CLASS IN, TTL 60 and the
// four octets.
void test_the_catch_all_dns_answers_every_name_with_the_softap_address(void)
{
    static const embed_u8 ANSWER[12] = {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04};
    portal_up();
    embed_u8 ap[4];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ap, .src = PhysicalV.ip, .bytes = 4u);

    embed_u8 q[128];
    const embed_word qn = dns_query(q, 0xBEEFu, "connectivitycheck.example", EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(1u, dns_ask(q, qn));
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    TEST_ASSERT_EQUAL_UINT16(PROV_CLIENT_PORT, d->dst_port);
    TEST_ASSERT_EQUAL_UINT16(53u, d->src_port);
    TEST_ASSERT_EQUAL_size_t(qn + 16u, d->len);
    TEST_ASSERT_EQUAL_HEX8(0xBE, d->data[0]);
    TEST_ASSERT_EQUAL_HEX8(0xEF, d->data[1]);
    TEST_ASSERT_EQUAL_HEX8(0x81, d->data[2]); // QR, opcode 0, RD
    TEST_ASSERT_EQUAL_HEX8(0x80, d->data[3]); // RA, RCODE 0
    static const embed_u8 COUNTS[8] = {0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(COUNTS, d->data + 4, EMBED_SIZEOF(COUNTS));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(q + 12, d->data + 12, qn - 12u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ANSWER, d->data + qn, EMBED_SIZEOF(ANSWER));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ap, d->data + qn + 12u, 4u);

    // RFC 1035 sec 4.1.1: the response copies RD. A query without it gets a reply without it.
    const embed_word qn2 = dns_query(q, 0x0102u, "a.b", EMBED_FALSE);
    TEST_ASSERT_EQUAL_size_t(1u, dns_ask(q, qn2));
    TEST_ASSERT_EQUAL_HEX8(0x80, protocore_net_host_udp_at(0)->data[2]);
}

// Until begin() stamps the address of the interface, the answer is 192.168.4.1, the address a softAP comes up on. The
// address sits at the head of the borrow, and a borrow arrives zeroed.
void test_an_unstamped_portal_answers_with_the_softap_default(void)
{
    static const embed_u8 DEFAULT_AP[4] = {192, 168, 4, 1};
    portal_up();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = protocore_provisioning_service_span(), .val = 0u, .bytes = 4u);
    embed_u8 q[64];
    const embed_word qn = dns_query(q, 1u, "x.y", EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(1u, dns_ask(q, qn));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DEFAULT_AP, protocore_net_host_udp_at(0)->data + qn + 12u, 4u);
}

// Each of these gets no reply: a datagram shorter than a header, and a query of two questions. A question that runs
// past the datagram, and a question too long for the reply, also get no reply.
void test_a_query_the_portal_cannot_answer_gets_no_reply(void)
{
    portal_up();
    embed_u8 q[512];

    const embed_word short_n = dns_query(q, 1u, "x.y", EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(0u, dns_ask(q, 11u));

    q[5] = 0x02; // QDCOUNT 2
    TEST_ASSERT_EQUAL_size_t(0u, dns_ask(q, short_n));
    q[4] = 0x01; // QDCOUNT 257
    q[5] = 0x01;
    TEST_ASSERT_EQUAL_size_t(0u, dns_ask(q, short_n));

    const embed_word cut_n = dns_query(q, 1u, "abcdefgh.example", EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(0u, dns_ask(q, cut_n - 8u));

    // A question of five labels of 55 octets has 285 octets. With the answer, the reply would pass 300 octets.
    static char long_name[5u * 56u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_name, .val = (embed_u8)'a', .bytes = EMBED_SIZEOF(long_name) - 1u);
    for (embed_word i = 1u; i < 5u; i++)
    {
        long_name[i * 56u - 1u] = '.';
    }
    long_name[EMBED_SIZEOF(long_name) - 1u] = '\0';
    const embed_word long_n = dns_query(q, 1u, long_name, EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(297u, long_n);
    TEST_ASSERT_EQUAL_size_t(0u, dns_ask(q, long_n));

    // Four labels of 63 octets fit, and get the reply.
    static char fit_name[4u * 64u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = fit_name, .val = (embed_u8)'b', .bytes = EMBED_SIZEOF(fit_name) - 1u);
    for (embed_word i = 1u; i < 4u; i++)
    {
        fit_name[i * 64u - 1u] = '.';
    }
    fit_name[EMBED_SIZEOF(fit_name) - 1u] = '\0';
    TEST_ASSERT_EQUAL_size_t(1u, dns_ask(q, dns_query(q, 1u, fit_name, EMBED_TRUE)));
}

// ---------------------------------------------------------------------------
// The form and the save route, over the HTTP server
// ---------------------------------------------------------------------------

static const char *http_request(const char *request)
{
    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
    push_str(0, request);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    return tcp_captured();
}

static const char *found(const char *text, const char *part)
{
    return EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX, .other = part,
                      .other_cap = MMGR_CARCER_MAX);
}

// Any path that a client asks for gets the form. Thus the portal is captive.
void test_any_path_gets_the_form(void)
{
    protocore_server_reset();
    portal_up();
    const char *r = http_request("GET /generate_204 HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(found(r, "200 OK"));
    TEST_ASSERT_NOT_NULL(found(r, "text/html"));
    TEST_ASSERT_NOT_NULL(found(r, "action=\"/save\""));
}

// The save route decodes the form (the WHATWG URL Standard sec 5.1), stores both fields, answers 200 and asks for the
// restart that applies them.
void test_save_stores_the_credentials_and_restarts(void)
{
    protocore_server_reset();
    Prov.clear(protocore_provisioning_service_span());
    portal_up();
    const embed_u32 restarts = protocore_host_restart_count();
    const char *r = http_request("POST /save HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                                 "Content-Length: 28\r\n\r\nssid=Home+Net&psk=p%40ss+w0r");
    TEST_ASSERT_NOT_NULL(found(r, "200 OK"));
    TEST_ASSERT_NOT_NULL(found(r, "Saved."));
    TEST_ASSERT_EQUAL_UINT32(restarts + 1u, protocore_host_restart_count());

    char ssid[33] = {0};
    char psk[64] = {0};
    TEST_ASSERT_TRUE(
        Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), psk, EMBED_SIZEOF(psk)));
    TEST_ASSERT_EQUAL_STRING("Home Net", ssid);
    TEST_ASSERT_EQUAL_STRING("p@ss w0r", psk);
}

// The portal answers 400 to a form with no SSID, or with an empty one. It stores nothing, and the device does not
// restart.
void test_save_without_an_ssid_is_refused(void)
{
    protocore_server_reset();
    Prov.clear(protocore_provisioning_service_span());
    portal_up();
    const embed_u32 restarts = protocore_host_restart_count();
    const char *r = http_request("POST /save HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\npsk=x");
    TEST_ASSERT_NOT_NULL(found(r, "400"));
    TEST_ASSERT_NOT_NULL(found(r, "SSID required"));
    r = http_request("POST /save HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nssid=&psk=x");
    TEST_ASSERT_NOT_NULL(found(r, "400"));
    TEST_ASSERT_EQUAL_UINT32(restarts, protocore_host_restart_count());
    char ssid[33] = {0};
    TEST_ASSERT_FALSE(Prov.load(protocore_provisioning_service_span(), ssid, EMBED_SIZEOF(ssid), EMBED_NULL, 0));
}
