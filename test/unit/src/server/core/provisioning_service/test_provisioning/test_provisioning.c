// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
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
#include "test/core_setup/hal/nvs.h"                     // the store the save / load / clear paths use

#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"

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
    embed_bool prov_ok = Prov.form_field(protocore_provisioning_service_span(), body, key, g_val, sizeof(g_val));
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
    embed_bool prov_ok = Prov.form_field(protocore_provisioning_service_span(), "ssid=&psk=x", "ssid", v, sizeof(v));
    TEST_ASSERT_TRUE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("", v);
    embed_bool prov_ok2 = Prov.form_field(protocore_provisioning_service_span(), "ssid=x", "psk", v, sizeof(v));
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
    embed_bool prov_ok = Prov.form_field(protocore_provisioning_service_span(), "ssid=abcdef", "ssid", v, sizeof(v));
    TEST_ASSERT_TRUE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("abc", v);
    TEST_ASSERT_EQUAL_size_t(3u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (v), .cap = MMGR_CARCER_MAX));

    char one[1];
    embed_bool prov_ok2 =
        Prov.form_field(protocore_provisioning_service_span(), "ssid=abcdef", "ssid", one, sizeof(one));
    TEST_ASSERT_TRUE(prov_ok2);
    TEST_ASSERT_EQUAL_STRING("", one);
}

void test_null_arguments_and_zero_capacity_are_refused(void)
{
    char v[8];
    v[0] = 'x';
    embed_bool prov_ok = Prov.form_field(protocore_provisioning_service_span(), NULL, "ssid", v, sizeof(v));
    TEST_ASSERT_FALSE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("", v);
    embed_bool prov_ok2 = Prov.form_field(protocore_provisioning_service_span(), "ssid=x", NULL, v, sizeof(v));
    TEST_ASSERT_FALSE(prov_ok2);
    embed_bool prov_ok3 = Prov.form_field(protocore_provisioning_service_span(), "ssid=x", "ssid", NULL, sizeof(v));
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
    embed_bool prov_ok = Prov.load(protocore_provisioning_service_span(), ssid, sizeof(ssid), psk, sizeof(psk));
    TEST_ASSERT_FALSE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("", ssid);
    TEST_ASSERT_EQUAL_STRING("", psk);
}

// The call writes through a destination only when it has both a pointer and room. Thus the call clears each of the two
// buffers independently of the other.
void test_load_writes_only_the_destinations_it_was_given(void)
{
    char psk[8] = "y";
    embed_bool prov_ok = Prov.load(protocore_provisioning_service_span(), NULL, 8, psk, 0);
    TEST_ASSERT_FALSE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("y", psk);

    char ssid[8] = "z";
    embed_bool prov_ok2 = Prov.load(protocore_provisioning_service_span(), ssid, 0, NULL, 8);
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
    embed_bool prov_ok = Prov.load(protocore_provisioning_service_span(), ssid, sizeof(ssid), psk, sizeof(psk));
    TEST_ASSERT_TRUE(prov_ok);
    TEST_ASSERT_EQUAL_STRING("some-network", ssid);
    TEST_ASSERT_EQUAL_STRING("a secret", psk);
}

// An open access point has no passphrase. Thus a stored SSID on its own is still a usable credential
// and the PSK destination comes back empty and not stale.
void test_an_ssid_without_a_passphrase_still_loads(void)
{
    Prov.clear(protocore_provisioning_service_span());
    TEST_ASSERT_TRUE(protocore_nvs_put_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_SSID, "open-ap"));

    char ssid[33] = {0};
    char psk[64] = "leftover";
    embed_bool prov_ok = Prov.load(protocore_provisioning_service_span(), ssid, sizeof(ssid), psk, sizeof(psk));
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
    embed_bool prov_ok = Prov.load(protocore_provisioning_service_span(), ssid, sizeof(ssid), NULL, 0);
    TEST_ASSERT_TRUE(prov_ok);

    Prov.clear(protocore_provisioning_service_span());
    embed_bool prov_ok2 = Prov.load(protocore_provisioning_service_span(), ssid, sizeof(ssid), NULL, 0);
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
