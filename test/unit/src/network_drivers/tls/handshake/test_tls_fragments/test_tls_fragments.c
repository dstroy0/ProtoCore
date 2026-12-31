// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the records that carry the TLS 1.3 handshake (RFC 8446 sec 5 and sec 5.1).
//
// Sec 5.1 lets a sender put several handshake messages in one record, and one message in several records. The suite
// runs a client and a server against each other. It opens the flight of the server with the keys of the client, and
// seals the same octets again in records of another size. The rest of the suite is the rules of the two sections. No
// record of another type comes inside a message, and a record ends at each change of keys. A receiver drops one form
// of change_cipher_spec, and refuses each other one.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/record/record.h"
#include "network_drivers/tls/tls.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"

#include <unity.h>

// RFC 8032 sec 7.1 TEST 1: the seed and the public key of the server.
static const embed_u8 SERVER_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                         0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                         0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const embed_u8 SERVER_PUB[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                                        0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                                        0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

// The ephemeral scalars and the Random. Each end is under test, and no document gives the octets of its records.
static embed_u8 g_client_scalar[32];
static embed_u8 g_server_scalar[32];
static embed_u8 g_random[32];

static TlsConn g_client;
static TlsConn g_server;
static TlsConnConfig g_client_config;
static TlsConnConfig g_server_config;
static embed_u8 g_client_out[2048];
static embed_u8 g_server_out[2048];

static embed_u8 g_hello[1024]; // the ClientHello, with no record header
static embed_word g_hello_length;
static embed_u8 g_flight[1024]; // the encrypted messages of the server, one after the other
static embed_word g_flight_length;
static embed_word g_finished_at; // the place of the Finished in the flight
static TlsRecordKeys g_seal_keys;

static void end_init(TlsConn *end, TlsRole role, const TlsConnConfig *config)
{
    TlsConnectionV.conn = end;
    TlsConnectionV.init_args.role = role;
    TlsConnectionV.init_args.cfg = config;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
}

static embed_u8 alert_of(TlsConn *end)
{
    TlsConnectionV.conn = end;
    TlsConnection.alert(EMBED_NULL);
    return TlsConnectionV.u8;
}

static embed_bool established(TlsConn *end)
{
    TlsConnectionV.conn = end;
    TlsConnection.established(EMBED_NULL);
    return TlsConnectionV.ok;
}

// Give one record to @p end, in the place that the end names for it. The result is that of the driver.
static int record_give(TlsConn *end, const embed_u8 *record, embed_word length)
{
    TEST_ASSERT_LESS_OR_EQUAL_size_t(PROTOCORE_TLS_CONN_REC_CAP - end->rx_held, length);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = end->rx + end->rx_held, .src = record, .bytes = length);
    TlsConnectionV.conn = end;
    TlsConnectionV.io.rx_len = length;
    TlsConnectionV.out_args.out = (end == &g_client) ? g_client_out : g_server_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_client_out);
    TlsConnection.process(EMBED_NULL);
    return TlsConnectionV.i32;
}

// Give @p fragment to @p end in one TLSPlaintext record of type @p type (sec 5.1).
static int plain_give(TlsConn *end, embed_u8 type, const embed_u8 *fragment, embed_word length)
{
    static embed_u8 record[1200];
    TlsRecordV.content_type = type;
    TlsRecordV.plain.fragment = fragment;
    TlsRecordV.plain.frag_len = length;
    TlsRecordV.out_args.out = record;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(record);
    TlsRecord.plaintext_build(EMBED_NULL);
    TEST_ASSERT_NOT_EQUAL(0u, TlsRecordV.n);
    return record_give(end, record, TlsRecordV.n);
}

// Give @p content to the client in one protected record of the server, of the inner type @p type (sec 5.2).
static int sealed_give(embed_u8 type, const embed_u8 *content, embed_word length)
{
    static embed_u8 record[1200];
    TlsRecordV.key.keys = &g_seal_keys;
    TlsRecordV.content_type = type;
    TlsRecordV.sealed.pt = content;
    TlsRecordV.sealed.pt_len = length;
    TlsRecordV.out_args.out = record;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(record);
    TlsRecord.protect(EMBED_NULL);
    TEST_ASSERT_NOT_EQUAL(0u, TlsRecordV.n);
    return record_give(&g_client, record, TlsRecordV.n);
}

static embed_word record_length(const embed_u8 *record)
{
    return 5u + (((embed_word)record[3] << 8) | record[4]);
}

// Both ends begin, and the client writes its ClientHello.
static void ends_begin(void)
{
    end_init(&g_client, TLS_ROLE_CLIENT, &g_client_config);
    end_init(&g_server, TLS_ROLE_SERVER, &g_server_config);
    TlsConnectionV.conn = &g_client;
    TlsConnectionV.out_args.out = g_client_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_client_out);
    TlsConnection.start(EMBED_NULL);
    TEST_ASSERT_GREATER_THAN_size_t(5u, TlsConnectionV.n);
    g_hello_length = TlsConnectionV.n - 5u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_hello, .src = g_client_out + 5, .bytes = g_hello_length);
}

static void keys_of(TlsRecordKeys *keys)
{
    TlsRecordV.key.keys = keys;
    TlsRecordV.key.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    TlsRecordV.key.secret = g_client.ks.s + TLS13_KS_SERVER_HS;
    TlsRecord.keys_derive(EMBED_NULL);
}

// The client takes the ServerHello. Then the rest of the flight of the server goes to g_flight, with no record.
static void flight_open(void)
{
    ends_begin();
    const int wrote = plain_give(&g_server, PROTOCORE_TLS_CT_HANDSHAKE, g_hello, g_hello_length);
    TEST_ASSERT_GREATER_THAN_INT(0, wrote);
    embed_word at = record_length(g_server_out);
    TEST_ASSERT_EQUAL_INT(0, record_give(&g_client, g_server_out, at));
    static TlsRecordKeys open_keys;
    keys_of(&open_keys);
    keys_of(&g_seal_keys);
    g_flight_length = 0u;
    while (at < (embed_word)wrote)
    {
        const embed_word length = record_length(g_server_out + at);
        TlsCiphertext info;
        TlsRecordV.key.keys = &open_keys;
        TlsRecordV.sealed.rec = g_server_out + at;
        TlsRecordV.sealed.rec_len = length;
        TlsRecordV.sealed.info = &info;
        TlsRecordV.out_args.out = g_flight + g_flight_length;
        TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_flight) - g_flight_length;
        TlsRecord.unprotect(EMBED_NULL);
        TEST_ASSERT_TRUE(TlsRecordV.ok);
        g_finished_at = g_flight_length;
        g_flight_length += info.pt_len;
        at += length;
    }
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_FINISHED, g_flight[g_finished_at]);
}

// The client answered with @p wrote octets, and its Finished completes the server.
static void both_ends_complete(int wrote)
{
    TEST_ASSERT_GREATER_THAN_INT(0, wrote);
    TEST_ASSERT_TRUE(established(&g_client));
    TEST_ASSERT_TRUE(record_give(&g_server, g_client_out, (embed_word)wrote) >= 0);
    TEST_ASSERT_TRUE(established(&g_server));
}

void setUp(void)
{
    for (embed_word k = 0u; k < 32u; k++)
    {
        // Explicit casts narrow the index, which stays below 32
        g_client_scalar[k] = (embed_u8)(0x11u + k);
        g_server_scalar[k] = (embed_u8)(0x71u + k);
        g_random[k] = (embed_u8)(0xA0u + k);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_client_config, .val = 0, .bytes = EMBED_SIZEOF(g_client_config));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_server_config, .val = 0, .bytes = EMBED_SIZEOF(g_server_config));
    g_client_config.ephemeral_priv = g_client_scalar;
    g_client_config.random = g_random;
    g_client_config.peer_pub = SERVER_PUB;
    g_client_config.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    g_server_config.ephemeral_priv = g_server_scalar;
    g_server_config.random = g_random;
    g_server_config.ed25519_seed = SERVER_SEED;
    g_server_config.ed25519_pub = SERVER_PUB;
    g_server_config.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
}

void tearDown(void)
{
}

// RFC 8446 sec 5.1: "Handshake messages MAY be coalesced into a single TLSPlaintext record".
void test_rfc8446_s5_1_a_flight_in_one_record_completes(void)
{
    flight_open();
    both_ends_complete(sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, g_flight, g_flight_length));
}

// Sec 5.1: a message can be "fragmented across several records". Each size puts the ends of the records in other places
// of the messages, and a record of one octet cuts each header.
void test_rfc8446_s5_1_a_flight_in_small_records_completes(void)
{
    static const embed_word SIZES[4] = {1u, 3u, 50u, 133u};
    for (embed_word k = 0u; k < 4u; k++)
    {
        flight_open();
        int wrote = 0;
        for (embed_word at = 0u; at < g_flight_length; at += SIZES[k])
        {
            const embed_word rest = g_flight_length - at;
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, wrote, "the client answered ahead of the end of the flight");
            wrote = sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, g_flight + at, rest < SIZES[k] ? rest : SIZES[k]);
        }
        both_ends_complete(wrote);
    }
}

// Sec 5.1: the ClientHello in small TLSPlaintext records.
void test_rfc8446_s5_1_a_client_hello_in_small_records_draws_the_flight(void)
{
    static const embed_word SIZES[3] = {1u, 7u, 100u};
    for (embed_word k = 0u; k < 3u; k++)
    {
        ends_begin();
        int wrote = 0;
        for (embed_word at = 0u; at < g_hello_length; at += SIZES[k])
        {
            const embed_word rest = g_hello_length - at;
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, wrote, "the server answered ahead of the end of the hello");
            wrote = plain_give(&g_server, PROTOCORE_TLS_CT_HANDSHAKE, g_hello + at, rest < SIZES[k] ? rest : SIZES[k]);
        }
        TEST_ASSERT_GREATER_THAN_INT(0, wrote);
        TEST_ASSERT_EQUAL_HEX8(TLS_HS_SERVER_HELLO, g_server_out[5]);
    }
}

// Sec 5.1: "Handshake messages MUST NOT span key changes", and an implementation that sees one across a key change ends
// the connection with an unexpected_message. The hello and the Finished each change the keys.
void test_rfc8446_s5_1_octets_behind_a_key_change_are_refused(void)
{
    ends_begin();
    g_hello[g_hello_length] = TLS_HS_FINISHED;
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_server, PROTOCORE_TLS_CT_HANDSHAKE, g_hello, g_hello_length + 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_server));

    ends_begin();
    const int wrote = plain_give(&g_server, PROTOCORE_TLS_CT_HANDSHAKE, g_hello, g_hello_length);
    TEST_ASSERT_GREATER_THAN_INT(0, wrote);
    const embed_word length = record_length(g_server_out) - 5u;
    g_server_out[5u + length] = TLS_HS_ENCRYPTED_EXTENSIONS;
    static embed_u8 hello[512];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hello, .src = g_server_out + 5, .bytes = length + 1u);
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_client, PROTOCORE_TLS_CT_HANDSHAKE, hello, length + 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client));

    flight_open();
    g_flight[g_flight_length] = 4u; // the type of a NewSessionTicket
    TEST_ASSERT_EQUAL_INT(-1, sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, g_flight, g_flight_length + 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client));
    TEST_ASSERT_FALSE(established(&g_client));
}

// Sec 5.1: "there MUST NOT be any other records between them", for the records of one message. Also the harmless
// change_cipher_spec of sec 5 is one of the others.
void test_rfc8446_s5_1_a_record_of_another_type_inside_a_message_is_refused(void)
{
    static const embed_u8 CHANGE[1] = {0x01u};
    ends_begin();
    TEST_ASSERT_EQUAL_INT(0, plain_give(&g_server, PROTOCORE_TLS_CT_HANDSHAKE, g_hello, 60u));
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_server, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_server));

    // The client waits for the rest of the ServerHello
    ends_begin();
    static const embed_u8 PART[6] = {TLS_HS_SERVER_HELLO, 0x00, 0x00, 0x40, 0x03, 0x03};
    TEST_ASSERT_EQUAL_INT(0, plain_give(&g_client, PROTOCORE_TLS_CT_HANDSHAKE, PART, EMBED_SIZEOF(PART)));
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_client, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client));

    flight_open();
    TEST_ASSERT_EQUAL_INT(0, sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, g_flight, 3u));
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_client, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client));
}

// Sec 5: a receiver drops an unencrypted change_cipher_spec of the one octet 0x01 "at any time after the first
// ClientHello message has been sent or received and before the peer's Finished message has been received". Each other
// one, and a protected one, is an unexpected_message.
void test_rfc8446_s5_only_the_one_change_cipher_spec_is_dropped(void)
{
    static const embed_u8 CHANGE[2] = {0x01u, 0x01u};
    static const embed_u8 OTHER[1] = {0x02u};
    ends_begin();
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_server, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_server));
    TEST_ASSERT_EQUAL_INT(0, plain_give(&g_client, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 1u));
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_client, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, OTHER, 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client));
    ends_begin();
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_client, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 2u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client));

    flight_open();
    TEST_ASSERT_EQUAL_INT(0, plain_give(&g_client, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 1u));
    TEST_ASSERT_EQUAL_INT(-1, sealed_give(PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 1u));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client));
}

// Sec 2 and sec 5.2: the handshake keys protect each message behind the ServerHello. The client refuses one in a
// TLSPlaintext record.
void test_rfc8446_s2_an_unprotected_message_behind_the_server_hello_is_refused(void)
{
    flight_open();
    // The EncryptedExtensions alone: 4 octets of header, and a body below 256 octets
    const embed_word length = 4u + g_flight[3];
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_client, PROTOCORE_TLS_CT_HANDSHAKE, g_flight, length));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client));
}

// Sec 5.1: "Implementations MUST NOT send zero-length fragments of Handshake types".
void test_rfc8446_s5_1_an_empty_handshake_record_is_refused(void)
{
    static const embed_u8 EMPTY[5] = {PROTOCORE_TLS_CT_HANDSHAKE, 0x03, 0x03, 0x00, 0x00};
    ends_begin();
    TEST_ASSERT_EQUAL_INT(-1, record_give(&g_server, EMPTY, EMBED_SIZEOF(EMPTY)));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, alert_of(&g_server));
}

// A message that this end has no room for ends the connection at its header, and the end does not wait for the rest.
void test_a_message_past_the_room_of_this_end_is_refused_at_its_header(void)
{
    static const embed_u8 LARGE[4] = {TLS_HS_CLIENT_HELLO, 0x00, 0xFF, 0xFF};
    ends_begin();
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_server, PROTOCORE_TLS_CT_HANDSHAKE, LARGE, EMBED_SIZEOF(LARGE)));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_INTERNAL_ERROR, alert_of(&g_server));

    static const embed_u8 LARGE_CERTIFICATE[4] = {TLS_HS_CERTIFICATE, 0x00, 0xFF, 0xFF};
    flight_open();
    TEST_ASSERT_EQUAL_INT(-1,
                          sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, LARGE_CERTIFICATE, EMBED_SIZEOF(LARGE_CERTIFICATE)));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_INTERNAL_ERROR, alert_of(&g_client));
}

// The place of the header of extension @p type in the ClientHello at g_hello.
static embed_word hello_extension(embed_u16 type)
{
    // The header, legacy_version and the Random, then the session id, the suites and the compression methods
    embed_word at = 4u + 2u + 32u;
    at += 1u + g_hello[at];
    at += 2u + (((embed_word)g_hello[at] << 8) | g_hello[at + 1u]);
    at += 1u + g_hello[at];
    at += 2u;
    while (at + 4u <= g_hello_length && (((unsigned)g_hello[at] << 8) | g_hello[at + 1u]) != type)
    {
        at += 4u + (((embed_word)g_hello[at + 2u] << 8) | g_hello[at + 3u]);
    }
    TEST_ASSERT_TRUE_MESSAGE(at + 4u <= g_hello_length, "the hello has no such extension");
    return at;
}

// Sec 5: "after the first ClientHello message has been sent or received". A client in the compatibility mode of sec D.4
// sends its change_cipher_spec behind a HelloRetryRequest, ahead of its second hello.
void test_rfc8446_d4_a_change_cipher_spec_comes_behind_a_hello_retry(void)
{
    static const embed_u8 CHANGE[1] = {0x01u};
    ends_begin();
    // The share gets a group that no document assigns. Then the hello offers the group with no share for it.
    const embed_word share = hello_extension(0x0033u);
    g_hello[share + 6u] = 0x7Au;
    g_hello[share + 7u] = 0x7Au;
    TEST_ASSERT_GREATER_THAN_INT(0, plain_give(&g_server, PROTOCORE_TLS_CT_HANDSHAKE, g_hello, g_hello_length));
    TEST_ASSERT_TRUE(g_server.hrr_sent);
    TEST_ASSERT_EQUAL_INT(0, plain_give(&g_server, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CHANGE, 1u));
    TEST_ASSERT_EQUAL_UINT8(0u, alert_of(&g_server));
}

// Sec 6.2: a fatal alert ends the connection, in the clear and under the handshake keys, and this end answers with no
// alert. Sec 6.1: a user_canceled asks for nothing, and a close_notify ahead of the end of the handshake closes it.
void test_rfc8446_s6_an_alert_in_the_handshake(void)
{
    static const embed_u8 FATAL[2] = {2u, TLS_ALERT_HANDSHAKE_FAILURE};
    static const embed_u8 CANCELED[2] = {1u, TLS_ALERT_USER_CANCELED};
    static const embed_u8 CLOSE[2] = {1u, TLS_ALERT_CLOSE_NOTIFY};
    flight_open();
    TEST_ASSERT_EQUAL_INT(-1, sealed_give(PROTOCORE_TLS_CT_ALERT, FATAL, EMBED_SIZEOF(FATAL)));
    TEST_ASSERT_EQUAL_UINT8(0u, alert_of(&g_client));
    TEST_ASSERT_FALSE(established(&g_client));

    flight_open();
    TEST_ASSERT_EQUAL_INT(0, sealed_give(PROTOCORE_TLS_CT_ALERT, CANCELED, EMBED_SIZEOF(CANCELED)));
    both_ends_complete(sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, g_flight, g_flight_length));

    ends_begin();
    TEST_ASSERT_EQUAL_INT(-1, plain_give(&g_client, PROTOCORE_TLS_CT_ALERT, CLOSE, EMBED_SIZEOF(CLOSE)));
    TEST_ASSERT_EQUAL_UINT8(0u, alert_of(&g_client));
}

// A client with no key for the server in its configuration completes, by its own choice. It does not ignore an anchor
// that this build cannot read. The handshake then ends at the certificate.
void test_the_credential_that_the_configuration_names(void)
{
    static const embed_u8 ANCHOR[4] = {0x30, 0x02, 0x05, 0x00};
    g_client_config.peer_pub = EMBED_NULL;
    flight_open();
    both_ends_complete(sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, g_flight, g_flight_length));

    g_client_config.ca_der = ANCHOR;
    g_client_config.ca_len = EMBED_SIZEOF(ANCHOR);
    g_server_config.cert_der = ANCHOR;
    g_server_config.cert_len = EMBED_SIZEOF(ANCHOR);
    flight_open();
    TEST_ASSERT_EQUAL_INT(-1, sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, g_flight, g_flight_length));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_INTERNAL_ERROR, alert_of(&g_client));
}

// A caller that wants no count of the octets gets the same result for application data and for an alert.
void test_a_record_opens_with_no_place_for_its_length(void)
{
    static const embed_u8 DATA[5] = {'h', 'e', 'l', 'l', 'o'};
    static const embed_u8 CANCELED[2] = {1u, TLS_ALERT_USER_CANCELED};
    static embed_u8 record[64];
    static embed_u8 plain[64];
    flight_open();
    both_ends_complete(sealed_give(PROTOCORE_TLS_CT_HANDSHAKE, g_flight, g_flight_length));
    for (embed_word k = 0u; k < 2u; k++)
    {
        TlsRecordV.key.keys = &g_server.ap_tx;
        TlsRecordV.content_type = (k == 0u) ? PROTOCORE_TLS_CT_ALERT : PROTOCORE_TLS_CT_APPLICATION_DATA;
        TlsRecordV.sealed.pt = (k == 0u) ? CANCELED : DATA;
        TlsRecordV.sealed.pt_len = (k == 0u) ? EMBED_SIZEOF(CANCELED) : EMBED_SIZEOF(DATA);
        TlsRecordV.out_args.out = record;
        TlsRecordV.out_args.out_cap = EMBED_SIZEOF(record);
        TlsRecord.protect(EMBED_NULL);
        TEST_ASSERT_NOT_EQUAL(0u, TlsRecordV.n);
        TlsConnectionV.conn = &g_client;
        TlsConnectionV.io.rec = record;
        TlsConnectionV.io.rec_len = TlsRecordV.n;
        TlsConnectionV.out_args.out = plain;
        TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(plain);
        TlsConnectionV.out_args.out_len = EMBED_NULL;
        TlsConnection.open_app(EMBED_NULL);
        TEST_ASSERT_TRUE(TlsConnectionV.ok);
    }
    TEST_ASSERT_EQUAL_MEMORY(DATA, plain, EMBED_SIZEOF(DATA));
}

// Each connection takes its bytes from the persistent end of the secure pool one time. With no bytes left, the init
// fails and the connection has no buffer. This case is the last one, because the bytes do not come back.
void test_z_a_full_pool_starts_no_connection(void)
{
    static TlsConn more[64];
    embed_word started = 0u;
    do
    {
        TlsConnectionV.conn = &more[started];
        TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
        TlsConnectionV.init_args.cfg = &g_server_config;
        TlsConnection.init(EMBED_NULL);
        started++;
    } while (TlsConnectionV.ok && started < EMBED_SIZEOF(more) / EMBED_SIZEOF(more[0]));
    TEST_ASSERT_FALSE_MESSAGE(TlsConnectionV.ok, "the pool did not end");
    TEST_ASSERT_NULL(more[started - 1u].tx);
}
