// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the extension blocks of the TLS 1.3 messages (network_drivers/tls/tls13_msg/tls13_msg.h). Each case
// writes a hello with its own block of extensions.
//
// RFC 8446 sec 4.2 has three rules for a block. No type comes twice. A server sends no extension that the client did
// not offer. An extension stays in the messages that the table of sec 4.2 has for it.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"

#include <unity.h>

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

// The octets of the hybrid key of draft-ietf-tls-ecdhe-mlkem: the ML-KEM-768 key, then the X25519 key.
#define HYBRID_SHARE_LENGTH (1184u + 32u)

static embed_u8 g_message[2600];
static embed_word g_length;
static Tls13ClientHello g_client;
static Tls13ServerHello g_server;

void setUp(void)
{
    g_length = 0u;
}

void tearDown(void)
{
}

static void octets_add(const void *octets, embed_word length)
{
    if (length > 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_message + g_length, .src = octets, .bytes = length);
        g_length += length;
    }
}

static void uint16_add(embed_word value)
{
    // Explicit casts take the value one octet at a time
    const embed_u8 octets[2] = {(embed_u8)(value >> 8u), (embed_u8)value};
    octets_add(octets, EMBED_SIZEOF(octets));
}

// The header of a handshake message with a body of @p length octets.
static void header_add(embed_u8 type, embed_word length)
{
    g_length = 0u;
    const embed_u8 octets[2] = {type, 0u};
    octets_add(octets, EMBED_SIZEOF(octets));
    uint16_add(length);
}

static embed_bool client_parses(embed_word length, embed_bool dtls)
{
    Tls13MsgV.parse_client_hello_args.msg = g_message;
    Tls13MsgV.parse_client_hello_args.len = length;
    Tls13MsgV.parse_client_hello_args.out = &g_client;
    Tls13MsgV.parse_client_hello_args.dtls = dtls;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    return Tls13MsgV.ok;
}

static embed_bool server_parses(embed_word length, embed_bool dtls)
{
    Tls13MsgV.parse_server_hello_args.msg = g_message;
    Tls13MsgV.parse_server_hello_args.len = length;
    Tls13MsgV.parse_server_hello_args.out = &g_server;
    Tls13MsgV.parse_server_hello_args.dtls = dtls;
    Tls13Msg.parse_server_hello(tls13_msg_work);
    return Tls13MsgV.ok;
}

// A ClientHello (sec 4.1.2) whose extensions are the @p length octets at @p block.
static embed_bool client_with(const embed_u8 *block, embed_word length, embed_bool dtls)
{
    static const embed_u8 RANDOM[32] = {0x11};
    static const embed_u8 SUITE_AND_COMPRESSION[] = {0x00, 0x02, 0x13, 0x01, 0x01, 0x00};
    const embed_u8 none = 0u;
    header_add(TLS_HS_CLIENT_HELLO,
               2u + 32u + 1u + (dtls ? 1u : 0u) + EMBED_SIZEOF(SUITE_AND_COMPRESSION) + 2u + length);
    uint16_add(dtls ? 0xFEFDu : 0x0303u);
    octets_add(RANDOM, EMBED_SIZEOF(RANDOM));
    octets_add(&none, 1u);
    octets_add(&none, dtls ? 1u : 0u); // the legacy_cookie of RFC 9147 sec 5.3
    octets_add(SUITE_AND_COMPRESSION, EMBED_SIZEOF(SUITE_AND_COMPRESSION));
    uint16_add(length);
    octets_add(block, length);
    return client_parses(g_length, dtls);
}

// A ServerHello (sec 4.1.3), or a HelloRetryRequest, whose extensions are the @p length octets at @p block. The body
// has
// @p more octets behind them.
static embed_bool server_with(embed_bool retry, const embed_u8 *block, embed_word length, embed_word more)
{
    static const embed_u8 RANDOM[32] = {0x22};
    static const embed_u8 SESSION_SUITE_AND_COMPRESSION[] = {0x00, 0x13, 0x01, 0x00};
    static const embed_u8 MORE[4] = {0u};
    header_add(TLS_HS_SERVER_HELLO, 2u + 32u + EMBED_SIZEOF(SESSION_SUITE_AND_COMPRESSION) + 2u + length + more);
    uint16_add(0x0303u);
    octets_add(retry ? protocore_tls13_hrr_random : RANDOM, 32u);
    octets_add(SESSION_SUITE_AND_COMPRESSION, EMBED_SIZEOF(SESSION_SUITE_AND_COMPRESSION));
    uint16_add(length);
    octets_add(block, length);
    octets_add(MORE, more);
    return server_parses(g_length, EMBED_FALSE);
}

// ---------------------------------------------------------------------------
// The ClientHello
// ---------------------------------------------------------------------------

// The parser refuses the ClientHello with these extensions, and names the alert @p alert.
static void client_refused(const embed_u8 *block, embed_word length, embed_u8 alert)
{
    TEST_ASSERT_FALSE(client_with(block, length, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(alert, Tls13MsgV.alert);
}

void test_rfc8446_s4_2_a_client_extension_that_comes_twice_is_refused(void)
{
    static const embed_u8 VERSIONS[] = {0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04,
                                        0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04};
    static const embed_u8 STATUS[] = {0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00};
    static const embed_u8 TWO_TYPES[] = {0x00, 0x05, 0x00, 0x00, 0xFF, 0x01, 0x00, 0x01, 0x00};
    client_refused(VERSIONS, EMBED_SIZEOF(VERSIONS) / 2u, TLS_ALERT_MISSING_EXTENSION);
    TEST_ASSERT_TRUE(g_client.offers_tls13);
    client_refused(VERSIONS, EMBED_SIZEOF(VERSIONS), TLS_ALERT_DECODE_ERROR);
    TEST_ASSERT_FALSE(client_with(STATUS, EMBED_SIZEOF(STATUS), EMBED_FALSE));
    TEST_ASSERT_TRUE(client_with(TWO_TYPES, EMBED_SIZEOF(TWO_TYPES), EMBED_FALSE));
}

// RFC 8446 sec 6: a message that does not parse by its syntax is a decode_error.
void test_a_client_list_that_does_not_hold_together_is_refused(void)
{
    static const embed_u8 ODD[] = {0x00, 0x0A, 0x00, 0x05, 0x00, 0x03, 0x00, 0x1D, 0x00};
    static const embed_u8 PAST[] = {0x00, 0x0A, 0x00, 0x04, 0x00, 0x08, 0x00, 0x1D};
    static const embed_u8 MODES_NONE[] = {0x00, 0x2D, 0x00, 0x00};
    static const embed_u8 MODES_PAST[] = {0x00, 0x2D, 0x00, 0x02, 0x02, 0x01};
    static const embed_u8 MODES_OTHER[] = {0x00, 0x2D, 0x00, 0x02, 0x01, 0x00};
    static const embed_u8 MODES[] = {0x00, 0x2D, 0x00, 0x03, 0x02, 0x00, 0x01};
    client_refused(ODD, EMBED_SIZEOF(ODD), TLS_ALERT_DECODE_ERROR);
    client_refused(PAST, EMBED_SIZEOF(PAST), TLS_ALERT_DECODE_ERROR);
    client_refused(MODES_NONE, EMBED_SIZEOF(MODES_NONE), TLS_ALERT_DECODE_ERROR);
    client_refused(MODES_PAST, EMBED_SIZEOF(MODES_PAST), TLS_ALERT_DECODE_ERROR);
    TEST_ASSERT_TRUE(client_with(MODES_OTHER, EMBED_SIZEOF(MODES_OTHER), EMBED_FALSE));
    TEST_ASSERT_FALSE(g_client.offers_psk_dhe_ke);
    TEST_ASSERT_TRUE(client_with(MODES, EMBED_SIZEOF(MODES), EMBED_FALSE));
    TEST_ASSERT_TRUE(g_client.offers_psk_dhe_ke);
}

// RFC 6066 sec 3 has one name type, host_name. RFC 7250 sec 4.2 has a list of certificate types.
void test_a_client_name_and_certificate_type_of_another_kind(void)
{
    static const embed_u8 OTHER_NAME[] = {0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x01, 0x00, 0x01, 'a'};
    static const embed_u8 HOST[] = {0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x01, 'a'};
    static const embed_u8 TYPES[] = {0x00, 0x14, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02};
    static const embed_u8 OTHER_TYPE[] = {0x00, 0x14, 0x00, 0x02, 0x01, 0x01};
    TEST_ASSERT_TRUE(client_with(OTHER_NAME, EMBED_SIZEOF(OTHER_NAME), EMBED_FALSE));
    TEST_ASSERT_NULL(g_client.sni);
    TEST_ASSERT_TRUE(client_with(HOST, EMBED_SIZEOF(HOST), EMBED_FALSE));
    TEST_ASSERT_EQUAL_size_t(1u, g_client.sni_len);
    TEST_ASSERT_TRUE(client_with(TYPES, EMBED_SIZEOF(TYPES), EMBED_FALSE));
    TEST_ASSERT_TRUE(g_client.offers_x509_server_cert);
    TEST_ASSERT_TRUE(g_client.offers_rpk_server_cert);
    TEST_ASSERT_TRUE(client_with(OTHER_TYPE, EMBED_SIZEOF(OTHER_TYPE), EMBED_FALSE));
    TEST_ASSERT_TRUE(g_client.has_server_cert_type);
    TEST_ASSERT_FALSE(g_client.offers_x509_server_cert);
    TEST_ASSERT_FALSE(g_client.offers_rpk_server_cert);
}

// draft-ietf-tls-ecdhe-mlkem sec 4.1: the hybrid share has one length.
void test_a_client_hybrid_share_has_its_whole_length(void)
{
    static embed_u8 block[4u + 2u + 4u + HYBRID_SHARE_LENGTH];
    for (embed_word less = 0u; less < 2u; less++)
    {
        const embed_word share = HYBRID_SHARE_LENGTH - less;
        const embed_word lengths[4] = {51u, 2u + 4u + share, 4u + share, TLS_GROUP_X25519MLKEM768};
        for (embed_word k = 0u; k < 4u; k++)
        {
            // Explicit casts take each field one octet at a time
            block[2u * k] = (embed_u8)(lengths[k] >> 8u);
            block[2u * k + 1u] = (embed_u8)lengths[k];
        }
        block[8] = (embed_u8)(share >> 8u);
        block[9] = (embed_u8)share;
        TEST_ASSERT_EQUAL(less == 0u, client_with(block, EMBED_SIZEOF(block) - less, EMBED_FALSE));
        TEST_ASSERT_EQUAL_UINT8(less == 0u ? 0u : TLS_ALERT_ILLEGAL_PARAMETER, Tls13MsgV.alert);
        TEST_ASSERT_EQUAL(less == 0u, g_client.has_hybrid_share);
        TEST_ASSERT_FALSE(g_client.has_key_share);
    }
}

// A message of no octets, of another type, and one that ends in its header or in the DTLS cookie.
void test_a_client_hello_that_ends_early_is_refused(void)
{
    static const embed_u8 VERSIONS[] = {0x00, 0x2B, 0x00, 0x03, 0x02, 0xFE, 0xFC};
    TEST_ASSERT_FALSE(client_with(VERSIONS, EMBED_SIZEOF(VERSIONS), EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_MISSING_EXTENSION, Tls13MsgV.alert);
    TEST_ASSERT_TRUE(g_client.offers_tls13);
    TEST_ASSERT_FALSE(client_parses(0u, EMBED_TRUE));
    TEST_ASSERT_FALSE(client_parses(2u, EMBED_TRUE));
    g_message[39] = 0xFFu; // the length of the cookie, past the body
    TEST_ASSERT_FALSE(client_parses(g_length, EMBED_TRUE));
    g_message[3] = 35u; // the body ends ahead of the cookie
    TEST_ASSERT_FALSE(client_parses(39u, EMBED_TRUE));
    g_message[0] = TLS_HS_SERVER_HELLO;
    TEST_ASSERT_FALSE(client_parses(39u, EMBED_TRUE));
}

// ---------------------------------------------------------------------------
// The ServerHello
// ---------------------------------------------------------------------------

/** @brief One block of extensions, and whether a ServerHello and a HelloRetryRequest parse with it. */
typedef struct
{
    embed_u8 length;
    embed_u8 octets[16];
    embed_bool in_hello;
    embed_bool in_retry;
    const char *what;
} BlockCase;

void test_rfc8446_s4_2_a_server_sends_only_the_extensions_of_its_message(void)
{
    static const BlockCase CASES[] = {
        {0u, {0u}, EMBED_TRUE, EMBED_TRUE, "no extension"},
        {6u, {0x00, 0x2B, 0x00, 0x02, 0x03, 0x04}, EMBED_TRUE, EMBED_TRUE, "supported_versions"},
        {12u,
         {0x00, 0x2B, 0x00, 0x02, 0x03, 0x04, 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04},
         EMBED_FALSE,
         EMBED_FALSE,
         "supported_versions twice"},
        {4u, {0x00, 0x05, 0x00, 0x00}, EMBED_FALSE, EMBED_FALSE, "status_request, which no client here offers"},
        {4u, {0xFF, 0x01, 0x00, 0x00}, EMBED_FALSE, EMBED_FALSE, "renegotiation_info"},
        {7u, {0x00, 0x2C, 0x00, 0x03, 0x00, 0x01, 0xAA}, EMBED_FALSE, EMBED_TRUE, "cookie"},
        {6u, {0x00, 0x29, 0x00, 0x02, 0x00, 0x00}, EMBED_TRUE, EMBED_FALSE, "pre_shared_key"},
        {5u, {0x00, 0x29, 0x00, 0x01, 0x00}, EMBED_FALSE, EMBED_FALSE, "pre_shared_key with one octet"},
        {6u, {0x00, 0x33, 0x00, 0x02, 0x00, 0x1D}, EMBED_FALSE, EMBED_TRUE, "key_share with a group only"},
        {9u, {0x00, 0x33, 0x00, 0x05, 0x00, 0x1D, 0x00, 0x01, 0xAA}, EMBED_TRUE, EMBED_FALSE, "key_share"},
        {7u, {0x00, 0x2B, 0x00, 0x02, 0x03, 0x04, 0x00}, EMBED_FALSE, EMBED_FALSE, "one octet behind the last one"},
        {9u, {0x00, 0x2B, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00}, EMBED_FALSE, EMBED_FALSE, "a cut header"},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); k++)
    {
        TEST_ASSERT_EQUAL_MESSAGE(CASES[k].in_hello, server_with(EMBED_FALSE, CASES[k].octets, CASES[k].length, 0u),
                                  CASES[k].what);
        TEST_ASSERT_EQUAL_MESSAGE(CASES[k].in_retry, server_with(EMBED_TRUE, CASES[k].octets, CASES[k].length, 0u),
                                  CASES[k].what);
    }
}

// sec 4.2.1: the selected version is one value of two octets.
void test_a_server_version_of_another_form_selects_nothing(void)
{
    static const embed_u8 THREE[] = {0x00, 0x2B, 0x00, 0x03, 0x03, 0x04, 0x00};
    static const embed_u8 OLD[] = {0x00, 0x2B, 0x00, 0x02, 0x03, 0x03};
    TEST_ASSERT_TRUE(server_with(EMBED_FALSE, THREE, EMBED_SIZEOF(THREE), 0u));
    TEST_ASSERT_FALSE(g_server.selected_tls13);
    TEST_ASSERT_TRUE(server_with(EMBED_FALSE, OLD, EMBED_SIZEOF(OLD), 0u));
    TEST_ASSERT_FALSE(g_server.selected_tls13);
}

void test_a_server_hello_ends_with_its_extensions(void)
{
    static const embed_u8 VERSION[] = {0x00, 0x2B, 0x00, 0x02, 0x03, 0x04};
    TEST_ASSERT_FALSE(server_with(EMBED_FALSE, VERSION, EMBED_SIZEOF(VERSION), 1u));
    TEST_ASSERT_TRUE(server_with(EMBED_FALSE, VERSION, EMBED_SIZEOF(VERSION), 0u));
    TEST_ASSERT_FALSE(server_parses(0u, EMBED_FALSE));
    TEST_ASSERT_FALSE(server_parses(2u, EMBED_FALSE));
    g_message[38] = 33u; // a session ID past the 32 octets of sec 4.1.3
    TEST_ASSERT_FALSE(server_parses(g_length, EMBED_FALSE));
    g_message[38] = 32u; // and one past the body
    TEST_ASSERT_FALSE(server_parses(g_length, EMBED_FALSE));
    g_message[3] = 34u; // the body ends ahead of the session ID
    TEST_ASSERT_FALSE(server_parses(38u, EMBED_FALSE));
    g_message[0] = TLS_HS_CLIENT_HELLO;
    TEST_ASSERT_FALSE(server_parses(38u, EMBED_FALSE));
}

// The builder writes a DTLS ServerHello with a connection ID, and the parser of the client reads it back.
void test_a_dtls_server_hello_reads_back(void)
{
    static const embed_u8 OCTETS[32] = {0x33};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &Tls13MsgV.build_server_hello_args, .val = 0,
               .bytes = EMBED_SIZEOF(Tls13MsgV.build_server_hello_args));
    Tls13MsgV.build_server_hello_args.out = g_message;
    Tls13MsgV.build_server_hello_args.random = OCTETS;
    Tls13MsgV.build_server_hello_args.share = OCTETS;
    Tls13MsgV.build_server_hello_args.share_len = EMBED_SIZEOF(OCTETS);
    Tls13MsgV.build_server_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_server_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_server_hello_args.dtls = EMBED_TRUE;
    Tls13MsgV.build_server_hello_args.conn_id = OCTETS;
    Tls13MsgV.build_server_hello_args.conn_id_len = 3u;
    Tls13MsgV.build_server_hello_args.cap = EMBED_SIZEOF(g_message);
    Tls13Msg.build_server_hello(tls13_msg_work);
    const embed_word length = Tls13MsgV.n;
    TEST_ASSERT_TRUE(server_parses(length, EMBED_TRUE));
    TEST_ASSERT_TRUE(g_server.selected_tls13);
    TEST_ASSERT_TRUE(g_server.has_conn_id);
    TEST_ASSERT_EQUAL_size_t(3u, g_server.conn_id_len);
    for (embed_word cap = 0u; cap < length; cap++)
    {
        Tls13MsgV.build_server_hello_args.cap = cap;
        Tls13Msg.build_server_hello(tls13_msg_work);
        TEST_ASSERT_EQUAL_size_t(0u, Tls13MsgV.n);
    }
}

// ---------------------------------------------------------------------------
// The rest of the server flight
// ---------------------------------------------------------------------------

static embed_bool certificate_parses(const embed_u8 *body, embed_word length)
{
    const embed_u8 *certificate = EMBED_NULL;
    embed_word certificate_length = 0u;
    header_add(TLS_HS_CERTIFICATE, length);
    octets_add(body, length);
    Tls13MsgV.parse_certificate_args.msg = g_message;
    Tls13MsgV.parse_certificate_args.len = g_length;
    Tls13MsgV.parse_certificate_args.cert = &certificate;
    Tls13MsgV.parse_certificate_args.cert_len = &certificate_length;
    Tls13Msg.parse_certificate(tls13_msg_work);
    return Tls13MsgV.ok;
}

// sec 4.4.2: a context, a list, and in the list an entry with a certificate and its extensions.
void test_a_certificate_message_that_ends_early_is_refused(void)
{
    static const embed_u8 GOOD[] = {0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x01, 0xAA, 0x00, 0x00};
    static const embed_u8 LONG_LIST[] = {0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x01, 0xAA, 0x00, 0x00};
    static const embed_u8 CUT_LIST[] = {0x00, 0x00, 0x00};
    static const embed_u8 NO_EXTENSIONS[] = {0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x01, 0xAA, 0x00};
    static const embed_u8 LONG_EXTENSIONS[] = {0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x01, 0xAA, 0x00, 0x01};
    TEST_ASSERT_TRUE(certificate_parses(GOOD, EMBED_SIZEOF(GOOD)));
    TEST_ASSERT_FALSE(certificate_parses(LONG_LIST, EMBED_SIZEOF(LONG_LIST)));
    TEST_ASSERT_FALSE(certificate_parses(CUT_LIST, EMBED_SIZEOF(CUT_LIST)));
    TEST_ASSERT_FALSE(certificate_parses(NO_EXTENSIONS, EMBED_SIZEOF(NO_EXTENSIONS)));
    TEST_ASSERT_FALSE(certificate_parses(LONG_EXTENSIONS, EMBED_SIZEOF(LONG_EXTENSIONS)));
}

// sec 4.4.2: the entries behind the first one. Each of them must be whole too.
void test_a_certificate_message_gives_the_other_certificates(void)
{
    static const embed_u8 TWO[] = {0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x01, 0xAA, 0x00,
                                   0x00, 0x00, 0x00, 0x02, 0xBB, 0xBC, 0x00, 0x01, 0xEE};
    static const embed_u8 CUT[] = {0x00, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x01, 0xAA, 0x00,
                                   0x00, 0x00, 0x00, 0x02, 0xBB, 0xBC, 0x00, 0x01};
    static const embed_u8 EMPTY[] = {0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x01, 0xAA,
                                     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 ONE[] = {0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x01, 0xAA, 0x00, 0x00};
    TEST_ASSERT_TRUE(certificate_parses(TWO, EMBED_SIZEOF(TWO)));
    TEST_ASSERT_EQUAL_size_t(8u, Tls13MsgV.parse_certificate_args.rest_len);
    TEST_ASSERT_EQUAL_MEMORY(TWO + 10u, Tls13MsgV.parse_certificate_args.rest, 8u);
    TEST_ASSERT_FALSE(certificate_parses(CUT, EMBED_SIZEOF(CUT)));
    TEST_ASSERT_FALSE(certificate_parses(EMPTY, EMBED_SIZEOF(EMPTY)));
    TEST_ASSERT_TRUE(certificate_parses(ONE, EMBED_SIZEOF(ONE)));
    TEST_ASSERT_EQUAL_size_t(0u, Tls13MsgV.parse_certificate_args.rest_len);
}

// sec 4.4.3 and sec 4.4.4: each body ends at the end of its last field.
void test_a_signature_or_finished_of_another_length_is_refused(void)
{
    static const embed_u8 SIGNED[] = {0x08, 0x07, 0x00, 0x01, 0xAA, 0x00};
    const embed_u8 *found = EMBED_NULL;
    embed_word found_length = 0u;
    embed_u16 scheme = 0u;
    Tls13MsgV.parse_cert_verify_args.msg = g_message;
    Tls13MsgV.parse_cert_verify_args.scheme = &scheme;
    Tls13MsgV.parse_cert_verify_args.sig = &found;
    Tls13MsgV.parse_cert_verify_args.sig_len = &found_length;
    Tls13MsgV.parse_finished_args.msg = g_message;
    Tls13MsgV.parse_finished_args.vd = &found;
    Tls13MsgV.parse_finished_args.verify_len = 5u;
    for (embed_word length = 0u; length <= EMBED_SIZEOF(SIGNED); length++)
    {
        header_add(TLS_HS_CERTIFICATE_VERIFY, length);
        octets_add(SIGNED, length);
        Tls13MsgV.parse_cert_verify_args.len = g_length;
        Tls13Msg.parse_cert_verify(tls13_msg_work);
        TEST_ASSERT_EQUAL(length == 5u, Tls13MsgV.ok);
        g_message[0] = TLS_HS_FINISHED;
        Tls13MsgV.parse_finished_args.len = g_length;
        Tls13Msg.parse_finished(tls13_msg_work);
        TEST_ASSERT_EQUAL(length == 5u, Tls13MsgV.ok);
    }
}

// RFC 7250 sec 4.2: the server gives the type that it selected in EncryptedExtensions.
void test_encrypted_extensions_have_the_raw_key_type(void)
{
    static const embed_u8 PARAMETERS[] = {0x01, 0x02};
    static const embed_u8 SELECTED[] = {0x00, 0x14, 0x00, 0x01, 0x02};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &Tls13MsgV.build_encrypted_extensions_args, .val = 0,
               .bytes = EMBED_SIZEOF(Tls13MsgV.build_encrypted_extensions_args));
    Tls13MsgV.build_encrypted_extensions_args.out = g_message;
    Tls13MsgV.build_encrypted_extensions_args.cap = EMBED_SIZEOF(g_message);
    Tls13MsgV.build_encrypted_extensions_args.quic_tp = PARAMETERS;
    Tls13MsgV.build_encrypted_extensions_args.quic_tp_len = EMBED_SIZEOF(PARAMETERS);
    Tls13MsgV.build_encrypted_extensions_args.rpk_server_cert = EMBED_TRUE;
    Tls13Msg.build_encrypted_extensions(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.n > EMBED_SIZEOF(SELECTED));
    TEST_ASSERT_EQUAL_MEMORY(SELECTED, g_message + Tls13MsgV.n - EMBED_SIZEOF(SELECTED), EMBED_SIZEOF(SELECTED));
}

// The signed content has room for the longest hash of the schedule. A longer one gives no content and no signature.
void test_a_hash_that_is_too_long_signs_nothing(void)
{
    static const embed_u8 HASH[PROTOCORE_TLS13_SECRET_MAX + 1u] = {0u};
    static embed_u8 sign_work[IDEMIP_ED25519_WORK_BYTES] __attribute__((aligned(16)));
    Tls13MsgV.cert_verify_content_args.out = g_message;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(g_message);
    Tls13MsgV.cert_verify_content_args.transcript_hash = HASH;
    Tls13MsgV.cert_verify_content_args.hash_len = EMBED_SIZEOF(HASH);
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_FALSE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    TEST_ASSERT_EQUAL_size_t(0u, Tls13MsgV.n);
    Tls13MsgV.build_cert_verify_args.sign_work = sign_work;
    Tls13MsgV.build_cert_verify_args.out = g_message;
    Tls13MsgV.build_cert_verify_args.cap = EMBED_SIZEOF(g_message);
    Tls13MsgV.build_cert_verify_args.transcript_hash = HASH;
    Tls13MsgV.build_cert_verify_args.hash_len = EMBED_SIZEOF(HASH);
    Tls13MsgV.build_cert_verify_args.seed = HASH;
    Tls13Msg.build_cert_verify(tls13_msg_work);
    TEST_ASSERT_EQUAL_size_t(0u, Tls13MsgV.n);
}

// ---------------------------------------------------------------------------
// A message that ends at each of its octets
// ---------------------------------------------------------------------------

// An EncryptedExtensions (sec 4.3.1) whose list is the @p length octets at @p block. The length of the list says
// @p named octets.
static embed_bool encrypted_with(const embed_u8 *block, embed_word length, embed_word named)
{
    static Tls13EncryptedExtensions found;
    header_add(TLS_HS_ENCRYPTED_EXTENSIONS, 2u + length);
    uint16_add(named);
    octets_add(block, length);
    Tls13MsgV.parse_encrypted_extensions_args.msg = g_message;
    Tls13MsgV.parse_encrypted_extensions_args.len = g_length;
    Tls13MsgV.parse_encrypted_extensions_args.out = &found;
    Tls13Msg.parse_encrypted_extensions(tls13_msg_work);
    return Tls13MsgV.ok;
}

// Sec 4.3.1: each extension of the answer has its whole body, and the list ends with the message. RFC 7301 sec 3.2: the
// answer has exactly one name, and it is not empty.
void test_encrypted_extensions_that_end_early_are_refused(void)
{
    static const embed_u8 ALPN[] = {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2'};
    static const embed_u8 RAW_KEY[] = {0x00, 0x14, 0x00, 0x01, 0x02};
    static const embed_u8 UNKNOWN[] = {0x7A, 0x7A, 0x00, 0x01, 0x00};
    static const struct
    {
        const embed_u8 *block;
        embed_word length;
        embed_bool whole;
    } ROWS[3] = {{ALPN, EMBED_SIZEOF(ALPN), EMBED_TRUE},
                 {RAW_KEY, EMBED_SIZEOF(RAW_KEY), EMBED_TRUE},
                 {UNKNOWN, EMBED_SIZEOF(UNKNOWN), EMBED_FALSE}};
    for (embed_word row = 0u; row < 3u; row++)
    {
        for (embed_word length = 1u; length < ROWS[row].length; length++)
        {
            TEST_ASSERT_FALSE(encrypted_with(ROWS[row].block, length, length));
            TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_DECODE_ERROR, Tls13MsgV.alert);
            TEST_ASSERT_FALSE(encrypted_with(ROWS[row].block, length, ROWS[row].length));
        }
        TEST_ASSERT_EQUAL(ROWS[row].whole, encrypted_with(ROWS[row].block, ROWS[row].length, ROWS[row].length));
    }

    // A body with no length of the list
    header_add(TLS_HS_ENCRYPTED_EXTENSIONS, 1u);
    octets_add(UNKNOWN, 1u);
    Tls13MsgV.parse_encrypted_extensions_args.len = g_length;
    Tls13Msg.parse_encrypted_extensions(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);

    // The body of the ALPN answer has no list, half of a length, an empty list, or an empty name. The last three rows
    // have a name past the list, a list of another length, and a second name.
    static const embed_u8 BODIES[7][11] = {
        {0x00, 0x10, 0x00, 0x00},
        {0x00, 0x10, 0x00, 0x01, 0x00},
        {0x00, 0x10, 0x00, 0x02, 0x00, 0x00},
        {0x00, 0x10, 0x00, 0x03, 0x00, 0x01, 0x00},
        {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x09, 'h', '2'},
        {0x00, 0x10, 0x00, 0x05, 0x00, 0x09, 0x02, 'h', '2'},
        {0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x02, 'h', '2', 0x01, 'x'},
    };
    for (embed_word row = 0u; row < 7u; row++)
    {
        const embed_word length = 4u + BODIES[row][3];
        TEST_ASSERT_FALSE(encrypted_with(BODIES[row], length, length));
        TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_DECODE_ERROR, Tls13MsgV.alert);
    }
}

// Sec 4.2.11: each identity has its octets and its age inside the list of the identities.
void test_a_ticket_offer_whose_identity_ends_early_is_refused(void)
{
    static const embed_u8 OFFERS[5][11] = {
        {0x00, 0x29, 0x00, 0x03, 0x00, 0x01, 0x00},                        // half of a length
        {0x00, 0x29, 0x00, 0x04, 0x00, 0x02, 0x00, 0x09},                  // no octets of the identity
        {0x00, 0x29, 0x00, 0x05, 0x00, 0x03, 0x00, 0x01, 'x'},             // no age
        {0x00, 0x29, 0x00, 0x06, 0x00, 0x04, 0x00, 0x01, 'x', 0x00},       // one octet of the age
        {0x00, 0x29, 0x00, 0x07, 0x00, 0x05, 0x00, 0x01, 'x', 0x00, 0x00}, // two octets of the age
    };
    for (embed_word row = 0u; row < 5u; row++)
    {
        TEST_ASSERT_FALSE(client_with(OFFERS[row], 4u + OFFERS[row][3], EMBED_FALSE));
    }
}

// Sec 4.2.8: a share of a group that this end does not have is not a share for it.
void test_a_share_of_another_group_gives_no_key(void)
{
    static const embed_u8 SHARE[] = {0x00, 0x33, 0x00, 0x08, 0x00, 0x06, 0x00, 0x17, 0x00, 0x02, 0xAA, 0xBB};
    TEST_ASSERT_TRUE(client_with(SHARE, EMBED_SIZEOF(SHARE), EMBED_FALSE));
    TEST_ASSERT_FALSE(g_client.has_key_share);
    TEST_ASSERT_FALSE(g_client.has_hybrid_share);
}

// Sec 4.6.1: a NewSessionTicket has each of its fields whole. The parse refuses it with a cut at each octet.
void test_a_new_session_ticket_that_ends_early_is_refused(void)
{
    static const embed_u8 BODY[] = {0x00, 0x00, 0x0E, 0x10, 0x11, 0x22, 0x33, 0x44,
                                    0x01, 0x00, 0x00, 0x02, 0xAB, 0xCD, 0x00, 0x00};
    static Tls13NewSessionTicket found;
    for (embed_word length = 0u; length <= EMBED_SIZEOF(BODY); length++)
    {
        header_add(PROTOCORE_TLS_HS_NEW_TICKET, length);
        octets_add(BODY, length);
        Tls13MsgV.parse_new_session_ticket_args.msg = g_message;
        Tls13MsgV.parse_new_session_ticket_args.len = g_length;
        Tls13MsgV.parse_new_session_ticket_args.out = &found;
        Tls13Msg.parse_new_session_ticket(tls13_msg_work);
        TEST_ASSERT_EQUAL(length == EMBED_SIZEOF(BODY), Tls13MsgV.ok);
    }
    TEST_ASSERT_EQUAL_size_t(2u, found.ticket_length);
}

// Write the hello that offers each extension of a client in @p cap octets. The result is its length.
static embed_word client_builds(embed_word cap, embed_word cookie_length)
{
    static const embed_u8 OCTETS[64] = {0x5Au};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &Tls13MsgV.build_client_hello_args, .val = 0,
               .bytes = EMBED_SIZEOF(Tls13MsgV.build_client_hello_args));
    Tls13MsgV.build_client_hello_args.out = g_message;
    Tls13MsgV.build_client_hello_args.cap = cap;
    Tls13MsgV.build_client_hello_args.random = OCTETS;
    Tls13MsgV.build_client_hello_args.session_id = OCTETS;
    Tls13MsgV.build_client_hello_args.session_id_len = 32u;
    Tls13MsgV.build_client_hello_args.share = OCTETS;
    Tls13MsgV.build_client_hello_args.share_len = 32u;
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_client_hello_args.sni = "example.com";
    Tls13MsgV.build_client_hello_args.alpn = "h2";
    Tls13MsgV.build_client_hello_args.cookie = OCTETS;
    Tls13MsgV.build_client_hello_args.cookie_len = cookie_length;
    Tls13MsgV.build_client_hello_args.rpk_server_cert = EMBED_TRUE;
    Tls13MsgV.build_client_hello_args.psk_identity = OCTETS;
    Tls13MsgV.build_client_hello_args.psk_identity_length = 48u;
    Tls13MsgV.build_client_hello_args.psk_binder_length = 32u;
    Tls13Msg.build_client_hello(tls13_msg_work);
    return Tls13MsgV.n;
}

// A hello that does not fit has no length. No buffer that is too short gets an octet past its end. Sec 4.2.2: a cookie
// of no octets is no cookie, and the hello has no extension for it.
void test_a_client_hello_past_its_buffer_is_not_built(void)
{
    const embed_word whole = client_builds(EMBED_SIZEOF(g_message), 16u);
    TEST_ASSERT_NOT_EQUAL(0u, whole);
    TEST_ASSERT_TRUE(client_parses(whole, EMBED_FALSE));
    for (embed_word cap = 0u; cap < whole; cap++)
    {
        g_message[cap] = 0xE7u;
        TEST_ASSERT_EQUAL_size_t(0u, client_builds(cap, 16u));
        TEST_ASSERT_EQUAL_HEX8(0xE7u, g_message[cap]);
    }
    TEST_ASSERT_EQUAL_size_t(whole, client_builds(whole, 16u));
    // The extension of the cookie has 6 octets around it
    TEST_ASSERT_EQUAL_size_t(whole - 22u, client_builds(EMBED_SIZEOF(g_message), 0u));
}

// RFC 8446 sec 4.2.3: "If no "signature_algorithms_cert" extension is present, then the "signature_algorithms"
// extension also applies to signatures appearing in certificates."
void test_rfc8446_a_hello_offers_each_scheme_that_this_end_verifies(void)
{
    static const embed_u8 KEY_ALONE[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07};
    static const embed_u8 CERTIFICATES[] = {0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x08, 0x07, 0x04,
                                            0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01};
    static const embed_u8 OCTETS[32] = {1u};
    static embed_u8 hello[512];
    for (embed_word k = 0u; k < 2u; k++)
    {
        const embed_u8 *const list = k == 0u ? KEY_ALONE : CERTIFICATES;
        const embed_word length = k == 0u ? EMBED_SIZEOF(KEY_ALONE) : EMBED_SIZEOF(CERTIFICATES);
        Tls13MsgV.build_client_hello_args =
            (Tls13MsgBuildClientHelloArgs){.out = hello,
                                           .cap = EMBED_SIZEOF(hello),
                                           .random = OCTETS,
                                           .share = OCTETS,
                                           .share_len = 32u,
                                           .group = TLS_GROUP_X25519,
                                           .suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256,
                                           .rpk_server_cert = (embed_bool)(k == 0u),
                                           .x509_server_cert = (embed_bool)(k == 1u)};
        Tls13Msg.build_client_hello(tls13_msg_work);
        TEST_ASSERT_GREATER_THAN_size_t(length, Tls13MsgV.n);
        // The extension comes after the header of 4, the fixed fields of 41, supported_versions and supported_groups
        const embed_word at = 4u + 2u + 32u + 1u + 4u + 2u + 2u + 7u + 8u;
        TEST_ASSERT_EQUAL_MEMORY(list, hello + at, length);
    }
}

// RFC 8446 sec 4.4.2: "The sender's certificate MUST come in the first CertificateEntry in the list. Each following
// certificate SHOULD directly certify the one immediately preceding it."
void test_rfc8446_each_certificate_gets_an_entry(void)
{
    // A short form, then a long form of one octet and one of two octets
    static embed_u8 list[3u + 131u + 260u] = {0x30, 0x01, 0xAA, 0x30, 0x81, 0x80};
    static embed_u8 out[512];
    list[3u + 131u] = 0x30;
    list[3u + 131u + 1u] = 0x82;
    list[3u + 131u + 2u] = 0x01;
    list[3u + 131u + 3u] = 0x00;
    Tls13MsgV.build_certificate_args = (Tls13MsgBuildCertificateArgs){
        .out = out, .cap = EMBED_SIZEOF(out), .cert_der = list, .cert_len = EMBED_SIZEOF(list)};
    Tls13Msg.build_certificate(tls13_msg_work);
    const embed_word length = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_size_t(8u + 3u * 5u + EMBED_SIZEOF(list), length);
    const embed_u8 *certificate = EMBED_NULL;
    embed_word certificate_length = 0u;
    Tls13MsgV.parse_certificate_args = (Tls13MsgParseCertificateArgs){
        .msg = out, .len = length, .cert = &certificate, .cert_len = &certificate_length};
    Tls13Msg.parse_certificate(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_EQUAL_size_t(3u, certificate_length);
    const embed_u8 *const rest = Tls13MsgV.parse_certificate_args.rest;
    TEST_ASSERT_EQUAL_size_t(5u + 131u + 5u + 260u, Tls13MsgV.parse_certificate_args.rest_len);
    TEST_ASSERT_EQUAL_UINT8(131u, rest[2]);
    TEST_ASSERT_EQUAL_MEMORY(list + 3u, rest + 3u, 131u);
    TEST_ASSERT_EQUAL_UINT8(1u, rest[5u + 131u + 1u]);
    TEST_ASSERT_EQUAL_UINT8(4u, rest[5u + 131u + 2u]);

    // A text that is not a whole certificate is one entry to its end
    static const embed_u8 ODD[][5] = {{0x31, 0x01, 0xAA, 0x30, 0x00}, {0x30, 0x7F, 0xAA, 0x30, 0x00},
                                      {0x30, 0x80, 0xAA, 0x30, 0x00}, {0x30, 0x84, 0x00, 0x00, 0x00},
                                      {0x30, 0x83, 0x00, 0x00, 0x09}, {0x30, 0x82, 0xFF, 0xFF, 0x00}};
    for (embed_word k = 0u; k < EMBED_SIZEOF(ODD) / EMBED_SIZEOF(ODD[0]); k++)
    {
        Tls13MsgV.build_certificate_args.cert_der = ODD[k];
        Tls13MsgV.build_certificate_args.cert_len = EMBED_SIZEOF(ODD[k]);
        Tls13Msg.build_certificate(tls13_msg_work);
        TEST_ASSERT_EQUAL_size_t(8u + 5u + 5u, Tls13MsgV.n);
    }
}

// The four extensions that each ClientHello of TLS 1.3 has (sec 9.2). The key_share has an empty list.
#define VERSIONS_13 0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04
#define GROUPS 0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D
#define SCHEMES 0x00, 0x0D, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07
#define NO_SHARE 0x00, 0x33, 0x00, 0x02, 0x00, 0x00
#define MODES_DHE 0x00, 0x2D, 0x00, 0x02, 0x01, 0x01
#define PSK_HEAD 0x00, 0x29, 0x00, 0x2C, 0x00, 0x07, 0x00, 0x01, 'i', 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x20
#define BINDER_32                                                                                                      \
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, \
        32

// RFC 8446 sec 9.2: "Servers receiving a ClientHello which does not conform to these requirements MUST abort the
// handshake with a "missing_extension" alert." Sec 4.2.9 has the same for a PSK with no psk_key_exchange_modes.
void test_rfc8446_s9_2_a_hello_with_a_missing_extension(void)
{
    static const embed_u8 WHOLE[] = {VERSIONS_13, GROUPS, SCHEMES, NO_SHARE};
    static const embed_u8 NO_SCHEMES[] = {VERSIONS_13, GROUPS, NO_SHARE};
    static const embed_u8 NO_GROUPS[] = {VERSIONS_13, SCHEMES};
    static const embed_u8 SHARE_ALONE[] = {VERSIONS_13, SCHEMES, NO_SHARE};
    static const embed_u8 GROUPS_ALONE[] = {VERSIONS_13, GROUPS, SCHEMES};
    static const embed_u8 PSK[] = {VERSIONS_13, GROUPS, NO_SHARE, MODES_DHE, PSK_HEAD, BINDER_32};
    static const embed_u8 PSK_NO_MODES[] = {VERSIONS_13, GROUPS, SCHEMES, NO_SHARE, PSK_HEAD, BINDER_32};
    static const embed_u8 OLD[] = {GROUPS};
    TEST_ASSERT_TRUE(client_with(WHOLE, EMBED_SIZEOF(WHOLE), EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(0u, Tls13MsgV.alert);
    TEST_ASSERT_TRUE(g_client.has_signature_algorithms);
    TEST_ASSERT_FALSE(g_client.has_key_share);
    client_refused(NO_SCHEMES, EMBED_SIZEOF(NO_SCHEMES), TLS_ALERT_MISSING_EXTENSION);
    client_refused(NO_GROUPS, EMBED_SIZEOF(NO_GROUPS), TLS_ALERT_MISSING_EXTENSION);
    client_refused(SHARE_ALONE, EMBED_SIZEOF(SHARE_ALONE), TLS_ALERT_MISSING_EXTENSION);
    client_refused(GROUPS_ALONE, EMBED_SIZEOF(GROUPS_ALONE), TLS_ALERT_MISSING_EXTENSION);
    TEST_ASSERT_TRUE(client_with(PSK, EMBED_SIZEOF(PSK), EMBED_FALSE)); // a PSK needs no signature_algorithms
    client_refused(PSK_NO_MODES, EMBED_SIZEOF(PSK_NO_MODES), TLS_ALERT_MISSING_EXTENSION);
    TEST_ASSERT_TRUE(client_with(OLD, EMBED_SIZEOF(OLD), EMBED_FALSE)); // the rule is for TLS 1.3 alone
    TEST_ASSERT_FALSE(g_client.offers_tls13);
}

// Sec 4.2.11: servers "MUST check that it is the last extension and otherwise fail the handshake with an
// "illegal_parameter" alert."
void test_rfc8446_s4_2_11_a_psk_that_is_not_last(void)
{
    static const embed_u8 EARLY[] = {VERSIONS_13, GROUPS, NO_SHARE, PSK_HEAD, BINDER_32, MODES_DHE};
    client_refused(EARLY, EMBED_SIZEOF(EARLY), TLS_ALERT_ILLEGAL_PARAMETER);
}

// Sec 4.1.2: another compression method than zero in a hello of TLS 1.3 is an illegal_parameter. Appendix D.2: a client
// of an older version can have a list of them, or no extensions at all. The parser takes its hello, and the server then
// answers with protocol_version. A list of no methods does not parse.
void test_rfc8446_s4_1_2_the_compression_methods(void)
{
    static const embed_u8 WHOLE[] = {VERSIONS_13, GROUPS, SCHEMES, NO_SHARE};
    static const embed_u8 OLD[] = {GROUPS};
    static const embed_word METHOD = 4u + 2u + 32u + 1u + 2u + 2u + 1u;
    (void)client_with(WHOLE, EMBED_SIZEOF(WHOLE), EMBED_FALSE);
    g_message[METHOD] = 1u;
    TEST_ASSERT_FALSE(client_parses(g_length, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_ILLEGAL_PARAMETER, Tls13MsgV.alert);
    (void)client_with(OLD, EMBED_SIZEOF(OLD), EMBED_FALSE);
    g_message[METHOD] = 1u;
    TEST_ASSERT_TRUE(client_parses(g_length, EMBED_FALSE));

    // The body ends behind the compression methods
    g_message[3] = (embed_u8)(METHOD + 1u - 4u); // explicit cast: below 256
    TEST_ASSERT_TRUE(client_parses(METHOD + 1u, EMBED_FALSE));
    TEST_ASSERT_FALSE(g_client.offers_tls13);
    g_message[METHOD - 1u] = 0u;
    g_message[3] = (embed_u8)(METHOD - 4u);
    TEST_ASSERT_FALSE(client_parses(METHOD, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_DECODE_ERROR, Tls13MsgV.alert);
}

// Sec 4.2.8: "Clients MUST NOT offer multiple KeyShareEntry values for the same group". Servers MAY end the handshake
// with illegal_parameter for that. A key_exchange has one octet at least.
void test_rfc8446_s4_2_8_the_shares_of_a_client(void)
{
    static embed_u8 block[4u + 2u + 2u * 36u] = {0x00, 0x33, 0x00, 0x4A, 0x00, 0x48};
    static const embed_u8 EMPTY_KEY[] = {0x00, 0x33, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x00};
    static const embed_u8 HALF[] = {0x00, 0x33, 0x00, 0x05, 0x00, 0x03, 0x00, 0x17, 0x00};
    static const embed_u8 OTHER[] = {0x00, 0x33, 0x00, 0x07, 0x00, 0x05, 0x00, 0x17, 0x00, 0x01, 0x04};
    for (embed_word at = 0u; at < 2u; at++)
    {
        block[6u + 36u * at + 1u] = 0x1Du;
        block[6u + 36u * at + 3u] = 32u;
    }
    client_refused(block, EMBED_SIZEOF(block), TLS_ALERT_ILLEGAL_PARAMETER);
    client_refused(EMPTY_KEY, EMBED_SIZEOF(EMPTY_KEY), TLS_ALERT_DECODE_ERROR);
    client_refused(HALF, EMBED_SIZEOF(HALF), TLS_ALERT_DECODE_ERROR);
    TEST_ASSERT_TRUE(client_with(OTHER, EMBED_SIZEOF(OTHER), EMBED_FALSE));
    TEST_ASSERT_FALSE(g_client.has_key_share);
}

// draft-ietf-tls-ecdhe-mlkem sec 4.1: one hybrid share, as with each other group.
void test_a_second_hybrid_share_is_refused(void)
{
    static embed_u8 block[4u + 2u + 2u * (4u + HYBRID_SHARE_LENGTH)];
    const embed_word lengths[3] = {51u, EMBED_SIZEOF(block) - 4u, EMBED_SIZEOF(block) - 6u};
    for (embed_word k = 0u; k < 3u; k++)
    {
        block[2u * k] = (embed_u8)(lengths[k] >> 8u); // explicit casts take one octet at a time
        block[2u * k + 1u] = (embed_u8)lengths[k];
    }
    for (embed_word k = 0u; k < 2u; k++)
    {
        embed_u8 *const share = block + 6u + k * (4u + HYBRID_SHARE_LENGTH);
        share[0] = (embed_u8)(TLS_GROUP_X25519MLKEM768 >> 8u);
        share[1] = (embed_u8)TLS_GROUP_X25519MLKEM768;
        share[2] = (embed_u8)(HYBRID_SHARE_LENGTH >> 8u);
        share[3] = (embed_u8)HYBRID_SHARE_LENGTH;
    }
    client_refused(block, EMBED_SIZEOF(block), TLS_ALERT_ILLEGAL_PARAMETER);
}

// RFC 6066 sec 3 and RFC 7301 sec 3.1: no name is empty, and each name ends inside its list. The first host name
// counts.
void test_the_names_of_a_client(void)
{
    static const embed_u8 TWO[] = {0x00, 0x00, 0x00, 0x0A, 0x00, 0x08, 0x00, 0x00, 0x01, 'a', 0x00, 0x00, 0x01, 'b'};
    static const embed_u8 EMPTY[] = {0x00, 0x00, 0x00, 0x09, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 'b'};
    static const embed_u8 HALF[] = {0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x01, 'a', 0x00, 0x00};
    static const embed_u8 NO_PROTOCOL[] = {0x00, 0x10, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00};
    TEST_ASSERT_TRUE(client_with(TWO, EMBED_SIZEOF(TWO), EMBED_FALSE));
    TEST_ASSERT_EQUAL_size_t(1u, g_client.sni_len);
    TEST_ASSERT_EQUAL_UINT8('a', g_client.sni[0]);
    client_refused(EMPTY, EMBED_SIZEOF(EMPTY), TLS_ALERT_DECODE_ERROR);
    client_refused(HALF, EMBED_SIZEOF(HALF), TLS_ALERT_DECODE_ERROR);
    client_refused(NO_PROTOCOL, EMBED_SIZEOF(NO_PROTOCOL), TLS_ALERT_DECODE_ERROR);
}
