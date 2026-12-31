// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for TLS 1.3 session resumption in the stream handshake driver (network_drivers/tls/tls.h).
//
// The two ends of the driver run against each other in one process, as in test_tls_conn. The key
// material is the published RFC 8448 sec 3 X25519 pairs and the RFC 8032 sec 7.1 TEST 1 Ed25519
// credential. The resumption rules come from RFC 8446. They are the NewSessionTicket of sec 4.6.1, the
// pre_shared_key and its binder of sec 4.2.11 and 4.2.11.2, and the psk_dhe_ke mode of sec 4.2.9. The
// flight of sec 2.2 leaves out the Certificate and the CertificateVerify.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/record/record.h"
#include "network_drivers/tls/tls.h"
#include "rfc8448_resumption_vectors.h"
#include "src/crypto/aead/aes_gcm.h" // aes_gcm: the AEAD of the records
#include "src/sha256.h"

#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero
#include <unity.h>

// RFC 8448 sec 3, the client and server ephemeral X25519 private keys.
static const embed_u8 CLIENT_X25519_PRIVATE[32] = {0x49, 0xaf, 0x42, 0xba, 0x7f, 0x79, 0x94, 0x85, 0x2d, 0x71, 0x3e,
                                                   0xf2, 0x78, 0x4b, 0xcb, 0xca, 0xa7, 0x91, 0x1d, 0xe2, 0x6a, 0xdc,
                                                   0x56, 0x42, 0xcb, 0x63, 0x45, 0x40, 0xe7, 0xea, 0x50, 0x05};
static const embed_u8 SERVER_X25519_PRIVATE[32] = {0xb1, 0x58, 0x0e, 0xea, 0xdf, 0x6d, 0xd5, 0x89, 0xb8, 0xef, 0x4f,
                                                   0x2d, 0x56, 0x52, 0x57, 0x8c, 0xc8, 0x10, 0xe9, 0x98, 0x01, 0x91,
                                                   0xec, 0x8d, 0x05, 0x83, 0x08, 0xce, 0xa2, 0x16, 0xa2, 0x1e};

// RFC 8032 sec 7.1 TEST 1: the SECRET KEY and the PUBLIC KEY that it gives.
static const embed_u8 SERVER_ED25519_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                                 0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                                 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const embed_u8 SERVER_ED25519_PUBLIC[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                                                   0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                                                   0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

// RFC 8448 sec 3, the ServerHello Random. Any 32 bytes serve as a hello random here.
static const embed_u8 HELLO_RANDOM[32] = {0xa6, 0xaf, 0x06, 0xa4, 0x12, 0x18, 0x60, 0xdc, 0x5e, 0x6e, 0x60,
                                          0x24, 0x9c, 0xd3, 0x4c, 0x95, 0x93, 0x0c, 0x8a, 0xc5, 0xcb, 0x14,
                                          0x34, 0xda, 0xc1, 0x55, 0x77, 0x2e, 0xd3, 0xe2, 0x69, 0x28};

// Two AES-256-GCM ticket keys and the fresh bytes of a ticket. The values are arbitrary test values.
static const embed_u8 TICKET_KEY_ONE[IDEMIP_AES256_KEY_LEN] = {
    0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu, 0x10u,
    0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u, 0x18u, 0x19u, 0x1au, 0x1bu, 0x1cu, 0x1du, 0x1eu, 0x1fu, 0x20u};
static const embed_u8 TICKET_KEY_TWO[IDEMIP_AES256_KEY_LEN] = {
    0xa1u, 0xa2u, 0xa3u, 0xa4u, 0xa5u, 0xa6u, 0xa7u, 0xa8u, 0xa9u, 0xaau, 0xabu, 0xacu, 0xadu, 0xaeu, 0xafu, 0xb0u,
    0xb1u, 0xb2u, 0xb3u, 0xb4u, 0xb5u, 0xb6u, 0xb7u, 0xb8u, 0xb9u, 0xbau, 0xbbu, 0xbcu, 0xbdu, 0xbeu, 0xbfu, 0xc0u};
static const embed_u8 TICKET_RANDOM[PROTOCORE_TLS_TICKET_RANDOM_LEN] = {
    0x5au, 0x4bu, 0x3cu, 0x2du, 0x1eu, 0x0fu, 0x6au, 0x7bu, 0x8cu, 0x9du, 0xaeu, 0xbfu, 0x12u, 0x34u, 0x56u, 0x78u};

// RFC 8446 sec 6.2 AlertDescription code point.
#define ALERT_DECRYPT_ERROR 51u

// The seconds on the clocks of the two ends when the first ticket arrives.
#define ISSUE_SECONDS 1000u

static TlsConn g_server_conn;
static TlsConnConfig g_server_config;
static TlsConn g_client_conn;
static TlsConnConfig g_client_config;
static embed_u8 g_server_out[2048];
static embed_u8 g_client_out[2048];
static embed_u8 g_ticket_key_one[IDEMIP_AES_GCM_WORK_BYTES] __attribute__((aligned(8)));
static embed_u8 g_ticket_key_two[IDEMIP_AES_GCM_WORK_BYTES] __attribute__((aligned(8)));
static TlsTicket g_ticket;
static TlsTicket g_next_ticket;

// The outcome of the last call of the AEAD.
static embed_bool g_aead_ok;

static void ticket_key_init(embed_u8 *context, const embed_u8 *key)
{
    g_aead_ok = aes_gcm.key(context, key, IDEMIP_AES256_KEY_LEN);
}

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_server_config), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_server_config)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_client_config), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_client_config)));
    ticket_key_init(g_ticket_key_one, TICKET_KEY_ONE);
    ticket_key_init(g_ticket_key_two, TICKET_KEY_TWO);

    g_server_config.ed25519_seed = SERVER_ED25519_SEED;
    g_server_config.ed25519_pub = SERVER_ED25519_PUBLIC;
    g_server_config.ephemeral_priv = SERVER_X25519_PRIVATE;
    g_server_config.random = HELLO_RANDOM;
    g_server_config.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    g_server_config.ticket_key = g_ticket_key_one;
    g_server_config.ticket_random = TICKET_RANDOM;
    g_server_config.now_seconds = ISSUE_SECONDS;

    g_client_config.ephemeral_priv = CLIENT_X25519_PRIVATE;
    g_client_config.random = HELLO_RANDOM;
    g_client_config.peer_pub = SERVER_ED25519_PUBLIC;
    g_client_config.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    g_client_config.now_seconds = ISSUE_SECONDS;
}

void tearDown(void)
{
    mmgr_buf_zero(g_ticket_key_one, IDEMIP_AES_GCM_WORK_BYTES);
    mmgr_buf_zero(g_ticket_key_two, IDEMIP_AES_GCM_WORK_BYTES);
}

// A TLS record is content_type(1) legacy_record_version(2) length(2), then that many bytes (RFC 8446
// sec 5.1).
static embed_word record_length(const embed_u8 *record, embed_word available)
{
    if (available < 5u)
    {
        return 0u;
    }
    const embed_word length = 5u + (((embed_word)record[3] << 8u) | (embed_word)record[4]);
    return length <= available ? length : 0u;
}

// Feed each record of a flight to one end, and give back the bytes that the end wrote. The result is
// -1 when the end refused a record.
static int records_feed(TlsConn *into, const embed_u8 *flight, embed_word flight_length, embed_u8 *out,
                        embed_word out_cap)
{
    embed_word written = 0u;
    embed_word offset = 0u;
    while (offset < flight_length)
    {
        const embed_word length = record_length(flight + offset, flight_length - offset);
        TEST_ASSERT_NOT_EQUAL_MESSAGE(0u, length, "a record ran past the flight");
        TlsConnectionV.conn = into;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (into->rx), .src = (flight + offset), .bytes = (length));
        TlsConnectionV.io.rx_len = length;
        TlsConnectionV.out_args.out = out + written;
        TlsConnectionV.out_args.out_cap = out_cap - written;
        TlsConnection.process(EMBED_NULL);
        if (TlsConnectionV.i32 < 0)
        {
            return -1;
        }
        written += (embed_word)TlsConnectionV.i32;
        offset += length;
    }
    return (int)written;
}

static embed_bool established(TlsConn *conn)
{
    TlsConnectionV.conn = conn;
    TlsConnection.established(EMBED_NULL);
    return TlsConnectionV.ok;
}

static embed_u8 alert_of(TlsConn *conn)
{
    TlsConnectionV.conn = conn;
    TlsConnection.alert(EMBED_NULL);
    return TlsConnectionV.u8;
}

static void ends_init(void)
{
    TlsConnectionV.conn = &g_client_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &g_client_config;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
    TlsConnectionV.conn = &g_server_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &g_server_config;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
}

static embed_word client_hello_write(void)
{
    TlsConnectionV.conn = &g_client_conn;
    TlsConnectionV.out_args.out = g_client_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_client_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word hello_length = TlsConnectionV.n;
    TEST_ASSERT_NOT_EQUAL_MESSAGE(0u, hello_length, "the client wrote no ClientHello");
    return hello_length;
}

// The flight of the server, the Finished of the client, and the NewSessionTicket that the server
// sends after it. The result is the length of the ticket record.
static embed_word handshake_run(embed_word hello_length)
{
    const int flight =
        records_feed(&g_server_conn, g_client_out, hello_length, g_server_out, EMBED_SIZEOF(g_server_out));
    TEST_ASSERT_GREATER_THAN_MESSAGE(0, flight, "the server wrote no flight");
    const int finished =
        records_feed(&g_client_conn, g_server_out, (embed_word)flight, g_client_out, EMBED_SIZEOF(g_client_out));
    TEST_ASSERT_GREATER_THAN_MESSAGE(0, finished, "the client wrote no Finished");
    TEST_ASSERT_TRUE_MESSAGE(established(&g_client_conn), "the client did not complete");
    const int ticket =
        records_feed(&g_server_conn, g_client_out, (embed_word)finished, g_server_out, EMBED_SIZEOF(g_server_out));
    TEST_ASSERT_TRUE_MESSAGE(established(&g_server_conn), "the server did not complete");
    TEST_ASSERT_EQUAL_UINT8(0u, alert_of(&g_server_conn));
    TEST_ASSERT_GREATER_OR_EQUAL(0, ticket);
    return (embed_word)ticket;
}

// Open one record of the server on the client, and give back the count of its application bytes.
static embed_word client_open(const embed_u8 *record, embed_word length)
{
    static embed_u8 plain[512];
    embed_word plain_length = 99u;
    TlsConnectionV.conn = &g_client_conn;
    TlsConnectionV.io.rec = record;
    TlsConnectionV.io.rec_len = length;
    TlsConnectionV.out_args.out = plain;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(plain);
    TlsConnectionV.out_args.out_len = &plain_length;
    TlsConnection.open_app(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsConnectionV.ok, "the client refused a record of the server");
    return plain_length;
}

// Application data both ways under the keys that the handshake installed.
static void application_data_check(void)
{
    static const embed_u8 PING[11] = "hello world";
    embed_u8 record[256];
    embed_u8 plain[256];
    embed_word plain_length = 0u;

    TlsConnectionV.conn = &g_client_conn;
    TlsConnectionV.io.data = PING;
    TlsConnectionV.io.len = EMBED_SIZEOF(PING);
    TlsConnectionV.out_args.out = record;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(record);
    TlsConnection.seal_app(EMBED_NULL);
    const embed_word sealed = TlsConnectionV.n;
    TEST_ASSERT_NOT_EQUAL(0u, sealed);
    TlsConnectionV.conn = &g_server_conn;
    TlsConnectionV.io.rec = record;
    TlsConnectionV.io.rec_len = sealed;
    TlsConnectionV.out_args.out = plain;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(plain);
    TlsConnectionV.out_args.out_len = &plain_length;
    TlsConnection.open_app(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PING), plain_length);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PING, plain, EMBED_SIZEOF(PING));

    TlsConnectionV.conn = &g_server_conn;
    TlsConnectionV.io.data = PING;
    TlsConnectionV.io.len = EMBED_SIZEOF(PING);
    TlsConnectionV.out_args.out = record;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(record);
    TlsConnection.seal_app(EMBED_NULL);
    const embed_word sealed_back = TlsConnectionV.n;
    TEST_ASSERT_NOT_EQUAL(0u, sealed_back);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PING), client_open(record, sealed_back));
}

// A full handshake, and the ticket that it gives the client in g_ticket.
static void first_ticket_get(void)
{
    g_client_config.ticket_store = &g_ticket;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_ticket), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_ticket)));
    ends_init();
    const embed_word ticket_length = handshake_run(client_hello_write());
    TEST_ASSERT_GREATER_THAN_MESSAGE(0u, ticket_length, "the server sent no NewSessionTicket");
    TEST_ASSERT_EQUAL_UINT(0u, client_open(g_server_out, ticket_length));
    // A SHA-256 ticket of this server: the 12-byte nonce, 11 bytes of fields, the 32-byte PSK, the
    // 16-byte tag.
    TEST_ASSERT_EQUAL_UINT(71u, g_ticket.ticket_length);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_TLS_TICKET_LIFETIME_S, g_ticket.lifetime_seconds);
    TEST_ASSERT_EQUAL_UINT32(ISSUE_SECONDS, g_ticket.received_seconds);
    TEST_ASSERT_EQUAL_UINT8(TLS_CIPHER_AES_128_GCM_SHA256, g_ticket.cipher);
    // The ticket_age_add is the last 4 of the fresh bytes, in network byte order.
    TEST_ASSERT_EQUAL_HEX32(0x12345678u, g_ticket.age_add);
}

// RFC 8446 sec 4.6.1: the server sends a NewSessionTicket after the client Finished, and the client
// derives the PSK of the ticket from the resumption_master_secret. The full handshake still sends the
// Certificate and the CertificateVerify.
void test_a_full_handshake_issues_a_ticket(void)
{
    first_ticket_get();
    TEST_ASSERT_FALSE(g_client_conn.psk_resumed);
    TEST_ASSERT_FALSE(g_server_conn.psk_resumed);
    TEST_ASSERT_TRUE(g_client_conn.peer_verified);
    application_data_check();
}

// RFC 8446 sec 2.2: a handshake from the PSK of a ticket sends no Certificate and no
// CertificateVerify. Both ends get to application data under keys from the PSK and the ECDHE.
void test_a_ticket_resumes_the_session(void)
{
    first_ticket_get();
    g_server_config.now_seconds = ISSUE_SECONDS + 10u;
    g_client_config.now_seconds = ISSUE_SECONDS + 10u;
    g_client_config.resume_ticket = &g_ticket;
    g_client_config.ticket_store = &g_next_ticket;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_next_ticket), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_next_ticket)));
    ends_init();
    const embed_word ticket_length = handshake_run(client_hello_write());
    TEST_ASSERT_TRUE_MESSAGE(g_server_conn.psk_resumed, "the server did not accept the ticket");
    TEST_ASSERT_TRUE_MESSAGE(g_client_conn.psk_resumed, "the client did not see the PSK selected");
    TEST_ASSERT_FALSE_MESSAGE(g_client_conn.peer_verified, "a resumed flight carried a CertificateVerify");
    // The resumed connection gets a ticket of its own. Its record comes first in the sequence of the
    // server, and thus the client opens it first.
    TEST_ASSERT_GREATER_THAN(0u, ticket_length);
    TEST_ASSERT_EQUAL_UINT(0u, client_open(g_server_out, ticket_length));
    TEST_ASSERT_EQUAL_UINT(71u, g_next_ticket.ticket_length);
    application_data_check();
}

// RFC 8446 sec 4.2.11 makes the server abort the handshake when the binder does not validate. sec 6.2
// names decrypt_error for a PSK binder that does not validate. The last byte of
// the ClientHello is the last byte of the binder, and the record carries the hello whole.
void test_a_binder_that_does_not_verify_is_decrypt_error(void)
{
    first_ticket_get();
    g_client_config.resume_ticket = &g_ticket;
    ends_init();
    const embed_word hello_length = client_hello_write();
    g_client_out[hello_length - 1u] ^= 0x01u;
    TEST_ASSERT_EQUAL_INT(
        -1, records_feed(&g_server_conn, g_client_out, hello_length, g_server_out, EMBED_SIZEOF(g_server_out)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECRYPT_ERROR, alert_of(&g_server_conn));
}

// A ticket that no key of the server opens gives a full handshake (RFC 8446 sec 4.2.11). The server
// sends its Certificate, and the client goes back to the early secret with no PSK.
void test_a_ticket_under_an_unknown_key_gives_a_full_handshake(void)
{
    first_ticket_get();
    g_server_config.ticket_key = g_ticket_key_two;
    g_server_config.ticket_key_previous = EMBED_NULL;
    g_client_config.resume_ticket = &g_ticket;
    ends_init();
    const embed_word ticket_length = handshake_run(client_hello_write());
    TEST_ASSERT_FALSE(g_server_conn.psk_resumed);
    TEST_ASSERT_FALSE(g_client_conn.psk_resumed);
    TEST_ASSERT_TRUE(g_client_conn.peer_verified);
    TEST_ASSERT_EQUAL_UINT(0u, client_open(g_server_out, ticket_length));
    application_data_check();
}

// The server refuses a ticket whose lifetime ended (RFC 8446 sec 4.6.1), and the handshake runs in
// full. The clock of the client lags here, and thus the client still offers the ticket.
void test_a_ticket_past_its_lifetime_gives_a_full_handshake(void)
{
    first_ticket_get();
    g_server_config.now_seconds = ISSUE_SECONDS + PROTOCORE_TLS_TICKET_LIFETIME_S + 1u;
    g_client_config.resume_ticket = &g_ticket;
    ends_init();
    (void)handshake_run(client_hello_write());
    TEST_ASSERT_TRUE(g_client_conn.psk_offered);
    TEST_ASSERT_FALSE(g_server_conn.psk_resumed);
    TEST_ASSERT_FALSE(g_client_conn.psk_resumed);
}

// After a rotation the key before the current one still opens the tickets that it sealed.
void test_the_previous_key_opens_its_tickets(void)
{
    first_ticket_get();
    g_server_config.ticket_key = g_ticket_key_two;
    g_server_config.ticket_key_previous = g_ticket_key_one;
    g_client_config.resume_ticket = &g_ticket;
    ends_init();
    const embed_word ticket_length = handshake_run(client_hello_write());
    TEST_ASSERT_TRUE(g_server_conn.psk_resumed);
    TEST_ASSERT_TRUE(g_client_conn.psk_resumed);
    TEST_ASSERT_EQUAL_UINT(0u, client_open(g_server_out, ticket_length));
    application_data_check();
}

// The key schedule of a resumption, on the published octets of RFC 8448 sec 4. The PSK is
// HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce 00 00, 32), with a context
// of 2 bytes and not of Hash.length. The early secret extracts that PSK, and the binder key is
// Derive-Secret(early, "res binder", "").
void test_rfc8448_resumption_key_schedule(void)
{
    static embed_u8 schedule_bytes[PROTOCORE_TLS13_KS_BORROW] __attribute__((aligned(8)));
    static Tls13KeySchedule schedule;
    static const embed_u8 TICKET_NONCE[2] = {0x00u, 0x00u};
    const embed_word nonce_length = EMBED_SIZEOF(TICKET_NONCE);
    embed_u8 psk[32];
    embed_u8 binder_key[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (schedule_bytes), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(schedule_bytes)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&schedule), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(schedule)));

    // The early step with no PSK binds the schedule, and the derivations then run under it.
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &schedule;
    Tls13KsV.bind.s = schedule_bytes;
    Tls13KsV.bind.is384 = EMBED_FALSE;
    Tls13Ks.early(EMBED_NULL);
    TEST_ASSERT_TRUE(Tls13KsV.ok);

    Tls13KsV.derive_args.work = schedule.s + TLS13_KS_WORK;
    Tls13KsV.derive_args.secret = RFC8448_RESUMPTION_MASTER;
    Tls13KsV.derive_args.label = "resumption";
    Tls13KsV.derive_args.transcript_hash = TICKET_NONCE;
    Tls13KsV.derive_args.p_context_length = &nonce_length;
    Tls13KsV.derive_args.out = psk;
    Tls13Ks.derive_secret(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMPTION_PSK, psk, EMBED_SIZEOF(psk));
    TEST_ASSERT_NULL_MESSAGE(Tls13KsV.derive_args.p_context_length, "the derive kept the context length");

    Tls13KsV.bind.ks = &schedule;
    Tls13KsV.psk = psk;
    Tls13Ks.early(EMBED_NULL);
    TEST_ASSERT_TRUE(Tls13KsV.ok);
    TEST_ASSERT_NULL_MESSAGE(Tls13KsV.psk, "the early step kept the PSK");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_EARLY_SECRET, schedule.s + TLS13_KS_EARLY, 32u);

    Tls13KsV.derive_args.work = schedule.s + TLS13_KS_WORK;
    Tls13KsV.derive_args.secret = schedule.s + TLS13_KS_EARLY;
    Tls13KsV.derive_args.label = "res binder";
    Tls13KsV.derive_args.transcript_hash = schedule.s + TLS13_KS_EMPTY_HASH;
    Tls13KsV.derive_args.out = binder_key;
    Tls13Ks.derive_secret(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_BINDER_KEY, binder_key, EMBED_SIZEOF(binder_key));
}

// The ClientHello of RFC 8448 sec 4 offers a PSK. The parser finds its binders list at octet 477, as
// the "ClientHello prefix (477 octets)" of the trace shows. The binder is a Finished MAC under the
// binder key over the hash of that prefix (RFC 8446 sec 4.2.11.2).
void test_rfc8448_resumed_client_hello_binder(void)
{
    static embed_u8 hash_work[IDEMIP_SHA256_STREAM_BYTES] __attribute__((aligned(4)));
    static embed_u8 schedule_bytes[PROTOCORE_TLS13_KS_BORROW] __attribute__((aligned(8)));
    static Tls13KeySchedule schedule;
    static Tls13ClientHello hello;
    embed_u8 prefix_hash[32];
    embed_u8 binder[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (schedule_bytes), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(schedule_bytes)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&schedule), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(schedule)));

    Tls13MsgV.parse_client_hello_args.msg = RFC8448_RESUMED_CLIENT_HELLO;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(RFC8448_RESUMED_CLIENT_HELLO);
    Tls13MsgV.parse_client_hello_args.out = &hello;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(Tls13MsgV.ok, "the ClientHello of RFC 8448 sec 4 did not parse");
    TEST_ASSERT_TRUE(hello.offers_psk_dhe_ke);
    TEST_ASSERT_EQUAL_UINT(477u, hello.psk_binders_offset);
    // The one identity is 0xb2 = 178 bytes, and its obfuscated_ticket_age is fa d6 aa cb.
    TEST_ASSERT_EQUAL_UINT(178u, hello.psk_identity_length);
    TEST_ASSERT_EQUAL_HEX32(0xfad6aacbu, hello.psk_obfuscated_age);
    TEST_ASSERT_EQUAL_UINT(32u, hello.psk_binder_length);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_BINDER, hello.psk_binder, 32u);

    sha256.begin(hash_work);
    sha256.take(hash_work, RFC8448_RESUMED_CLIENT_HELLO, hello.psk_binders_offset);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = prefix_hash, .at = sha256.finish(hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_BINDER_HASH, prefix_hash, EMBED_SIZEOF(prefix_hash));

    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &schedule;
    Tls13KsV.bind.s = schedule_bytes;
    Tls13KsV.bind.is384 = EMBED_FALSE;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &schedule;
    Tls13KsV.finished_args.base_secret = RFC8448_BINDER_KEY;
    Tls13KsV.finished_args.transcript_hash = prefix_hash;
    Tls13KsV.finished_args.out = binder;
    Tls13Ks.finished_mac(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_BINDER, binder, EMBED_SIZEOF(binder));
}

// The server side of RFC 8448 sec 4, as far as the trace fixes it for a server with no early data. The
// builder writes the 96-octet ServerHello of the trace, with pre_shared_key selected_identity 0. The
// transcript of that ClientHello and that ServerHello gives the hash of the trace. The schedule then
// runs the PSK path: early(PSK), handshake(ECDHE, CH..SH) and master(CH..server Finished). Each secret
// is the secret of the trace.
//
// The trace accepts early data. Thus its EncryptedExtensions carries early_data, and this engine never
// sends that extension. The case takes the CH..server Finished hash from the trace, and does not build
// the messages after the ServerHello.
void test_rfc8448_resumed_server_hello_and_secrets(void)
{
    static embed_u8 schedule_bytes[PROTOCORE_TLS13_KS_BORROW] __attribute__((aligned(8)));
    static embed_u8 transcript_bytes[PROTOCORE_TLS13_TRANSCRIPT_BORROW] __attribute__((aligned(8)));
    static Tls13KeySchedule schedule;
    embed_u8 server_hello[96];
    embed_u8 ch_sh_hash[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (schedule_bytes), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(schedule_bytes)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&schedule), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(schedule)));

    // ServerHello offsets: random at 6, the X25519 key_exchange at 58 (after pre_shared_key and the key_share head).
    Tls13MsgV.build_server_hello_args.out = server_hello;
    Tls13MsgV.build_server_hello_args.cap = EMBED_SIZEOF(server_hello);
    Tls13MsgV.build_server_hello_args.random = RFC8448_RESUMED_SERVER_HELLO + 6;
    Tls13MsgV.build_server_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.session_id_len = 0u;
    Tls13MsgV.build_server_hello_args.share = RFC8448_RESUMED_SERVER_HELLO + 58;
    Tls13MsgV.build_server_hello_args.share_len = 32u;
    Tls13MsgV.build_server_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_server_hello_args.suite = 0x1301u;
    Tls13MsgV.build_server_hello_args.dtls = EMBED_FALSE;
    Tls13MsgV.build_server_hello_args.conn_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.conn_id_len = 0u;
    Tls13MsgV.build_server_hello_args.psk_selected = EMBED_TRUE;
    Tls13MsgV.build_server_hello_args.psk_selected_identity = 0u;
    Tls13Msg.build_server_hello(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RFC8448_RESUMED_SERVER_HELLO), Tls13MsgV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMED_SERVER_HELLO, server_hello, EMBED_SIZEOF(server_hello));

    // Sec 4.2.11: the PSK of the ticket keys the early secret.
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &schedule;
    Tls13KsV.bind.s = schedule_bytes;
    Tls13KsV.bind.is384 = EMBED_FALSE;
    Tls13KsV.psk = RFC8448_RESUMPTION_PSK;
    Tls13Ks.early(EMBED_NULL);
    TEST_ASSERT_TRUE(Tls13KsV.ok);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_EARLY_SECRET, schedule.s + TLS13_KS_EARLY, 32u);

    Tls13KsV.bind.ks = &schedule;
    Tls13Ks.transcript_init(transcript_bytes);
    Tls13KsV.transcript_args.data = RFC8448_RESUMED_CLIENT_HELLO;
    Tls13KsV.transcript_args.len = EMBED_SIZEOF(RFC8448_RESUMED_CLIENT_HELLO);
    Tls13Ks.transcript_update(transcript_bytes);
    Tls13KsV.transcript_args.data = server_hello;
    Tls13KsV.transcript_args.len = EMBED_SIZEOF(server_hello);
    Tls13Ks.transcript_update(transcript_bytes);
    Tls13KsV.transcript_args.out = ch_sh_hash;
    Tls13Ks.transcript_peek(transcript_bytes);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMED_CH_SH_HASH, ch_sh_hash, EMBED_SIZEOF(ch_sh_hash));

    Tls13KsV.bind.ks = &schedule;
    Tls13KsV.step.ecdhe = RFC8448_RESUMED_ECDHE;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(RFC8448_RESUMED_ECDHE);
    Tls13KsV.step.ch_sh_hash = ch_sh_hash;
    Tls13Ks.handshake(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMED_HANDSHAKE_SECRET, schedule.s + TLS13_KS_HANDSHAKE, 32u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMED_C_HS_TRAFFIC, schedule.s + TLS13_KS_CLIENT_HS, 32u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMED_S_HS_TRAFFIC, schedule.s + TLS13_KS_SERVER_HS, 32u);

    Tls13KsV.bind.ks = &schedule;
    Tls13KsV.step.ch_sfin_hash = RFC8448_RESUMED_CH_SFIN_HASH;
    Tls13Ks.master(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMED_MASTER_SECRET, schedule.s + TLS13_KS_MASTER, 32u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMED_C_AP_TRAFFIC, schedule.s + TLS13_KS_CLIENT_AP, 32u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_RESUMED_S_AP_TRAFFIC, schedule.s + TLS13_KS_SERVER_AP, 32u);
}

// A client that keeps no ticket reads the NewSessionTicket and goes on (RFC 8446 sec 4.6.1). The
// record gives no application bytes, and the connection stays up.
void test_a_client_that_keeps_no_ticket_reads_it_and_goes_on(void)
{
    ends_init();
    const embed_word ticket_length = handshake_run(client_hello_write());
    TEST_ASSERT_GREATER_THAN(0u, ticket_length);
    TEST_ASSERT_EQUAL_UINT(0u, client_open(g_server_out, ticket_length));
    application_data_check();
}

// RFC 8446 sec 6.2 AlertDescription code points.
#define ALERT_UNEXPECTED_MESSAGE 10u
#define ALERT_ILLEGAL_PARAMETER 47u
#define ALERT_DECODE_ERROR 50u

// Extension code points (RFC 8446 sec 4.2).
#define EXTENSION_PRE_SHARED_KEY 0x0029u
#define EXTENSION_PSK_MODES 0x002Du

// A TLS record puts 5 octets before the handshake message.
#define RECORD_HEAD 5u

static embed_word uint16_at(const embed_u8 *octets)
{
    return ((embed_word)octets[0] << 8u) | (embed_word)octets[1];
}

// The place of the first extension in the hello record @p record. A ClientHello has a list of suites and a list of
// compression methods, and a ServerHello has one of each (RFC 8446 sec 4.1.2 and sec 4.1.3).
static embed_word extensions_at(const embed_u8 *record, embed_bool from_client)
{
    // The header, legacy_version and the random, then legacy_session_id<0..32>
    embed_word at = RECORD_HEAD + 4u + 2u + 32u;
    at += 1u + record[at];
    if (!from_client)
    {
        return at + 3u + 2u;
    }
    at += 2u + uint16_at(record + at);
    at += 1u + record[at];
    return at + 2u;
}

// The place of the body of extension @p type in the hello record @p record.
static embed_word extension_at(const embed_u8 *record, embed_bool from_client, embed_word type)
{
    embed_word at = extensions_at(record, from_client);
    const embed_word end = record_length(record, EMBED_SIZEOF(g_client_out));
    while (at + 4u <= end && uint16_at(record + at) != type)
    {
        at += 4u + uint16_at(record + at + 2u);
    }
    TEST_ASSERT_TRUE_MESSAGE(at + 4u <= end, "the hello has no such extension");
    return at + 4u;
}

// Get a ticket, start both ends again, and write the ClientHello that offers it. The result is its length.
static embed_word offer_the_ticket(void)
{
    first_ticket_get();
    g_client_config.resume_ticket = &g_ticket;
    ends_init();
    const embed_word hello_length = client_hello_write();
    TEST_ASSERT_TRUE(g_client_conn.psk_offered);
    return hello_length;
}

static int server_reads_hello(embed_word hello_length)
{
    return records_feed(&g_server_conn, g_client_out, hello_length, g_server_out, EMBED_SIZEOF(g_server_out));
}

// RFC 8446 sec 4.2.11 and sec 4.6.1: a client offers no ticket with no octets, none of another suite, and none past its
// lifetime.
void test_a_client_offers_only_a_ticket_that_it_can_use(void)
{
    first_ticket_get();
    const TlsTicket whole = g_ticket;
    g_client_config.resume_ticket = &g_ticket;
    g_ticket.ticket_length = 0u;
    ends_init();
    (void)client_hello_write();
    TEST_ASSERT_FALSE(g_client_conn.psk_offered);
    g_ticket = whole;
    g_ticket.cipher = TLS_CIPHER_AES_256_GCM_SHA384;
    ends_init();
    (void)client_hello_write();
    TEST_ASSERT_FALSE(g_client_conn.psk_offered);
    g_ticket = whole;
    g_client_config.now_seconds = ISSUE_SECONDS + g_ticket.lifetime_seconds + 1u;
    ends_init();
    (void)client_hello_write();
    TEST_ASSERT_FALSE(g_client_conn.psk_offered);
    g_client_config.now_seconds = ISSUE_SECONDS + g_ticket.lifetime_seconds;
    ends_init();
    (void)client_hello_write();
    TEST_ASSERT_TRUE(g_client_conn.psk_offered);
}

// A ticket that cannot be one of this server gives a full handshake. The ticket is too short or too long, or another
// suite issued it.
void test_a_ticket_of_another_form_gives_a_full_handshake(void)
{
    static const embed_word LENGTHS[2] = {40u, 100u};
    first_ticket_get();
    const TlsTicket whole = g_ticket;
    g_client_config.resume_ticket = &g_ticket;
    for (embed_word k = 0u; k < 2u; k++)
    {
        g_ticket = whole;
        g_ticket.ticket_length = LENGTHS[k];
        ends_init();
        (void)handshake_run(client_hello_write());
        TEST_ASSERT_TRUE(g_client_conn.psk_offered);
        TEST_ASSERT_FALSE(g_server_conn.psk_resumed);
    }
    g_ticket = whole;
    g_ticket.cipher = TLS_CIPHER_AES_256_GCM_SHA384;
    g_client_config.cipher = TLS_CIPHER_AES_256_GCM_SHA384;
    g_server_config.cipher = TLS_CIPHER_AES_256_GCM_SHA384;
    ends_init();
    (void)handshake_run(client_hello_write());
    TEST_ASSERT_TRUE(g_client_conn.psk_offered);
    TEST_ASSERT_FALSE(g_server_conn.psk_resumed);
}

// RFC 8446 sec 4.2.9: a server that takes only psk_dhe_ke does not select a PSK of a client that lists only psk_ke.
void test_a_client_with_no_dhe_mode_gets_a_full_handshake(void)
{
    const embed_word hello_length = offer_the_ticket();
    g_client_out[extension_at(g_client_out, EMBED_TRUE, EXTENSION_PSK_MODES) + 1u] = 0u;
    TEST_ASSERT_GREATER_THAN(0, server_reads_hello(hello_length));
    TEST_ASSERT_FALSE(g_server_conn.psk_resumed);
}

// The malformed forms of a pre_shared_key (RFC 8446 sec 4.2.11). Each one changes the body of the extension, which
// holds identities<7..2^16-1>, and then binders<33..2^16-1>.
typedef void (*PskEdit)(embed_u8 *body, embed_word identity_length);

static void psk_identities_past_the_end(embed_u8 *body, embed_word identity_length)
{
    (void)identity_length;
    body[0] = 0xFFu;
}

static void psk_empty_identity(embed_u8 *body, embed_word identity_length)
{
    (void)identity_length;
    body[2] = 0u;
    body[3] = 0u;
}

static void psk_identity_past_the_end(embed_u8 *body, embed_word identity_length)
{
    (void)identity_length;
    body[2] = 0xFFu;
}

static void psk_identity_past_its_list(embed_u8 *body, embed_word identity_length)
{
    (void)identity_length;
    body[3]++;
}

static void psk_binders_past_the_end(embed_u8 *body, embed_word identity_length)
{
    body[2u + 2u + identity_length + 4u + 1u]++;
}

static void psk_short_binder(embed_u8 *body, embed_word identity_length)
{
    body[2u + 2u + identity_length + 4u + 2u] = 31u;
}

static void psk_binder_past_the_end(embed_u8 *body, embed_word identity_length)
{
    body[2u + 2u + identity_length + 4u + 2u] = 33u;
}

// Two identities with one binder. The last 7 octets of the first identity become a second one of 1 octet.
static void psk_second_identity(embed_u8 *body, embed_word identity_length)
{
    // Explicit cast narrows the length, which one octet holds
    body[3] = (embed_u8)(identity_length - 7u);
    body[4u + identity_length - 7u + 4u] = 0u;
    body[4u + identity_length - 7u + 5u] = 1u;
}

void test_rfc8446_s4_2_11_a_malformed_offer_is_a_decode_error(void)
{
    static const PskEdit EDITS[] = {psk_identities_past_the_end, psk_empty_identity,       psk_identity_past_the_end,
                                    psk_identity_past_its_list,  psk_binders_past_the_end, psk_short_binder,
                                    psk_binder_past_the_end,     psk_second_identity};
    for (embed_word k = 0u; k < EMBED_SIZEOF(EDITS) / EMBED_SIZEOF(EDITS[0]); k++)
    {
        const embed_word hello_length = offer_the_ticket();
        EDITS[k](g_client_out + extension_at(g_client_out, EMBED_TRUE, EXTENSION_PRE_SHARED_KEY),
                 g_ticket.ticket_length);
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, server_reads_hello(hello_length), "the server took a malformed offer");
        TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, alert_of(&g_server_conn));
    }
}

// RFC 8446 sec 4.2.11: the pre_shared_key extension MUST be the last one of the ClientHello.
void test_rfc8446_s4_2_11_an_offer_that_is_not_last_is_refused(void)
{
    const embed_word hello_length = offer_the_ticket();
    const embed_word first = extensions_at(g_client_out, EMBED_TRUE);
    g_client_out[first] = 0u;
    g_client_out[first + 1u] = EXTENSION_PRE_SHARED_KEY;
    TEST_ASSERT_EQUAL_INT(-1, server_reads_hello(hello_length));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_ILLEGAL_PARAMETER, alert_of(&g_server_conn));
}

// RFC 8446 sec 4.2.11: a client checks that the server selected an identity from its offer. A client that made no offer
// takes no selection.
void test_rfc8446_s4_2_11_a_selection_outside_the_offer_is_refused(void)
{
    for (embed_word k = 0u; k < 2u; k++)
    {
        const int flight = server_reads_hello(offer_the_ticket());
        TEST_ASSERT_GREATER_THAN(0, flight);
        const embed_word selected = extension_at(g_server_out, EMBED_FALSE, EXTENSION_PRE_SHARED_KEY);
        if (k == 0u)
        {
            g_server_out[selected + 1u] = 1u;
        }
        else
        {
            g_client_conn.psk_offered = EMBED_FALSE;
        }
        TEST_ASSERT_EQUAL_INT(-1, records_feed(&g_client_conn, g_server_out, (embed_word)flight, g_client_out,
                                               EMBED_SIZEOF(g_client_out)));
        TEST_ASSERT_EQUAL_UINT8(ALERT_ILLEGAL_PARAMETER, alert_of(&g_client_conn));
    }
}

// RFC 8446 sec 2.2: a flight from a PSK has no Certificate and no CertificateVerify. The client refuses each one. The
// server here runs a full handshake. At record @p from, the client is a resumed one that took the EncryptedExtensions.
static void resumed_client_reads_full_flight(embed_word from)
{
    ends_init();
    const int flight = server_reads_hello(client_hello_write());
    TEST_ASSERT_GREATER_THAN(0, flight);
    embed_word at = 0u;
    int result = 0;
    for (embed_word record = 0u; result >= 0 && at < (embed_word)flight; record++)
    {
        const embed_word length = record_length(g_server_out + at, (embed_word)flight - at);
        if (record == from)
        {
            g_client_conn.psk_resumed = EMBED_TRUE;
            g_client_conn.flight_last = TLS_HS_ENCRYPTED_EXTENSIONS;
        }
        result = records_feed(&g_client_conn, g_server_out + at, length, g_client_out, EMBED_SIZEOF(g_client_out));
        at += length;
    }
    TEST_ASSERT_EQUAL_INT(-1, result);
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, alert_of(&g_client_conn));
}

void test_rfc8446_s2_2_a_resumed_flight_has_no_certificate(void)
{
    // The records are the ServerHello, the EncryptedExtensions, the Certificate and the CertificateVerify
    resumed_client_reads_full_flight(2u);
    resumed_client_reads_full_flight(3u);
}

// A server with a ticket key and no fresh octets for a ticket completes the handshake, and sends no ticket.
void test_a_server_with_no_fresh_octets_sends_no_ticket(void)
{
    g_server_config.ticket_random = EMBED_NULL;
    ends_init();
    TEST_ASSERT_EQUAL_size_t(0u, handshake_run(client_hello_write()));
    application_data_check();
}

// Seal @p length octets at @p message as a handshake record of the server, and open it at the client.
static embed_bool client_reads_message(const embed_u8 *message, embed_word length)
{
    static embed_u8 record[512];
    static embed_u8 plain[512];
    TlsRecordV.key.keys = &g_server_conn.ap_tx;
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.sealed.pt = message;
    TlsRecordV.sealed.pt_len = length;
    TlsRecordV.out_args.out = record;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(record);
    TlsRecord.protect(EMBED_NULL);
    const embed_word sealed = TlsRecordV.n;
    TEST_ASSERT_NOT_EQUAL(0u, sealed);
    embed_word plain_length = 99u;
    TlsConnectionV.conn = &g_client_conn;
    TlsConnectionV.io.rec = record;
    TlsConnectionV.io.rec_len = sealed;
    TlsConnectionV.out_args.out = plain;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(plain);
    TlsConnectionV.out_args.out_len = &plain_length;
    TlsConnection.open_app(EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0u, plain_length);
    return TlsConnectionV.ok;
}

// A NewSessionTicket (RFC 8446 sec 4.6.1) of lifetime @p lifetime with a ticket of @p ticket_length zero octets, in
// @p message. The result is its length.
static embed_word new_ticket_write(embed_u8 *message, embed_u32 lifetime, embed_word ticket_length)
{
    // The lifetime, the age_add, a nonce of 1 octet, the ticket and an empty list of extensions
    const embed_word body = 4u + 4u + 2u + 2u + ticket_length + 2u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = message, .val = 0, .bytes = 4u + body);
    message[0] = PROTOCORE_TLS_HS_NEW_TICKET;
    // Explicit casts keep each octet of a value that its field holds
    message[2] = (embed_u8)(body >> 8u);
    message[3] = (embed_u8)body;
    message[4] = (embed_u8)(lifetime >> 24u);
    message[5] = (embed_u8)(lifetime >> 16u);
    message[6] = (embed_u8)(lifetime >> 8u);
    message[7] = (embed_u8)lifetime;
    message[12] = 1u;
    message[14] = (embed_u8)(ticket_length >> 8u);
    message[15] = (embed_u8)ticket_length;
    return 4u + body;
}

// RFC 8446 sec 4.6.1: a lifetime of 0 tells the client to drop the ticket at once, and no lifetime is more than 7 days.
// The client drops a ticket that its store cannot hold. A ticket of no octets does not parse.
void test_rfc8446_s4_6_1_the_client_keeps_only_a_good_ticket(void)
{
    static embed_u8 message[PROTOCORE_TLS_TICKET_MAX + 64u];
    first_ticket_get();
    const TlsTicket kept = g_ticket;
    TEST_ASSERT_TRUE(client_reads_message(message, new_ticket_write(message, 0u, 32u)));
    TEST_ASSERT_EQUAL_MEMORY(&kept, &g_ticket, EMBED_SIZEOF(kept));
    TEST_ASSERT_TRUE(client_reads_message(message, new_ticket_write(message, 60u, PROTOCORE_TLS_TICKET_MAX + 1u)));
    TEST_ASSERT_EQUAL_MEMORY(&kept, &g_ticket, EMBED_SIZEOF(kept));
    TEST_ASSERT_TRUE(client_reads_message(message, new_ticket_write(message, 0xFFFFFFFFu, 32u)));
    TEST_ASSERT_EQUAL_UINT32(604800u, g_ticket.lifetime_seconds);
    TEST_ASSERT_EQUAL_size_t(32u, g_ticket.ticket_length);
    const TlsTicket last = g_ticket;
    TEST_ASSERT_FALSE(client_reads_message(message, new_ticket_write(message, 60u, 0u)));
    TEST_ASSERT_EQUAL_MEMORY(&last, &g_ticket, EMBED_SIZEOF(last));
}

// A store that the program names after the handshake gets no ticket, because the client kept no secret for its PSK.
void test_a_store_after_the_handshake_gets_no_ticket(void)
{
    ends_init();
    const embed_word ticket_length = handshake_run(client_hello_write());
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_ticket, .val = 0, .bytes = EMBED_SIZEOF(g_ticket));
    g_client_config.ticket_store = &g_ticket;
    TEST_ASSERT_EQUAL_UINT(0u, client_open(g_server_out, ticket_length));
    TEST_ASSERT_EQUAL_size_t(0u, g_ticket.ticket_length);
}

// Seal a ticket of @p psk_length octets of PSK under the key of the server, with @p named as the length in its field.
// The first octets of the PSK are those of the good ticket. The result goes to g_ticket.
static void ticket_forge(embed_word psk_length, embed_u8 named)
{
    embed_u8 plain[11u + 48u] = {0x13, 0x01};
    // The suite, the time of the seal, the ticket_age_add, the length of the PSK, and the PSK
    plain[2] = (embed_u8)(ISSUE_SECONDS >> 24);
    plain[3] = (embed_u8)(ISSUE_SECONDS >> 16);
    plain[4] = (embed_u8)(ISSUE_SECONDS >> 8);
    plain[5] = (embed_u8)ISSUE_SECONDS;
    plain[10] = named;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = plain + 11, .src = g_ticket.psk, .bytes = 32u);
    const embed_word length = 11u + psk_length;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_ticket.ticket, .src = TICKET_RANDOM, .bytes = IDEMIP_AEAD_NONCE_LEN);
    g_aead_ok = aes_gcm.seal(g_ticket_key_one,
                             &(AeadRecord){.nonce = g_ticket.ticket,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = EMBED_NULL,
                                           .aad_len = 0u,
                                           .in = plain,
                                           .len = length,
                                           .out = g_ticket.ticket + IDEMIP_AEAD_NONCE_LEN},
                             g_ticket.ticket + IDEMIP_AEAD_NONCE_LEN + length);
    TEST_ASSERT_TRUE(g_aead_ok);
    g_ticket.ticket_length = IDEMIP_AEAD_NONCE_LEN + length + IDEMIP_AEAD_TAG_LEN;
}

// The server reads each field of a ticket that opens. The length of its PSK must be that of the suite, in the field and
// in the ticket. Each other ticket gives a full handshake.
void test_the_server_checks_each_field_of_a_ticket(void)
{
    static const struct
    {
        embed_word psk_length;
        embed_u8 named;
        embed_bool taken;
    } ROWS[3] = {{32u, 32u, EMBED_TRUE}, {32u, 48u, EMBED_FALSE}, {48u, 32u, EMBED_FALSE}};
    for (embed_word row = 0u; row < 3u; row++)
    {
        g_client_config.resume_ticket = EMBED_NULL;
        first_ticket_get();
        ticket_forge(ROWS[row].psk_length, ROWS[row].named);
        g_client_config.resume_ticket = &g_ticket;
        g_client_config.ticket_store = EMBED_NULL;
        ends_init();
        (void)handshake_run(client_hello_write());
        TEST_ASSERT_EQUAL(ROWS[row].taken, g_server_conn.psk_resumed);
    }
}

// RFC 8446 sec 4.2.11.2: a binder has the length of the hash. One octet more parses, and the binder does not verify.
void test_rfc8446_s4_2_11_2_a_binder_of_another_length_is_decrypt_error(void)
{
    const embed_word hello_length = offer_the_ticket();
    const embed_word body = extension_at(g_client_out, EMBED_TRUE, EXTENSION_PRE_SHARED_KEY);
    const embed_word binders = body + 2u + 2u + g_ticket.ticket_length + 4u;
    g_client_out[hello_length] = 0u;
    g_client_out[4]++;                                            // the record
    g_client_out[8]++;                                            // the message
    g_client_out[extensions_at(g_client_out, EMBED_TRUE) - 1u]++; // the extensions
    g_client_out[body - 1u]++;                                    // the pre_shared_key
    g_client_out[binders + 1u]++;                                 // the list of the binders
    g_client_out[binders + 2u]++;                                 // the binder
    TEST_ASSERT_EQUAL_INT(-1, server_reads_hello(hello_length + 1u));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECRYPT_ERROR, alert_of(&g_server_conn));
}

// A server with no ticket key completes the handshake, and sends no ticket. RFC 7250 sec 4.2: a server with a raw
// public key refuses a client that takes only a certificate chain, also in a build with tickets.
void test_a_server_with_no_ticket_key(void)
{
    static const embed_u8 ANCHOR[4] = {0x30, 0x02, 0x05, 0x00};
    g_server_config.ticket_key = EMBED_NULL;
    ends_init();
    TEST_ASSERT_EQUAL_size_t(0u, handshake_run(client_hello_write()));

    g_client_config.ca_der = ANCHOR;
    g_client_config.ca_len = EMBED_SIZEOF(ANCHOR);
    ends_init();
    TEST_ASSERT_EQUAL_INT(-1, server_reads_hello(client_hello_write()));
    TEST_ASSERT_EQUAL_UINT8(43u, alert_of(&g_server_conn));
}
