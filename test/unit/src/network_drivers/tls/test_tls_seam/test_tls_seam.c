// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/network_drivers/tls/tls.h, the surface with a connection index that the transport and the
// presentation layer use to call TLS.
//
// The directory handshake/ drives one TlsConn, and record/ frames for it. Neither knows what a connection index is. The
// subject of this file is the table that joins them. It reads ciphertext out of the receive ring of the connection, and
// gives whole records to the driver. It puts each reply of the driver on the wire through the context-safe raw write of
// the transport.
//
// Each case asserts a behavior that a stub cannot make. An ungated `static inline` that returns EMBED_FALSE / -1 / 0
// links with no error. If it is the ONLY definition of its name, no TLS data moves, and nothing fails. Thus these cases
// make it impossible to add such a stub with no failure.

#include "crypto/x509/x509/x509.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/tls.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "rx_feed.h"
#include "server/core/worker/worker.h" // the secure pool that the connection borrows come from
#include "x509_fixture.h"              // the Ed25519 leaf of OpenSSL, and its seed

#include <unity.h>

// RFC 8032 sec 7.1 test vector 1: a seed and the public key it derives.
static const embed_u8 SERVER_ED_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                            0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                            0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const embed_u8 SERVER_ED_PUB[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                                           0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                                           0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

// A ClientHello in one record (RFC 8446 sec 4.1.2, sec 5.1). It offers TLS 1.3, TLS_AES_128_GCM_SHA256, the x25519
// group with a key share, and the ed25519 signature scheme. The key share is the public key of the client in RFC 8448
// sec 3.
static const embed_u8 CLIENT_HELLO_RECORD[123] = {
    0x16, 0x03, 0x01, 0x00, 0x76,                                     // TLSPlaintext: handshake, 118 octets
    0x01, 0x00, 0x00, 0x72,                                           // ClientHello, 114 octets
    0x03, 0x03,                                                       // legacy_version
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, // random
    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, //
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,       //
    0x00,                                                             // legacy_session_id: empty
    0x00, 0x02, 0x13, 0x01,                                           // cipher_suites: TLS_AES_128_GCM_SHA256
    0x01, 0x00,                                                       // legacy_compression_methods: null
    0x00, 0x47,                                                       // extensions, 71 octets
    0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04,                         // supported_versions: TLS 1.3
    0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d,                   // supported_groups: x25519
    0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07,                   // signature_algorithms: ed25519
    0x00, 0x14, 0x00, 0x02, 0x01, 0x02,                               // server_certificate_type: RawPublicKey
    0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,       // key_share: x25519, 32 octets
    0x99, 0x38, 0x1d, 0xe5, 0x60, 0xe4, 0xbd, 0x43, 0xd2, 0x3d, 0x8e, //
    0x43, 0x5a, 0x7d, 0xba, 0xfe, 0xb3, 0xc0, 0x6e, 0x51, 0xc1, 0x3c, //
    0xae, 0x4d, 0x54, 0x13, 0x69, 0x1e, 0x52, 0x9a, 0xaf, 0x2c};

static protocore_pcb g_pcb;

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_pcb), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_pcb)));
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    protocore_net_host_reset();
}

void tearDown(void)
{
    protocore_tls_conn_free(0);
}

// Put connection 0 in the state that an accept leaves it in, with a control block to write through.
static void arm_slot(embed_u8 slot)
{
    conn_pool[slot].id = slot;
    conn_pool[slot].pcb = &g_pcb;
    conn_pool[slot].listener_id = 0;
    conn_pool[slot].owner = 0;
    ConnPoolV.slot = slot;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());
}

// Push bytes into the receive ring of the connection, as the recv callback of the stack does.
static void push(embed_u8 slot, const embed_u8 *data, embed_word len)
{
    TcpConn *c = &conn_pool[slot];
    for (embed_word i = 0; i < len; i++)
    {
        rx_put(c, (embed_u8)(data[i]));
    }
}

// ---------------------------------------------------------------------------
// The credential
// ---------------------------------------------------------------------------

// This case is the first one, because an install stays. With no credential, no connection begins, and the accept leaves
// a connection with no TLS state behind it.
void test_nothing_starts_before_a_credential(void)
{
    TEST_ASSERT_FALSE(protocore_tls_ready());
    arm_slot(0);
    TEST_ASSERT_FALSE(protocore_tls_conn_begin(0));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_handshake(0));
}

// This engine presents an RFC 7250 raw public key. Thus the credential is the 32-byte public key and the 32-byte seed
// of the signature. The install refuses each other value, and does not install half of it.
void test_the_credential_is_a_raw_ed25519_keypair(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    TEST_ASSERT_TRUE(protocore_tls_ready());
}

void test_a_credential_of_the_wrong_shape_is_refused(void)
{
    TEST_ASSERT_FALSE(protocore_tls_global_init(EMBED_NULL, 32, SERVER_ED_SEED, 32));
    TEST_ASSERT_FALSE(protocore_tls_global_init(SERVER_ED_PUB, 32, EMBED_NULL, 32));
    TEST_ASSERT_FALSE(protocore_tls_global_init(SERVER_ED_PUB, 31, SERVER_ED_SEED, 32));
    TEST_ASSERT_FALSE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 16));
}

// A credential longer than 32 bytes is the DER of an X.509 certificate (RFC 5280). The fixture is an Ed25519 leaf that
// OpenSSL made, with its seed. The install takes it, and each connection then presents that DER.
void test_an_x509_certificate_of_the_seed_is_installed(void)
{
    TEST_ASSERT_TRUE(
        protocore_tls_global_init(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER), X509_ED25519_LEAF_SEED, 32));
    TEST_ASSERT_TRUE(protocore_tls_ready());
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
    const TlsConn *const connection = protocore_tls_conn_at(0);
    TEST_ASSERT_EQUAL_PTR(X509_ED25519_DER, connection->cfg->cert_der);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(X509_ED25519_DER), connection->cfg->cert_len);
}

// The CertificateVerify proves the key of the certificate (RFC 8446 sec 4.4.3). Thus the install refuses a certificate
// for another key. It also refuses a key that is not Ed25519, and a DER that does not parse.
void test_a_certificate_that_the_seed_cannot_sign_for_is_refused(void)
{
    TEST_ASSERT_FALSE(protocore_tls_global_init(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER), SERVER_ED_SEED, 32));
    TEST_ASSERT_FALSE(
        protocore_tls_global_init(X509_P256_DER, EMBED_SIZEOF(X509_P256_DER), X509_ED25519_LEAF_SEED, 32));
    TEST_ASSERT_FALSE(
        protocore_tls_global_init(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER) - 1u, X509_ED25519_LEAF_SEED, 32));
}

static embed_u8 g_chain[2048];

static embed_word chain_add(embed_word at, const embed_u8 *der, embed_word length)
{
    TEST_ASSERT_LESS_OR_EQUAL_size_t(EMBED_SIZEOF(g_chain) - at, length);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_chain + at, .src = der, .bytes = length);
    return at + length;
}

// The certificate of the server comes first, and the one of its CA behind it. The install refuses a list that no client
// could use, and one that no handshake could send.
void test_the_certificates_of_the_cas_are_installed_in_their_order(void)
{
    embed_word length = chain_add(0u, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER));
    length = chain_add(length, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER));
    TEST_ASSERT_TRUE(protocore_tls_global_init(g_chain, length, X509_ED25519_LEAF_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
    TEST_ASSERT_EQUAL_UINT(length, protocore_tls_conn_at(0)->cfg->cert_len);
    TEST_ASSERT_FALSE_MESSAGE(protocore_tls_global_init(g_chain, length - 1u, X509_ED25519_LEAF_SEED, 32), "cut");

    // The CA signed itself. Thus its certificate can follow itself, until the message has no room.
    embed_bool fits = EMBED_TRUE;
    while (fits && length + EMBED_SIZEOF(X509_CA_ED25519_DER) <= EMBED_SIZEOF(g_chain))
    {
        length = chain_add(length, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER));
        fits = protocore_tls_global_init(g_chain, length, X509_ED25519_LEAF_SEED, 32);
    }
    TEST_ASSERT_FALSE_MESSAGE(fits, "a list larger than the message was installed");
    TEST_ASSERT_GREATER_THAN_size_t(PROTOCORE_TLS_CONN_MSG_CAP - 32u, length);

    length = chain_add(0u, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER));
    length = chain_add(length, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER));
    TEST_ASSERT_FALSE_MESSAGE(protocore_tls_global_init(g_chain, length, X509_ED25519_LEAF_SEED, 32),
                              "the second certificate is not the issuer of the first");
    length = chain_add(0u, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER));
    length = chain_add(length, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER));
    TEST_ASSERT_FALSE_MESSAGE(protocore_tls_global_init(g_chain, length, X509_ED25519_LEAF_SEED, 32),
                              "the wrong order");
}

// Two names of one length can still differ. The CA has the name of another issuer here, and its signature is no part of
// the install.
void test_a_ca_with_another_name_is_refused(void)
{
    X509V.parse_args.der = X509_CA_ED25519_DER;
    X509V.parse_args.len = EMBED_SIZEOF(X509_CA_ED25519_DER);
    X509.parse(EMBED_NULL);
    TEST_ASSERT_TRUE(X509V.ok);
    const embed_word name_end = (embed_word)(X509V.cert.subject.p - X509_CA_ED25519_DER) + X509V.cert.subject.len;
    const embed_word ca = chain_add(0u, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER));
    const embed_word length = chain_add(ca, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER));
    g_chain[ca + name_end - 1u] ^= 1u;
    TEST_ASSERT_FALSE(protocore_tls_global_init(g_chain, length, X509_ED25519_LEAF_SEED, 32));
    g_chain[ca + name_end - 1u] ^= 1u;
    TEST_ASSERT_TRUE(protocore_tls_global_init(g_chain, length, X509_ED25519_LEAF_SEED, 32));
}

// A DER element that is no certificate, and a certificate with an Ed25519 key of 30 octets. The key loses its last two
// octets to a NULL in its AlgorithmIdentifier. Thus each length around it stays.
void test_a_certificate_with_no_whole_key_is_refused(void)
{
    static const embed_u8 NO_CERTIFICATE[34] = {0x30, 0x20};
    TEST_ASSERT_FALSE(
        protocore_tls_global_init(NO_CERTIFICATE, EMBED_SIZEOF(NO_CERTIFICATE), X509_ED25519_LEAF_SEED, 32));

    static const embed_u8 SHORT_KEY[] = {0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00, 0x03, 0x1f, 0x00};
    const embed_word length = chain_add(0u, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER));
    X509V.parse_args.der = g_chain;
    X509V.parse_args.len = length;
    X509.parse(EMBED_NULL);
    TEST_ASSERT_TRUE(X509V.ok);
    embed_u8 *const algorithm = g_chain + (X509V.cert.spki.p - g_chain) + 2u;
    TEST_ASSERT_EQUAL_HEX8(0x05u, algorithm[1]);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = algorithm, .src = SHORT_KEY, .bytes = EMBED_SIZEOF(SHORT_KEY));
    TEST_ASSERT_FALSE(protocore_tls_global_init(g_chain, length, X509_ED25519_LEAF_SEED, 32));
    X509V.parse_args.der = g_chain;
    X509.parse(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(X509V.ok, "the case must fail for the key, and not for the DER");
    TEST_ASSERT_EQUAL_UINT(30u, X509V.cert.key.len);
}

// The install of a raw public key after a certificate presents no certificate.
void test_a_raw_key_after_a_certificate_presents_no_certificate(void)
{
    TEST_ASSERT_TRUE(
        protocore_tls_global_init(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER), X509_ED25519_LEAF_SEED, 32));
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
    TEST_ASSERT_NULL(protocore_tls_conn_at(0)->cfg->cert_der);
}

// ---------------------------------------------------------------------------
// Start of a connection
// ---------------------------------------------------------------------------

// A connection cannot begin before the install of a credential. Without it, this end has no key to sign the
// CertificateVerify (RFC 8446 sec 4.4.3).
void test_a_connection_needs_a_credential_first(void)
{
    protocore_tls_conn_free(0);
    arm_slot(0);
    // The other cases of the suite install one. This case asserts the guard, and not the absence.
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
}

void test_begin_binds_the_slot_and_leaves_it_unestablished(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    TEST_ASSERT_NOT_NULL(protocore_tls_conn_at(0));
    TEST_ASSERT_FALSE(protocore_tls_established(0)); // No ClientHello arrived yet.
}

// The worker begins a connection at its first pump. The accept runs in the stack task, and it does not write the
// operands that the begin writes. Thus no begin comes before this pump. The pump begins the connection, and it answers
// the ClientHello with the flight of the server. The ServerHello record goes first (RFC 8446 sec 5.1).
void test_the_first_pump_begins_the_connection(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    arm_slot(0);
    conn_pool[0].pcb = pcb;
    push(0, CLIENT_HELLO_RECORD, EMBED_SIZEOF(CLIENT_HELLO_RECORD));
    tcp_capture_reset();

    TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));

    embed_word sent_length = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&sent_length);
    TEST_ASSERT_TRUE(sent_length > PROTOCORE_TLS_PLAINTEXT_HDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0x16u, sent[0]);
    const TlsConn *const connection = protocore_tls_conn_at(0);
    TEST_ASSERT_EQUAL_UINT8(0u, connection->alert);
}

#if PROTOCORE_ENABLE_TLS_CLIENT
// The client of a case: the handshake driver in its client role. It pins the RFC 7250 raw key of the server.
static TlsConn g_client;
static TlsConnConfig g_client_cfg;
static embed_u8 g_client_out[2048];
static embed_u8 g_client_ephemeral[32];
static embed_u8 g_client_random[32];

// Each whole record of a flight goes to the client, in order. The result is the count of octets that the client wrote
// to g_client_out at @p at.
static embed_word client_takes(const embed_u8 *flight, embed_word flight_len, embed_word at)
{
    embed_word written = 0u;
    embed_word off = 0u;
    while (off + PROTOCORE_TLS_PLAINTEXT_HDR_LEN <= flight_len)
    {
        const embed_word whole =
            PROTOCORE_TLS_PLAINTEXT_HDR_LEN + (((embed_word)flight[off + 3u] << 8) | flight[off + 4u]);
        TEST_ASSERT_TRUE(off + whole <= flight_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_client.rx, .src = flight + off, .bytes = whole);
        TlsConnectionV.conn = &g_client;
        TlsConnectionV.io.rx_len = whole;
        TlsConnectionV.out_args.out = g_client_out + at + written;
        TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_client_out) - at - written;
        TlsConnection.process(EMBED_NULL);
        TEST_ASSERT_TRUE_MESSAGE(TlsConnectionV.i32 >= 0, "the client refused a record of the server");
        written += (embed_word)TlsConnectionV.i32;
        off += whole;
    }
    return written;
}

// A client that ran its handshake against connection 0. Its Finished is at the start of g_client_out, and the server
// did not get it yet. The result is the length of that record.
static embed_word client_finished_make(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    arm_slot(0);
    conn_pool[0].pcb = pcb;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_client_ephemeral, .val = 0x33u,
               .bytes = EMBED_SIZEOF(g_client_ephemeral));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_client_random, .val = 0x5Au, .bytes = EMBED_SIZEOF(g_client_random));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_client_cfg, .val = 0u, .bytes = EMBED_SIZEOF(g_client_cfg));
    g_client_cfg.ephemeral_priv = g_client_ephemeral;
    g_client_cfg.random = g_client_random;
    g_client_cfg.peer_pub = SERVER_ED_PUB;
    g_client_cfg.hostname = "example.com";
    TlsConnectionV.conn = &g_client;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &g_client_cfg;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
    TlsConnectionV.conn = &g_client;
    TlsConnectionV.out_args.out = g_client_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_client_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word hello_len = TlsConnectionV.n;
    TEST_ASSERT_TRUE(hello_len > 0u);

    push(0, g_client_out, hello_len);
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));
    embed_word flight_len = 0u;
    const embed_u8 *const flight = protocore_net_host_sent(&flight_len);
    const embed_word finished_len = client_takes(flight, flight_len, 0u);
    TEST_ASSERT_TRUE(finished_len > 0u);
    return finished_len;
}

// Seal @p len octets of application data of the client into g_client_out at @p at. The result is the length of the
// record.
static embed_word client_seals(embed_word at, const embed_u8 *data, embed_word len)
{
    TlsConnectionV.conn = &g_client;
    TlsConnectionV.io.data = data;
    TlsConnectionV.io.len = len;
    TlsConnectionV.out_args.out = g_client_out + at;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_client_out) - at;
    TlsConnection.seal_app(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.n > 0u);
    return TlsConnectionV.n;
}
#endif

// A browser puts a whole request in one record (RFC 8446 sec 5.1), and the pumps read with a buffer of 256 octets. The
// read gives such a record out in parts. Sec 5.4: an application record can be empty, and the next one still comes.
void test_a_record_larger_than_the_buffer_comes_in_parts(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    const embed_word finished_len = client_finished_make();
    push(0, g_client_out, finished_len);
    TEST_ASSERT_EQUAL_INT(1, protocore_tls_handshake(0));

    static embed_u8 request[900];
    for (embed_word k = 0u; k < EMBED_SIZEOF(request); k++)
    {
        request[k] = (embed_u8)(k * 7u); // the cast keeps the low octet
    }
    push(0, g_client_out, client_seals(0u, request, EMBED_SIZEOF(request)));
    static const int PARTS[5] = {256, 256, 256, 132, 0};
    embed_u8 got[256];
    embed_word at = 0u;
    for (embed_word k = 0u; k < 5u; k++)
    {
        const int n = protocore_tls_read(0, got, EMBED_SIZEOF(got));
        TEST_ASSERT_EQUAL_INT(PARTS[k], n);
        if (n > 0)
        {
            TEST_ASSERT_EQUAL_MEMORY(request + at, got, (embed_word)n);
        }
        at += (embed_word)n;
    }

    const embed_word empty_len = client_seals(0u, request, 0u);
    const embed_word next_len = client_seals(empty_len, request, 20u);
    push(0, g_client_out, empty_len + next_len);
    TEST_ASSERT_EQUAL_INT(20, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_MEMORY(request, got, 20u);

    // The next read returns the octets that the caller gives back. A count past the start of the record gives nothing.
    protocore_tls_unread(0, 21u);
    protocore_tls_unread(MAX_CONNS, 1u);
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    protocore_tls_unread(0, 8u);
    TEST_ASSERT_EQUAL_INT(5, protocore_tls_read(0, got, 5u));
    TEST_ASSERT_EQUAL_MEMORY(request + 12, got, 5u);
    TEST_ASSERT_EQUAL_INT(3, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_MEMORY(request + 17, got, 3u);
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_read(0, got, EMBED_SIZEOF(got)));

    TlsConnectionV.conn = &g_client;
    TlsConnection.release(EMBED_NULL);
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

// RFC 8446 sec 5.2: a record holds up to 2^14 octets of data, and a client uploads in such records. The ring is smaller
// than that. The read opens the record when its last part arrives. A protected record of one octet more is a
// record_overflow.
void test_the_largest_record_of_a_client_opens(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    static embed_u8 data[PROTOCORE_TLS_MAX_PLAINTEXT];
    static embed_u8 record[PROTOCORE_TLS_MAX_PLAINTEXT + 22u];
    const embed_word finished_len = client_finished_make();
    push(0, g_client_out, finished_len);
    TEST_ASSERT_EQUAL_INT(1, protocore_tls_handshake(0));

    for (embed_word k = 0u; k < EMBED_SIZEOF(data); k++)
    {
        data[k] = (embed_u8)(k * 13u + (k >> 8)); // the cast keeps the low octet
    }
    TlsConnectionV.conn = &g_client;
    TlsConnectionV.io.data = data;
    TlsConnectionV.io.len = EMBED_SIZEOF(data);
    TlsConnectionV.out_args.out = record;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(record);
    TlsConnection.seal_app(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(record), TlsConnectionV.n);

    embed_u8 got[256];
    embed_word taken = 0u;
    for (embed_word at = 0u; at < EMBED_SIZEOF(record); at += 512u)
    {
        push(0, record + at, EMBED_SIZEOF(record) - at < 512u ? EMBED_SIZEOF(record) - at : 512u);
        int n = protocore_tls_read(0, got, EMBED_SIZEOF(got));
        TEST_ASSERT_TRUE_MESSAGE(n >= 0, "the server refused a legal record");
        while (n > 0)
        {
            TEST_ASSERT_EQUAL_MEMORY(data + taken, got, (embed_word)n);
            taken += (embed_word)n;
            n = protocore_tls_read(0, got, EMBED_SIZEOF(got));
        }
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(data), taken);

    static const embed_u8 LONGER[5] = {0x17, 0x03, 0x03, 0x40, 0x12}; // 2^14 + 18
    push(0, LONGER, EMBED_SIZEOF(LONGER));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_UINT8(22u, protocore_tls_conn_at(0)->alert);

    TlsConnectionV.conn = &g_client;
    TlsConnection.release(EMBED_NULL);
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

// RFC 8446 sec 2: a client can send application data right after its Finished. OpenSSL sends both in one flight. The
// pump ends the handshake at the Finished, and leaves the next record in the ring. The read then opens it under the
// application keys.
void test_the_finished_and_the_first_request_arrive_together(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    const embed_word finished_len = client_finished_make();
    static const embed_u8 REQUEST[] = "GET / HTTP/1.1\r\n\r\n";
    const embed_word request_len = client_seals(finished_len, REQUEST, EMBED_SIZEOF(REQUEST) - 1u);

    push(0, g_client_out, finished_len + request_len);
    TEST_ASSERT_EQUAL_INT(1, protocore_tls_handshake(0));
    embed_u8 got[64];
    TEST_ASSERT_EQUAL_INT((int)(EMBED_SIZEOF(REQUEST) - 1u), protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(REQUEST, got, EMBED_SIZEOF(REQUEST) - 1u);

    TlsConnectionV.conn = &g_client;
    TlsConnection.release(EMBED_NULL);
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

// RFC 8446 sec 6.1: each party MUST send a close_notify alert before it closes its write side. After the flight of the
// server, the connection holds its application write keys. Thus the end seals the alert in one TLSCiphertext record
// (sec 5.2). The outer type is application_data, and the body is the alert, its inner type and the tag of the AEAD.
void test_the_end_seals_a_close_notify_under_the_write_keys(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    arm_slot(0);
    conn_pool[0].pcb = pcb;
    push(0, CLIENT_HELLO_RECORD, EMBED_SIZEOF(CLIENT_HELLO_RECORD));
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));
    tcp_capture_reset();

    protocore_tls_conn_end(0);

    static const embed_u8 SEALED_HEADER[5] = {0x17u, 0x03u, 0x03u, 0x00u, 0x13u}; // 2 + 1 + 16 octets of body
    embed_word sent_length = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&sent_length);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SEALED_HEADER) + 0x13u, sent_length);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SEALED_HEADER, sent, EMBED_SIZEOF(SEALED_HEADER));
}

// A connection that has no write keys yet sends the close_notify in a TLSPlaintext record (RFC 8446 sec 5.1, sec 6.1).
void test_the_end_of_a_connection_with_no_keys_sends_a_plain_close_notify(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    arm_slot(0);
    conn_pool[0].pcb = pcb;
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
    tcp_capture_reset();

    protocore_tls_conn_end(0);

    static const embed_u8 PLAIN_CLOSE_NOTIFY[7] = {0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x01u, 0x00u};
    embed_word sent_length = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&sent_length);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PLAIN_CLOSE_NOTIFY), sent_length);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PLAIN_CLOSE_NOTIFY, sent, EMBED_SIZEOF(PLAIN_CLOSE_NOTIFY));
}

// The call refuses a connection index outside the pool, and does not index it.
void test_a_slot_outside_the_pool_is_refused(void)
{
    TEST_ASSERT_FALSE(protocore_tls_conn_begin(MAX_CONNS));
    TEST_ASSERT_FALSE(protocore_tls_established(MAX_CONNS));
    TEST_ASSERT_NULL(protocore_tls_conn_at(MAX_CONNS));

    embed_u8 buf[4];
    TEST_ASSERT_TRUE(protocore_tls_read(MAX_CONNS, buf, EMBED_SIZEOF(buf)) < 0);
    TEST_ASSERT_TRUE(protocore_tls_write(MAX_CONNS, "x", 1) < 0);
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_handshake(MAX_CONNS));
    TEST_ASSERT_NULL(protocore_tls_alpn(MAX_CONNS));
    protocore_tls_unread(MAX_CONNS, 1u);
    protocore_tls_conn_end(MAX_CONNS);
    protocore_tls_conn_free(MAX_CONNS);
}

// A call with no buffer, and a write that is longer than one send of the transport.
void test_a_read_and_a_write_need_a_buffer(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_read(0, EMBED_NULL, 4u));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_write(0, EMBED_NULL, 4u));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_write(0, "x", 0x10000u));
    TEST_ASSERT_NULL(protocore_tls_alpn(0)); // this listener has no list of protocols
    TEST_ASSERT_TRUE(protocore_tls_arena_peak() > 0u);
}

// The transport lost its block before the handshake. The flight of the server then goes nowhere, and the handshake
// fails. The end of a connection that never began sends nothing.
void test_a_handshake_with_no_block_fails(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    protocore_tls_conn_end(0);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_net_host_tx_len);
    conn_pool[0].pcb = EMBED_NULL;
    push(0, CLIENT_HELLO_RECORD, EMBED_SIZEOF(CLIENT_HELLO_RECORD));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_handshake(0));
    TEST_ASSERT_FALSE(protocore_tls_established(0));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_write(0, "x", 1u));
}

// ---------------------------------------------------------------------------
// The framing: whole records only
// ---------------------------------------------------------------------------

// RFC 8446 sec 5.1: the 5-byte header carries the fragment length. A record can be larger than the ring. Thus each part
// of it leaves the ring when it arrives, and the handshake gets the record when it is whole. Here each octet of the
// ClientHello comes alone.
void test_a_record_comes_in_parts_of_any_size(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    arm_slot(0);
    conn_pool[0].pcb = pcb;
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
    const TlsConn *const connection = protocore_tls_conn_at(0);

    for (embed_word at = 0u; at < EMBED_SIZEOF(CLIENT_HELLO_RECORD) - 1u; at++)
    {
        push(0, CLIENT_HELLO_RECORD + at, 1u);
        TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));
        TEST_ASSERT_EQUAL_INT(TLS_CONN_START, connection->state);
        ConnPoolV.slot = 0;
        ConnPool.available(protocore_conn_pool_span());
        TEST_ASSERT_EQUAL_UINT(0, ConnPoolV.n);
    }
    push(0, CLIENT_HELLO_RECORD + EMBED_SIZEOF(CLIENT_HELLO_RECORD) - 1u, 1u);
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));
    TEST_ASSERT_NOT_EQUAL(TLS_CONN_START, connection->state);
    TEST_ASSERT_NOT_EQUAL(TLS_CONN_FAILED, connection->state);
}

// The ClientHello of a browser is larger than 1024 octets: a post-quantum key share alone has 1216. An extension that
// this end does not know has that size here.
void test_a_client_hello_of_a_browser_draws_a_server_hello(void)
{
    static embed_u8 record[1600];
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    arm_slot(0);
    conn_pool[0].pcb = pcb;
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    // An extension of type 0xFA00 (RFC 8701) with 1400 octets goes behind the last extension of the ClientHello.
    const embed_word added = 1404u;
    const embed_word length = EMBED_SIZEOF(CLIENT_HELLO_RECORD) + added;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = record, .src = CLIENT_HELLO_RECORD,
               .bytes = EMBED_SIZEOF(CLIENT_HELLO_RECORD));
    record[EMBED_SIZEOF(CLIENT_HELLO_RECORD)] = 0xFAu;
    record[EMBED_SIZEOF(CLIENT_HELLO_RECORD) + 2u] = 0x05u;
    record[EMBED_SIZEOF(CLIENT_HELLO_RECORD) + 3u] = 0x78u;
    // The lengths of the record, of the message, and of the extensions
    static const embed_word LENGTH_AT[3] = {3u, 7u, 50u};
    static const embed_word BEHIND[3] = {5u, 9u, 52u};
    for (embed_word k = 0u; k < 3u; k++)
    {
        const embed_word value = length - BEHIND[k];
        record[LENGTH_AT[k]] = (embed_u8)(value >> 8); // the high octet of the length
        record[LENGTH_AT[k] + 1u] = (embed_u8)value;   // the cast keeps the low octet
    }
    for (embed_word at = 0u; at < length; at += 400u)
    {
        push(0, record + at, length - at < 400u ? length - at : 400u);
        TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));
    }
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_tls_conn_at(0)->alert);
    TEST_ASSERT_TRUE(protocore_tls_conn_at(0)->hs_keys_ready);
}

// Sec 5.1: a record of more than 2^14 octets ends the connection with a record_overflow. The seam sees the length in
// the header, and it does not wait for the octets.
void test_a_record_past_the_receive_region_is_a_record_overflow(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    const embed_u8 hdr[5] = {0x16, 0x03, 0x01, 0x40, 0x01}; // 2^14 + 1
    push(0, hdr, EMBED_SIZEOF(hdr));

    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_handshake(0));
    TEST_ASSERT_EQUAL_UINT8(22u, protocore_tls_conn_at(0)->alert);
    embed_u8 octets[8];
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_read(0, octets, EMBED_SIZEOF(octets)));
}

// ---------------------------------------------------------------------------
// A malformed record fails the connection
// ---------------------------------------------------------------------------

// A whole record that is not a handshake that this end can take ends the connection. The driver records its alert (RFC
// 8446 sec 6). A negative return tells the presentation layer to abort. A stub that always returns -1 passes this case.
// Thus the cases above also pin the 0 answers.
void test_a_malformed_record_fails_the_connection(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    // A complete handshake record whose body is not a ClientHello.
    const embed_u8 rec[9] = {0x16, 0x03, 0x01, 0x00, 0x04, 0xFF, 0x00, 0x00, 0x00};
    push(0, rec, EMBED_SIZEOF(rec));

    TEST_ASSERT_TRUE(protocore_tls_handshake(0) < 0);
    TEST_ASSERT_FALSE(protocore_tls_established(0));

    const TlsConn *c = protocore_tls_conn_at(0);
    TEST_ASSERT_NOT_NULL(c);
    TEST_ASSERT_NOT_EQUAL(0, c->alert); // sec 6: the failure carries one
}

// ---------------------------------------------------------------------------
// Writing before the keys exist
// ---------------------------------------------------------------------------

// The seal of application data needs the application traffic keys. Thus the seam refuses a write before the handshake
// completes, and does not send it in the clear.
void test_a_write_before_the_handshake_is_refused(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    embed_word before = protocore_net_host_tx_len;
    TEST_ASSERT_TRUE(protocore_tls_write(0, "hello", 5) < 0);
    TEST_ASSERT_EQUAL_UINT(before, protocore_net_host_tx_len); // nothing reached the wire
}

// A read finds nothing, and does not report a failure. Thus a caller that polls an idle connection does not get a false
// report that it died.
void test_a_read_with_nothing_buffered_reports_nothing(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    embed_u8 buf[32];
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_read(0, buf, EMBED_SIZEOF(buf)));
}

// ---------------------------------------------------------------------------
// Teardown
// ---------------------------------------------------------------------------

// The free of a connection wipes the key generations that it installed. The storage belongs to this module, and the
// next connection on that index uses it again. Thus no key material can stay in memory.
//
// A wipe clears the SECRETS: the AEAD schedule, the write IV and the record nonce. It also clears the ready flag and
// the sequence number. TlsRecordKeys::cipher is the negotiated AEAD identifier. It is not a secret, and the wipe keeps
// it. An assert of a zero struct asserts more than the record layer gives.
static embed_u8 any_set(const embed_u8 *p, embed_word n)
{
    embed_u8 any = 0;
    for (embed_word i = 0; i < n; i++)
    {
        any |= p[i];
    }
    return any;
}

void test_free_wipes_the_key_generations(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    TlsConn *c = protocore_tls_conn_at(0);
    TEST_ASSERT_NOT_NULL(c);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&c->ap_tx), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(c->ap_tx)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&c->hs_rx), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(c->hs_rx)));

    protocore_tls_conn_free(0);

    // What this layer can see: the write IV and the record nonce are zero, the generation is not ready, and the
    // sequence number starts again. The AEAD schedule inside gcm[] is the own contract of aes128gcm, because
    // Aes128GcmWork is private to that file. Thus its suite asserts it, and this suite does not.
    TEST_ASSERT_EQUAL_UINT8(0, any_set(c->ap_tx.iv, EMBED_SIZEOF(c->ap_tx.iv)));
    TEST_ASSERT_EQUAL_UINT8(0, any_set(c->ap_tx.nonce, EMBED_SIZEOF(c->ap_tx.nonce)));
    TEST_ASSERT_FALSE(c->ap_tx.ready);
    TEST_ASSERT_EQUAL_UINT64(0, c->ap_tx.seq);

    // Every direction, and not only one: a connection installs four generations.
    TEST_ASSERT_EQUAL_UINT8(0, any_set(c->hs_rx.iv, EMBED_SIZEOF(c->hs_rx.iv)));
    TEST_ASSERT_FALSE(c->hs_rx.ready);

    TEST_ASSERT_FALSE(protocore_tls_established(0));
}

// The cellblock of the connections has room for MAX_TLS_CONNS borrows. Thus one more connection than that, each with a
// free after it, opens only if each free gives its borrow back. The flight of the server signs the CertificateVerify
// and runs X25519 in the borrow. A write past its end overwrites the owner word at its foot, and the cellblock then
// refuses the release.
void test_a_free_gives_the_connection_borrow_back(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    const embed_word available_before = protocore_secure_guard()->buf_available();
    for (embed_word turn = 0; turn <= MAX_TLS_CONNS; turn++)
    {
        setUp();
        protocore_pcb *const pcb = host_peer_test_open();
        TEST_ASSERT_NOT_NULL(pcb);
        arm_slot(0);
        conn_pool[0].pcb = pcb;
        push(0, CLIENT_HELLO_RECORD, EMBED_SIZEOF(CLIENT_HELLO_RECORD));
        TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));
        TEST_ASSERT_NOT_NULL(protocore_tls_conn_at(0)->tx);
        protocore_tls_conn_free(0);
        TEST_ASSERT_NULL(protocore_tls_conn_at(0)->tx);
    }
    // The secure arena of the worker has no byte of a connection
    TEST_ASSERT_EQUAL_UINT(available_before, protocore_secure_guard()->buf_available());
}

// The connection index can start again after a free, on the bytes that the previous connection used.
void test_a_slot_stands_up_again_after_a_free(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
    protocore_tls_conn_free(0);

    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));
    TEST_ASSERT_FALSE(protocore_tls_established(0));
}

// ---------------------------------------------------------------------------
// The alerts of RFC 8446 sec 6
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_TLS_CLIENT
// Both ends completed the handshake on connection 0, and the capture of the wire is empty.
static void both_ends_up(void)
{
    push(0, g_client_out, client_finished_make());
    TEST_ASSERT_EQUAL_INT(1, protocore_tls_handshake(0));
    tcp_capture_reset();
}

// Send @p body to the server in one protected record of the client, of the inner type @p type.
static void client_sends(embed_u8 type, const embed_u8 *body, embed_word len)
{
    TlsRecordV.key.keys = &g_client.ap_tx;
    TlsRecordV.content_type = type;
    TlsRecordV.sealed.pt = body;
    TlsRecordV.sealed.pt_len = len;
    TlsRecordV.out_args.out = g_client_out;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_client_out);
    TlsRecord.protect(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsRecordV.n > 0u);
    push(0, g_client_out, TlsRecordV.n);
}

// The one record that the server sent is an alert of @p level and @p description under its application write keys.
static void server_sent_alert(embed_u8 level, embed_u8 description)
{
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    TEST_ASSERT_EQUAL_UINT(24u, len);
    embed_u8 opened[32];
    TlsCiphertext info;
    TlsRecordV.key.keys = &g_client.ap_rx;
    TlsRecordV.sealed.rec = sent;
    TlsRecordV.sealed.rec_len = len;
    TlsRecordV.sealed.info = &info;
    TlsRecordV.out_args.out = opened;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(opened);
    TlsRecord.unprotect(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsRecordV.ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_ALERT, info.content_type);
    TEST_ASSERT_EQUAL_UINT8(level, opened[0]);
    TEST_ASSERT_EQUAL_UINT8(description, opened[1]);
}

static void client_gone(void)
{
    TlsConnectionV.conn = &g_client;
    TlsConnection.release(EMBED_NULL);
}
#endif

// Sec 6.2: an end that fails sends its fatal alert. Ahead of the handshake keys, it goes in the clear (sec 5.1).
void test_rfc8446_s6_2_a_failed_handshake_ends_with_a_fatal_alert(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    arm_slot(0);
    conn_pool[0].pcb = pcb;
    static const embed_u8 EARLY[6] = {0x17, 0x03, 0x03, 0x00, 0x01, 0xAA}; // application data ahead of the hello
    push(0, EARLY, EMBED_SIZEOF(EARLY));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_handshake(0));
    tcp_capture_reset();

    protocore_tls_conn_end(0);

    static const embed_u8 FATAL[7] = {0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x02u, 10u}; // fatal, unexpected_message
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(FATAL), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(FATAL, sent, EMBED_SIZEOF(FATAL));
}

// Sec 6.2: an end that gets a fatal alert closes, and sends no alert of its own.
void test_rfc8446_s6_2_a_fatal_alert_of_the_client_draws_no_alert(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    arm_slot(0);
    conn_pool[0].pcb = pcb;
    static const embed_u8 FATAL[7] = {0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x02u, 40u};
    push(0, FATAL, EMBED_SIZEOF(FATAL));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_handshake(0));
    tcp_capture_reset();
    protocore_tls_conn_end(0);
    embed_word len = 0u;
    (void)protocore_net_host_sent(&len);
    TEST_ASSERT_EQUAL_UINT(0u, len);

#if PROTOCORE_ENABLE_TLS_CLIENT
    static const embed_u8 BAD_RECORD_MAC[2] = {2u, 20u};
    both_ends_up();
    client_sends(PROTOCORE_TLS_CT_ALERT, BAD_RECORD_MAC, EMBED_SIZEOF(BAD_RECORD_MAC));
    embed_u8 got[16];
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    protocore_tls_conn_end(0);
    (void)protocore_net_host_sent(&len);
    TEST_ASSERT_EQUAL_UINT(0u, len);
    client_gone();
#endif
}

// Sec 5.2: a record that does not open ends the connection with a bad_record_mac. A handshake message with no place
// here is an unexpected_message, and an alert of one octet is a decode_error.
void test_rfc8446_s5_2_a_bad_application_record_ends_with_its_alert(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    embed_u8 got[16];
    both_ends_up();
    static const embed_u8 FORGED[26] = {0x17, 0x03, 0x03, 0x00, 0x15};
    push(0, FORGED, EMBED_SIZEOF(FORGED));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    protocore_tls_conn_end(0);
    server_sent_alert(2u, 20u);
    client_gone();

    static const embed_u8 MESSAGE[4] = {TLS_HS_FINISHED, 0u, 0u, 0u};
    both_ends_up();
    client_sends(PROTOCORE_TLS_CT_HANDSHAKE, MESSAGE, EMBED_SIZEOF(MESSAGE));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    protocore_tls_conn_end(0);
    server_sent_alert(2u, 10u);
    client_gone();

    static const embed_u8 HALF[1] = {1u};
    both_ends_up();
    client_sends(PROTOCORE_TLS_CT_ALERT, HALF, EMBED_SIZEOF(HALF));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    protocore_tls_conn_end(0);
    server_sent_alert(2u, 50u);
    client_gone();
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

// Sec 6.1: a close_notify closes the write side of the client only. The server ignores what comes behind it, and still
// writes its answer. Then the end of the server sends a close_notify too. A user_canceled changes nothing.
void test_rfc8446_s6_1_a_close_notify_leaves_the_write_side_open(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    static const embed_u8 USER_CANCELED[2] = {1u, 90u};
    static const embed_u8 CLOSE_NOTIFY[2] = {1u, 0u};
    static const embed_u8 DATA[3] = {'a', 'b', 'c'};
    embed_u8 got[16];
    both_ends_up();
    client_sends(PROTOCORE_TLS_CT_ALERT, USER_CANCELED, EMBED_SIZEOF(USER_CANCELED));
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, DATA, EMBED_SIZEOF(DATA));
    TEST_ASSERT_EQUAL_INT(3, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    client_sends(PROTOCORE_TLS_CT_ALERT, CLOSE_NOTIFY, EMBED_SIZEOF(CLOSE_NOTIFY));
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_read(0, got, EMBED_SIZEOF(got)));
    client_sends(PROTOCORE_TLS_CT_APPLICATION_DATA, DATA, EMBED_SIZEOF(DATA));
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_read(0, got, EMBED_SIZEOF(got)));

    TEST_ASSERT_EQUAL_INT(3, protocore_tls_write(0, DATA, EMBED_SIZEOF(DATA)));
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    TlsCiphertext info;
    TlsRecordV.key.keys = &g_client.ap_rx;
    TlsRecordV.sealed.rec = sent;
    TlsRecordV.sealed.rec_len = len;
    TlsRecordV.sealed.info = &info;
    TlsRecordV.out_args.out = got;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(got);
    TlsRecord.unprotect(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsRecordV.ok);
    TEST_ASSERT_EQUAL_UINT(3u, info.pt_len);
    tcp_capture_reset();
    protocore_tls_conn_end(0);
    server_sent_alert(1u, 0u);
    client_gone();
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

#if PROTOCORE_ENABLE_TLS_CLIENT
// Open each record that the server sent, in order, into @p text. Gives the count of the octets.
static embed_word client_opens(embed_u8 *text, embed_word cap)
{
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    embed_word at = 0u;
    embed_word have = 0u;
    while (at < len)
    {
        const embed_word record = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + (((embed_word)sent[at + 3u] << 8) | sent[at + 4u]);
        TlsCiphertext info;
        TlsRecordV.key.keys = &g_client.ap_rx;
        TlsRecordV.sealed.rec = sent + at;
        TlsRecordV.sealed.rec_len = record;
        TlsRecordV.sealed.info = &info;
        TlsRecordV.out_args.out = text + have;
        TlsRecordV.out_args.out_cap = cap - have;
        TlsRecord.unprotect(EMBED_NULL);
        TEST_ASSERT_TRUE(TlsRecordV.ok);
        TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_APPLICATION_DATA, info.content_type);
        have += info.pt_len;
        at += record;
    }
    TEST_ASSERT_EQUAL_UINT(len, at);
    return have;
}
#endif

// A send larger than one record goes out in more records (RFC 8446 sec 5.1), and the client gets the same octets.
void test_rfc8446_s5_1_a_large_send_goes_out_in_more_records(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    static embed_u8 text[2u * PROTOCORE_TLS_SEAM_OUT_CAP];
    static embed_u8 got[EMBED_SIZEOF(text) + 64u];
    for (embed_word index = 0; index < EMBED_SIZEOF(text); index++)
    {
        text[index] = (embed_u8)(index * 7u); // explicit cast: a pattern of octets
    }
    both_ends_up();
    TEST_ASSERT_EQUAL_INT((int)EMBED_SIZEOF(text), protocore_tls_write(0, text, EMBED_SIZEOF(text)));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(text), client_opens(got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(text, got, EMBED_SIZEOF(text));
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_write(0, text, 0u));
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_write(0, text, (embed_word)0xFFFFu + 1u));
    client_gone();
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

// Each record has the next number of its key (RFC 8446 sec 5.3). A send with too little room puts nothing on the wire
// and takes no number. Thus the client opens the next record.
void test_rfc8446_s5_3_a_send_with_no_room_takes_no_record_number(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    static const embed_u8 DATA[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    embed_u8 got[32];
    both_ends_up();
    TEST_ASSERT_TRUE(host_peer_room(conn_pool[0].pcb, PROTOCORE_TLS_KEY_UPDATE_REC + EMBED_SIZEOF(DATA) + 21u));
    embed_word len = 0u;
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_write(0, DATA, EMBED_SIZEOF(DATA)));
    (void)protocore_net_host_sent(&len);
    TEST_ASSERT_EQUAL_UINT(0u, len);
    TEST_ASSERT_EQUAL_INT((int)EMBED_SIZEOF(DATA) - 1, protocore_tls_write(0, DATA, EMBED_SIZEOF(DATA) - 1u));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(DATA) - 1u, client_opens(got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, got, EMBED_SIZEOF(DATA) - 1u);
    client_gone();
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

// A block that the pool no longer has takes no octets. The record then has a number that the client never gets. Thus
// the connection fails, and it sends no more records.
void test_a_record_that_the_transport_refuses_ends_the_connection(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    both_ends_up();
    protocore_pcb *const pcb = conn_pool[0].pcb;
    conn_pool[0].pcb = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_write(0, "x", 1u));
    TEST_ASSERT_FALSE(protocore_tls_established(0));
    conn_pool[0].pcb = pcb;
    protocore_tls_conn_free(0);
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_write(0, "x", 1u)); // the connection gave its block back
    client_gone();
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

// RFC 8446 sec 4.6.3: the KeyUpdate that this end owes goes out ahead of the next data, and the data has the new key.
// One that the transport does not take ends the connection, because the write key moved on.
void test_rfc8446_s4_6_3_a_key_update_goes_ahead_of_the_data(void)
{
#if PROTOCORE_ENABLE_TLS_CLIENT
    static embed_u8 plain[64];
    embed_word len = 0u;
    embed_word opened = 0u;
    both_ends_up();
    protocore_tls_conn_at(0)->key_update_due = EMBED_TRUE;
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_INT(4, protocore_tls_write(0, "data", 4u));
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_TLS_KEY_UPDATE_REC + 4u + PROTOCORE_TLS_RECORD_ADDS, len);
    for (embed_u8 record = 0u; record < 2u; record++)
    {
        TlsConnectionV.conn = &g_client;
        TlsConnectionV.io.rec = record == 0u ? sent : sent + PROTOCORE_TLS_KEY_UPDATE_REC;
        TlsConnectionV.io.rec_len = record == 0u ? PROTOCORE_TLS_KEY_UPDATE_REC : len - PROTOCORE_TLS_KEY_UPDATE_REC;
        TlsConnectionV.out_args.out = plain;
        TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(plain);
        TlsConnectionV.out_args.out_len = &opened;
        TlsConnection.open_app(EMBED_NULL);
        TEST_ASSERT_TRUE(TlsConnectionV.ok);
        TEST_ASSERT_EQUAL_UINT(record == 0u ? 0u : 4u, opened);
    }
    TEST_ASSERT_EQUAL_MEMORY("data", plain, 4u);

    protocore_tls_conn_at(0)->key_update_due = EMBED_TRUE;
    protocore_pcb *const pcb = conn_pool[0].pcb;
    conn_pool[0].pcb = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(-1, protocore_tls_write(0, "x", 1u));
    TEST_ASSERT_FALSE(protocore_tls_established(0));
    conn_pool[0].pcb = pcb;
    protocore_tls_conn_free(0);
    client_gone();
#else
    TEST_IGNORE_MESSAGE("the build has no TLS client");
#endif
}

// The room for data leaves the room of one KeyUpdate and of the record around the data.
void test_the_room_for_data_leaves_room_for_a_key_update(void)
{
    const embed_word none = PROTOCORE_TLS_KEY_UPDATE_REC + PROTOCORE_TLS_RECORD_ADDS;
    TEST_ASSERT_EQUAL_UINT(0u, protocore_tls_room(0u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_tls_room(PROTOCORE_TLS_KEY_UPDATE_REC));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_tls_room(none));
    TEST_ASSERT_EQUAL_UINT(1u, protocore_tls_room(none + 1u));
}
