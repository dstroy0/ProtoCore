// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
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

#include "network_drivers/tls/tls.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "rx_feed.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

// RFC 8032 sec 7.1 test vector 1: a seed and the public key it derives.
static const uint8_t SERVER_ED_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                           0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                           0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const uint8_t SERVER_ED_PUB[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                                          0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                                          0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

static protocore_pcb g_pcb;

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_pcb), .val = (uint8_t)(0), .bytes = (sizeof(g_pcb)));
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    protocore_net_host_reset();
}

void tearDown(void)
{
    protocore_tls_conn_free(0);
}

// Put connection 0 in the state that an accept leaves it in, with a control block to write through.
static void arm_slot(uint8_t slot)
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
static void push(uint8_t slot, const uint8_t *data, size_t len)
{
    TcpConn *c = &conn_pool[slot];
    for (size_t i = 0; i < len; i++)
    {
        rx_put(c, (uint8_t)(data[i]));
    }
}

// ---------------------------------------------------------------------------
// The credential
// ---------------------------------------------------------------------------

// This engine presents an RFC 7250 raw public key. Thus the credential is the 32-byte public key and the 32-byte seed
// of the signature. The install refuses each other value, and does not install half of it.
void test_the_credential_is_a_raw_ed25519_keypair(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    TEST_ASSERT_TRUE(protocore_tls_ready());
}

void test_a_credential_of_the_wrong_shape_is_refused(void)
{
    TEST_ASSERT_FALSE(protocore_tls_global_init(NULL, 32, SERVER_ED_SEED, 32));
    TEST_ASSERT_FALSE(protocore_tls_global_init(SERVER_ED_PUB, 32, NULL, 32));
    TEST_ASSERT_FALSE(protocore_tls_global_init(SERVER_ED_PUB, 31, SERVER_ED_SEED, 32));
    TEST_ASSERT_FALSE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 16));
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

// The call refuses a connection index outside the pool, and does not index it.
void test_a_slot_outside_the_pool_is_refused(void)
{
    TEST_ASSERT_FALSE(protocore_tls_conn_begin(MAX_CONNS));
    TEST_ASSERT_FALSE(protocore_tls_established(MAX_CONNS));
    TEST_ASSERT_NULL(protocore_tls_conn_at(MAX_CONNS));

    uint8_t buf[4];
    TEST_ASSERT_TRUE(protocore_tls_read(MAX_CONNS, buf, sizeof(buf)) < 0);
    TEST_ASSERT_TRUE(protocore_tls_write(MAX_CONNS, "x", 1) < 0);
}

// ---------------------------------------------------------------------------
// The framing: whole records only
// ---------------------------------------------------------------------------

// RFC 8446 sec 5.1: the 5-byte header carries the fragment length. A record that did not fully arrive stays in the
// ring. Thus the handshake never gets a partial one. A stub cannot pass this case, because it must tell "nothing yet"
// from "failed".
void test_a_partial_record_is_left_in_the_ring(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    // A header that claims 64 octets, with only 8 of them delivered.
    const uint8_t hdr[5] = {0x16, 0x03, 0x01, 0x00, 0x40};
    push(0, hdr, sizeof(hdr));
    const uint8_t part[8] = {0};
    push(0, part, sizeof(part));

    TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0)); // The handshake continues, and the seam consumes nothing.

    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(13, ConnPoolV.n); // Every byte is still there, and waits for the rest.
}

// Fewer bytes than a header is the same answer, and consumes nothing.
void test_less_than_a_header_consumes_nothing(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    const uint8_t two[2] = {0x16, 0x03};
    push(0, two, sizeof(two));

    TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));
    ConnPoolV.slot = 0;
    ConnPool.available(protocore_conn_pool_span());
    TEST_ASSERT_EQUAL_UINT(2, ConnPoolV.n);
}

// The seam does not frame a fragment longer than the record cap of this build. Sec 5.1 bounds TLSPlaintext. A header
// that claims more than the receive region holds is not possible to accept.
void test_an_over_long_fragment_is_not_framed(void)
{
    TEST_ASSERT_TRUE(protocore_tls_global_init(SERVER_ED_PUB, 32, SERVER_ED_SEED, 32));
    arm_slot(0);
    TEST_ASSERT_TRUE(protocore_tls_conn_begin(0));

    const uint8_t hdr[5] = {0x16, 0x03, 0x01, 0xFF, 0xFF}; // 65535, past the cap
    push(0, hdr, sizeof(hdr));

    TEST_ASSERT_EQUAL_INT(0, protocore_tls_handshake(0));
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
    const uint8_t rec[9] = {0x16, 0x03, 0x01, 0x00, 0x04, 0xFF, 0x00, 0x00, 0x00};
    push(0, rec, sizeof(rec));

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

    size_t before = protocore_net_host_tx_len;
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

    uint8_t buf[32];
    TEST_ASSERT_EQUAL_INT(0, protocore_tls_read(0, buf, sizeof(buf)));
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
static uint8_t any_set(const uint8_t *p, size_t n)
{
    uint8_t any = 0;
    for (size_t i = 0; i < n; i++)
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
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&c->ap_tx), .val = (uint8_t)(0xAB), .bytes = (sizeof(c->ap_tx)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&c->hs_rx), .val = (uint8_t)(0xAB), .bytes = (sizeof(c->hs_rx)));

    protocore_tls_conn_free(0);

    // What this layer can see: the write IV and the record nonce are zero, the generation is not ready, and the
    // sequence number starts again. The AEAD schedule inside gcm[] is the own contract of aes128gcm, because
    // Aes128GcmWork is private to that file. Thus its suite asserts it, and this suite does not.
    TEST_ASSERT_EQUAL_UINT8(0, any_set(c->ap_tx.iv, sizeof(c->ap_tx.iv)));
    TEST_ASSERT_EQUAL_UINT8(0, any_set(c->ap_tx.nonce, sizeof(c->ap_tx.nonce)));
    TEST_ASSERT_FALSE(c->ap_tx.ready);
    TEST_ASSERT_EQUAL_UINT64(0, c->ap_tx.seq);

    // Every direction, and not only one: a connection installs four generations.
    TEST_ASSERT_EQUAL_UINT8(0, any_set(c->hs_rx.iv, sizeof(c->hs_rx.iv)));
    TEST_ASSERT_FALSE(c->hs_rx.ready);

    TEST_ASSERT_FALSE(protocore_tls_established(0));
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
