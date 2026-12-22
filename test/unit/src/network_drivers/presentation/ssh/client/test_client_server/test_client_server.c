// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The SSH client role (ssh/client/client.c) against the SSH server role (ssh/server/server.c), in one process.
//
// The client dials the peer of the host link, and the peer dials the server. The suite copies the octets of each end to
// the other end. Thus the two roles run the exchange of RFC 4253, the login of RFC 4252 and the remote forward of
// RFC 4254 sec 7.1 with their own packets. The build selects the key exchange: the client names the best method first.

#include "cellularum_laboro/cellularum_laboro.h"
#include "crypto/asymmetric/ed25519/ed25519.h"
#include "crypto/hash/sha256/sha256.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ssh_forward/ssh_forward.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/client/client.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "server/core/proto_handler/proto_handler.h"
#include "server/core/worker/worker.h"
#include "test/core_setup/hal/host/host_peer.h"
#include <Arduino.h> // set_millis(): move the clock past the handshake deadline
#include <stdint.h>
#include <unity.h>

// The port of the server on the stack, the port that the client dials on the peer, and the port of the remote forward.
#define SERVER_PORT 2222u
#define RELAY_PORT 2200u
#define FORWARD_PORT 8022u

// The client takes SSH entry 0, and the server takes the next free entry.
#define CLIENT_SLOT 0u
#define SERVER_SLOT 1u

// The passes that a handshake gets. A pass moves the octets of each end one time.
#define RELAY_PASSES 40u

static const uint8_t HOST_SEED[32] = {0x51, 0x02};
static const uint8_t LOGIN_SEED[32] = {0x71, 0x03};
static uint8_t s_pin[32];
static uint8_t s_login_pub[32];
static uint8_t s_copy[PROTOCORE_NET_HOST_TXCAP];
static int s_to_server;

// The login that the server takes. A case clears it, and the server then refuses the key.
static embed_bool s_login_ok;

// The octet of the client stream, or of the server stream, that the suite inverts one time. A 0 changes nothing.
static size_t s_damage_client_at;
static size_t s_damage_server_at;
static size_t s_client_octets;
static size_t s_server_octets;

static embed_bool login_check(const char *user, const uint8_t *blob, size_t blob_len)
{
    // RFC 8709 sec 4: the blob is string "ssh-ed25519", then string key. The key is thus the last 32 octets.
    return (embed_bool)(s_login_ok && blob_len == 51u && user[0] == 'd' &&
                        EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob + 19u, .other = s_login_pub, .bytes = 32u) == 0);
}

static protocore_ssh_client_state client_state(void)
{
    SshClient.state(protocore_ssh_client_span());
    return SshClient.state_of;
}

// The pin of the client: the SHA-256 of the host key blob of RFC 8709 sec 4.
static void pin_of_the_host_key(void)
{
    static const uint8_t NAME[15] = {0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9'};
    static const uint8_t KEY_LEN[4] = {0, 0, 0, 32};
    uint8_t blob[51];
    uint8_t *const work = (SshClient.crypto_work(protocore_ssh_client_span()), SshClient.work);
    TEST_ASSERT_NOT_NULL(work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = blob, .src = NAME, .bytes = sizeof(NAME));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = blob + 15u, .src = KEY_LEN, .bytes = sizeof(KEY_LEN));
    Ed25519.pubkey(work, HOST_SEED, blob + 19u);
    Sha256.hash(work, blob, sizeof(blob), s_pin);
    Ed25519.pubkey(work, LOGIN_SEED, s_login_pub);
}

void setUp(void)
{
    SshClient.end(protocore_ssh_client_span());
    protocore_worker_set_self(0);
    set_millis(1000u);
    host_peer_begin();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    Protocols.register_builtins(protocore_session_span());
    SshForward.begin(NULL);
    ssh_kex_set_prefer_rsa(EMBED_FALSE);
    protocore_ssh_hostkey_ed25519_set(HOST_SEED);
    pin_of_the_host_key();
    SshAuthV.cbs.pubkey_cb = login_check;
    SshAuth.set_pubkey_cb(protocore_ssh_auth_span());
    s_login_ok = EMBED_TRUE;
    s_damage_client_at = 0u;
    s_damage_server_at = 0u;
    s_client_octets = 0u;
    s_server_octets = 0u;

    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = SERVER_PORT;
    TcpListenerV.bind.proto = PROTO_SSH;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListenerV.bind.idle_ms = 0u;
    TcpListener.add(protocore_tcp_listener_span());
}

// One pass of the server, as service_once() of protocore.c does it. The events come first. Then the receive window of
// each connection opens by the octets that its handler took.
static void server_pass(void)
{
    protocore_worker_set_self(0);
    Session.tick(protocore_session_span());
    for (uint8_t slot = 0u; slot < MAX_CONNS; slot++)
    {
        ConnPoolV.slot = slot;
        ConnPool.ack_consumed(protocore_conn_pool_span());
    }
    host_peer_pump();
}

// The two connections close, and the server gives its SSH entry back for the next case.
void tearDown(void)
{
    SshClient.end(protocore_ssh_client_span());
    host_peer_close(s_to_server);
    for (unsigned pass = 0u; pass < 4u; pass++)
    {
        server_pass();
    }
}

// Copy what the stack sent since the last reset of the capture to connection @p conn of the peer. The octet at place
// @p damage_at of the whole stream goes out inverted. A message of a hybrid exchange is larger than the receive ring of
// the server. Thus the server reads between the parts.
static void forward_capture(int conn, size_t *total, size_t damage_at)
{
    size_t len = 0u;
    const uint8_t *const sent = protocore_net_host_sent(&len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_copy, .src = sent, .bytes = len);
    tcp_capture_reset();
    if (damage_at > *total && damage_at <= *total + len)
    {
        // Explicit cast narrows the inverted octet, which an operator widens to int.
        s_copy[damage_at - *total - 1u] = (uint8_t)~s_copy[damage_at - *total - 1u];
    }
    *total += len;
    size_t at = 0u;
    for (unsigned turn = 0u; turn < 16u && at < len; turn++)
    {
        at += host_peer_send(conn, s_copy + at, len - at);
        host_peer_pump();
        if (conn == s_to_server)
        {
            server_pass();
        }
    }
    TEST_ASSERT_EQUAL_size_t_MESSAGE(len, at, "the relay kept octets that an end did not take");
}

// Start the client toward RELAY_PORT of the peer, and open the connection from the peer to the server.
static void start(const uint8_t *pin)
{
    const protocore_ssh_client_cfg cfg = {.ipv4 = HOST_PEER_IP,
                                          .port = RELAY_PORT,
                                          .user = "device",
                                          .auth_seed = LOGIN_SEED,
                                          .host_pin = pin,
                                          .bind_addr = "",
                                          .bind_port = FORWARD_PORT,
                                          .local_port = 80u};
    tcp_capture_reset();
    SshClient.cfg = &cfg;
    SshClient.begin(protocore_ssh_client_span());
    TEST_ASSERT_TRUE_MESSAGE(SshClient.ok, "the client did not start");
    host_peer_pump();
    // The server sends its identification string when it accepts. The octets of the client leave the capture first.
    size_t len = 0u;
    const uint8_t *const ident = protocore_net_host_sent(&len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_copy, .src = ident, .bytes = len);
    tcp_capture_reset();
    protocore_worker_set_self(0);
    s_to_server = host_peer_connect(SERVER_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, s_to_server);
    s_client_octets = len;
    TEST_ASSERT_EQUAL_size_t(len, host_peer_send(s_to_server, s_copy, len));
    host_peer_pump();
}

// One pass: the server runs, and its octets go to the client. Then the client runs, and its octets go to the server.
static void relay_pass(void)
{
    server_pass();
    forward_capture(host_peer_conn_to(RELAY_PORT), &s_server_octets, s_damage_server_at);
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    SshClient.poll(protocore_ssh_client_span());
    host_peer_pump();
    forward_capture(s_to_server, &s_client_octets, s_damage_client_at);
}

// Run passes until the client is up or failed, and return its state.
static protocore_ssh_client_state relay_to_the_end(void)
{
    for (unsigned pass = 0u; pass < RELAY_PASSES && client_state() == PROTOCORE_SSH_CLIENT_CONNECTING; pass++)
    {
        relay_pass();
    }
    return client_state();
}

// RFC 4253 sec 7 and 8, RFC 4252 sec 7, RFC 4254 sec 7.1: the client reaches the tunnel, and both ends hold the same
// session identifier. The method is the first that the build offers.
static void test_the_client_opens_a_tunnel_to_the_server(void)
{
    start(s_pin);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
#if PROTOCORE_ENABLE_PQC_KEX
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_MLKEM768_X25519, ssh_sess[SERVER_SLOT].kex_alg);
#elif PROTOCORE_ENABLE_SSH_SNTRUP761
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_SNTRUP761_X25519, ssh_sess[SERVER_SLOT].kex_alg);
#else
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_CURVE25519, ssh_sess[SERVER_SLOT].kex_alg);
#endif
    size_t client_len = 0u;
    size_t server_len = 0u;
    const uint8_t *const client_id = ssh_session_id(CLIENT_SLOT, &client_len);
    const uint8_t *const server_id = ssh_session_id(SERVER_SLOT, &server_len);
    TEST_ASSERT_NOT_NULL(client_id);
    TEST_ASSERT_NOT_NULL(server_id);
    TEST_ASSERT_EQUAL_size_t(server_len, client_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(server_id, client_id, server_len);
    TEST_ASSERT_TRUE(ssh_sess[SERVER_SLOT].authed);
}

#if !PROTOCORE_ENABLE_PQC_KEX && !PROTOCORE_ENABLE_SSH_SNTRUP761
// RFC 8268 sec 3: with the RSA preference, the client names diffie-hellman-group14-sha256 first. The shared secret and
// the two public values are mpints in the exchange hash.
static void test_the_tunnel_opens_with_group14(void)
{
    ssh_kex_set_prefer_rsa(EMBED_TRUE);
    start(s_pin);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_DH_GROUP14, ssh_sess[SERVER_SLOT].kex_alg);
}
#endif

// The client stops before it logs in when the host key is not the pinned key.
static void test_another_host_key_stops_the_client(void)
{
    uint8_t other[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = other, .src = s_pin, .bytes = sizeof(other));
    other[31] ^= 1u;
    start(other);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, relay_to_the_end());
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].authed);
}

// RFC 4252 sec 5.1: the server refuses the key, and the client reports the failure.
static void test_a_refused_login_stops_the_client(void)
{
    s_login_ok = EMBED_FALSE;
    start(s_pin);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, relay_to_the_end());
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].authed);
}

// RFC 4253 sec 8: the exchange hash covers the KEXINIT of each end. A changed cookie of the server gives the client
// another hash, and the signature of the host key does not verify. The cookie starts 6 octets into the packet.
static void test_a_changed_kexinit_stops_the_client(void)
{
    start(s_pin);
    // The first pass carries the identification string of the server. Its KEXINIT is the next message of its stream.
    relay_pass();
    TEST_ASSERT_TRUE(s_server_octets > 0u);
    s_damage_server_at = s_server_octets + 10u;
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, relay_to_the_end());
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].authed);
}

// RFC 4253 sec 6.4: an encrypted packet with a changed octet does not pass its MAC. The end that reads it closes.
static void test_a_changed_encrypted_packet_closes_the_connection(void)
{
    start(s_pin);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
    static const uint8_t IGNORE[5] = {SSH_MSG_IGNORE, 0, 0, 0, 0};
    SshClient.msg.payload = IGNORE;
    SshClient.msg.len = sizeof(IGNORE);
    SshClient.send(protocore_ssh_client_span());
    TEST_ASSERT_TRUE(SshClient.ok);
    host_peer_pump();
    s_damage_client_at = s_client_octets + 8u;
    forward_capture(s_to_server, &s_client_octets, s_damage_client_at);
    for (unsigned pass = 0u; pass < 4u; pass++)
    {
        relay_pass();
    }
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].authed);
}

// The client gives the handshake 15 s. With no answer from the server in that time, it fails.
static void test_a_silent_server_ends_the_handshake(void)
{
    start(s_pin);
    set_millis(1000u + 15001u);
    SshClient.poll(protocore_ssh_client_span());
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
}

// The peer closes the connection in the handshake, and the client fails.
static void test_a_closed_connection_ends_the_handshake(void)
{
    start(s_pin);
    host_peer_close(host_peer_conn_to(RELAY_PORT));
    host_peer_pump();
    for (unsigned pass = 0u; pass < 4u; pass++)
    {
        SshClient.poll(protocore_ssh_client_span());
        host_peer_pump();
    }
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_the_client_opens_a_tunnel_to_the_server);
#if !PROTOCORE_ENABLE_PQC_KEX && !PROTOCORE_ENABLE_SSH_SNTRUP761
    RUN_TEST(test_the_tunnel_opens_with_group14);
#endif
    RUN_TEST(test_another_host_key_stops_the_client);
    RUN_TEST(test_a_refused_login_stops_the_client);
    RUN_TEST(test_a_changed_kexinit_stops_the_client);
    RUN_TEST(test_a_changed_encrypted_packet_closes_the_connection);
    RUN_TEST(test_a_silent_server_ends_the_handshake);
    RUN_TEST(test_a_closed_connection_ends_the_handshake);
    return UNITY_END();
}
