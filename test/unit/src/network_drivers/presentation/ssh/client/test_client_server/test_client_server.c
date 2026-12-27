// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The SSH client role (ssh/client/client.c) against the SSH server role (ssh/server/server.c), in one process.
//
// The client dials the peer of the host link, and the peer dials the server. The suite copies the octets of each end to
// the other end. Thus the two roles run the exchange of RFC 4253, the login of RFC 4252 and the remote forward of
// RFC 4254 sec 7.1 with their own packets. The build selects the key exchange: the client names the best method first.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ssh_forward/ssh_forward.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/client/client.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/ssh.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/sha256.h"
#if PROTOCORE_ENABLE_SSH_ZLIB
#include "network_drivers/presentation/ssh/transport/comp/comp.h"
#endif
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "server/clock/clock.h"
#include "server/core/proto_handler/proto_handler.h"
#include "server/core/worker/worker.h"
#include "test/core_setup/hal/host/host_peer.h"
#include <Arduino.h> // set_millis(): move the clock past the handshake deadline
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

static const embed_u8 HOST_SEED[32] = {0x51, 0x02};
static const embed_u8 LOGIN_SEED[32] = {0x71, 0x03};
static embed_u8 s_pin[32];
static embed_u8 s_host_blob[51];
static embed_u8 s_login_pub[32];
static embed_u8 s_copy[PROTOCORE_NET_HOST_TXCAP];
static int s_to_server;

// The login that the server takes. A case clears it, and the server then refuses the key.
static embed_bool s_login_ok;
static unsigned s_login_checks;

// The user and the bind address of the next start.
static const char *s_user;
static const char *s_bind_addr;

// The octet of the client stream, or of the server stream, that the suite inverts one time. A 0 changes nothing.
static embed_word s_damage_client_at;
static embed_word s_damage_server_at;
static embed_word s_client_octets;
static embed_word s_server_octets;

static embed_bool login_check(const char *user, const embed_u8 *blob, embed_word blob_len)
{
    s_login_checks++;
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
    static const embed_u8 NAME[15] = {0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9'};
    static const embed_u8 KEY_LEN[4] = {0, 0, 0, 32};
    embed_u8 *const blob = s_host_blob;
    EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 work[IDEMIP_ED25519_WORK_BYTES];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = blob, .src = NAME, .bytes = EMBED_SIZEOF(NAME));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = blob + 15u, .src = KEY_LEN, .bytes = EMBED_SIZEOF(KEY_LEN));
    ed25519.public_key(work, HOST_SEED, blob + 19u);
    ed25519.public_key(work, LOGIN_SEED, s_login_pub);
    sha256.begin(work);
    sha256.take(work, blob, EMBED_SIZEOF(s_host_blob));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_pin, .src = sha256.finish(work), .bytes = IDEMIP_SHA256_LEN);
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
    SshForward.begin(EMBED_NULL);
    ssh_kex_set_prefer_rsa(EMBED_FALSE);
    protocore_ssh_hostkey_ed25519_set(HOST_SEED);
    pin_of_the_host_key();
    SshAuthV.cbs.pubkey_cb = login_check;
    SshAuth.set_pubkey_cb(protocore_ssh_auth_span());
    s_login_ok = EMBED_TRUE;
    s_login_checks = 0u;
    s_user = "device";
    s_bind_addr = "";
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
// each connection opens by the octets that its handler took, and the handler polls the connection.
static void server_pass(void)
{
    protocore_worker_set_self(0);
    Session.tick(protocore_session_span());
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        ConnPoolV.slot = slot;
        ConnPool.ack_consumed(protocore_conn_pool_span());
        ConnPool.proto_of(protocore_conn_pool_span());
        ProtocolsV.proto = ConnPoolV.proto;
        Protocols.get(protocore_session_span());
        if (ProtocolsV.handler != EMBED_NULL && ProtocolsV.handler->on_poll != EMBED_NULL)
        {
            ProtocolsV.handler->on_poll(slot);
        }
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
// @p damage_at of the whole stream goes out inverted. A message of a hybrid exchange can be larger than the window of
// the end that gets it. Thus that end reads between the parts.
static void forward_capture(int conn, embed_word *total, embed_word damage_at)
{
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_copy, .src = sent, .bytes = len);
    tcp_capture_reset();
    if (damage_at > *total && damage_at <= *total + len)
    {
        // Explicit cast narrows the inverted octet, which an operator widens to int.
        s_copy[damage_at - *total - 1u] = (embed_u8)~s_copy[damage_at - *total - 1u];
    }
    *total += len;
    embed_word at = 0u;
    for (unsigned turn = 0u; turn < 16u && at < len; turn++)
    {
        at += host_peer_send(conn, s_copy + at, len - at);
        host_peer_pump();
        if (conn == s_to_server)
        {
            server_pass();
        }
        else if (at < len)
        {
            protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
            SshClient.poll(protocore_ssh_client_span());
            host_peer_pump();
        }
    }
    TEST_ASSERT_EQUAL_size_t_MESSAGE(len, at, "the relay kept octets that an end did not take");
}

// Start the client toward RELAY_PORT of the peer, and open the connection from the peer to the server.
static void start(const embed_u8 *pin)
{
    const protocore_ssh_client_cfg cfg = {.ipv4 = HOST_PEER_IP,
                                          .port = RELAY_PORT,
                                          .user = s_user,
                                          .auth_seed = LOGIN_SEED,
                                          .host_pin = pin,
                                          .bind_addr = s_bind_addr,
                                          .bind_port = FORWARD_PORT,
                                          .local_port = 80u};
    tcp_capture_reset();
    SshClient.cfg = &cfg;
    SshClient.begin(protocore_ssh_client_span());
    TEST_ASSERT_TRUE_MESSAGE(SshClient.ok, "the client did not start");
    host_peer_pump();
    // The server sends its identification string when it accepts. The octets of the client leave the capture first.
    embed_word len = 0u;
    const embed_u8 *const ident = protocore_net_host_sent(&len);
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
    embed_word client_len = 0u;
    embed_word server_len = 0u;
    const embed_u8 *const client_id = ssh_session_id(CLIENT_SLOT, &client_len);
    const embed_u8 *const server_id = ssh_session_id(SERVER_SLOT, &server_len);
    TEST_ASSERT_NOT_NULL(client_id);
    TEST_ASSERT_NOT_NULL(server_id);
    TEST_ASSERT_EQUAL_size_t(server_len, client_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(server_id, client_id, server_len);
    TEST_ASSERT_TRUE(ssh_sess[SERVER_SLOT].authed);
#if PROTOCORE_ENABLE_SSH_ZLIB
    // The client names zlib@openssh.com first. Each direction then has its stream after the login, at each end.
    TEST_ASSERT_TRUE(Comp.s2c_active(protocore_ssh_comp_span(), CLIENT_SLOT));
    TEST_ASSERT_TRUE(Comp.c2s_active(protocore_ssh_comp_span(), CLIENT_SLOT));
    TEST_ASSERT_TRUE(Comp.s2c_active(protocore_ssh_comp_span(), SERVER_SLOT));
    TEST_ASSERT_TRUE(Comp.c2s_active(protocore_ssh_comp_span(), SERVER_SLOT));
#endif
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

#if !PROTOCORE_ENABLE_PQC_KEX && !PROTOCORE_ENABLE_SSH_SNTRUP761
// Change each "curve25519" in the @p len octets at @p text to a name that no end knows. The length stays.
static void hide_curve25519(embed_u8 *text, embed_word len)
{
    static const char NAME[] = "curve25519";
    for (embed_word at = 0u; at + EMBED_SIZEOF(NAME) - 1u <= len; at++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = text + at, .other = NAME, .bytes = EMBED_SIZEOF(NAME) - 1u) == 0)
        {
            text[at] = (embed_u8)'x';
        }
    }
}

// Copy the capture to connection @p conn of the peer, with no curve25519 name in it.
static void forward_without_curve25519(int conn)
{
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    TEST_ASSERT_LESS_OR_EQUAL_size_t(EMBED_SIZEOF(s_copy), len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_copy, .src = sent, .bytes = len);
    tcp_capture_reset();
    hide_curve25519(s_copy, len);
    TEST_ASSERT_EQUAL_size_t(len, host_peer_send(conn, s_copy, len));
    host_peer_pump();
}

// RFC 5656 sec 4: with no curve25519 at the other end, both ends select ecdh-sha2-nistp256. The two public values are
// points of 65 octets in the exchange hash. The case changes the two KEXINIT messages in the clear. It also changes the
// copy that the sender keeps for the exchange hash, and thus both ends hash the same octets.
static void test_the_tunnel_opens_with_ecdh_nistp256(void)
{
    start(s_pin);
    server_pass();
    forward_without_curve25519(host_peer_conn_to(RELAY_PORT)); // the identification string
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    SshClient.poll(protocore_ssh_client_span());
    host_peer_pump();
    hide_curve25519(ssh_sess[CLIENT_SLOT].own_kexinit, ssh_sess[CLIENT_SLOT].own_kexinit_len);
    forward_without_curve25519(s_to_server);
    server_pass();
    hide_curve25519(ssh_sess[SERVER_SLOT].own_kexinit, ssh_sess[SERVER_SLOT].own_kexinit_len);
    forward_without_curve25519(host_peer_conn_to(RELAY_PORT));
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_ECDH_NISTP256, ssh_sess[CLIENT_SLOT].kex_alg);
    TEST_ASSERT_EQUAL_UINT8(SSH_KEX_ECDH_NISTP256, ssh_sess[SERVER_SLOT].kex_alg);
}
#endif

// The client stops before it logs in when the host key is not the pinned key.
static void test_another_host_key_stops_the_client(void)
{
    embed_u8 other[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = other, .src = s_pin, .bytes = EMBED_SIZEOF(other));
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

// RFC 4253 sec 11.1: after an SSH_MSG_DISCONNECT, an end must not accept data. The KEXDH_REPLY behind it arrives in the
// same read, before the keys. The client must not handle it.
static void test_a_message_behind_a_disconnect_is_not_handled(void)
{
    // Each packet has 32 octets: packet_length, padding_length, the payload and the padding (sec 6)
    static const embed_u8 PACKETS[64] = {[3] = 28u,  [4] = 14u,  [5] = SSH_MSG_DISCONNECT,   [9] = 11u,
                                         [35] = 28u, [36] = 11u, [37] = SSH_MSG_KEXDH_REPLY, [41] = 1u,
                                         [46] = 1u,  [51] = 1u};
    start(s_pin);
    for (unsigned pass = 0u; pass < RELAY_PASSES && ssh_sess[CLIENT_SLOT].phase != SSH_PHASE_DH_INIT; pass++)
    {
        relay_pass();
    }
    TEST_ASSERT_EQUAL_INT(SSH_PHASE_DH_INIT, ssh_sess[CLIENT_SLOT].phase);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PACKETS),
                             host_peer_send(host_peer_conn_to(RELAY_PORT), PACKETS, EMBED_SIZEOF(PACKETS)));
    host_peer_pump();
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    SshClient.poll(protocore_ssh_client_span());
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
    embed_word id_len = 0u;
    TEST_ASSERT_NULL(ssh_session_id(CLIENT_SLOT, &id_len));
}

// The client sends @p count login requests to the server in one write. Each one asks for a key with no signature
// (RFC 4252 sec 7).
static void send_logins(unsigned count)
{
    static const embed_u8 HEAD[] = {SSH_MSG_USERAUTH_REQUEST,
                                    0,
                                    0,
                                    0,
                                    1,
                                    'd',
                                    0,
                                    0,
                                    0,
                                    14,
                                    's',
                                    's',
                                    'h',
                                    '-',
                                    'c',
                                    'o',
                                    'n',
                                    'n',
                                    'e',
                                    'c',
                                    't',
                                    'i',
                                    'o',
                                    'n',
                                    0,
                                    0,
                                    0,
                                    9,
                                    'p',
                                    'u',
                                    'b',
                                    'l',
                                    'i',
                                    'c',
                                    'k',
                                    'e',
                                    'y',
                                    0,
                                    0,
                                    0,
                                    0,
                                    11,
                                    's',
                                    's',
                                    'h',
                                    '-',
                                    'e',
                                    'd',
                                    '2',
                                    '5',
                                    '5',
                                    '1',
                                    '9',
                                    0,
                                    0,
                                    0,
                                    51,
                                    0,
                                    0,
                                    0,
                                    11,
                                    's',
                                    's',
                                    'h',
                                    '-',
                                    'e',
                                    'd',
                                    '2',
                                    '5',
                                    '5',
                                    '1',
                                    '9',
                                    0,
                                    0,
                                    0,
                                    32};
    static embed_u8 s_burst[1024];
    embed_u8 request[EMBED_SIZEOF(HEAD) + 32u];
    embed_word at = 0u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = request, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = request + EMBED_SIZEOF(HEAD), .src = s_login_pub, .bytes = 32u);
    for (unsigned k = 0u; k < count; k++)
    {
        embed_word len = 0u;
        TEST_ASSERT_EQUAL_INT(0, ssh_pkt_send(CLIENT_SLOT, request, EMBED_SIZEOF(request), s_burst + at, &len,
                                              EMBED_SIZEOF(s_burst) - at, &ssh_sess[CLIENT_SLOT].out));
        at += len;
    }
    TEST_ASSERT_EQUAL_size_t(at, host_peer_send(s_to_server, s_burst, at));
    host_peer_pump();
    server_pass();
}

// RFC 4252 sec 4: the server ends the connection after its count of failed logins. The requests behind the last one
// arrive in the same read, and the server must not check them.
static void test_one_read_gives_no_login_past_the_limit(void)
{
    s_login_ok = EMBED_FALSE;
    start(s_pin);
    for (unsigned pass = 0u; pass < RELAY_PASSES && ssh_sess[SERVER_SLOT].phase != SSH_PHASE_AUTH; pass++)
    {
        relay_pass();
    }
    TEST_ASSERT_EQUAL_INT(SSH_PHASE_AUTH, ssh_sess[SERVER_SLOT].phase);
    TEST_ASSERT_EQUAL_UINT(0u, s_login_checks);
    send_logins(SSH_MAX_AUTH_ATTEMPTS - 1u);
    TEST_ASSERT_EQUAL_UINT(SSH_MAX_AUTH_ATTEMPTS - 1u, s_login_checks);
    send_logins(3u);
    TEST_ASSERT_EQUAL_UINT(SSH_MAX_AUTH_ATTEMPTS, s_login_checks);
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
    static const embed_u8 IGNORE[5] = {SSH_MSG_IGNORE, 0, 0, 0, 0};
    SshClient.msg.payload = IGNORE;
    SshClient.msg.len = EMBED_SIZEOF(IGNORE);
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

// Send @p len octets of @p payload from the server to the client, as one packet of the connection of the server.
static void server_sends(const embed_u8 *payload, embed_word len)
{
    protocore_worker_set_self(0);
    SshNetworkV.ssh_slot = SERVER_SLOT;
    SshNetworkV.msg.payload = payload;
    SshNetworkV.msg.len = len;
    SshNetwork.write_msg(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, SshNetworkV.i32, "the server did not send the message");
}

// Bring the client up, or fail the case.
static void open_the_tunnel(void)
{
    start(s_pin);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
}

// RFC 4253 sec 11.1: after SSH_MSG_DISCONNECT, the receiver takes no more data. The client closes and reports it.
static void test_a_disconnect_message_ends_the_client(void)
{
    static const embed_u8 BYE[13] = {SSH_MSG_DISCONNECT, 0, 0, 0, SSH_DISCONNECT_BY_APPLICATION};
    open_the_tunnel();
    server_sends(BYE, EMBED_SIZEOF(BYE));
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
}

// RFC 4252 sec 5.4: a banner is text for a person. The client has no screen, and the tunnel stays up.
static void test_a_banner_changes_nothing(void)
{
    static const embed_u8 BANNER[11] = {SSH_MSG_USERAUTH_BANNER, 0, 0, 0, 2, 'h', 'i', 0, 0, 0, 0};
    open_the_tunnel();
    server_sends(BANNER, EMBED_SIZEOF(BANNER));
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
}

// RFC 4253 sec 6.4: a packet of the server with a changed octet ends the connection at the client.
static void test_a_changed_packet_of_the_server_ends_the_client(void)
{
    static const embed_u8 IGNORE[5] = {SSH_MSG_IGNORE, 0, 0, 0, 0};
    open_the_tunnel();
    s_damage_server_at = s_server_octets + 8u;
    server_sends(IGNORE, EMBED_SIZEOF(IGNORE));
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
}

// RFC 4253 sec 4.2: the protocol version of the server must be 2.0, or 1.99. The client refuses another version.
static void test_an_old_protocol_version_ends_the_client(void)
{
    static const char OLD[] = "SSH-1.5-old\r\n";
    start(s_pin);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(OLD) - 1u,
                             host_peer_send(host_peer_conn_to(RELAY_PORT), OLD, EMBED_SIZEOF(OLD) - 1u));
    SshClient.poll(protocore_ssh_client_span());
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
}

// RFC 4253 sec 7.1: a name-list that is longer than its message is not a KEXINIT. The packet has 4 octets of length, 1
// of padding length, 1 of message number and 16 of cookie. Octet 23 is thus the first of the length of the list.
static void test_a_malformed_kexinit_ends_the_client(void)
{
    start(s_pin);
    relay_pass();
    s_damage_server_at = s_server_octets + 23u;
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, relay_to_the_end());
}

// RFC 4253 sec 8: a host key that is longer than its message is not a KEXDH_REPLY. Octet 7 of the packet is the first
// of the length of the host key.
static void test_a_malformed_kexdh_reply_ends_the_client(void)
{
    start(s_pin);
    relay_pass();
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_CONNECTING, client_state());
    s_damage_server_at = s_server_octets + 7u;
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, relay_to_the_end());
}

// A text of 'd' that is longer than each message buffer of the client.
static char s_long_text[400];

// Start the client with @p user and @p bind_addr, and run it to its end.
static protocore_ssh_client_state run_with(const char *user, const char *bind_addr)
{
    s_user = user;
    s_bind_addr = bind_addr;
    start(s_pin);
    return relay_to_the_end();
}

// A user name that does not fit the login request ends the client. The request does not go out with a part of the name.
static void test_a_user_name_past_the_request_ends_the_client(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_long_text, .val = 'd', .bytes = EMBED_SIZEOF(s_long_text) - 1u);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, run_with(s_long_text, ""));
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].authed);
}

// A bind address that does not fit the forward request ends the client.
static void test_a_bind_address_past_the_request_ends_the_client(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_long_text, .val = 'd', .bytes = EMBED_SIZEOF(s_long_text) - 1u);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, run_with("device", s_long_text));
}

// A configuration with no bind address asks for each address of the server (RFC 4254 sec 7.1).
static void test_no_bind_address_binds_each_address(void)
{
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, run_with("device", EMBED_NULL));
}

// RFC 4253 sec 4.1: the port of SSH is 22. A configuration with a port of 0 dials it.
static void test_a_port_of_zero_dials_port_22(void)
{
    const protocore_ssh_client_cfg cfg = {
        .ipv4 = HOST_PEER_IP, .port = 0u, .user = "device", .auth_seed = LOGIN_SEED, .host_pin = s_pin};
    SshClient.cfg = &cfg;
    SshClient.begin(protocore_ssh_client_span());
    TEST_ASSERT_TRUE_MESSAGE(SshClient.ok, "the client did not start");
    host_peer_pump();
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_conn_to(22u));
}

// The client needs one outbound connection. With each one in use, it does not start.
static void test_no_free_connection_stops_the_start(void)
{
    int held[PROTOCORE_CLIENT_CONNS];
    for (embed_word i = 0u; i < PROTOCORE_CLIENT_CONNS; i++)
    {
        TcpClientV.dial.ipv4 = HOST_PEER_IP;
        TcpClientV.dial.port = 9u;
        TcpClientV.dial.timeout_ms = 1000u;
        TcpClient.open(protocore_tcp_client_span());
        held[i] = TcpClientV.i32;
        TEST_ASSERT_TRUE(held[i] >= 0);
    }
    const protocore_ssh_client_cfg cfg = {
        .ipv4 = HOST_PEER_IP, .port = RELAY_PORT, .user = "device", .auth_seed = LOGIN_SEED, .host_pin = s_pin};
    SshClient.cfg = &cfg;
    SshClient.begin(protocore_ssh_client_span());
    const embed_bool started = SshClient.ok;
    const protocore_ssh_client_state state = client_state();
    for (embed_word i = 0u; i < PROTOCORE_CLIENT_CONNS; i++)
    {
        TcpClientV.cid = held[i];
        TcpClient.close(protocore_tcp_client_span());
    }
    TEST_ASSERT_FALSE(started);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, state);
}

// The channels of the client that carry a forwarded connection.
static unsigned forwarded_channels(void)
{
    unsigned count = 0u;
    for (embed_word k = 0u; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        count += (ssh_chan[CLIENT_SLOT][k].open && ssh_chan[CLIENT_SLOT][k].type == SSH_CHAN_FORWARDED_TCPIP) ? 1u : 0u;
    }
    return count;
}

// Listen on port 80 of this device, the local service of the tunnel. The client reaches it over the loopback address.
static void local_service_begin(void)
{
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 80u;
    TcpListenerV.bind.proto = PROTO_NONE;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListenerV.bind.idle_ms = 0u;
    TcpListener.add(protocore_tcp_listener_span());
}

// RFC 4254 sec 5.1: with no local service on the port, the connect fails. The client then refuses the forwarded
// channel, and the tunnel stays up.
static void test_a_forwarded_open_with_no_local_service_is_refused(void)
{
    // byte 90, string type, uint32 channel 1, window 4096 and packet 1024. Then an empty address, the port of the
    // request (0x1F56), an empty originator and its uint32 port.
    static const char OPEN[] = "\132\000\000\000\017forwarded-tcpip\000\000\000\001\000\000\020\000\000\000\004\000"
                               "\000\000\000\000\000\000\037\126\000\000\000\000\000\000\000\000";
    open_the_tunnel();
    const embed_u32 before = ssh_pkt[CLIENT_SLOT].seq_no_send;
    // Explicit cast reads the message as octets
    server_sends((const embed_u8 *)OPEN, EMBED_SIZEOF(OPEN) - 1u);
    relay_pass();
    relay_pass();
    TEST_ASSERT_EQUAL_UINT32(before + 1u, ssh_pkt[CLIENT_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL_UINT(0u, forwarded_channels());
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
}

// RFC 4254 sec 7.2: the client refuses a forwarded channel for a port that it did not ask for. It opens one for the
// port of its request. Each open gets one answer.
static void test_a_forwarded_open_needs_the_port_of_the_request(void)
{
    // byte 90, string "forwarded-tcpip", uint32 channel, window and packet, string address, uint32 port, string
    // originator, uint32 port.
    embed_u8 open[60] = {SSH_MSG_CHANNEL_OPEN, 0, 0, 0, 15};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = open + 5u, .src = "forwarded-tcpip", .bytes = 15u);
    open[23] = 1u;    // channel 1
    open[26] = 0x10u; // a window of 4096
    open[30] = 0x04u; // a packet of 1024
    open[39] = 9u;    // port 9, which the client did not ask for
    local_service_begin();
    open_the_tunnel();
    const embed_u32 before = ssh_pkt[CLIENT_SLOT].seq_no_send;
    server_sends(open, 48u);
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    TEST_ASSERT_EQUAL_UINT32(before + 1u, ssh_pkt[CLIENT_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL_UINT(0u, forwarded_channels());

    // Explicit casts narrow the two octets of the port.
    open[38] = (embed_u8)(FORWARD_PORT >> 8);
    open[39] = (embed_u8)FORWARD_PORT;
    server_sends(open, 48u);
    relay_pass(); // the client dials its local service
    TEST_ASSERT_EQUAL_UINT32(before + 1u, ssh_pkt[CLIENT_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL_UINT(0u, forwarded_channels());
    relay_pass(); // the answer follows the connect
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    TEST_ASSERT_EQUAL_UINT32(before + 2u, ssh_pkt[CLIENT_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL_UINT(1u, forwarded_channels());
}

// RFC 4253 sec 7.1: the client answers no message of the connection protocol in a key exchange. A message that arrives
// then waits, and it gets its answer after the exchange. A malformed one ends the client at that time.
static void test_a_message_in_a_key_exchange_waits_for_its_end(void)
{
    embed_u8 open[60] = {SSH_MSG_CHANNEL_OPEN, 0, 0, 0, 15};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = open + 5u, .src = "forwarded-tcpip", .bytes = 15u);
    open[23] = 1u;    // channel 1
    open[26] = 0x10u; // a window of 4096
    open[30] = 0x04u; // a packet of 1024
    // Explicit casts narrow the two octets of the port.
    open[38] = (embed_u8)(FORWARD_PORT >> 8);
    open[39] = (embed_u8)FORWARD_PORT;
    static const embed_u8 SHORT_OPEN[] = {SSH_MSG_CHANNEL_OPEN, 0u, 0u};
    local_service_begin();
    open_the_tunnel();
    ssh_sess[CLIENT_SLOT].kexinit_sent = EMBED_TRUE;
    server_sends(open, 48u);
    relay_pass();
    TEST_ASSERT_EQUAL_UINT(0u, forwarded_channels());
    ssh_sess[CLIENT_SLOT].kexinit_sent = EMBED_FALSE;
    relay_pass(); // the client dials its local service
    relay_pass(); // the answer follows the connect
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, forwarded_channels(), "the message of the key exchange is lost");

    ssh_sess[CLIENT_SLOT].kexinit_sent = EMBED_TRUE;
    server_sends(SHORT_OPEN, EMBED_SIZEOF(SHORT_OPEN));
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    ssh_sess[CLIENT_SLOT].kexinit_sent = EMBED_FALSE;
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
}

// The lowest free SSH entry, or 0xFF.
static embed_u8 free_ssh_entry(void)
{
    SshNetwork.slot_free(protocore_ssh_network_span());
    return SshNetworkV.u8;
}

// RFC 4252 sec 4: the server disconnects a client that does not log in inside the timeout. The SSH entry of that client
// is then free again. Without that, MAX_SSH_CONNS quiet clients stop the server for good.
static void test_a_login_timeout_gives_the_ssh_entry_back(void)
{
    for (unsigned client = 1u; client <= MAX_SSH_CONNS + 1u; client++)
    {
        s_to_server = host_peer_connect(SERVER_PORT);
        TEST_ASSERT_NOT_EQUAL_INT(-1, s_to_server);
        server_pass();
        server_pass();
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, free_ssh_entry(), "the server did not take the client");
        set_millis(1000u + client * (SSH_AUTH_TIMEOUT_MS + 1u));
        Clock.millis(Clock.internal);
        server_pass();
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, free_ssh_entry(), "the entry of the client is not free");
    }
}

// Each SSH entry has a client. The server closes the next connection at once, and the clients that it has stay.
static void test_a_client_with_no_free_entry_is_closed(void)
{
    int taken[MAX_SSH_CONNS];
    for (unsigned client = 0u; client < MAX_SSH_CONNS; client++)
    {
        taken[client] = host_peer_connect(SERVER_PORT);
        TEST_ASSERT_NOT_EQUAL_INT(-1, taken[client]);
        server_pass();
    }
    TEST_ASSERT_EQUAL_UINT8(0xFFu, free_ssh_entry());
    s_to_server = host_peer_connect(SERVER_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, s_to_server);
    server_pass();
    TEST_ASSERT_TRUE_MESSAGE(host_peer_fin_seen(s_to_server), "the server kept a client that it cannot serve");
    for (unsigned client = 0u; client < MAX_SSH_CONNS; client++)
    {
        TEST_ASSERT_FALSE(host_peer_fin_seen(taken[client]));
        host_peer_close(taken[client]);
    }
    server_pass();
    server_pass();
    TEST_ASSERT_EQUAL_UINT8(0u, free_ssh_entry());
}

// RFC 4253 sec 4.2: the protocol version of the identification string must be 2.0. The server closes a connection with
// another one.
static void test_an_old_protocol_version_of_the_client_ends_the_connection(void)
{
    static const char OLD[] = "SSH-1.5-old\r\n";
    s_to_server = host_peer_connect(SERVER_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, s_to_server);
    server_pass();
    TEST_ASSERT_EQUAL_UINT8(1u, free_ssh_entry());
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(OLD) - 1u, host_peer_send(s_to_server, OLD, EMBED_SIZEOF(OLD) - 1u));
    host_peer_pump();
    server_pass();
    TEST_ASSERT_TRUE(host_peer_fin_seen(s_to_server));
    TEST_ASSERT_EQUAL_UINT8(0u, free_ssh_entry());
}

// The client closes in the same moment as the login timeout. The server closes first, and the event of the client comes
// after that. The connection then has no SSH entry, and the event must not touch the entry of another client.
static void test_a_close_after_the_login_timeout_touches_no_other_entry(void)
{
    s_to_server = host_peer_connect(SERVER_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, s_to_server);
    server_pass();
    set_millis(1000u + SSH_AUTH_TIMEOUT_MS + 1u);
    Clock.millis(Clock.internal);
    host_peer_close(s_to_server); // EVT_DISCONNECT waits from here
    ProtocolsV.proto = PROTO_SSH;
    Protocols.get(protocore_session_span());
    const ProtoHandler *const ssh = ProtocolsV.handler;
    ssh->on_poll(0u);
    TEST_ASSERT_EQUAL_UINT8(0u, free_ssh_entry());

    const int next = host_peer_connect(SERVER_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, next);
    ssh->on_poll(0u); // the first connection waits for its last event, and has no entry
    server_pass();
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, free_ssh_entry(), "the next client has no entry");
    TEST_ASSERT_FALSE(host_peer_fin_seen(next));
    s_to_server = next;
}

// The application can end a connection with no SSH call (Signal.kill). The SSH server hears of the end, and its entry
// is free for the next client.
static void test_a_hang_up_gives_the_ssh_entry_back(void)
{
    s_to_server = host_peer_connect(SERVER_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, s_to_server);
    server_pass();
    TEST_ASSERT_EQUAL_UINT8(1u, free_ssh_entry());
    ConnPoolV.slot = 0u;
    ConnPool.hang_up(protocore_conn_pool_span());
    server_pass();
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, free_ssh_entry(), "the entry of the client is not free");
}

// A message that waited for the end of a key exchange can be invalid. The server then closes the connection, and its
// SSH entry and its keys go.
static void test_an_invalid_held_message_gives_the_ssh_entry_back(void)
{
    static const embed_u8 SHORT_OPEN[] = {SSH_MSG_CHANNEL_OPEN, 0u, 0u};
    open_the_tunnel();
    TEST_ASSERT_EQUAL_UINT8(0xFFu, free_ssh_entry());
    ssh_sess[SERVER_SLOT].kexinit_sent = EMBED_TRUE;
    SshConnectionV.chan.slot = SERVER_SLOT;
    SshConnectionV.msg_type = SSH_MSG_CHANNEL_OPEN;
    SshConnectionV.chan.payload = SHORT_OPEN;
    SshConnectionV.chan.len = EMBED_SIZEOF(SHORT_OPEN);
    SshConnection.dispatch(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    ssh_sess[SERVER_SLOT].kexinit_sent = EMBED_FALSE;
    server_pass();
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(SERVER_SLOT, free_ssh_entry(), "the entry of the client is not free");
    embed_word id_len = 0u;
    TEST_ASSERT_NULL_MESSAGE(ssh_session_id(SERVER_SLOT, &id_len), "the session of the closed connection stays");
}

// The open channels of the client, of each type.
static unsigned client_channels(void)
{
    unsigned count = 0u;
    for (embed_word k = 0u; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        count += ssh_chan[CLIENT_SLOT][k].open ? 1u : 0u;
    }
    return count;
}

// RFC 4254 sec 6.1, sec 7.1 and sec 7.2: a client rejects a session, a remote forward and a direct-tcpip channel that
// the server asks for. If not, a corrupt server gets a shell or a connection to another host from the device. Each
// request gets one answer, and the tunnel stays up.
static void test_the_client_serves_no_request_of_a_server_role(void)
{
    // byte 90, string type, uint32 channel 1, window 4096 and packet 1024
    static const char SESSION[] = "\132\000\000\000\007session\000\000\000\001\000\000\020\000\000\000\004\000";
    // The same head with channel 2, then string "127.0.0.1", uint32 port 9, an empty originator and its uint32 port
    static const char DIRECT[] = "\132\000\000\000\014direct-tcpip\000\000\000\002\000\000\020\000\000\000\004\000"
                                 "\000\000\000\011"
                                 "127.0.0.1"
                                 "\000\000\000\011\000\000\000\000\000\000\000\000";
    // byte 80, string "tcpip-forward", a wanted reply, an empty address and port 8023
    static const char FORWARD[] = "\120\000\000\000\015tcpip-forward\001\000\000\000\000\000\000\037\127";
    static const struct
    {
        const char *message;
        embed_word len;
    } REQUESTS[] = {{SESSION, EMBED_SIZEOF(SESSION) - 1u},
                    {DIRECT, EMBED_SIZEOF(DIRECT) - 1u},
                    {FORWARD, EMBED_SIZEOF(FORWARD) - 1u}};
    open_the_tunnel();
    const unsigned channels = client_channels();
    const embed_u32 sent = ssh_pkt[CLIENT_SLOT].seq_no_send;
    for (embed_u32 k = 0u; k < 3u; k++)
    {
        // Explicit cast reads the message as octets
        server_sends((const embed_u8 *)REQUESTS[k].message, REQUESTS[k].len);
        relay_pass();
        TEST_ASSERT_EQUAL_UINT_MESSAGE(channels, client_channels(), "the client opened a channel");
        TEST_ASSERT_EQUAL_UINT32(sent + 1u + k, ssh_pkt[CLIENT_SLOT].seq_no_send);
        TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    }
    protocore_worker_set_self(0);
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, host_peer_connect(8023u), "the client opened a listener");
}

// RFC 4253 sec 11.2 to sec 11.4 and RFC 8308 sec 2.5: the client takes each of these messages, and answers none.
static void test_a_control_message_draws_no_answer(void)
{
    static const embed_u8 IGNORE[5] = {SSH_MSG_IGNORE};
    static const embed_u8 DEBUG[10] = {SSH_MSG_DEBUG};
    static const embed_u8 UNIMPLEMENTED[5] = {SSH_MSG_UNIMPLEMENTED};
    static const embed_u8 EXT_INFO[5] = {SSH_MSG_EXT_INFO};
    open_the_tunnel();
    const embed_u32 sent = ssh_pkt[CLIENT_SLOT].seq_no_send;
    const embed_u32 taken = ssh_pkt[CLIENT_SLOT].seq_no_recv;
    server_sends(IGNORE, EMBED_SIZEOF(IGNORE));
    server_sends(DEBUG, EMBED_SIZEOF(DEBUG));
    server_sends(UNIMPLEMENTED, EMBED_SIZEOF(UNIMPLEMENTED));
    server_sends(EXT_INFO, EMBED_SIZEOF(EXT_INFO));
    relay_pass();
    TEST_ASSERT_EQUAL_UINT32(taken + 4u, ssh_pkt[CLIENT_SLOT].seq_no_recv);
    TEST_ASSERT_EQUAL_UINT32(sent, ssh_pkt[CLIENT_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
}

// Run passes until the client is in @p phase. The answer of the server to that phase waits in the capture.
static void relay_to_phase(embed_u8 phase)
{
    for (unsigned pass = 0u; pass < RELAY_PASSES && ssh_sess[CLIENT_SLOT].phase != phase; pass++)
    {
        relay_pass();
    }
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(phase, ssh_sess[CLIENT_SLOT].phase, "the client did not reach the phase");
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_CONNECTING, client_state());
}

// RFC 4253 sec 11.4: a message with an unknown number gets one SSH_MSG_UNIMPLEMENTED, and the login goes on. Each one
// here follows the answer of the server to phase @p after. Thus the client reads it in the next phase.
static void an_unknown_message_after(embed_u8 after)
{
    static const embed_u8 UNKNOWN[1] = {192u};
    start(s_pin);
    relay_to_phase(after);
    server_sends(UNKNOWN, EMBED_SIZEOF(UNKNOWN));
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
}

static void test_an_unknown_message_gets_one_answer_in_each_phase(void)
{
    // With zlib@openssh.com, a server reads compressed packets from the moment that it accepts the login. An answer
    // that the client sent before it read SSH_MSG_USERAUTH_SUCCESS has no compression, and the server cannot read it
    // (RFC 8308 sec 3.2). Thus that build does not send the message behind the login request.
#if PROTOCORE_ENABLE_SSH_ZLIB
    static const embed_u8 AFTER[] = {SSH_PHASE_DH_INIT, SSH_PHASE_AUTH};
#else
    static const embed_u8 AFTER[] = {SSH_PHASE_DH_INIT, SSH_PHASE_SERVICE, SSH_PHASE_AUTH};
#endif
    open_the_tunnel();
    const embed_u32 sent = ssh_pkt[CLIENT_SLOT].seq_no_send;
    for (embed_word k = 0u; k < EMBED_SIZEOF(AFTER); k++)
    {
        tearDown();
        setUp();
        an_unknown_message_after(AFTER[k]);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(sent + 1u, ssh_pkt[CLIENT_SLOT].seq_no_send, "not one answer");
    }
}

// packet_length 12, padding_length 10, the message and the padding (RFC 4253 sec 6).
static const embed_u8 PLAIN_UNKNOWN[16] = {[3] = 12u, [4] = 10u, [5] = 192u};
static const embed_u8 PLAIN_IGNORE[16] = {[3] = 12u, [4] = 10u, [5] = SSH_MSG_IGNORE};

// Before the keys, the message goes in plain text. The client answers it, and stays in its phase. This is the rule for
// a server that does not offer the strict key exchange.
static void test_an_unknown_message_before_the_keys_gets_one_answer(void)
{
    static const embed_u8 PHASES[2] = {SSH_PHASE_KEXINIT, SSH_PHASE_DH_INIT};
    for (embed_word k = 0u; k < EMBED_SIZEOF(PHASES); k++)
    {
        tearDown();
        setUp();
        start(s_pin);
        relay_to_phase(PHASES[k]);
        ssh_sess[CLIENT_SLOT].strict_kex = EMBED_FALSE;
        const embed_u32 sent = ssh_pkt[CLIENT_SLOT].seq_no_send;
        TEST_ASSERT_EQUAL_size_t(
            EMBED_SIZEOF(PLAIN_UNKNOWN),
            host_peer_send(host_peer_conn_to(RELAY_PORT), PLAIN_UNKNOWN, EMBED_SIZEOF(PLAIN_UNKNOWN)));
        host_peer_pump();
        protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
        SshClient.poll(protocore_ssh_client_span());
        TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_CONNECTING, client_state());
        TEST_ASSERT_EQUAL_UINT8(PHASES[k], ssh_sess[CLIENT_SLOT].phase);
        TEST_ASSERT_EQUAL_UINT32(sent + 1u, ssh_pkt[CLIENT_SLOT].seq_no_send);
    }
}

// CVE-2023-48795: an attacker puts a packet into the plain part of the first exchange, and takes the first encrypted
// packet out. The strict key exchange stops this. Each packet that is not part of the exchange ends the connection, and
// the KEXINIT is the first packet. The packet here goes to the client in two phases, and then to the server. The end
// that gets it does not go on to its keys.
static void test_a_packet_in_the_first_exchange_ends_the_connection(void)
{
    static const embed_u8 PHASES[2] = {SSH_PHASE_KEXINIT, SSH_PHASE_DH_INIT};
    static const embed_u8 *const PACKETS[2] = {PLAIN_IGNORE, PLAIN_UNKNOWN};
    for (embed_word k = 0u; k < 6u; k++)
    {
        tearDown();
        setUp();
        start(s_pin);
        int to = s_to_server;
        embed_u8 slot = SERVER_SLOT;
        if (k < 4u)
        {
            relay_to_phase(PHASES[k / 2u]);
            to = host_peer_conn_to(RELAY_PORT);
            slot = CLIENT_SLOT;
        }
        TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PLAIN_IGNORE),
                                 host_peer_send(to, PACKETS[k % 2u], EMBED_SIZEOF(PLAIN_IGNORE)));
        host_peer_pump();
        for (unsigned pass = 0u; pass < 8u; pass++)
        {
            relay_pass();
            TEST_ASSERT_FALSE(ssh_sess[slot].in.enc);
        }
        TEST_ASSERT_NOT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
        TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].authed);
    }
}

// RFC 4254 sec 4: the server can send a global request of its own before it answers the forward request. The client
// still waits for its answer, and the tunnel opens.
static void test_a_global_request_before_the_forward_answer(void)
{
    static const embed_u8 REQUEST[7] = {SSH_MSG_GLOBAL_REQUEST, 0, 0, 0, 1, 'x', 0};
    start(s_pin);
    relay_to_phase(SSH_PHASE_AUTH);
    server_sends(REQUEST, EMBED_SIZEOF(REQUEST));
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
}

// RFC 4254 sec 7.1: SSH_MSG_REQUEST_FAILURE tells that the server does not listen. The client ends, and reports it.
static void test_a_refused_forward_ends_the_client(void)
{
    static const embed_u8 REFUSED[1] = {SSH_MSG_REQUEST_FAILURE};
    start(s_pin);
    relay_to_phase(SSH_PHASE_AUTH);
    server_sends(REFUSED, EMBED_SIZEOF(REFUSED));
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, relay_to_the_end());
}

// RFC 4254 sec 4: an answer with no request behind it does not change a tunnel that is up.
static void test_an_answer_with_no_request_changes_nothing(void)
{
    static const embed_u8 ANSWERS[2] = {SSH_MSG_REQUEST_SUCCESS, SSH_MSG_REQUEST_FAILURE};
    open_the_tunnel();
    for (embed_word k = 0u; k < EMBED_SIZEOF(ANSWERS); k++)
    {
        server_sends(&ANSWERS[k], 1u);
        relay_pass();
        TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    }
}

// A sequence number must not come back to zero under one key. Thus the transport sends nothing past its
// threshold. The client then ends in each phase, and does not wait for an answer to a message that did not go. The
// strict key exchange starts the numbers again at zero. Thus the client here does not have it.
static void test_a_message_that_does_not_go_ends_the_client(void)
{
    static const struct
    {
        embed_u8 phase;
        embed_u32 seq;
    } STEPS[] = {{SSH_PHASE_IDENT, SSH_SEQ_CLOSE_THRESHOLD},   {SSH_PHASE_KEXINIT, SSH_SEQ_CLOSE_THRESHOLD},
                 {SSH_PHASE_DH_INIT, SSH_SEQ_CLOSE_THRESHOLD}, {SSH_PHASE_DH_INIT, SSH_SEQ_CLOSE_THRESHOLD - 1u},
                 {SSH_PHASE_SERVICE, SSH_SEQ_CLOSE_THRESHOLD}, {SSH_PHASE_AUTH, SSH_SEQ_CLOSE_THRESHOLD}};
    for (embed_word k = 0u; k < EMBED_SIZEOF(STEPS) / EMBED_SIZEOF(STEPS[0]); k++)
    {
        tearDown();
        setUp();
        start(s_pin);
        relay_to_phase(STEPS[k].phase);
        ssh_sess[CLIENT_SLOT].strict_kex = EMBED_FALSE;
        ssh_pkt[CLIENT_SLOT].seq_no_send = STEPS[k].seq;
        TEST_ASSERT_EQUAL_MESSAGE(PROTOCORE_SSH_CLIENT_FAILED, relay_to_the_end(), "the client did not end");
    }
}

// RFC 4253 sec 9: the client answers the KEXINIT of a re-exchange with its own. A KEXINIT that does not go, and one
// that is only a message number, end the client.
static void test_a_failed_re_exchange_ends_the_client(void)
{
    static const embed_u8 SHORT[1] = {SSH_MSG_KEXINIT};
    open_the_tunnel();
    server_sends(SHORT, EMBED_SIZEOF(SHORT));
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());

    tearDown();
    setUp();
    open_the_tunnel();
    ssh_pkt[CLIENT_SLOT].seq_no_send = SSH_SEQ_CLOSE_THRESHOLD;
    server_sends(SHORT, EMBED_SIZEOF(SHORT));
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
}

// Octets that arrive with the end of the connection still go to the client. The next poll reports the end.
static void test_the_last_octets_go_before_the_end(void)
{
    static const embed_u8 IGNORE[5] = {SSH_MSG_IGNORE};
    open_the_tunnel();
    const embed_u32 taken = ssh_pkt[CLIENT_SLOT].seq_no_recv;
    const int conn = host_peer_conn_to(RELAY_PORT);
    server_sends(IGNORE, EMBED_SIZEOF(IGNORE));
    server_pass();
    forward_capture(conn, &s_server_octets, 0u);
    host_peer_close(conn);
    host_peer_pump();
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    SshClient.poll(protocore_ssh_client_span());
    TEST_ASSERT_EQUAL_UINT32(taken + 1u, ssh_pkt[CLIENT_SLOT].seq_no_recv);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    SshClient.poll(protocore_ssh_client_span());
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
}

// No octet of the span, of the session and of the compression streams of @p slot stays after the end of its connection.
static void nothing_stays_in(embed_u8 slot)
{
    TEST_ASSERT_EACH_EQUAL_HEX8(0, Ssh.conn_slot(protocore_ssh_span(), slot), SSH_SLOT_BORROW);
    TEST_ASSERT_EACH_EQUAL_HEX8(0, &ssh_sess[slot], EMBED_SIZEOF(SshSession));
    TEST_ASSERT_EQUAL_size_t(0, ssh_pkt[slot].rx_len);
}

// The span of a connection has the plaintext of its packets and each secret of its key exchange. The end of the
// connection wipes it in both roles. The program ends the first client, and a message of the server ends the second
// one.
static void test_the_end_of_a_connection_leaves_no_octet_of_it(void)
{
    open_the_tunnel();
    SshClient.end(protocore_ssh_client_span());
    nothing_stays_in(CLIENT_SLOT);
    host_peer_close(s_to_server);
    server_pass();
    server_pass();
    nothing_stays_in(SERVER_SLOT);

    tearDown();
    setUp();
    static const embed_u8 GOODBYE[13] = {SSH_MSG_DISCONNECT, 0, 0, 0, 11};
    open_the_tunnel();
    server_sends(GOODBYE, EMBED_SIZEOF(GOODBYE));
    relay_pass();
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
    nothing_stays_in(CLIENT_SLOT);
}

// At power-up each octet of the client state is zero, and 0 is a valid number of a connection and of an SSH entry. Here
// another module holds both. The start of the client does not close that connection. It does not take the entry, and it
// does not wipe the keys in it.
static void test_the_first_start_takes_nothing_from_another_module(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = protocore_ssh_client_span(), .val = 0,
               .bytes = PROTOCORE_SSH_CLIENT_BORROW);
    TcpClientV.dial.ipv4 = HOST_PEER_IP;
    TcpClientV.dial.port = 9u;
    TcpClientV.dial.timeout_ms = 1000u;
    TcpClient.open(protocore_tcp_client_span());
    TEST_ASSERT_EQUAL_INT(0, TcpClientV.i32);
    host_peer_pump();
    SshNetworkV.ssh_slot = CLIENT_SLOT;
    SshNetworkV.handle = 5;
    SshNetworkV.stream.kind = SSH_STREAM_ACCEPTED;
    SshNetwork.claim(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT(0, SshNetworkV.i32);

    const protocore_ssh_client_cfg cfg = {
        .ipv4 = HOST_PEER_IP, .port = RELAY_PORT, .user = "device", .auth_seed = LOGIN_SEED, .host_pin = s_pin};
    SshClient.cfg = &cfg;
    SshClient.begin(protocore_ssh_client_span());
    const embed_bool started = SshClient.ok;
    const protocore_ssh_client_state state = client_state();
    SshClient.end(protocore_ssh_client_span());

    TcpClientV.cid = 0;
    TcpClientV.io.data = (const embed_u8 *)"x";
    TcpClientV.io.len = 1u;
    TcpClient.send(protocore_tcp_client_span());
    const embed_bool still_open = TcpClientV.ok;
    SshNetworkV.ssh_slot = CLIENT_SLOT;
    SshNetworkV.handle = 6;
    SshNetwork.claim(protocore_ssh_network_span());
    const embed_bool entry_was_free = (embed_bool)(SshNetworkV.i32 == 0);

    SshNetwork.release(protocore_ssh_network_span());
    TcpClientV.cid = 0;
    TcpClient.close(protocore_tcp_client_span());
    TEST_ASSERT_TRUE(still_open);
    TEST_ASSERT_FALSE(entry_was_free);
    TEST_ASSERT_FALSE(started);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, state);
}

// The client does not start with a part of its configuration, and opens no connection.
static void test_a_configuration_with_a_part_missing_does_not_start(void)
{
    const protocore_ssh_client_cfg whole = {
        .ipv4 = HOST_PEER_IP, .port = RELAY_PORT, .user = "device", .auth_seed = LOGIN_SEED, .host_pin = s_pin};
    protocore_ssh_client_cfg parts[4] = {whole, whole, whole, whole};
    parts[0].ipv4 = 0u;
    parts[1].user = EMBED_NULL;
    parts[2].auth_seed = EMBED_NULL;
    parts[3].host_pin = EMBED_NULL;
    for (embed_word k = 0u; k < 4u; k++)
    {
        SshClient.cfg = &parts[k];
        SshClient.begin(protocore_ssh_client_span());
        TEST_ASSERT_FALSE(SshClient.ok);
    }
    SshClient.cfg = EMBED_NULL;
    SshClient.begin(protocore_ssh_client_span());
    TEST_ASSERT_FALSE(SshClient.ok);
    host_peer_pump();
    TEST_ASSERT_EQUAL_INT(-1, host_peer_conn_to(RELAY_PORT));
}

// RFC 4254 sec 5.1: with no free connection to the local service, the client refuses the forwarded channel. The tunnel
// stays up for the next one.
static void test_a_forwarded_open_with_no_free_connection_is_refused(void)
{
    // byte 90, string type, uint32 channel 1, window 4096 and packet 1024. Then an empty address, the port of the
    // request (0x1F56), an empty originator and its uint32 port.
    static const char OPEN[] = "\132\000\000\000\017forwarded-tcpip\000\000\000\001\000\000\020\000\000\000\004\000"
                               "\000\000\000\000\000\000\037\126\000\000\000\000\000\000\000\000";
    int held[PROTOCORE_CLIENT_CONNS];
    embed_word count = 0u;
    open_the_tunnel();
    for (embed_bool free_entry = EMBED_TRUE; free_entry && count < PROTOCORE_CLIENT_CONNS;)
    {
        TcpClientV.dial.ipv4 = HOST_PEER_IP;
        TcpClientV.dial.port = 9u;
        TcpClientV.dial.timeout_ms = 1000u;
        TcpClient.open(protocore_tcp_client_span());
        free_entry = (embed_bool)(TcpClientV.i32 >= 0);
        if (free_entry)
        {
            held[count] = TcpClientV.i32;
            count++;
        }
    }
    host_peer_pump();
    tcp_capture_reset();
    const embed_u32 sent = ssh_pkt[CLIENT_SLOT].seq_no_send;
    // Explicit cast reads the message as octets
    server_sends((const embed_u8 *)OPEN, EMBED_SIZEOF(OPEN) - 1u);
    relay_pass();
    const unsigned channels = forwarded_channels();
    for (embed_word k = 0u; k < count; k++)
    {
        TcpClientV.cid = held[k];
        TcpClient.close(protocore_tcp_client_span());
    }
    TEST_ASSERT_TRUE(count > 0u);
    TEST_ASSERT_EQUAL_UINT(0u, channels);
    TEST_ASSERT_EQUAL_UINT32(sent + 1u, ssh_pkt[CLIENT_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
}

// RFC 4253 sec 8: a KEXDH_REPLY with the pinned host key and an empty exchange value gives no shared secret. The client
// ends, and takes no keys from it.
static void test_an_empty_exchange_value_ends_the_client(void)
{
    // packet_length 76, padding_length 11, the message number and the length of the host key. After the key, the
    // lengths of the exchange value and of the signature are zero (RFC 4253 sec 6).
    embed_u8 packet[80] = {[3] = 76u, [4] = 11u, [5] = SSH_MSG_KEXDH_REPLY, [9] = EMBED_SIZEOF(s_host_blob)};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet + 10u, .src = s_host_blob, .bytes = EMBED_SIZEOF(s_host_blob));
    start(s_pin);
    relay_to_phase(SSH_PHASE_DH_INIT);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(packet),
                             host_peer_send(host_peer_conn_to(RELAY_PORT), packet, EMBED_SIZEOF(packet)));
    host_peer_pump();
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    SshClient.poll(protocore_ssh_client_span());
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, client_state());
    embed_word len = 0u;
    TEST_ASSERT_NULL(ssh_session_id(CLIENT_SLOT, &len));
}

// Cells that hold the whole plaintext cellblock.
static void *s_hog[4096];

// A plaintext cellblock with no room ends the client in its key exchange. The client does not send a part of its
// message.
static void test_a_full_pool_ends_the_key_exchange(void)
{
    embed_word held = 0u;
    start(s_pin);
    relay_to_phase(SSH_PHASE_KEXINIT);
    server_pass();
    forward_capture(host_peer_conn_to(RELAY_PORT), &s_server_octets, 0u);
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    for (embed_word size = SSH_PKT_BUF_SIZE; size >= 16u; size /= 2u)
    {
        void *cell = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
        while (cell != EMBED_NULL && held < EMBED_SIZEOF(s_hog) / EMBED_SIZEOF(s_hog[0]) - 1u)
        {
            s_hog[held] = cell;
            held++;
            cell = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
        }
        if (cell != EMBED_NULL)
        {
            s_hog[held] = cell;
            held++;
        }
    }
    SshClient.poll(protocore_ssh_client_span());
    const protocore_ssh_client_state state = client_state();
    while (held > 0u)
    {
        held--;
        protocore_plain_guard()->buf_release(s_hog[held], protocore_plain_owner());
    }
#if PROTOCORE_ENABLE_PQC_KEX || PROTOCORE_ENABLE_SSH_SNTRUP761
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_FAILED, state);
#else
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_SSH_CLIENT_UP, state);
#endif
}

// RFC 4253 sec 9: end @p starter asks for new keys on an open tunnel. Each end then uses the other key epoch. The
// session identifier and the state of the connection do not change, and the tunnel still carries messages.
static void keys_change_from(embed_u8 starter)
{
    static const embed_u8 IGNORE[5] = {SSH_MSG_IGNORE, 0, 0, 0, 0};
    open_the_tunnel();
    embed_word len = 0u;
    embed_u8 before[SSH_KEXHASH_MAX_LEN];
    const embed_u8 *const id = ssh_session_id(CLIENT_SLOT, &len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = before, .src = id, .bytes = len);
    const embed_u8 client_epoch = ssh_sess[CLIENT_SLOT].out.epoch;
    const embed_u8 server_epoch = ssh_sess[SERVER_SLOT].out.epoch;

    ssh_sess[starter].last_kex_ms = Clock.ms - SSH_REKEY_TIME_MS;
    tcp_capture_reset();
    ssh_transport_key_re_exchange(starter);
    TEST_ASSERT_TRUE_MESSAGE(ssh_sess[starter].kex_active, "no key exchange started");
    host_peer_pump();
    if (starter == CLIENT_SLOT)
    {
        forward_capture(s_to_server, &s_client_octets, 0u);
    }
    for (unsigned pass = 0u; pass < 8u; pass++)
    {
        relay_pass();
    }
    TEST_ASSERT_EQUAL_MESSAGE(PROTOCORE_SSH_CLIENT_UP, client_state(), "the client is down after the key exchange");
    TEST_ASSERT_TRUE_MESSAGE(ssh_sess[SERVER_SLOT].authed, "the server closed the connection");
    TEST_ASSERT_NOT_EQUAL_UINT8(client_epoch, ssh_sess[CLIENT_SLOT].out.epoch);
    TEST_ASSERT_NOT_EQUAL_UINT8(server_epoch, ssh_sess[SERVER_SLOT].out.epoch);
    TEST_ASSERT_FALSE(ssh_sess[CLIENT_SLOT].kex_active);
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].kex_active);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(before, ssh_session_id(CLIENT_SLOT, &len), len);
    // The strict key exchange sets each sequence number to zero after each SSH_MSG_NEWKEYS.
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[CLIENT_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[CLIENT_SLOT].seq_no_recv);
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[SERVER_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[SERVER_SLOT].seq_no_recv);

    const embed_u32 taken = ssh_pkt[CLIENT_SLOT].seq_no_recv;
    server_sends(IGNORE, EMBED_SIZEOF(IGNORE));
    relay_pass();
    TEST_ASSERT_EQUAL_UINT32(taken + 1u, ssh_pkt[CLIENT_SLOT].seq_no_recv);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
}

static void test_the_server_changes_the_keys(void)
{
    keys_change_from(SERVER_SLOT);
}

static void test_the_client_changes_the_keys(void)
{
    keys_change_from(CLIENT_SLOT);
}

// Send @p len octets of @p payload from the client to the server, as one packet of the tunnel.
static void client_sends(const embed_u8 *payload, embed_word len)
{
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    SshNetworkV.ssh_slot = CLIENT_SLOT;
    SshNetworkV.msg.payload = payload;
    SshNetworkV.msg.len = len;
    SshNetwork.write_msg(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, SshNetworkV.i32, "the client did not send the message");
}

// The server starts a key exchange, and its KEXINIT stays on the way. The client does not know of the exchange yet.
static void server_starts_an_exchange(void)
{
    tcp_capture_reset();
    ssh_sess[SERVER_SLOT].last_kex_ms = Clock.ms - SSH_REKEY_TIME_MS;
    protocore_worker_set_self(0);
    ssh_transport_key_re_exchange(SERVER_SLOT);
    TEST_ASSERT_TRUE_MESSAGE(ssh_sess[SERVER_SLOT].kex_active, "no key exchange started");
}

// RFC 4253 sec 7.1: after it sends its KEXINIT, an end must be ready for messages that the other end sent before. Here
// the client sends ASKED global requests before it reads the KEXINIT. The server answers each one after the exchange.
#define ASKED 5u
static void test_the_server_answers_a_request_in_flight_after_the_exchange(void)
{
    // byte 80, string "keepalive@example", boolean want_reply TRUE (RFC 4254 sec 4)
    static const char ASK[] = "\120\000\000\000\021keepalive@example\001";
    open_the_tunnel();
    server_starts_an_exchange();
    tcp_capture_reset();
    for (unsigned k = 0u; k < ASKED; k++)
    {
        // Explicit cast reads the message as octets
        client_sends((const embed_u8 *)ASK, EMBED_SIZEOF(ASK) - 1u);
    }
    host_peer_pump();
    forward_capture(s_to_server, &s_client_octets, 0u);
    for (unsigned pass = 0u; pass < 8u; pass++)
    {
        relay_pass();
    }
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].kex_active);
    // The count starts at zero after the NEWKEYS of the server. Then one answer goes out for each request.
    TEST_ASSERT_EQUAL_UINT32(ASKED, ssh_pkt[SERVER_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL_UINT32(ssh_pkt[SERVER_SLOT].seq_no_send, ssh_pkt[CLIENT_SLOT].seq_no_recv);
}

// The room for the requests of an exchange has a bound. A request past it gets its failure after the exchange, and the
// connection stays.
static void test_a_request_past_the_room_of_an_exchange_gets_a_failure(void)
{
    static embed_u8 s_ask[PROTOCORE_SSH_HELD_REQUESTS] = {SSH_MSG_GLOBAL_REQUEST, 0, 0, 0, 1, 'x', 1u};
    open_the_tunnel();
    server_starts_an_exchange();
    tcp_capture_reset();
    client_sends(s_ask, EMBED_SIZEOF(s_ask));
    client_sends(s_ask, 7u);
    host_peer_pump();
    forward_capture(s_to_server, &s_client_octets, 0u);
    for (unsigned pass = 0u; pass < 8u; pass++)
    {
        relay_pass();
    }
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].kex_active);
    TEST_ASSERT_EQUAL_UINT32(2u, ssh_pkt[SERVER_SLOT].seq_no_send);
    TEST_ASSERT_EQUAL_UINT32(2u, ssh_pkt[CLIENT_SLOT].seq_no_recv);
}

// RFC 4253 sec 9: an exchange that is due waits while data arrives, and starts after a time with no data. Thus few
// messages are on the way when it starts.
static void test_a_due_exchange_waits_for_a_pause_in_the_data(void)
{
    open_the_tunnel();
    ssh_sess[SERVER_SLOT].last_kex_ms = Clock.ms - SSH_REKEY_TIME_MS;
    ssh_sess[SERVER_SLOT].last_data_ms = Clock.ms;
    protocore_worker_set_self(0);
    ssh_transport_key_re_exchange(SERVER_SLOT);
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].kex_active);
    TEST_ASSERT_TRUE(ssh_sess[SERVER_SLOT].rekey_waits);
    ssh_sess[SERVER_SLOT].last_data_ms = Clock.ms - PROTOCORE_SSH_REKEY_QUIET_MS;
    ssh_transport_key_re_exchange(SERVER_SLOT);
    TEST_ASSERT_TRUE(ssh_sess[SERVER_SLOT].kex_active);
}

// RFC 4253 sec 9: a volume of packets starts one key exchange. The count starts again at the new keys. If not, each
// exchange starts the next one, because a sequence number does not go back (sec 6.4).
// Run the case with a peer that offers the strict key exchange, or with one that does not.
static void volume_changes_the_keys(embed_bool strict)
{
    open_the_tunnel();
    ssh_sess[CLIENT_SLOT].strict_kex = strict;
    ssh_sess[SERVER_SLOT].strict_kex = strict;
    ssh_pkt[CLIENT_SLOT].seq_no_send = SSH_REKEY_PACKET_THRESHOLD * 2u;
    ssh_pkt[SERVER_SLOT].seq_no_recv = SSH_REKEY_PACKET_THRESHOLD * 2u;
    embed_u8 epoch = ssh_sess[SERVER_SLOT].out.epoch;
    unsigned exchanges = 0u;
    for (unsigned pass = 0u; pass < 24u; pass++)
    {
        relay_pass();
        exchanges += ssh_sess[SERVER_SLOT].out.epoch != epoch ? 1u : 0u;
        epoch = ssh_sess[SERVER_SLOT].out.epoch;
    }
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, client_state());
    TEST_ASSERT_EQUAL_UINT(1u, exchanges);
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].kex_active);
}

static void test_a_volume_of_packets_changes_the_keys_one_time(void)
{
    volume_changes_the_keys(EMBED_TRUE);
    tearDown();
    setUp();
    volume_changes_the_keys(EMBED_FALSE);
}

// Run a handshake that inverts octet @p at of message @p message of the client. The server closes, and no login
// passes. Message 1 is the KEXINIT, and message 2 is the KEXDH_INIT.
static void server_refuses(unsigned message, embed_word at)
{
    start(s_pin);
    embed_word begun = s_client_octets;
    for (unsigned seen = 0u, pass = 0u; pass < 8u && seen < message; pass++)
    {
        begun = s_client_octets;
        s_damage_client_at = begun + at;
        if (seen + 1u < message)
        {
            s_damage_client_at = 0u;
        }
        relay_pass();
        seen += (s_client_octets != begun) ? 1u : 0u;
    }
    TEST_ASSERT_TRUE_MESSAGE(s_client_octets != begun, "the client did not send the message");
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].authed);
}

// RFC 4253 sec 7.1: octet 23 of the packet is the first of the length of the first name-list.
static void test_the_server_refuses_a_malformed_kexinit(void)
{
    server_refuses(1u, 23u);
}

// RFC 4253 sec 8: octet 7 of the packet is the first of the length of the exchange value.
static void test_the_server_refuses_a_malformed_kexdh_init(void)
{
    server_refuses(2u, 7u);
}

#if PROTOCORE_ENABLE_SSH_ZLIB
// Give end @p slot the "zlib" method in each direction, as a KEXINIT with that name selects it. The end is in its key
// exchange, and its SSH_MSG_NEWKEYS did not go out.
static void select_plain_zlib(embed_u8 slot)
{
    TEST_ASSERT_TRUE(ssh_sess[slot].kex_active);
    TEST_ASSERT_FALSE(ssh_sess[slot].out.enc);
    Comp.set_s2c(protocore_ssh_comp_span(), slot, SSH_COMP_ZLIB);
    Comp.set_c2s(protocore_ssh_comp_span(), slot, SSH_COMP_ZLIB);
}

// RFC 4253 sec 6.2 and sec 7.3: "zlib" starts in each direction after the SSH_MSG_NEWKEYS of that direction. That
// message itself goes out with no compression. The tunnel opens.
static void test_the_tunnel_opens_with_plain_zlib(void)
{
    start(s_pin);
    // The first pass ends with the KEXINIT of the client at the server.
    relay_pass();
    select_plain_zlib(SERVER_SLOT);
    // The client reads the KEXINIT of the server. Its KEXDH_INIT goes to the server after the choice.
    server_pass();
    forward_capture(host_peer_conn_to(RELAY_PORT), &s_server_octets, 0u);
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);
    SshClient.poll(protocore_ssh_client_span());
    select_plain_zlib(CLIENT_SLOT);
    host_peer_pump();
    forward_capture(s_to_server, &s_client_octets, 0u);
    TEST_ASSERT_EQUAL(PROTOCORE_SSH_CLIENT_UP, relay_to_the_end());
}
#endif

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_the_client_opens_a_tunnel_to_the_server);
#if !PROTOCORE_ENABLE_PQC_KEX && !PROTOCORE_ENABLE_SSH_SNTRUP761
    RUN_TEST(test_the_tunnel_opens_with_group14);
    RUN_TEST(test_the_tunnel_opens_with_ecdh_nistp256);
#endif
    RUN_TEST(test_another_host_key_stops_the_client);
    RUN_TEST(test_a_refused_login_stops_the_client);
    RUN_TEST(test_a_message_behind_a_disconnect_is_not_handled);
    RUN_TEST(test_one_read_gives_no_login_past_the_limit);
    RUN_TEST(test_a_changed_kexinit_stops_the_client);
    RUN_TEST(test_a_changed_encrypted_packet_closes_the_connection);
    RUN_TEST(test_a_silent_server_ends_the_handshake);
    RUN_TEST(test_a_closed_connection_ends_the_handshake);
    RUN_TEST(test_a_disconnect_message_ends_the_client);
    RUN_TEST(test_a_banner_changes_nothing);
    RUN_TEST(test_a_changed_packet_of_the_server_ends_the_client);
    RUN_TEST(test_an_old_protocol_version_ends_the_client);
    RUN_TEST(test_a_malformed_kexinit_ends_the_client);
    RUN_TEST(test_a_malformed_kexdh_reply_ends_the_client);
    RUN_TEST(test_a_user_name_past_the_request_ends_the_client);
    RUN_TEST(test_a_bind_address_past_the_request_ends_the_client);
    RUN_TEST(test_no_bind_address_binds_each_address);
    RUN_TEST(test_a_port_of_zero_dials_port_22);
    RUN_TEST(test_no_free_connection_stops_the_start);
    RUN_TEST(test_a_forwarded_open_with_no_local_service_is_refused);
    RUN_TEST(test_a_forwarded_open_needs_the_port_of_the_request);
    RUN_TEST(test_a_message_in_a_key_exchange_waits_for_its_end);
    RUN_TEST(test_a_login_timeout_gives_the_ssh_entry_back);
    RUN_TEST(test_a_client_with_no_free_entry_is_closed);
    RUN_TEST(test_an_old_protocol_version_of_the_client_ends_the_connection);
    RUN_TEST(test_a_close_after_the_login_timeout_touches_no_other_entry);
    RUN_TEST(test_a_hang_up_gives_the_ssh_entry_back);
    RUN_TEST(test_an_invalid_held_message_gives_the_ssh_entry_back);
    RUN_TEST(test_the_client_serves_no_request_of_a_server_role);
    RUN_TEST(test_a_control_message_draws_no_answer);
    RUN_TEST(test_an_unknown_message_gets_one_answer_in_each_phase);
    RUN_TEST(test_an_unknown_message_before_the_keys_gets_one_answer);
    RUN_TEST(test_a_packet_in_the_first_exchange_ends_the_connection);
    RUN_TEST(test_a_global_request_before_the_forward_answer);
    RUN_TEST(test_a_refused_forward_ends_the_client);
    RUN_TEST(test_an_answer_with_no_request_changes_nothing);
    RUN_TEST(test_a_message_that_does_not_go_ends_the_client);
    RUN_TEST(test_a_failed_re_exchange_ends_the_client);
    RUN_TEST(test_the_last_octets_go_before_the_end);
    RUN_TEST(test_the_first_start_takes_nothing_from_another_module);
    RUN_TEST(test_the_end_of_a_connection_leaves_no_octet_of_it);
    RUN_TEST(test_a_configuration_with_a_part_missing_does_not_start);
    RUN_TEST(test_a_forwarded_open_with_no_free_connection_is_refused);
    RUN_TEST(test_an_empty_exchange_value_ends_the_client);
    RUN_TEST(test_a_full_pool_ends_the_key_exchange);
    RUN_TEST(test_the_server_changes_the_keys);
    RUN_TEST(test_the_client_changes_the_keys);
    RUN_TEST(test_a_volume_of_packets_changes_the_keys_one_time);
    RUN_TEST(test_the_server_answers_a_request_in_flight_after_the_exchange);
    RUN_TEST(test_a_request_past_the_room_of_an_exchange_gets_a_failure);
    RUN_TEST(test_a_due_exchange_waits_for_a_pause_in_the_data);
    RUN_TEST(test_the_server_refuses_a_malformed_kexinit);
    RUN_TEST(test_the_server_refuses_a_malformed_kexdh_init);
#if PROTOCORE_ENABLE_SSH_ZLIB
    RUN_TEST(test_the_tunnel_opens_with_plain_zlib);
#endif
    return UNITY_END();
}
