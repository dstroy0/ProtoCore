// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The receive side of the binary packet protocol of RFC 4253 sec 6, for each cipher and MAC that the transport offers.
// Connection 0 is the server and connection 1 is the client. Both take the keys of one key exchange (sec 7.2). The
// server frames a packet, and the client reads it. A changed tag, a length that the receive region cannot hold, and a
// sequence number at the close limit each end the connection. A packet that arrives in parts waits for its last part.
//
// OpenSSH reads and writes each of these modes against the host examples. These cases check the paths that a real peer
// does not take: each packet that the receive side must refuse.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include <unity.h>

#define SERVER 0u
#define CLIENT 1u

// The frame of a packet of the server.
static uint8_t s_wire[SSH_WIRE_CAP];
// The shared secret and the exchange hash of the key exchange. Any values do, and both ends take the same values.
static uint8_t s_K[256];
static uint8_t s_H[32];
static uint8_t s_work[PROTOCORE_SSH_KDF_BORROW];

// The last message that the client read, and the count of its messages.
static uint8_t s_seen[64];
static size_t s_seen_len;
static uint32_t s_seen_count;

// SSH_MSG_IGNORE with the string "abc" (RFC 4253 sec 11.2). A party can send it in each phase.
static const uint8_t IGNORE[] = {SSH_MSG_IGNORE, 0x00, 0x00, 0x00, 0x03, 'a', 'b', 'c'};

static void on_message(uint8_t conn, uint8_t type, const uint8_t *payload, size_t len)
{
    (void)conn;
    (void)type;
    s_seen_count++;
    s_seen_len = len;
    if (len <= sizeof(s_seen))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_seen, .src = payload, .bytes = len);
    }
}

void setUp(void)
{
    s_seen_count = 0u;
    s_seen_len = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_K, .val = 0x5A, .bytes = sizeof(s_K));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_H, .val = 0xA5, .bytes = sizeof(s_H));
}

void tearDown(void)
{
    ssh_pkt_init(SERVER);
    ssh_pkt_init(CLIENT);
}

// Give both connections the keys of one exchange, with @p cipher and @p mac in each direction.
static void keys_for(uint8_t cipher, uint8_t mac)
{
    for (uint8_t slot = 0u; slot < 2u; slot++)
    {
        ssh_transport_init(slot);
        ssh_pkt_init(slot);
        TEST_ASSERT_TRUE(ssh_pkt_slot_storage(&ssh_pkt[slot]));
        ssh_sess[slot].cipher_alg_c2s = cipher;
        ssh_sess[slot].cipher_alg_s2c = cipher;
        ssh_sess[slot].mac_alg_c2s = mac;
        ssh_sess[slot].mac_alg_s2c = mac;
    }
    ssh_pkt_set_client(CLIENT);
    const SshKdfInputs in = {.work = s_work,
                             .K_be = s_K,
                             .H = s_H,
                             .session_id = s_H,
                             .h_len = sizeof(s_H),
                             .sid_len = sizeof(s_H),
                             .k_is_string = EMBED_FALSE,
                             .is512 = EMBED_FALSE};
    ssh_kex_install_keys(SERVER, &in);
    ssh_kex_install_keys(CLIENT, &in);
}

// The outbound direction of the server, with the keys of keys_for. They go in the epoch that no direction reads yet
// (sec 7.3).
static SshDir server_out(void)
{
    // Explicit cast narrows the epoch, which is 0 or 1
    const SshDir dir = {EMBED_TRUE, (uint8_t)(1u - ssh_sess[SERVER].out.epoch)};
    return dir;
}

// The inbound direction of the client, with the keys of keys_for.
static SshDir client_in(void)
{
    // Explicit cast narrows the epoch, which is 0 or 1
    const SshDir dir = {EMBED_TRUE, (uint8_t)(1u - ssh_sess[CLIENT].in.epoch)};
    return dir;
}

// The server frames IGNORE in s_wire, and gives the length of the frame.
static size_t frame_ignore(void)
{
    const SshDir dir = server_out();
    size_t len = 0u;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_send(SERVER, IGNORE, sizeof(IGNORE), s_wire, &len, sizeof(s_wire), &dir));
    return len;
}

static int client_reads(const uint8_t *data, size_t len)
{
    const SshDir dir = client_in();
    return ssh_pkt_recv(CLIENT, data, len, on_message, &dir);
}

// The cipher and the MAC of each mode of the transport.
typedef struct
{
    uint8_t cipher;
    uint8_t mac;
    const char *name;
} RecvMode;

static const RecvMode MODES[] = {
    {SSH_CIPHER_CHACHA20POLY1305, SSH_MAC_HMAC_SHA256, "chacha20-poly1305@openssh.com"},
    {SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256, "aes256-gcm@openssh.com"},
    {SSH_CIPHER_AES256CTR, SSH_MAC_HMAC_SHA256_ETM, "aes256-ctr, hmac-sha2-256-etm@openssh.com"},
    {SSH_CIPHER_AES256CTR, SSH_MAC_HMAC_SHA512_ETM, "aes256-ctr, hmac-sha2-512-etm@openssh.com"},
    {SSH_CIPHER_AES256CTR, SSH_MAC_HMAC_SHA256, "aes256-ctr, hmac-sha2-256"},
    {SSH_CIPHER_AES256CTR, SSH_MAC_HMAC_SHA512, "aes256-ctr, hmac-sha2-512"},
};
#define MODE_COUNT (sizeof(MODES) / sizeof(MODES[0]))

// Sec 6: the client reads the payload that the server framed, in each mode. Two packets in one read give two messages.
void test_s6_each_mode_carries_the_payload(void)
{
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const size_t first = frame_ignore();
        const SshDir dir = server_out();
        size_t second = 0u;
        TEST_ASSERT_EQUAL_INT_MESSAGE(
            0, ssh_pkt_send(SERVER, IGNORE, sizeof(IGNORE), s_wire + first, &second, sizeof(s_wire) - first, &dir),
            MODES[k].name);
        // The frame holds no plaintext: the payload is not at its offset of an unencrypted packet (sec 6).
        TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(
            0, EMBED_CALL(memor.cmp, MemoriaCfg, .src = s_wire + 5, .other = IGNORE, .bytes = sizeof(IGNORE)),
            MODES[k].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, first + second), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, s_seen_count, MODES[k].name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(sizeof(IGNORE), s_seen_len, MODES[k].name);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(IGNORE, s_seen, sizeof(IGNORE), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, ssh_pkt[CLIENT].seq_no_recv, MODES[k].name);
        s_seen_count = 0u;
    }
}

// A packet that arrives in two parts gives no message for the first part, and gives its message with the second.
void test_s6_a_packet_in_two_parts_waits_for_the_second(void)
{
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const size_t len = frame_ignore();
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, len - 1u), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire + len - 1u, 1u), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, s_seen_count, MODES[k].name);
        s_seen_count = 0u;
    }
}

// Sec 6.4 and RFC 5647 sec 7.3: a changed octet of the tag or the MAC fails the check. The client gives no message, and
// the connection ends. The receive region holds nothing after the failure.
void test_s6_4_a_changed_tag_ends_the_connection(void)
{
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const size_t len = frame_ignore();
        s_wire[len - 1u] ^= 0x01u;
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, len), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
    }
}

// Sec 6.1: a packet_length past the receive region ends the connection before the client waits for the rest. The
// length is in the clear for aes256-gcm (RFC 5647 sec 7.2) and for an encrypt-then-MAC mode.
void test_s6_1_a_length_past_the_region_ends_the_connection(void)
{
    static const uint8_t TOO_LONG[] = {0xFF, 0xFF, 0xFF, 0xF0};
    for (size_t k = 1u; k < 4u; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(TOO_LONG, sizeof(TOO_LONG)), MODES[k].name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
    }
}

// RFC 5647 sec 7.2: under aes256-gcm the encrypted part is a whole count of 16-octet blocks. A length of 20 ends the
// connection. A length of 0 ends it too.
void test_rfc5647_s7_2_a_length_off_the_block_ends_the_connection(void)
{
    static const uint8_t OFF_BLOCK[] = {0x00, 0x00, 0x00, 0x14};
    static const uint8_t EMPTY[] = {0x00, 0x00, 0x00, 0x00};
    keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
    TEST_ASSERT_EQUAL_INT(-1, client_reads(OFF_BLOCK, sizeof(OFF_BLOCK)));
    TEST_ASSERT_EQUAL_INT(-1, client_reads(EMPTY, sizeof(EMPTY)));
}

// Sec 6.4: the sequence number must not wrap. The aes256-gcm tag does not cover it (RFC 5647 sec 7.1). Thus a packet
// with a good tag reaches the check, and a client at the close limit ends the connection.
void test_s6_4_a_sequence_number_at_the_close_limit_ends_the_connection(void)
{
    keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
    const size_t len = frame_ignore();
    ssh_pkt[CLIENT].seq_no_recv = SSH_SEQ_CLOSE_THRESHOLD;
    TEST_ASSERT_EQUAL_INT(-1, client_reads(s_wire, len));
    TEST_ASSERT_EQUAL_UINT32(0u, s_seen_count);
}

// The server refuses to frame a packet at the close limit, and frames the packet before it.
void test_s6_4_the_server_frames_no_packet_at_the_close_limit(void)
{
    keys_for(SSH_CIPHER_CHACHA20POLY1305, SSH_MAC_HMAC_SHA256);
    ssh_pkt[SERVER].seq_no_send = SSH_SEQ_CLOSE_THRESHOLD - 1u;
    ssh_pkt[CLIENT].seq_no_recv = SSH_SEQ_CLOSE_THRESHOLD - 1u;
    const size_t len = frame_ignore();
    TEST_ASSERT_EQUAL_INT(0, client_reads(s_wire, len));
    TEST_ASSERT_EQUAL_UINT32(1u, s_seen_count);
    const SshDir dir = server_out();
    size_t refused = 0u;
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_send(SERVER, IGNORE, sizeof(IGNORE), s_wire, &refused, sizeof(s_wire), &dir));
}

// A sequence number that differs from the one of the server fails the MAC of each aes256-ctr mode (sec 6.4). Under
// chacha20-poly1305 the sequence number also keys the length. Thus a wrong one gives a random length, and
// this case does not use that mode. The aes256-gcm tag does not cover the sequence number.
void test_s6_4_a_wrong_sequence_number_fails_the_mac(void)
{
    for (size_t k = 2u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const size_t len = frame_ignore();
        ssh_pkt[CLIENT].seq_no_recv = 7u;
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, len), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
    }
}
