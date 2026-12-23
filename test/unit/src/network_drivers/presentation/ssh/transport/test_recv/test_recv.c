// ProtoCore v2.0.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The receive side of the binary packet protocol of RFC 4253 sec 6, for each cipher and MAC that the transport offers.
// Connection 0 is the server and connection 1 is the client. Both take the keys of one key exchange (sec 7.2). The
// server frames a packet, and the client reads it. A changed tag, a length that the receive region cannot hold, and a
// sequence number at the close limit each end the connection. A packet that arrives in parts waits for its last part.
//
// OpenSSH reads and writes each of these modes against the host examples. These cases check the paths that a real peer
// does not take: each packet that the receive side must refuse.

#include "crypto/aead/aesgcm/aesgcm.h"
#include "crypto/aead/chachapoly/chachapoly.h"
#include "crypto/cipher/aes256ctr/aes256ctr.h"
#include "crypto/mac/hmac_sha256/hmac_sha256.h"
#include "crypto/mac/hmac_sha512/hmac_sha512.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "server/core/worker/worker.h" // protocore_plain_guard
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
        ssh_pkt_slot_storage(&ssh_pkt[slot]);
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

// Writes @p value at @p at as the uint32 of RFC 4251 sec 5.
static void put_u32(uint8_t *at, uint32_t value)
{
    // Explicit casts take one octet each out of the word
    at[0] = (uint8_t)(value >> 24);
    at[1] = (uint8_t)(value >> 16);
    at[2] = (uint8_t)(value >> 8);
    at[3] = (uint8_t)value;
}

// The count of octets of the tag or the MAC of @p mode.
static size_t tag_of(const RecvMode *mode)
{
    if (mode->cipher == SSH_CIPHER_AES256CTR)
    {
        return ssh_mac_len(mode->mac);
    }
    return mode->cipher == SSH_CIPHER_AES256GCM ? PROTOCORE_AESGCM_TAG_LEN : PROTOCORE_CHACHAPOLY_TAG_LEN;
}

// Sec 6 and sec 6.1: a packet_length of zero, one off the cipher block and one past the receive region each end the
// connection at once. The client does not wait for the rest. The two lengths near 2^32 are there because a sum with one
// of them wraps in 32 bits. Each cipher here is a stream over the length, or has it in the clear. Thus a
// changed octet of the frame changes the same octet of the length.
void test_s6_a_bad_length_ends_the_connection_at_once(void)
{
    static const uint32_t BAD[] = {0u, 0xFFFFFFFCu, 0xFFFFFFFFu, SSH_RX_ASM_CAP};
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        for (size_t b = 0u; b < sizeof(BAD) / sizeof(BAD[0]); b++)
        {
            keys_for(MODES[k].cipher, MODES[k].mac);
            const size_t len = frame_ignore();
            const embed_bool in_the_clear =
                MODES[k].cipher == SSH_CIPHER_AES256GCM || ssh_mac_is_etm(MODES[k].mac) ? EMBED_TRUE : EMBED_FALSE;
            // Explicit cast narrows the length of one frame, which SSH_WIRE_CAP bounds
            const uint32_t framed = (uint32_t)(len - 4u - tag_of(&MODES[k]));
            uint8_t change[4];
            put_u32(change, in_the_clear ? BAD[b] : (framed ^ BAD[b]));
            for (size_t o = 0u; o < sizeof(change); o++)
            {
                s_wire[o] = in_the_clear ? change[o] : (uint8_t)(s_wire[o] ^ change[o]);
            }
            TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, 16u), MODES[k].name);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
        }
    }
}

// The MAC of @p mode over the sequence number @p seq and the @p len octets at @p data (sec 6.4), into @p out.
static void mac_of(const RecvMode *mode, const uint8_t *key, uint32_t seq, const uint8_t *data, size_t len,
                   uint8_t *out)
{
    uint8_t number[4];
    uint8_t *const work = ssh_pkt[SERVER].mac_work;
    put_u32(number, seq);
    if (ssh_mac_len(mode->mac) == 64u)
    {
        HmacSha512.init(work, key, 64u);
        HmacSha512.update(work, number, sizeof(number));
        HmacSha512.update(work, data, len);
        HmacSha512.final(work, out);
        return;
    }
    HmacSha256.init(work, key, 32u);
    HmacSha256.update(work, number, sizeof(number));
    HmacSha256.update(work, data, len);
    HmacSha256.final(work, out);
}

// Seals one packet of the server in s_wire, with the padding_length @p pad_len, and with good keys and a
// good tag. The result is the length of the frame.
static size_t seal(const RecvMode *mode, uint8_t pad_len, uint32_t seq)
{
    const SshKeyMat *const km = &ssh_keys[SERVER][server_out().epoch];
    uint8_t *const work = ssh_pkt[SERVER].cipher_work;
    const embed_bool etm = ssh_mac_is_etm(mode->mac);
    // Encrypt-and-MAC counts the length field in the cipher blocks, and each other mode does not (sec 6)
    const uint32_t packet_len = (mode->cipher == SSH_CIPHER_AES256CTR && !etm) ? 28u : 32u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_wire, .val = 0, .bytes = sizeof(s_wire));
    put_u32(s_wire, packet_len);
    s_wire[4] = pad_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_wire + 5, .src = IGNORE, .bytes = sizeof(IGNORE));
    if (mode->cipher == SSH_CIPHER_CHACHA20POLY1305)
    {
        ChachaPolyV.encrypt_args.key = km->chacha_key_s2c;
        ChachaPolyV.encrypt_args.src = s_wire;
        ChachaPolyV.encrypt_args.dest = s_wire;
        ChachaPolyV.encrypt_args.seqnr = seq;
        ChachaPolyV.encrypt_args.payload_len = packet_len;
        ChachaPoly.encrypt(work);
    }
    else if (mode->cipher == SSH_CIPHER_AES256GCM)
    {
        AesGcmV.seal_args.nonce = km->aes_iv_s2c;
        AesGcmV.seal_args.aad = s_wire;
        AesGcmV.seal_args.aad_len = 4u;
        AesGcmV.seal_args.pt = s_wire + 4;
        AesGcmV.seal_args.pt_len = packet_len;
        AesGcmV.seal_args.ct_out = s_wire + 4;
        AesGcmV.seal_args.tag_out = s_wire + 4u + packet_len;
        AesGcm.seal(km->gcm_ctx_s2c);
    }
    else
    {
        uint8_t mac[64];
        if (!etm)
        {
            mac_of(mode, km->mac_key_s2c, seq, s_wire, 4u + packet_len, mac);
        }
        uint8_t *const first = etm ? s_wire + 4 : s_wire;
        Aes256CtrV.crypt_args.key = km->aes_key_s2c;
        Aes256CtrV.crypt_args.counter = km->aes_iv_s2c;
        Aes256CtrV.crypt_args.in = first;
        Aes256CtrV.crypt_args.out = first;
        Aes256CtrV.crypt_args.len = etm ? packet_len : 4u + packet_len;
        Aes256Ctr.crypt(work);
        if (etm)
        {
            mac_of(mode, km->mac_key_s2c, seq, s_wire, 4u + packet_len, mac);
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_wire + 4u + packet_len, .src = mac, .bytes = tag_of(mode));
    }
    return 4u + packet_len + tag_of(mode);
}

// Sec 6: at least four octets of padding, and a payload of one octet or more in front of it. A peer that holds the keys
// can still send a bad frame. A good tag does not make the frame good, and the connection ends.
void test_s6_a_bad_frame_under_a_good_tag_ends_the_connection(void)
{
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        const embed_bool counts_length = MODES[k].cipher == SSH_CIPHER_AES256CTR && !ssh_mac_is_etm(MODES[k].mac);
        // Explicit cast keeps the packet_length of seal(), which is 28 or 32
        const uint8_t packet_len = (uint8_t)(counts_length ? 28u : 32u);
        const uint8_t bad[] = {0u, 3u, (uint8_t)(packet_len - 1u), packet_len, 0xFFu};
        keys_for(MODES[k].cipher, MODES[k].mac);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, seal(&MODES[k], 19u, 0u)), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, s_seen_count, MODES[k].name);
        for (size_t b = 0u; b < sizeof(bad); b++)
        {
            keys_for(MODES[k].cipher, MODES[k].mac);
            TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, seal(&MODES[k], bad[b], 0u)), MODES[k].name);
        }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, s_seen_count, MODES[k].name);
        s_seen_count = 0u;
    }
}

// Sec 6.4: in each mode, a packet with a good tag at the close limit ends the connection. The next number must not come
// again under one key.
void test_s6_4_each_mode_ends_at_the_close_limit(void)
{
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        ssh_pkt[CLIENT].seq_no_recv = SSH_SEQ_CLOSE_THRESHOLD;
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, seal(&MODES[k], 19u, SSH_SEQ_CLOSE_THRESHOLD)),
                                      MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
    }
}

// Cells that hold the whole plaintext cellblock.
static void *s_hog[4096];

// Takes each octet of the plaintext cellblock that a cell of 16 octets or more can hold. Returns the count of cells.
static size_t pool_fill(void)
{
    size_t held = 0u;
    for (size_t size = SSH_PKT_BUF_SIZE; size >= 16u; size /= 2u)
    {
        while (held < sizeof(s_hog) / sizeof(s_hog[0]))
        {
            void *const cell = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
            if (cell == NULL)
            {
                break;
            }
            s_hog[held] = cell;
            held++;
        }
    }
    return held;
}

// Gives back the @p held cells of pool_fill.
static void pool_empty(size_t held)
{
    while (held > 0u)
    {
        held--;
        protocore_plain_guard()->buf_release(s_hog[held], protocore_plain_owner());
    }
}

// Sec 6: the padding fills the last cipher block, and it is four octets or more. Forty payload lengths give each count
// of padding, in each mode and in each direction.
void test_s6_each_payload_length_arrives_in_both_directions(void)
{
    static const uint8_t payload[40] = {SSH_MSG_IGNORE, 1u, 2u, 3u};
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const SshDir server = server_out();
        const SshDir client = client_in();
        for (size_t n = 1u; n <= sizeof(payload); n++)
        {
            size_t len = 0u;
            s_seen_count = 0u;
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, ssh_pkt_send(SERVER, payload, n, s_wire, &len, sizeof(s_wire), &server),
                                          MODES[k].name);
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, len), MODES[k].name);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(n, s_seen_len, MODES[k].name);
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, ssh_pkt_send(CLIENT, payload, n, s_wire, &len, sizeof(s_wire), &client),
                                          MODES[k].name);
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, ssh_pkt_recv(SERVER, s_wire, len, on_message, &server), MODES[k].name);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(n, s_seen_len, MODES[k].name);
            TEST_ASSERT_EQUAL_MEMORY_MESSAGE(payload, s_seen, n, MODES[k].name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, s_seen_count, MODES[k].name);
        }
    }
}

// A packet that arrives one octet at a time gives its message with the last octet, and not before.
void test_s6_a_packet_can_arrive_one_octet_at_a_time(void)
{
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const size_t len = frame_ignore();
        for (size_t at = 0u; at < len; at++)
        {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire + at, 1u), MODES[k].name);
        }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, s_seen_count, MODES[k].name);
        s_seen_count = 0u;
    }
}

// Sec 6: a packet has a payload. A packet with none, and one that is one octet too long for its output, does not go
// out. Neither uses a sequence number.
void test_s6_a_packet_that_does_not_fit_is_not_sent(void)
{
    for (size_t k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const SshDir dir = server_out();
        size_t len = 0u;
        TEST_ASSERT_EQUAL_INT(0, ssh_pkt_send(SERVER, IGNORE, sizeof(IGNORE), s_wire, &len, sizeof(s_wire), &dir));
        const uint32_t next = ssh_pkt[SERVER].seq_no_send;
        size_t none = 0u;
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, ssh_pkt_send(SERVER, IGNORE, sizeof(IGNORE), s_wire, &none, len - 1u, &dir),
                                      MODES[k].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, ssh_pkt_send(SERVER, IGNORE, 0u, s_wire, &none, sizeof(s_wire), &dir),
                                      MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(next, ssh_pkt[SERVER].seq_no_send, MODES[k].name);
        TEST_ASSERT_EQUAL_size_t(0u, none);
    }
}

// Sec 6: under aes256-ctr the encrypted part is a whole count of cipher blocks. A length that is off the block ends the
// connection before the rest of the packet arrives.
void test_s6_a_length_off_the_cipher_block_ends_the_connection(void)
{
    for (size_t k = 2u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        (void)frame_ignore();
        s_wire[3] ^= 0x01u; // the cipher is a stream, thus the same bit of the length changes in each mode
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, 16u), MODES[k].name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
    }
}

// The plaintext of an aes256-gcm packet needs a cell. With no cell, the connection ends and its region is empty.
void test_a_full_pool_ends_an_aes256_gcm_connection(void)
{
    keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
    const size_t len = frame_ignore();
    const size_t held = pool_fill();
    const int refused = client_reads(s_wire, len);
    pool_empty(held);
    TEST_ASSERT_EQUAL_INT(-1, refused);
    TEST_ASSERT_EQUAL_UINT32(0u, s_seen_count);
    TEST_ASSERT_EQUAL_size_t(0u, ssh_pkt[CLIENT].rx_len);
}

// A region that is full and holds no whole packet ends the connection. The next octet has no place to go.
void test_a_full_region_ends_the_connection(void)
{
    keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
    ssh_pkt[CLIENT].rx_len = SSH_RX_ASM_CAP;
    TEST_ASSERT_EQUAL_INT(-1, client_reads(IGNORE, 1u));
    TEST_ASSERT_EQUAL_size_t(0u, ssh_pkt[CLIENT].rx_len);
}
