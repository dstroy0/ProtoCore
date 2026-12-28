// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "network_drivers/presentation/ssh/ssh.h" // the span of a connection
#include "network_drivers/presentation/ssh/transport/ssh_kexhash/ssh_kexhash.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "server/core/worker/worker.h" // protocore_plain_guard
#include "shared/octets/octets.h"
#include "src/crypto/aead/aes_gcm.h"
#include "src/crypto/aead/chacha20_poly1305_ssh.h"
#include <unity.h>

#define SERVER 0u
#define CLIENT 1u

// The frame of a packet of the server.
static embed_u8 s_wire[SSH_WIRE_CAP];
// The shared secret and the exchange hash of the key exchange. Any values do, and both ends take the same values.
static embed_u8 s_K[256];
static embed_u8 s_H[32];
static embed_u8 s_work[PROTOCORE_SSH_KDF_BORROW];

// The last message that the client read, and the count of its messages.
static embed_u8 s_seen[64];
static embed_word s_seen_len;
static embed_u32 s_seen_count;
static embed_u8 s_seen_type;
// The payload that the next message must have, or EMBED_NULL.
static const embed_u8 *s_expect;

// SSH_MSG_IGNORE with the string "abc" (RFC 4253 sec 11.2). A party can send it in each phase.
static const embed_u8 IGNORE[] = {SSH_MSG_IGNORE, 0x00, 0x00, 0x00, 0x03, 'a', 'b', 'c'};

// Where the digest of the next KEXINIT goes, or EMBED_NULL.
static embed_u8 *s_digest;
static void server_takes_kexinit(const embed_u8 *payload, embed_u8 out[32]);

static void on_message(embed_u8 conn, embed_u8 type, const embed_u8 *payload, embed_word len)
{
    (void)conn;
    s_seen_count++;
    s_seen_len = len;
    s_seen_type = type;
    if (s_digest != EMBED_NULL)
    {
        server_takes_kexinit(payload, s_digest);
        return;
    }
    if (s_expect != EMBED_NULL)
    {
        TEST_ASSERT_EQUAL_MEMORY(s_expect, payload, len);
    }
    if (len <= EMBED_SIZEOF(s_seen))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_seen, .src = payload, .bytes = len);
    }
}

void setUp(void)
{
    s_seen_count = 0u;
    s_seen_len = 0u;
    s_digest = EMBED_NULL;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_K, .val = 0x5A, .bytes = EMBED_SIZEOF(s_K));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_H, .val = 0xA5, .bytes = EMBED_SIZEOF(s_H));
}

void tearDown(void)
{
    ssh_pkt_init(SERVER);
    ssh_pkt_init(CLIENT);
}

// Give both connections the keys of one exchange, with @p cipher and @p mac in each direction.
static void keys_for(embed_u8 cipher, embed_u8 mac)
{
    for (embed_u8 slot = 0u; slot < 2u; slot++)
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
                             .h_len = EMBED_SIZEOF(s_H),
                             .sid_len = EMBED_SIZEOF(s_H),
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
    const SshDir dir = {EMBED_TRUE, (embed_u8)(1u - ssh_sess[SERVER].out.epoch)};
    return dir;
}

// The inbound direction of the client, with the keys of keys_for.
static SshDir client_in(void)
{
    // Explicit cast narrows the epoch, which is 0 or 1
    const SshDir dir = {EMBED_TRUE, (embed_u8)(1u - ssh_sess[CLIENT].in.epoch)};
    return dir;
}

// The server frames IGNORE in s_wire, and gives the length of the frame.
static embed_word frame_ignore(void)
{
    const SshDir dir = server_out();
    embed_word len = 0u;
    TEST_ASSERT_EQUAL_INT(0,
                          ssh_pkt_send(SERVER, IGNORE, EMBED_SIZEOF(IGNORE), s_wire, &len, EMBED_SIZEOF(s_wire), &dir));
    return len;
}

static int client_reads(const embed_u8 *data, embed_word len)
{
    const SshDir dir = client_in();
    return ssh_pkt_recv(CLIENT, data, len, on_message, &dir);
}

// The cipher and the MAC of each mode of the transport.
typedef struct
{
    embed_u8 cipher;
    embed_u8 mac;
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
#define MODE_COUNT (EMBED_SIZEOF(MODES) / EMBED_SIZEOF(MODES[0]))

// Sec 6: the client reads the payload that the server framed, in each mode. Two packets in one read give two messages.
void test_s6_each_mode_carries_the_payload(void)
{
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const embed_word first = frame_ignore();
        const SshDir dir = server_out();
        embed_word second = 0u;
        TEST_ASSERT_EQUAL_INT_MESSAGE(0,
                                      ssh_pkt_send(SERVER, IGNORE, EMBED_SIZEOF(IGNORE), s_wire + first, &second,
                                                   EMBED_SIZEOF(s_wire) - first, &dir),
                                      MODES[k].name);
        // The frame holds no plaintext: the payload is not at its offset of an unencrypted packet (sec 6).
        TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(0, (protocore_octets_eq(s_wire + 5, IGNORE, EMBED_SIZEOF(IGNORE)) ? 0 : 1),
                                          MODES[k].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, first + second), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, s_seen_count, MODES[k].name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(EMBED_SIZEOF(IGNORE), s_seen_len, MODES[k].name);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(IGNORE, s_seen, EMBED_SIZEOF(IGNORE), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, ssh_pkt[CLIENT].seq_no_recv, MODES[k].name);
        s_seen_count = 0u;
    }
}

// A packet that arrives in two parts gives no message for the first part, and gives its message with the second.
void test_s6_a_packet_in_two_parts_waits_for_the_second(void)
{
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const embed_word len = frame_ignore();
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
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const embed_word len = frame_ignore();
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
    static const embed_u8 TOO_LONG[] = {0xFF, 0xFF, 0xFF, 0xF0};
    for (embed_word k = 1u; k < 4u; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(TOO_LONG, EMBED_SIZEOF(TOO_LONG)), MODES[k].name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
    }
}

// RFC 5647 sec 7.2: under aes256-gcm the encrypted part is a whole count of 16-octet blocks. A length of 20 ends the
// connection. A length of 0 ends it too.
void test_rfc5647_s7_2_a_length_off_the_block_ends_the_connection(void)
{
    static const embed_u8 OFF_BLOCK[] = {0x00, 0x00, 0x00, 0x14};
    static const embed_u8 EMPTY[] = {0x00, 0x00, 0x00, 0x00};
    keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
    TEST_ASSERT_EQUAL_INT(-1, client_reads(OFF_BLOCK, EMBED_SIZEOF(OFF_BLOCK)));
    TEST_ASSERT_EQUAL_INT(-1, client_reads(EMPTY, EMBED_SIZEOF(EMPTY)));
}

// Sec 6.4: the sequence number must not wrap. The aes256-gcm tag does not cover it (RFC 5647 sec 7.1). Thus a packet
// with a good tag reaches the check, and a client at the close limit ends the connection.
void test_s6_4_a_sequence_number_at_the_close_limit_ends_the_connection(void)
{
    keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
    const embed_word len = frame_ignore();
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
    const embed_word len = frame_ignore();
    TEST_ASSERT_EQUAL_INT(0, client_reads(s_wire, len));
    TEST_ASSERT_EQUAL_UINT32(1u, s_seen_count);
    const SshDir dir = server_out();
    embed_word refused = 0u;
    TEST_ASSERT_EQUAL_INT(
        -1, ssh_pkt_send(SERVER, IGNORE, EMBED_SIZEOF(IGNORE), s_wire, &refused, EMBED_SIZEOF(s_wire), &dir));
}

// A sequence number that differs from the one of the server fails the MAC of each aes256-ctr mode (sec 6.4). Under
// chacha20-poly1305 the sequence number also keys the length. Thus a wrong one gives a random length, and
// this case does not use that mode. The aes256-gcm tag does not cover the sequence number.
void test_s6_4_a_wrong_sequence_number_fails_the_mac(void)
{
    for (embed_word k = 2u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const embed_word len = frame_ignore();
        ssh_pkt[CLIENT].seq_no_recv = 7u;
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, len), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
    }
}

// Writes @p value at @p at as the uint32 of RFC 4251 sec 5.
static void put_u32(embed_u8 *at, embed_u32 value)
{
    // Explicit casts take one octet each out of the word
    at[0] = (embed_u8)(value >> 24);
    at[1] = (embed_u8)(value >> 16);
    at[2] = (embed_u8)(value >> 8);
    at[3] = (embed_u8)value;
}

// The count of octets of the tag or the MAC of @p mode.
static embed_word tag_of(const RecvMode *mode)
{
    if (mode->cipher == SSH_CIPHER_AES256CTR)
    {
        return ssh_mac_len(mode->mac);
    }
    return mode->cipher == SSH_CIPHER_AES256GCM ? IDEMIP_AEAD_TAG_LEN : IDEMIP_POLY1305_LEN;
}

// Sec 6 and sec 6.1: a packet_length of zero, one off the cipher block and one past the largest packet each end the
// connection at once. The client does not wait for the rest. The two lengths near 2^32 are there because a sum with one
// of them wraps in 32 bits. Each cipher here is a stream over the length, or has it in the clear. Thus a
// changed octet of the frame changes the same octet of the length.
void test_s6_a_bad_length_ends_the_connection_at_once(void)
{
    static const embed_u32 BAD[] = {0u, 0xFFFFFFFCu, 0xFFFFFFFFu, PROTOCORE_SSH_PACKET_LIMIT};
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        for (embed_word b = 0u; b < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); b++)
        {
            keys_for(MODES[k].cipher, MODES[k].mac);
            const embed_word len = frame_ignore();
            const embed_bool in_the_clear =
                MODES[k].cipher == SSH_CIPHER_AES256GCM || ssh_mac_is_etm(MODES[k].mac) ? EMBED_TRUE : EMBED_FALSE;
            // Explicit cast narrows the length of one frame, which SSH_WIRE_CAP bounds
            const embed_u32 framed = (embed_u32)(len - 4u - tag_of(&MODES[k]));
            embed_u8 change[4];
            put_u32(change, in_the_clear ? BAD[b] : (framed ^ BAD[b]));
            for (embed_word o = 0u; o < EMBED_SIZEOF(change); o++)
            {
                s_wire[o] = in_the_clear ? change[o] : (embed_u8)(s_wire[o] ^ change[o]);
            }
            TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, 16u), MODES[k].name);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
        }
    }
}

// The MAC of @p mode over the sequence number @p seq and the @p len octets at @p data (sec 6.4), into @p out.
static void mac_of(const RecvMode *mode, const embed_u8 *key, embed_u32 seq, const embed_u8 *data, embed_word len,
                   embed_u8 *out)
{
    embed_u8 number[4];
    embed_u8 *const work = ssh_pkt[SERVER].mac_work;
    put_u32(number, seq);
    if (ssh_mac_len(mode->mac) == 64u)
    {
        sha512.hmac_begin(work, key, 64u);
        sha512.take(work, number, EMBED_SIZEOF(number));
        sha512.take(work, data, len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = sha512.hmac_finish(work), .bytes = IDEMIP_SHA512_LEN);
        return;
    }
    sha256.hmac_begin(work, key, 32u);
    sha256.take(work, number, EMBED_SIZEOF(number));
    sha256.take(work, data, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = sha256.hmac_finish(work), .bytes = IDEMIP_SHA256_LEN);
}

// Seals one packet of the server in s_wire, with the padding_length @p pad_len, and with good keys and a
// good tag. The result is the length of the frame.
static embed_word seal(const RecvMode *mode, embed_u8 pad_len, embed_u32 seq)
{
    const SshKeyMat *const km = &ssh_keys[SERVER][server_out().epoch];
    embed_u8 *const work = ssh_pkt[SERVER].cipher_work;
    const embed_bool etm = ssh_mac_is_etm(mode->mac);
    // Encrypt-and-MAC counts the length field in the cipher blocks, and each other mode does not (sec 6)
    const embed_u32 packet_len = (mode->cipher == SSH_CIPHER_AES256CTR && !etm) ? 28u : 32u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_wire, .val = 0, .bytes = EMBED_SIZEOF(s_wire));
    put_u32(s_wire, packet_len);
    s_wire[4] = pad_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_wire + 5, .src = IGNORE, .bytes = EMBED_SIZEOF(IGNORE));
    if (mode->cipher == SSH_CIPHER_CHACHA20POLY1305)
    {
        chacha20_poly1305_ssh.seal(work, km->chacha_key_s2c, seq, s_wire, s_wire, 4u + packet_len);
    }
    else if (mode->cipher == SSH_CIPHER_AES256GCM)
    {
        const AeadRecord record = {.nonce = km->aes_iv_s2c,
                                   .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                   .aad = s_wire,
                                   .aad_len = 4u,
                                   .in = s_wire + 4,
                                   .len = packet_len,
                                   .out = s_wire + 4};
        TEST_ASSERT_TRUE(aes_gcm.key(work, km->aes_key_s2c, IDEMIP_AES256_KEY_LEN));
        TEST_ASSERT_TRUE(aes_gcm.seal(work, &record, s_wire + 4u + packet_len));
    }
    else
    {
        embed_u8 mac[64];
        if (!etm)
        {
            mac_of(mode, km->mac_key_s2c, seq, s_wire, 4u + packet_len, mac);
        }
        embed_u8 *const first = etm ? s_wire + 4 : s_wire;
        TEST_ASSERT_TRUE(aes_ctr.key(work, km->aes_key_s2c, IDEMIP_AES256_KEY_LEN));
        TEST_ASSERT_TRUE(
            aes_ctr.crypt(work, km->aes_iv_s2c, IDEMIP_AES_BLOCK, first, first, etm ? packet_len : 4u + packet_len));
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
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        const embed_bool counts_length = MODES[k].cipher == SSH_CIPHER_AES256CTR && !ssh_mac_is_etm(MODES[k].mac);
        // Explicit cast keeps the packet_length of seal(), which is 28 or 32
        const embed_u8 packet_len = (embed_u8)(counts_length ? 28u : 32u);
        const embed_u8 bad[] = {0u, 3u, (embed_u8)(packet_len - 1u), packet_len, 0xFFu};
        keys_for(MODES[k].cipher, MODES[k].mac);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, seal(&MODES[k], 19u, 0u)), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, s_seen_count, MODES[k].name);
        for (embed_word b = 0u; b < EMBED_SIZEOF(bad); b++)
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
    for (embed_word k = 0u; k < MODE_COUNT; k++)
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
static embed_word pool_fill(void)
{
    embed_word held = 0u;
    for (embed_word size = SSH_PKT_BUF_SIZE; size >= 16u; size /= 2u)
    {
        while (held < EMBED_SIZEOF(s_hog) / EMBED_SIZEOF(s_hog[0]))
        {
            void *const cell = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
            if (cell == EMBED_NULL)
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
static void pool_empty(embed_word held)
{
    while (held > 0u)
    {
        held--;
        protocore_plain_guard()->buf_release(s_hog[held], protocore_plain_owner());
    }
}

// The MAC and the cipher of each mode stay in their regions. The messages that wait for the end of an exchange are
// behind those regions, and no packet changes them.
void test_no_mode_writes_over_the_messages_that_wait(void)
{
    static embed_u8 s_expected[PROTOCORE_SSH_HELD_CAP];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_expected, .val = 0xC3, .bytes = EMBED_SIZEOF(s_expected));
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        for (embed_u8 slot = 0u; slot < 2u; slot++)
        {
            embed_u8 *const waits = Ssh.conn_slot(protocore_ssh_span(), slot) + PROTOCORE_SSH_OFF_HELD;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = waits, .src = s_expected, .bytes = EMBED_SIZEOF(s_expected));
        }
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, frame_ignore()), MODES[k].name);
        for (embed_u8 slot = 0u; slot < 2u; slot++)
        {
            const embed_u8 *const waits = Ssh.conn_slot(protocore_ssh_span(), slot) + PROTOCORE_SSH_OFF_HELD;
            TEST_ASSERT_EQUAL_MEMORY_MESSAGE(s_expected, waits, EMBED_SIZEOF(s_expected), MODES[k].name);
        }
    }
}

// Sec 6: the padding fills the last cipher block, and it is four octets or more. Forty payload lengths give each count
// of padding, in each mode and in each direction.
void test_s6_each_payload_length_arrives_in_both_directions(void)
{
    static const embed_u8 payload[40] = {SSH_MSG_IGNORE, 1u, 2u, 3u};
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const SshDir server = server_out();
        const SshDir client = client_in();
        for (embed_word n = 1u; n <= EMBED_SIZEOF(payload); n++)
        {
            embed_word len = 0u;
            s_seen_count = 0u;
            TEST_ASSERT_EQUAL_INT_MESSAGE(
                0, ssh_pkt_send(SERVER, payload, n, s_wire, &len, EMBED_SIZEOF(s_wire), &server), MODES[k].name);
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, len), MODES[k].name);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(n, s_seen_len, MODES[k].name);
            TEST_ASSERT_EQUAL_INT_MESSAGE(
                0, ssh_pkt_send(CLIENT, payload, n, s_wire, &len, EMBED_SIZEOF(s_wire), &client), MODES[k].name);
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
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const embed_word len = frame_ignore();
        for (embed_word at = 0u; at < len; at++)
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
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        const SshDir dir = server_out();
        embed_word len = 0u;
        TEST_ASSERT_EQUAL_INT(
            0, ssh_pkt_send(SERVER, IGNORE, EMBED_SIZEOF(IGNORE), s_wire, &len, EMBED_SIZEOF(s_wire), &dir));
        const embed_u32 next = ssh_pkt[SERVER].seq_no_send;
        embed_word none = 0u;
        TEST_ASSERT_EQUAL_INT_MESSAGE(
            -1, ssh_pkt_send(SERVER, IGNORE, EMBED_SIZEOF(IGNORE), s_wire, &none, len - 1u, &dir), MODES[k].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, ssh_pkt_send(SERVER, IGNORE, 0u, s_wire, &none, EMBED_SIZEOF(s_wire), &dir),
                                      MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(next, ssh_pkt[SERVER].seq_no_send, MODES[k].name);
        TEST_ASSERT_EQUAL_size_t(0u, none);
    }
}

// Sec 6: under aes256-ctr the encrypted part is a whole count of cipher blocks. A length that is off the block ends the
// connection before the rest of the packet arrives.
void test_s6_a_length_off_the_cipher_block_ends_the_connection(void)
{
    for (embed_word k = 2u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        (void)frame_ignore();
        s_wire[3] ^= 0x01u; // the cipher is a stream, thus the same bit of the length changes in each mode
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads(s_wire, 16u), MODES[k].name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
    }
}

// Each mode decrypts in the reassembly region. Thus a pool with no room refuses no packet.
void test_a_full_pool_refuses_no_packet(void)
{
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        s_seen_count = 0u;
        const embed_word len = frame_ignore();
        const embed_word held = pool_fill();
        const int taken = client_reads(s_wire, len);
        pool_empty(held);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, taken, MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, s_seen_count, MODES[k].name);
    }
}

// A message of the largest payload, and its frame.
static embed_u8 s_long[SSH_RFC_MAX_PAYLOAD];
static embed_u8 s_frame[SSH_RFC_MAX_PACKET];

// The octets that the handler gets of the message in s_long. A packet that passes in parts gives the short form of its
// message.
static embed_word long_seen(embed_word short_len)
{
    return PROTOCORE_SSH_LONG_PACKETS ? short_len : EMBED_SIZEOF(s_long);
}

// The server frames s_long in s_frame with message number @p type, and gives the length of the frame.
static embed_word frame_long(const RecvMode *mode, embed_u8 type)
{
    keys_for(mode->cipher, mode->mac);
    for (embed_word n = 0u; n < EMBED_SIZEOF(s_long); n++)
    {
        s_long[n] = (embed_u8)(n * 7u);
    }
    s_long[0] = type;
    const SshDir dir = server_out();
    embed_word len = 0u;
    s_seen_count = 0u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(
        0, ssh_pkt_send(SERVER, s_long, EMBED_SIZEOF(s_long), s_frame, &len, EMBED_SIZEOF(s_frame), &dir), mode->name);
    return len;
}

// The client reads the @p len octets of s_frame in parts of @p step octets. Returns the result of the last part.
static int client_reads_long(embed_word len, embed_word step)
{
    int result = 0;
    for (embed_word at = 0u; at < len && result == 0; at += step)
    {
        TEST_ASSERT_EQUAL_UINT32(0u, s_seen_count);
        result = client_reads(s_frame + at, len - at < step ? len - at : step);
    }
    return result;
}

// Sec 6.1: "All implementations MUST be able to process packets with an uncompressed payload length of 32768 bytes or
// less". The packet arrives in parts of each size, in each mode, and the packet after it arrives too.
void test_s6_1_a_payload_of_32768_octets_arrives_in_each_mode(void)
{
    static const embed_word STEPS[] = {1u, 63u, 1460u, EMBED_SIZEOF(s_frame)};
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        for (embed_word s = 0u; s < EMBED_SIZEOF(STEPS) / EMBED_SIZEOF(STEPS[0]); s++)
        {
            const embed_word len = frame_long(&MODES[k], SSH_MSG_IGNORE);
            s_expect = s_long;
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads_long(len, STEPS[s]), MODES[k].name);
            s_expect = EMBED_NULL;
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, s_seen_count, MODES[k].name);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(long_seen(1u), s_seen_len, MODES[k].name);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_wire, frame_ignore()), MODES[k].name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, s_seen_count, MODES[k].name);
        }
    }
}

// A long packet and the packet after it can arrive in one read.
void test_a_packet_behind_a_long_one_arrives_with_it(void)
{
    static embed_u8 s_two[EMBED_SIZEOF(s_frame) + SSH_WIRE_CAP];
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        const embed_word first = frame_long(&MODES[k], SSH_MSG_IGNORE);
        const embed_word second = frame_ignore();
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_two, .src = s_frame, .bytes = first);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_two + first, .src = s_wire, .bytes = second);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, client_reads(s_two, first + second), MODES[k].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, s_seen_count, MODES[k].name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(EMBED_SIZEOF(IGNORE), s_seen_len, MODES[k].name);
    }
}

// Sec 6.4: a changed bit of a long packet ends the connection, wherever the bit is, and no message goes to the handler.
void test_s6_4_a_changed_long_packet_gives_no_message(void)
{
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        const embed_word whole = frame_long(&MODES[k], SSH_MSG_IGNORE);
        const embed_word tag = whole - tag_of(&MODES[k]);
        const embed_word places[] = {5u, 300u, tag / 2u, tag - 1u, tag, whole - 1u};
        for (embed_word p = 0u; p < EMBED_SIZEOF(places) / EMBED_SIZEOF(places[0]); p++)
        {
            const embed_word len = frame_long(&MODES[k], SSH_MSG_IGNORE);
            s_frame[places[p]] ^= 0x10u;
            TEST_ASSERT_EQUAL_INT_MESSAGE(-1, client_reads_long(len, 1460u), MODES[k].name);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, s_seen_count, MODES[k].name);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, ssh_pkt[CLIENT].rx_len, MODES[k].name);
        }
    }
}

// Sec 11.4: a long message of an unknown number goes to the handler, which answers it with an UNIMPLEMENTED.
void test_s11_4_a_long_message_of_an_unknown_number_arrives(void)
{
    const embed_word len = frame_long(&MODES[0], 200u);
    TEST_ASSERT_EQUAL_INT(0, client_reads_long(len, 1460u));
    TEST_ASSERT_EQUAL_UINT8(200u, s_seen_type);
    TEST_ASSERT_EQUAL_size_t(long_seen(1u), s_seen_len);
}

// The sequence number that ends the connection does so for a long packet too (RFC 4251 sec 9.3.2).
void test_a_long_packet_at_the_close_limit_ends_the_connection(void)
{
    const embed_word len = frame_long(&MODES[1], SSH_MSG_IGNORE); // the nonce of GCM does not have the sequence number
    ssh_pkt[CLIENT].seq_no_recv = SSH_SEQ_CLOSE_THRESHOLD;
    TEST_ASSERT_EQUAL_INT(-1, client_reads_long(len, 1460u));
    TEST_ASSERT_EQUAL_UINT32(0u, s_seen_count);
}

// Sec 6.1: a packet of 35000 octets, with its length field, passes. Before the first exchange it has no MAC. Sec 6: a
// packet with less than four octets of padding ends the connection.
void test_s6_1_a_packet_of_35000_octets_arrives(void)
{
    static const SshDir plain = {EMBED_FALSE, 0};
    static const embed_u8 PADDING[] = {255u, 4u, 3u};
    for (embed_word p = 0u; p < EMBED_SIZEOF(PADDING); p++)
    {
        ssh_transport_init(CLIENT);
        ssh_pkt_init(CLIENT);
        s_seen_count = 0u;
        put_u32(s_frame, (embed_u32)EMBED_SIZEOF(s_frame) - 4u);
        s_frame[4] = PADDING[p];
        s_frame[5] = SSH_MSG_IGNORE;
        const embed_bool good = (embed_bool)(PADDING[p] >= 4u);
        TEST_ASSERT_EQUAL_INT(good ? 0 : -1, ssh_pkt_recv(CLIENT, s_frame, EMBED_SIZEOF(s_frame), on_message, &plain));
        TEST_ASSERT_EQUAL_UINT32(good ? 1u : 0u, s_seen_count);
        if (good)
        {
            TEST_ASSERT_EQUAL_size_t(PROTOCORE_SSH_LONG_PACKETS ? 1u : EMBED_SIZEOF(s_frame) - 5u - PADDING[p],
                                     s_seen_len);
        }
    }
}

// The length of the KEXINIT in s_long.
static embed_word s_kexinit_len;

// Put a KEXINIT of @p total octets in s_long. Its first name-list has the names of a client, and one name more that
// fills the message.
static void kexinit_long(embed_word total)
{
    static embed_u8 s_kexinit[PROTOCORE_SSH_KEXINIT_S_MAX];
    SshTransportV.slot = CLIENT;
    SshTransportV.out_args.out = s_kexinit;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_kexinit);
    SshTransport.kexinit_build(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
    const embed_word whole = SshTransportV.out_args.out_len;
    const embed_word names = ((embed_word)s_kexinit[19] << 8) | s_kexinit[20];
    const embed_word more = total - whole;
    s_kexinit_len = total;
    const embed_word head = 21u + names;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_long, .src = s_kexinit, .bytes = head);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_long + head, .val = 'x', .bytes = more);
    s_long[head] = ',';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_long + head + more, .src = s_kexinit + head, .bytes = whole - head);
    // Explicit casts take the two low octets of the length
    s_long[19] = (embed_u8)((names + more) >> 8);
    s_long[20] = (embed_u8)(names + more);
}

// The server takes the KEXINIT that came. Its payload is @p payload, or EMBED_NULL when the message passed in parts.
// The digest of the exchange goes to @p out.
static void server_takes_kexinit(const embed_u8 *payload, embed_u8 out[32])
{
    ssh_sess[SERVER].phase = SSH_PHASE_KEXINIT;
    SshTransportV.slot = SERVER;
    SshTransportV.pkt.payload = payload;
    SshTransportV.pkt.len = s_kexinit_len;
    SshTransport.kexinit_parse(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
    SshKexHashV.final_args.out = out;
    SshKexHash.final(ssh_sess[SERVER].kex_hash);
}

// Sec 7.1 and sec 8: a KEXINIT that passes in parts selects the algorithms, and gives the digest, of the same message
// in one part.
void test_s7_1_a_long_kexinit_passes_in_parts(void)
{
    static const embed_u8 seed[32] = {5u};
    embed_u8 whole[32];
    embed_u8 parts[32];
    protocore_ssh_hostkey_ed25519_set(seed);
    for (embed_word k = 0u; k < MODE_COUNT; k++)
    {
        keys_for(MODES[k].cipher, MODES[k].mac);
        kexinit_long(EMBED_SIZEOF(s_long));
        server_takes_kexinit(s_long, whole);
        const SshSession expected = ssh_sess[SERVER];

        keys_for(MODES[k].cipher, MODES[k].mac);
        const SshDir client = client_in();
        const SshDir server = server_out();
        embed_word len = 0u;
        s_seen_count = 0u;
        s_digest = parts;
        TEST_ASSERT_EQUAL_INT(
            0, ssh_pkt_send(CLIENT, s_long, EMBED_SIZEOF(s_long), s_frame, &len, EMBED_SIZEOF(s_frame), &client));
        for (embed_word at = 0u; at < len; at += 777u)
        {
            const embed_word part = len - at < 777u ? len - at : 777u;
            TEST_ASSERT_EQUAL_INT_MESSAGE(0, ssh_pkt_recv(SERVER, s_frame + at, part, on_message, &server),
                                          MODES[k].name);
        }
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, s_seen_count, MODES[k].name);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(SSH_MSG_KEXINIT, s_seen_type, MODES[k].name);
        s_digest = EMBED_NULL;
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(whole, parts, EMBED_SIZEOF(whole), MODES[k].name);
        TEST_ASSERT_EQUAL_INT(expected.kex_alg, ssh_sess[SERVER].kex_alg);
        TEST_ASSERT_EQUAL_INT(expected.hostkey_alg, ssh_sess[SERVER].hostkey_alg);
        TEST_ASSERT_EQUAL_UINT8(expected.cipher_alg_c2s, ssh_sess[SERVER].cipher_alg_c2s);
        TEST_ASSERT_EQUAL_UINT8(expected.cipher_alg_s2c, ssh_sess[SERVER].cipher_alg_s2c);
        TEST_ASSERT_EQUAL(expected.ext_info_enabled, ssh_sess[SERVER].ext_info_enabled);
    }
}

// Sec 7.1: the reader of a KEXINIT takes it in parts of 64 octets or more. Here each field of its end, and its padding,
// comes at each place of such a part.
void test_s7_1_a_long_kexinit_can_end_at_each_place_of_a_part(void)
{
    static const embed_u8 seed[32] = {5u};
    embed_u8 digest[32];
    protocore_ssh_hostkey_ed25519_set(seed);
    for (embed_word cut = 0u; cut < 80u; cut++)
    {
        keys_for(SSH_CIPHER_CHACHA20POLY1305, SSH_MAC_HMAC_SHA256);
        kexinit_long(4000u + cut);
        const SshDir client = client_in();
        const SshDir server = server_out();
        embed_word len = 0u;
        s_seen_count = 0u;
        TEST_ASSERT_EQUAL_INT(
            0, ssh_pkt_send(CLIENT, s_long, s_kexinit_len, s_frame, &len, EMBED_SIZEOF(s_frame), &client));
        s_digest = digest;
        for (embed_word at = 0u; at < len; at += 64u)
        {
            TEST_ASSERT_EQUAL_INT(
                0, ssh_pkt_recv(SERVER, s_frame + at, len - at < 64u ? len - at : 64u, on_message, &server));
        }
        s_digest = EMBED_NULL;
        TEST_ASSERT_EQUAL_UINT32(1u, s_seen_count);
    }
}

// Sec 6 permits 255 octets of padding. Here the end of the KEXINIT is far in front of the end of its packet, and it
// comes at each place of a part. Sec 7.1: a guess that names another first method makes the server ignore one packet.
void test_s7_1_a_long_kexinit_with_much_padding_passes(void)
{
    static const SshDir plain = {EMBED_FALSE, 0};
    static const embed_u8 seed[32] = {5u};
    embed_u8 digest[32];
    protocore_ssh_hostkey_ed25519_set(seed);
    ssh_kex_set_prefer_rsa(EMBED_FALSE); // the server has no RSA key, and thus the two first host keys are the same
    for (embed_word cut = 0u; cut < 80u; cut++)
    {
        const embed_bool follows = (embed_bool)((cut & 1u) != 0u);
        const embed_bool wrong = (embed_bool)((cut & 2u) != 0u);
        keys_for(SSH_CIPHER_CHACHA20POLY1305, SSH_MAC_HMAC_SHA256);
        kexinit_long(4000u + cut);
        s_long[s_kexinit_len - 5u] = follows ? 1u : 0u;
        if (wrong)
        {
            s_long[21] = 'x'; // the first octet of the first method
        }
        const embed_word padding = 255u - ((5u + s_kexinit_len + 255u) % 8u);
        const embed_word len = 5u + s_kexinit_len + padding;
        // Explicit casts narrow two lengths that the frame bounds
        put_u32(s_frame, (embed_u32)(len - 4u));
        s_frame[4] = (embed_u8)padding;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_frame + 5u, .src = s_long, .bytes = s_kexinit_len);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = s_frame + 5u + s_kexinit_len, .val = 0u, .bytes = padding);
        s_seen_count = 0u;
        s_digest = digest;
        for (embed_word at = 0u; at < len; at += 64u)
        {
            TEST_ASSERT_EQUAL_INT(
                0, ssh_pkt_recv(SERVER, s_frame + at, len - at < 64u ? len - at : 64u, on_message, &plain));
        }
        s_digest = EMBED_NULL;
        TEST_ASSERT_EQUAL_UINT32(1u, s_seen_count);
        TEST_ASSERT_EQUAL(follows && wrong, ssh_sess[SERVER].drop_guessed_kex_pkt);
    }
    ssh_kex_set_prefer_rsa(EMBED_TRUE);
}

// The strict key exchange permits only the messages of the exchange before the first NEWKEYS. A long message of another
// number ends the connection too.
void test_a_long_message_in_a_strict_exchange_ends_the_connection(void)
{
    const embed_word len = frame_long(&MODES[0], SSH_MSG_IGNORE);
    ssh_sess[CLIENT].strict_kex = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(-1, client_reads_long(len, 1460u));
    TEST_ASSERT_EQUAL_UINT32(0u, s_seen_count);
}

// The answer of the client to a KEXINIT.
static embed_u8 s_answer[PROTOCORE_SSH_KEXINIT_S_MAX];
static embed_word s_answer_cap;

// The client gets a KEXINIT in a session that runs. It builds its answer, and then it takes the message.
static void client_answers(embed_u8 conn, embed_u8 type, const embed_u8 *payload, embed_word len)
{
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_KEXINIT, type);
    s_seen_count++;
    SshTransportV.slot = conn;
    SshTransportV.out_args.out = s_answer;
    SshTransportV.out_args.cap = s_answer_cap;
    SshTransport.kexinit_build(protocore_ssh_transport_span());
    if (SshTransportV.i32 != 0)
    {
        s_answer_cap = 0u;
        return;
    }
    ssh_sess[conn].kexinit_sent = EMBED_TRUE;
    ssh_sess[conn].phase = SSH_PHASE_KEXINIT;
    SshTransportV.pkt.payload = payload;
    SshTransportV.pkt.len = len;
    SshTransport.kexinit_parse(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
}

// Sec 8: the digest of the exchange has I_C in front of I_S. A client that gets a long KEXINIT in a session gives its
// own one to the digest at the first part. The answer that it sends is that same one. With no room for it, the client
// fails.
void test_s8_a_client_answers_a_long_kexinit_with_the_one_of_its_digest(void)
{
    static const embed_word ROOM[] = {EMBED_SIZEOF(s_answer), 10u};
    embed_u8 parts[32];
    embed_u8 whole[32];
    for (embed_word k = 0u; k < 2u; k++)
    {
        keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
        kexinit_long(EMBED_SIZEOF(s_long));
        ssh_sess[CLIENT].kexinit_sent = EMBED_FALSE;
        ssh_sess[CLIENT].phase = SSH_PHASE_OPEN;
        const SshDir server = server_out();
        const SshDir client = client_in();
        embed_word len = 0u;
        TEST_ASSERT_EQUAL_INT(
            0, ssh_pkt_send(SERVER, s_long, EMBED_SIZEOF(s_long), s_frame, &len, EMBED_SIZEOF(s_frame), &server));
        s_answer_cap = ROOM[k];
        s_seen_count = 0u;
        TEST_ASSERT_EQUAL_INT(0, ssh_pkt_recv(CLIENT, s_frame, len, client_answers, &client));
        TEST_ASSERT_EQUAL_UINT32(1u, s_seen_count);
        TEST_ASSERT_EQUAL_size_t(k == 0u ? ROOM[0] : 0u, s_answer_cap);
        if (k != 0u)
        {
            continue;
        }
        TEST_ASSERT_EQUAL_MEMORY(ssh_sess[CLIENT].own_kexinit, s_answer, ssh_sess[CLIENT].own_kexinit_len);
        SshKexHashV.final_args.out = parts;
        SshKexHash.final(ssh_sess[CLIENT].kex_hash);
        // The same message in one part, with the same answer already out
        ssh_sess[CLIENT].phase = SSH_PHASE_KEXINIT;
        ssh_sess[CLIENT].kex_active = EMBED_FALSE;
        ssh_sess[CLIENT].kexinit_sent = EMBED_TRUE;
        SshTransportV.slot = CLIENT;
        SshTransportV.pkt.payload = s_long;
        SshTransportV.pkt.len = EMBED_SIZEOF(s_long);
        SshTransport.kexinit_parse(protocore_ssh_transport_span());
        TEST_ASSERT_EQUAL_INT(0, SshTransportV.i32);
        SshKexHashV.final_args.out = whole;
        SshKexHash.final(ssh_sess[CLIENT].kex_hash);
        TEST_ASSERT_EQUAL_MEMORY(whole, parts, EMBED_SIZEOF(whole));
    }
}

// Sec 6.1: a long message that has no short form ends the connection. Here it is a request with a name of many octets.
void test_a_long_request_with_a_long_name_ends_the_connection(void)
{
    const embed_word len = frame_long(&MODES[0], SSH_MSG_CHANNEL_REQUEST);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_LONG_PACKETS ? -1 : 0, client_reads_long(len, EMBED_SIZEOF(s_frame)));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_LONG_PACKETS ? 0u : 1u, s_seen_count);
}

// Sec 9: a new key exchange that is due does not start while a message waits, or while a packet passes in parts.
void test_s9_an_exchange_does_not_start_in_a_packet(void)
{
    const embed_word len = frame_long(&MODES[0], SSH_MSG_IGNORE);
    ssh_sess[CLIENT].phase = SSH_PHASE_OPEN;
    ssh_sess[CLIENT].kex_active = EMBED_FALSE;
    ssh_pkt[CLIENT].seq_no_send = SSH_REKEY_PACKET_THRESHOLD;
    ssh_sess[CLIENT].held_len = 1u;
    ssh_transport_key_re_exchange(CLIENT);
    TEST_ASSERT_FALSE(ssh_sess[CLIENT].kex_active);
    ssh_sess[CLIENT].held_len = 0u;
#if PROTOCORE_SSH_LONG_PACKETS
    TEST_ASSERT_EQUAL_INT(0, client_reads(s_frame, 1000u));
    ssh_transport_key_re_exchange(CLIENT);
    TEST_ASSERT_FALSE(ssh_sess[CLIENT].kex_active);
    TEST_ASSERT_EQUAL_INT(0, client_reads(s_frame + 1000u, len - 1000u));
#else
    TEST_ASSERT_EQUAL_INT(0, client_reads(s_frame, len));
#endif
    TEST_ASSERT_EQUAL_UINT32(1u, s_seen_count);
    ssh_transport_key_re_exchange(CLIENT);
    TEST_ASSERT_TRUE(ssh_sess[CLIENT].kex_active);
}

// The two halves of the receive step refuse a connection past the pool, and more octets than the region has room for.
void test_the_receive_step_refuses_what_it_cannot_hold(void)
{
    keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
    const SshDir dir = client_in();
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_next(MAX_SSH_CONNS, on_message, &dir));
    TEST_ASSERT_FALSE(ssh_pkt_append(MAX_SSH_CONNS, IGNORE, 1u));
    ssh_pkt[CLIENT].rx_len = SSH_RX_ASM_CAP - 1u;
    TEST_ASSERT_FALSE(ssh_pkt_append(CLIENT, IGNORE, 2u));
    TEST_ASSERT_TRUE(ssh_pkt_append(CLIENT, IGNORE, 1u));
    TEST_ASSERT_EQUAL_size_t(SSH_RX_ASM_CAP, ssh_pkt[CLIENT].rx_len);
}

// A region that is full and holds no whole packet ends the connection. The next octet has no place to go.
void test_a_full_region_ends_the_connection(void)
{
    keys_for(SSH_CIPHER_AES256GCM, SSH_MAC_HMAC_SHA256);
    ssh_pkt[CLIENT].rx_len = SSH_RX_ASM_CAP;
    TEST_ASSERT_EQUAL_INT(-1, client_reads(IGNORE, 1u));
    TEST_ASSERT_EQUAL_size_t(0u, ssh_pkt[CLIENT].rx_len);
}
