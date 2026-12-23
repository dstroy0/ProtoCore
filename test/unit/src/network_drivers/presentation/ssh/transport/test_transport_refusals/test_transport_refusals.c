// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The input that transport/transport.c refuses. That is a connection past the pool, a message that ends early, a bad
// public value, or a packet with a bad frame. Each one fails and changes no more than its RFC
// allows. Connection 0 is a server, and connection 1 is a client that builds its messages.

#include "crypto/asymmetric/ecdsa/ecdsa.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"

#include "memoria_operor/memoria_operor.h"

#include <stdint.h>
#include <unity.h>

/** @brief The server end of the pair. */
#define SERVER_SLOT 0u
/** @brief The client end of the pair. */
#define CLIENT_SLOT 1u
/** @brief The octets in front of the public value of an SSH_MSG_KEXDH_INIT: the message number and a uint32. */
#define KEXDH_INIT_HEAD 5u

static uint8_t s_message[SSH_KEXINIT_MAX];
static uint8_t s_reply[2048];
static unsigned s_handled;

static void count_message(uint8_t slot, uint8_t type, const uint8_t *payload, size_t len)
{
    (void)slot;
    (void)type;
    (void)payload;
    (void)len;
    s_handled++;
}

// Puts end @p slot at the start of a connection, after the identification strings.
static void end_begins(uint8_t slot)
{
    ssh_transport_init(slot);
    ssh_pkt_init(slot);
    if (slot == CLIENT_SLOT)
    {
        ssh_pkt_set_client(slot);
    }
    ssh_sess[slot].phase = SSH_PHASE_KEXINIT;
}

void setUp(void)
{
    static const uint8_t seed[32] = {0x9Du, 0x61u, 0xB1u, 0x9Du, 0xEFu, 0xFDu, 0x5Au, 0x60u};
    end_begins(SERVER_SLOT);
    end_begins(CLIENT_SLOT);
    protocore_ssh_hostkey_ed25519_set(seed);
    s_handled = 0u;
}

void tearDown(void)
{
}

// Runs @p entry of the transport on connection @p slot. The result is the outcome that the entry leaves.
static int entry_gives(void (*entry)(const uint8_t *work), uint8_t slot)
{
    SshTransportV.slot = slot;
    SshTransportV.i32 = 0;
    entry(protocore_ssh_transport_span());
    return SshTransportV.i32;
}

void test_each_entry_refuses_a_connection_past_the_pool(void)
{
    const uint8_t past = MAX_SSH_CONNS;
    const SshDir plain = {EMBED_FALSE, 0};
    const uint8_t ignore[] = {SSH_MSG_IGNORE, 0u, 0u, 0u, 0u};
    ssh_transport_init(past);
    ssh_pkt_init(past);
    ssh_pkt_set_client(past);
    ssh_session_id_latch(past, s_message, 32u);
    SshTransportV.pkt.payload = s_message;
    SshTransportV.pkt.len = sizeof(s_message);
    SshTransportV.out_args.out = s_reply;
    SshTransportV.out_args.cap = sizeof(s_reply);
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.send_ident, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexinit_build, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexinit_parse, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kex_generate, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.exchange_hash, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexdh_reply, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.newkeys_complete, past));
    (void)entry_gives(SshTransport.newkeys_sent, past);
    TEST_ASSERT_EQUAL_INT(-1, ssh_dh_generate(past));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_emit(past, ignore, sizeof(ignore), &plain));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_recv(past, ignore, sizeof(ignore), count_message, &plain));
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_dispatch(past, SSH_MSG_IGNORE, ignore, sizeof(ignore)));
    TEST_ASSERT_EQUAL_UINT(0u, s_handled);
}

// RFC 4253 sec 7.1: a KEXINIT holds ten name-lists, a flag and a uint32. A message that ends before the last octet of
// them is not a KEXINIT, at each length.
void test_a_kexinit_that_ends_early_is_refused_at_each_length(void)
{
    SshTransportV.out_args.out = s_message;
    SshTransportV.out_args.cap = sizeof(s_message);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_build, CLIENT_SLOT));
    const size_t whole = SshTransportV.out_args.out_len;
    TEST_ASSERT_TRUE(whole > 17u && whole <= sizeof(s_message));
    SshTransportV.pkt.payload = s_message;
    for (size_t len = 0u; len < whole; len++)
    {
        end_begins(SERVER_SLOT);
        SshTransportV.pkt.len = len;
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, entry_gives(SshTransport.kexinit_parse, SERVER_SLOT), "a cut KEXINIT passed");
    }
    end_begins(SERVER_SLOT);
    SshTransportV.pkt.len = whole;
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_parse, SERVER_SLOT));
}

// The result of the KEXDH step of the server for method @p method. The message holds the @p public_len octets of
// @p public_value, gives their count as @p stated, and has @p cut octets less than its whole length.
static int kexdh_gives(SshKexAlg method, const uint8_t *public_value, size_t public_len, uint32_t stated, size_t cut)
{
    end_begins(SERVER_SLOT);
    ssh_sess[SERVER_SLOT].kex_alg = method;
    ssh_sess[SERVER_SLOT].hostkey_alg = SSH_HOSTKEY_ED25519;
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kex_generate, SERVER_SLOT));
    s_message[0] = SSH_MSG_KEXDH_INIT;
    // Explicit casts take one octet each out of the word
    s_message[1] = (uint8_t)(stated >> 24);
    s_message[2] = (uint8_t)(stated >> 16);
    s_message[3] = (uint8_t)(stated >> 8);
    s_message[4] = (uint8_t)stated;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_message + KEXDH_INIT_HEAD, .src = public_value, .bytes = public_len);
    SshTransportV.pkt.payload = s_message;
    SshTransportV.pkt.len = KEXDH_INIT_HEAD + public_len - cut;
    SshTransportV.out_args.out = s_reply;
    SshTransportV.out_args.cap = sizeof(s_reply);
    return entry_gives(SshTransport.kexdh_reply, SERVER_SLOT);
}

// The result of the KEXDH step of the server for a message of number @p type and of @p len octets.
static int kexdh_head_gives(SshKexAlg method, uint8_t type, size_t len)
{
    static const uint8_t zero[1] = {0u};
    (void)kexdh_gives(method, zero, 0u, 0u, 0u);
    end_begins(SERVER_SLOT);
    ssh_sess[SERVER_SLOT].kex_alg = method;
    s_message[0] = type;
    SshTransportV.pkt.len = len;
    return entry_gives(SshTransport.kexdh_reply, SERVER_SLOT);
}

// Each method refuses a message that is too short for a length, and a message of another number.
void test_each_method_refuses_a_message_that_is_no_kexdh_init(void)
{
    static const SshKexAlg methods[] = {SSH_KEX_DH_GROUP14, SSH_KEX_CURVE25519, SSH_KEX_ECDH_NISTP256};
    for (size_t k = 0u; k < sizeof(methods) / sizeof(methods[0]); k++)
    {
        TEST_ASSERT_EQUAL_INT(-1, kexdh_head_gives(methods[k], SSH_MSG_KEXDH_INIT, KEXDH_INIT_HEAD - 1u));
        TEST_ASSERT_EQUAL_INT(-1, kexdh_head_gives(methods[k], SSH_MSG_KEXINIT, sizeof(s_message)));
    }
}

// RFC 4253 sec 8: e is in [1, p-1]. An mpint of zero, one longer than the group and one that ends early each fail. A
// length near 2^32 fails too, because the sum of it and the head of the message must not wrap. Zero octets in front of
// a good value do not change it.
void test_group14_refuses_a_bad_public_value(void)
{
    static uint8_t s_value[300];
    s_value[0] = 0u;
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_DH_GROUP14, s_value, 1u, 1u, 0u));
    s_value[0] = 0x7Fu;
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_DH_GROUP14, s_value, sizeof(s_value), sizeof(s_value), 0u));
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_DH_GROUP14, s_value, 32u, 32u, 1u));
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_DH_GROUP14, s_value, 32u, 0xFFFFFFFFu, 0u));
    s_value[0] = 0u;
    s_value[1] = 0u;
    s_value[2] = 5u;
    TEST_ASSERT_EQUAL_INT(0, kexdh_gives(SSH_KEX_DH_GROUP14, s_value, 3u, 3u, 0u));
}

// RFC 8731 sec 3: Q_C is 32 octets, and an exchange whose secret is all zero must end. The point of value 0 gives that
// secret (RFC 7748 sec 6.1).
void test_curve25519_refuses_a_bad_public_value(void)
{
    static const uint8_t base[33] = {9u};
    static const uint8_t low_order[32] = {0u};
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_CURVE25519, base, 33u, 33u, 0u));
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_CURVE25519, base, 32u, 32u, 1u));
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_CURVE25519, low_order, 32u, 32u, 0u));
    TEST_ASSERT_EQUAL_INT(0, kexdh_gives(SSH_KEX_CURVE25519, base, 32u, 32u, 0u));
}

// RFC 5656 sec 4: Q_C is an uncompressed point of 65 octets on the curve. The base point of FIPS 186-4 sec D.1.2.3 is
// one, and the same point with one bit changed is not.
void test_nistp256_refuses_a_bad_public_value(void)
{
    static uint8_t s_point[66] = {0x04u, 0x6Bu, 0x17u, 0xD1u, 0xF2u, 0xE1u, 0x2Cu, 0x42u, 0x47u, 0xF8u, 0xBCu,
                                  0xE6u, 0xE5u, 0x63u, 0xA4u, 0x40u, 0xF2u, 0x77u, 0x03u, 0x7Du, 0x81u, 0x2Du,
                                  0xEBu, 0x33u, 0xA0u, 0xF4u, 0xA1u, 0x39u, 0x45u, 0xD8u, 0x98u, 0xC2u, 0x96u,
                                  0x4Fu, 0xE3u, 0x42u, 0xE2u, 0xFEu, 0x1Au, 0x7Fu, 0x9Bu, 0x8Eu, 0xE7u, 0xEBu,
                                  0x4Au, 0x7Cu, 0x0Fu, 0x9Eu, 0x16u, 0x2Bu, 0xCEu, 0x33u, 0x57u, 0x6Bu, 0x31u,
                                  0x5Eu, 0xCEu, 0xCBu, 0xB6u, 0x40u, 0x68u, 0x37u, 0xBFu, 0x51u, 0xF5u};
    TEST_ASSERT_EQUAL_INT(0, kexdh_gives(SSH_KEX_ECDH_NISTP256, s_point, 65u, 65u, 0u));
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_ECDH_NISTP256, s_point, 66u, 66u, 0u));
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_ECDH_NISTP256, s_point, 65u, 65u, 1u));
    s_point[64] ^= 1u;
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_ECDH_NISTP256, s_point, 65u, 65u, 0u));
    s_point[64] ^= 1u;
}

// RFC 4253 sec 7.1: between its KEXINIT and its NEWKEYS, an end sends only three groups of messages. These are 1 to 19
// without the two of the service request, 21 to 29, and 30 to 49.
void test_a_key_exchange_holds_back_each_other_message(void)
{
    const SshDir plain = {EMBED_FALSE, 0};
    ssh_sess[SERVER_SLOT].kexinit_sent = EMBED_TRUE;
    for (uint8_t type = 1u; type <= 100u; type++)
    {
        const embed_bool allowed =
            type <= 49u && type != SSH_MSG_SERVICE_REQUEST && type != SSH_MSG_SERVICE_ACCEPT && type != SSH_MSG_KEXINIT;
        const uint8_t payload[2] = {type, 0u};
        size_t wire_len = 0u;
        TEST_ASSERT_EQUAL_INT(allowed ? 0 : -1, ssh_pkt_send(SERVER_SLOT, payload, sizeof(payload), s_reply, &wire_len,
                                                             sizeof(s_reply), &plain));
    }
    const uint8_t number_zero[1] = {0u};
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_emit(SERVER_SLOT, number_zero, 1u, &plain));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_emit(SERVER_SLOT, number_zero, 0u, &plain));
}

// Gives the server one plain packet with packet_length @p packet_len and padding_length @p pad_len. The result is that
// of the receive step.
static int plain_packet_gives(uint32_t packet_len, uint8_t pad_len)
{
    const SshDir plain = {EMBED_FALSE, 0};
    uint8_t wire[4u + 16u] = {0u};
    // Explicit casts take one octet each out of the word
    wire[0] = (uint8_t)(packet_len >> 24);
    wire[1] = (uint8_t)(packet_len >> 16);
    wire[2] = (uint8_t)(packet_len >> 8);
    wire[3] = (uint8_t)packet_len;
    wire[4] = pad_len;
    wire[5] = SSH_MSG_IGNORE;
    ssh_pkt_init(SERVER_SLOT);
    s_handled = 0u;
    return ssh_pkt_recv(SERVER_SLOT, wire, sizeof(wire), count_message, &plain);
}

// RFC 4253 sec 6: at least four octets of padding, and a payload between the padding length and the padding. A payload
// starts with its message number, thus a packet without one holds no message.
void test_a_packet_with_a_bad_frame_is_refused(void)
{
    TEST_ASSERT_EQUAL_INT(0, plain_packet_gives(16u, 10u));
    TEST_ASSERT_EQUAL_UINT(1u, s_handled);
    TEST_ASSERT_EQUAL_INT(-1, plain_packet_gives(0u, 10u));
    TEST_ASSERT_EQUAL_INT(-1, plain_packet_gives(SSH_RX_ASM_CAP, 10u));
    TEST_ASSERT_EQUAL_INT(-1, plain_packet_gives(16u, 3u));
    TEST_ASSERT_EQUAL_INT(-1, plain_packet_gives(16u, 16u));
    TEST_ASSERT_EQUAL_UINT(0u, s_handled);
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, plain_packet_gives(16u, 15u), "a packet with no payload passed");
    TEST_ASSERT_EQUAL_UINT(0u, s_handled);
}

// The sequence number of RFC 4253 sec 6.4 must not come again under one key. The connection ends before it can.
void test_a_connection_ends_before_its_sequence_number_wraps(void)
{
    const SshDir plain = {EMBED_FALSE, 0};
    const uint8_t wire[16] = {0u, 0u, 0u, 12u, 6u, SSH_MSG_IGNORE};
    ssh_pkt[SERVER_SLOT].seq_no_recv = SSH_SEQ_CLOSE_THRESHOLD - 1u;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_recv(SERVER_SLOT, wire, sizeof(wire), count_message, &plain));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_recv(SERVER_SLOT, wire, sizeof(wire), count_message, &plain));
    TEST_ASSERT_EQUAL_UINT(1u, s_handled);
}

// RFC 4253 sec 7.3: a NEWKEYS that ends no key exchange changes no keys.
void test_newkeys_outside_a_key_exchange_is_refused(void)
{
    ssh_sess[SERVER_SLOT].phase = SSH_PHASE_OPEN;
    const uint8_t epoch = ssh_sess[SERVER_SLOT].in.epoch;
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.newkeys_complete, SERVER_SLOT));
    TEST_ASSERT_EQUAL_UINT8(epoch, ssh_sess[SERVER_SLOT].in.epoch);
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].in.enc);
}

// RFC 4253 sec 10: a service request names "ssh-userauth". A message that ends early, a message of another number,
// another service and a reply buffer that is too small each fail.
void test_a_bad_service_request_is_refused(void)
{
    static const uint8_t good[] = {
        SSH_MSG_SERVICE_REQUEST, 0u, 0u, 0u, 12u, 's', 's', 'h', '-', 'u', 's', 'e', 'r', 'a', 'u', 't', 'h'};
    static const uint8_t other[] = {SSH_MSG_SERVICE_REQUEST, 0u, 0u, 0u, 3u, 'f', 't', 'p'};
    size_t reply_len = 0u;
    TEST_ASSERT_EQUAL_INT(0, ssh_transport_service_request(good, sizeof(good), s_reply, &reply_len, sizeof(s_reply)));
    TEST_ASSERT_EQUAL_HEX8(SSH_MSG_SERVICE_ACCEPT, s_reply[0]);
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_service_request(good, 0u, s_reply, &reply_len, sizeof(s_reply)));
    TEST_ASSERT_EQUAL_INT(
        -1, ssh_transport_service_request(good + 1, sizeof(good) - 1u, s_reply, &reply_len, sizeof(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1,
                          ssh_transport_service_request(good, sizeof(good) - 1u, s_reply, &reply_len, sizeof(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1,
                          ssh_transport_service_request(other, sizeof(other), s_reply, &reply_len, sizeof(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_service_request(good, sizeof(good), s_reply, &reply_len, 16u));
}

// FIPS 186-4 sec B.4: a P-256 private key is in [1, n-1]. A key of zero installs no host key.
void test_an_ecdsa_host_key_out_of_range_is_refused(void)
{
    uint8_t scalar[PROTOCORE_ECDSA_P256_PRIV_LEN] = {0u};
    protocore_ssh_hostkey_ecdsa_set(scalar);
    TEST_ASSERT_FALSE(protocore_ssh_hostkey_ecdsa_available());
    scalar[PROTOCORE_ECDSA_P256_PRIV_LEN - 1u] = 1u;
    protocore_ssh_hostkey_ecdsa_set(scalar);
    TEST_ASSERT_TRUE(protocore_ssh_hostkey_ecdsa_available());
}
