// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The input that transport/transport.c refuses. That is a connection past the pool, a message that ends early, a bad
// public value, or a packet with a bad frame. Each one fails and changes no more than its RFC
// allows. Connection 0 is a server, and connection 1 is a client that builds its messages.

#include "network_drivers/presentation/ssh/transport/comp/comp.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h"
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h" // ssh_host_pubkey
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "ports/nvs.h"                 // the store of the RSA host key
#include "server/core/worker/worker.h" // protocore_plain_guard
#include "src/crypto/asymmetric/ecdsa_p256.h"

#include "memoria_operor/memoria_operor.h"

#include "test/unit/src/network_drivers/presentation/ssh/transport/test_ssh_rsa/ssh_rsa_data.inc"

#include <unity.h>

/** @brief The server end of the pair. */
#define SERVER_SLOT 0u
/** @brief The client end of the pair. */
#define CLIENT_SLOT 1u
/** @brief The octets in front of the public value of an SSH_MSG_KEXDH_INIT: the message number and a uint32. */
#define KEXDH_INIT_HEAD 5u

static embed_u8 s_message[2048];
static embed_u8 s_reply[2048];
static unsigned s_handled;

static void count_message(embed_u8 slot, embed_u8 type, const embed_u8 *payload, embed_word len)
{
    (void)slot;
    (void)type;
    (void)payload;
    (void)len;
    s_handled++;
}

// Puts end @p slot at the start of a connection, after the identification strings.
static void end_begins(embed_u8 slot)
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
    static const embed_u8 seed[32] = {0x9Du, 0x61u, 0xB1u, 0x9Du, 0xEFu, 0xFDu, 0x5Au, 0x60u};
    end_begins(SERVER_SLOT);
    end_begins(CLIENT_SLOT);
    protocore_ssh_hostkey_ed25519_set(seed);
    s_handled = 0u;
}

void tearDown(void)
{
}

// Runs @p entry of the transport on connection @p slot. The result is the outcome that the entry leaves.
static int entry_gives(void (*entry)(const embed_u8 *work), embed_u8 slot)
{
    SshTransportV.slot = slot;
    SshTransportV.i32 = 0;
    entry(protocore_ssh_transport_span());
    return SshTransportV.i32;
}

void test_each_entry_refuses_a_connection_past_the_pool(void)
{
    const embed_u8 past = MAX_SSH_CONNS;
    const SshDir plain = {EMBED_FALSE, 0};
    const embed_u8 ignore[] = {SSH_MSG_IGNORE, 0u, 0u, 0u, 0u};
    ssh_transport_init(past);
    ssh_pkt_init(past);
    ssh_pkt_set_client(past);
    ssh_session_id_latch(past, s_message, 32u);
    SshTransportV.pkt.payload = s_message;
    SshTransportV.pkt.len = EMBED_SIZEOF(s_message);
    SshTransportV.out_args.out = s_reply;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_reply);
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.send_ident, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexinit_build, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexinit_parse, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kex_generate, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.exchange_hash, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexdh_reply, past));
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.newkeys_complete, past));
    (void)entry_gives(SshTransport.newkeys_sent, past);
    TEST_ASSERT_EQUAL_INT(-1, ssh_dh_generate(past));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_emit(past, ignore, EMBED_SIZEOF(ignore), &plain));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_recv(past, ignore, EMBED_SIZEOF(ignore), count_message, &plain));
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_dispatch(past, SSH_MSG_IGNORE, ignore, EMBED_SIZEOF(ignore)));
    TEST_ASSERT_EQUAL_UINT(0u, s_handled);
}

// RFC 4253 sec 7.1: a KEXINIT holds ten name-lists, a flag and a uint32. A message that ends before the last octet of
// them is not a KEXINIT, at each length.
void test_a_kexinit_that_ends_early_is_refused_at_each_length(void)
{
    SshTransportV.out_args.out = s_message;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_message);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_build, CLIENT_SLOT));
    const embed_word whole = SshTransportV.out_args.out_len;
    TEST_ASSERT_TRUE(whole > 17u && whole <= EMBED_SIZEOF(s_message));
    SshTransportV.pkt.payload = s_message;
    for (embed_word len = 0u; len < whole; len++)
    {
        end_begins(SERVER_SLOT);
        SshTransportV.pkt.len = len;
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, entry_gives(SshTransport.kexinit_parse, SERVER_SLOT), "a cut KEXINIT passed");
    }
    end_begins(SERVER_SLOT);
    SshTransportV.pkt.len = whole;
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_parse, SERVER_SLOT));
}

// Sec 6.1: a KEXINIT can have the payload of 32768 octets. Its first name-list has the names of this end, and one name
// more that fills the message.
void test_a_kexinit_of_32768_octets_is_accepted(void)
{
    static embed_u8 s_long[SSH_RFC_MAX_PAYLOAD];
    SshTransportV.out_args.out = s_message;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_message);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_build, CLIENT_SLOT));
    const embed_word whole = SshTransportV.out_args.out_len;
    const embed_word names = ((embed_word)s_message[19] << 8) | s_message[20];
    const embed_word more = EMBED_SIZEOF(s_long) - whole;
    const embed_word head = 21u + names;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_long, .src = s_message, .bytes = head);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_long + head, .val = 'x', .bytes = more);
    s_long[head] = ',';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_long + head + more, .src = s_message + head, .bytes = whole - head);
    // Explicit casts take the two low octets of the length
    s_long[19] = (embed_u8)((names + more) >> 8);
    s_long[20] = (embed_u8)(names + more);
    SshTransportV.pkt.payload = s_long;
    SshTransportV.pkt.len = EMBED_SIZEOF(s_long);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_parse, SERVER_SLOT));
}

// The result of the KEXDH step of the server for method @p method. The message holds the @p public_len octets of
// @p public_value, gives their count as @p stated, and has @p cut octets less than its whole length.
static int kexdh_gives(SshKexAlg method, const embed_u8 *public_value, embed_word public_len, embed_u32 stated,
                       embed_word cut)
{
    end_begins(SERVER_SLOT);
    ssh_sess[SERVER_SLOT].kex_alg = method;
    ssh_sess[SERVER_SLOT].hostkey_alg = SSH_HOSTKEY_ED25519;
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kex_generate, SERVER_SLOT));
    s_message[0] = SSH_MSG_KEXDH_INIT;
    // Explicit casts take one octet each out of the word
    s_message[1] = (embed_u8)(stated >> 24);
    s_message[2] = (embed_u8)(stated >> 16);
    s_message[3] = (embed_u8)(stated >> 8);
    s_message[4] = (embed_u8)stated;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_message + KEXDH_INIT_HEAD, .src = public_value, .bytes = public_len);
    SshTransportV.pkt.payload = s_message;
    SshTransportV.pkt.len = KEXDH_INIT_HEAD + public_len - cut;
    SshTransportV.out_args.out = s_reply;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_reply);
    return entry_gives(SshTransport.kexdh_reply, SERVER_SLOT);
}

// The result of the KEXDH step of the server for a message of number @p type and of @p len octets.
static int kexdh_head_gives(SshKexAlg method, embed_u8 type, embed_word len)
{
    static const embed_u8 zero[1] = {0u};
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
    for (embed_word k = 0u; k < EMBED_SIZEOF(methods) / EMBED_SIZEOF(methods[0]); k++)
    {
        TEST_ASSERT_EQUAL_INT(-1, kexdh_head_gives(methods[k], SSH_MSG_KEXDH_INIT, KEXDH_INIT_HEAD - 1u));
        TEST_ASSERT_EQUAL_INT(-1, kexdh_head_gives(methods[k], SSH_MSG_KEXINIT, EMBED_SIZEOF(s_message)));
    }
}

// RFC 4253 sec 8: e is in [1, p-1]. An mpint of zero, one longer than the group and one that ends early each fail. A
// length near 2^32 fails too, because the sum of it and the head of the message must not wrap. Zero octets in front of
// a good value do not change it.
void test_group14_refuses_a_bad_public_value(void)
{
    static embed_u8 s_value[300];
    s_value[0] = 0u;
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_DH_GROUP14, s_value, 1u, 1u, 0u));
    s_value[0] = 0x7Fu;
    TEST_ASSERT_EQUAL_INT(-1,
                          kexdh_gives(SSH_KEX_DH_GROUP14, s_value, EMBED_SIZEOF(s_value), EMBED_SIZEOF(s_value), 0u));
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
    static const embed_u8 base[33] = {9u};
    static const embed_u8 low_order[32] = {0u};
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_CURVE25519, base, 33u, 33u, 0u));
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_CURVE25519, base, 32u, 32u, 1u));
    TEST_ASSERT_EQUAL_INT(-1, kexdh_gives(SSH_KEX_CURVE25519, low_order, 32u, 32u, 0u));
    TEST_ASSERT_EQUAL_INT(0, kexdh_gives(SSH_KEX_CURVE25519, base, 32u, 32u, 0u));
}

// RFC 5656 sec 4: Q_C is an uncompressed point of 65 octets on the curve. The base point of SEC 2 sec 2.4.2 is
// one, and the same point with one bit changed is not.
void test_nistp256_refuses_a_bad_public_value(void)
{
    static embed_u8 s_point[66] = {0x04u, 0x6Bu, 0x17u, 0xD1u, 0xF2u, 0xE1u, 0x2Cu, 0x42u, 0x47u, 0xF8u, 0xBCu,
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
    for (embed_u8 type = 1u; type <= 100u; type++)
    {
        const embed_bool allowed =
            type <= 49u && type != SSH_MSG_SERVICE_REQUEST && type != SSH_MSG_SERVICE_ACCEPT && type != SSH_MSG_KEXINIT;
        const embed_u8 payload[2] = {type, 0u};
        embed_word wire_len = 0u;
        TEST_ASSERT_EQUAL_INT(allowed ? 0 : -1, ssh_pkt_send(SERVER_SLOT, payload, EMBED_SIZEOF(payload), s_reply,
                                                             &wire_len, EMBED_SIZEOF(s_reply), &plain));
    }
    const embed_u8 number_zero[1] = {0u};
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_emit(SERVER_SLOT, number_zero, 1u, &plain));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_emit(SERVER_SLOT, number_zero, 0u, &plain));
}

// Gives the server one plain packet with packet_length @p packet_len and padding_length @p pad_len. The result is that
// of the receive step.
static int plain_packet_gives(embed_u32 packet_len, embed_u8 pad_len)
{
    const SshDir plain = {EMBED_FALSE, 0};
    embed_u8 wire[4u + 16u] = {0u};
    // Explicit casts take one octet each out of the word
    wire[0] = (embed_u8)(packet_len >> 24);
    wire[1] = (embed_u8)(packet_len >> 16);
    wire[2] = (embed_u8)(packet_len >> 8);
    wire[3] = (embed_u8)packet_len;
    wire[4] = pad_len;
    wire[5] = SSH_MSG_IGNORE;
    ssh_pkt_init(SERVER_SLOT);
    s_handled = 0u;
    return ssh_pkt_recv(SERVER_SLOT, wire, EMBED_SIZEOF(wire), count_message, &plain);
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
    const embed_u8 wire[16] = {0u, 0u, 0u, 12u, 6u, SSH_MSG_IGNORE};
    ssh_pkt[SERVER_SLOT].seq_no_recv = SSH_SEQ_CLOSE_THRESHOLD - 1u;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_recv(SERVER_SLOT, wire, EMBED_SIZEOF(wire), count_message, &plain));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_recv(SERVER_SLOT, wire, EMBED_SIZEOF(wire), count_message, &plain));
    TEST_ASSERT_EQUAL_UINT(1u, s_handled);
}

// RFC 4253 sec 7.3: a NEWKEYS that ends no key exchange changes no keys.
void test_newkeys_outside_a_key_exchange_is_refused(void)
{
    ssh_sess[SERVER_SLOT].phase = SSH_PHASE_OPEN;
    const embed_u8 epoch = ssh_sess[SERVER_SLOT].in.epoch;
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.newkeys_complete, SERVER_SLOT));
    TEST_ASSERT_EQUAL_UINT8(epoch, ssh_sess[SERVER_SLOT].in.epoch);
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].in.enc);
}

// RFC 4253 sec 10: a service request names "ssh-userauth". A message that ends early, a message of another number,
// another service and a reply buffer that is too small each fail.
void test_a_bad_service_request_is_refused(void)
{
    static const embed_u8 good[] = {
        SSH_MSG_SERVICE_REQUEST, 0u, 0u, 0u, 12u, 's', 's', 'h', '-', 'u', 's', 'e', 'r', 'a', 'u', 't', 'h'};
    static const embed_u8 other[] = {SSH_MSG_SERVICE_REQUEST, 0u, 0u, 0u, 3u, 'f', 't', 'p'};
    embed_word reply_len = 0u;
    TEST_ASSERT_EQUAL_INT(
        0, ssh_transport_service_request(good, EMBED_SIZEOF(good), s_reply, &reply_len, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_HEX8(SSH_MSG_SERVICE_ACCEPT, s_reply[0]);
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_service_request(good, 0u, s_reply, &reply_len, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_service_request(good + 1, EMBED_SIZEOF(good) - 1u, s_reply, &reply_len,
                                                            EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(
        -1, ssh_transport_service_request(good, EMBED_SIZEOF(good) - 1u, s_reply, &reply_len, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(
        -1, ssh_transport_service_request(other, EMBED_SIZEOF(other), s_reply, &reply_len, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_service_request(good, EMBED_SIZEOF(good), s_reply, &reply_len, 16u));
}

// The result of the identification step of end @p slot for the @p len octets at @p text, at the start of a connection.
static int ident_gives(embed_u8 slot, const char *text, embed_word len)
{
    end_begins(slot);
    ssh_sess[slot].phase = SSH_PHASE_IDENT;
    // Explicit cast reads the text as octets
    SshTransportV.pkt.data = (const embed_u8 *)text;
    SshTransportV.pkt.len = len;
    return entry_gives(SshTransport.recv_ident, slot);
}

#define IDENT_GIVES(slot_, text_) ident_gives((slot_), (text_), EMBED_SIZEOF(text_) - 1u)

// RFC 4253 sec 4.2: the string is "SSH-protoversion-softwareversion", and the protoversion is 2.0. Sec 5.1 lets a
// server give 1.99. A client sends no other line before its string, and a server can.
void test_a_bad_identification_string_is_refused(void)
{
    TEST_ASSERT_EQUAL_INT(1, IDENT_GIVES(SERVER_SLOT, "SSH-2.0-x\r\n"));
    TEST_ASSERT_EQUAL_INT(1, IDENT_GIVES(SERVER_SLOT, "SSH-1.99-x\n"));
    TEST_ASSERT_EQUAL_INT(0, IDENT_GIVES(SERVER_SLOT, "SSH-2.0-x"));
    TEST_ASSERT_EQUAL_INT(-1, IDENT_GIVES(SERVER_SLOT, "SSH-2.0\r\n"));
    TEST_ASSERT_EQUAL_INT(-1, IDENT_GIVES(SERVER_SLOT, "SSH-2.1-x\r\n"));
    TEST_ASSERT_EQUAL_INT(-1, IDENT_GIVES(SERVER_SLOT, "SSH-1.98-x\r\n"));
    TEST_ASSERT_EQUAL_INT(-1, IDENT_GIVES(SERVER_SLOT, "SSH-10.10-x\r\n"));
    TEST_ASSERT_EQUAL_INT(-1, IDENT_GIVES(SERVER_SLOT, "\n"));
    TEST_ASSERT_EQUAL_INT(-1, IDENT_GIVES(SERVER_SLOT, "SSH\n"));
    TEST_ASSERT_EQUAL_INT(-1, IDENT_GIVES(SERVER_SLOT, "HTTP/1.1\r\n"));
    TEST_ASSERT_EQUAL_INT(1, IDENT_GIVES(CLIENT_SLOT, "\r\n\nwelcome\r\nSSH-2.0-x\r\n"));
}

// The version step of a connection past the pool fails. After the string, the step takes no octet.
void test_the_version_step_takes_one_string(void)
{
    static const embed_u8 line[] = {'S', 'S', 'H', '-', '2', '.', '0', '-', 'x', '\n', 0u};
    embed_word off = 0u;
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_version_exchange_recv(MAX_SSH_CONNS, line, EMBED_SIZEOF(line), &off));
    ssh_sess[SERVER_SLOT].phase = SSH_PHASE_IDENT;
    TEST_ASSERT_EQUAL_INT(0, ssh_transport_version_exchange_recv(SERVER_SLOT, line, 4u, &off));
    TEST_ASSERT_EQUAL_INT(1, ssh_transport_version_exchange_recv(SERVER_SLOT, line + 4, EMBED_SIZEOF(line) - 4u, &off));
    TEST_ASSERT_EQUAL_size_t(6u, off);
    off = 0u;
    TEST_ASSERT_EQUAL_INT(1, ssh_transport_version_exchange_recv(SERVER_SLOT, line, EMBED_SIZEOF(line), &off));
    TEST_ASSERT_EQUAL_size_t(0u, off);
}

// An output that is too small for the identification string or for the KEXINIT gets no part of it.
void test_an_output_that_is_too_small_is_refused(void)
{
    for (embed_u8 slot = SERVER_SLOT; slot <= CLIENT_SLOT; slot++)
    {
        SshTransportV.out_args.out = s_reply;
        SshTransportV.out_args.cap = 8u;
        TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.send_ident, slot));
        TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexinit_build, slot));
        SshTransportV.out_args.cap = EMBED_SIZEOF(s_reply);
        TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.send_ident, slot));
        TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_build, slot));
    }
}

// RFC 4253 sec 7.1: each list of the server must have a name that the client offers. With none, the client ends the
// connection too.
void test_a_client_refuses_a_list_with_no_common_name(void)
{
    SshTransportV.out_args.out = s_message;
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_message);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_build, SERVER_SLOT));
    SshTransportV.pkt.payload = s_message;
    SshTransportV.pkt.len = SshTransportV.out_args.out_len;
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexinit_parse, CLIENT_SLOT));
    embed_word at = 17u; // the message number and the cookie
    for (unsigned list = 0u; list < 8u; list++)
    {
        const embed_word len = ((embed_word)s_message[at + 2u] << 8) | s_message[at + 3u];
        static embed_u8 s_kept[PROTOCORE_SSH_KEXINIT_S_MAX];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_kept, .src = s_message + at + 4u, .bytes = len);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = s_message + at + 4u, .val = 'x', .bytes = len);
        end_begins(CLIENT_SLOT);
        // The two MAC lists count only for a cipher with no MAC of its own, and the client takes an AEAD cipher here
        const int expected = (list == 4u || list == 5u) ? 0 : -1;
        TEST_ASSERT_EQUAL_INT(expected, entry_gives(SshTransport.kexinit_parse, CLIENT_SLOT));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_message + at + 4u, .src = s_kept, .bytes = len);
        at += 4u + len;
    }
}

// RFC 4251 sec 5: "The value zero MUST be stored as a string with zero bytes of data." With empty strings and three
// values of zero, the exchange hash is SHA-256 of eight uint32 of zero.
void test_a_zero_mpint_hashes_as_an_empty_string(void)
{
    static const embed_u8 zeros[256] = {0u};
    static const embed_u8 expected[32] = {0x66u, 0x68u, 0x7Au, 0xADu, 0xF8u, 0x62u, 0xBDu, 0x77u, 0x6Cu, 0x8Fu, 0xC1u,
                                          0x8Bu, 0x8Eu, 0x9Fu, 0x8Eu, 0x20u, 0x08u, 0x97u, 0x14u, 0x85u, 0x6Eu, 0xE2u,
                                          0x33u, 0xB3u, 0x90u, 0x2Au, 0x59u, 0x1Du, 0x0Du, 0x5Fu, 0x29u, 0x25u};
    SshTransportV.kexhash.pub_is_string = EMBED_FALSE;
    SshTransportV.kexhash.k_is_string = EMBED_FALSE;
    SshTransportV.kexhash.cpub = zeros;
    SshTransportV.kexhash.cpub_len = EMBED_SIZEOF(zeros);
    SshTransportV.kexhash.spub = zeros;
    SshTransportV.kexhash.spub_len = 1u;
    SshTransportV.kexhash.k_be = zeros;
    SshTransportV.kexhash.k_len = EMBED_SIZEOF(zeros);
    SshTransportV.kexhash.ks = zeros;
    SshTransportV.kexhash.ks_len = 0u;
    // The digest starts with the KEXINIT of the peer. Here it starts with V_C, V_S and I_C of no octets
    embed_u8 *const digest = ssh_sess[SERVER_SLOT].kex_hash;
    SshKexHashV.init_args.is512 = EMBED_FALSE;
    SshKexHash.init(digest);
    SshKexHashV.update_args.data = zeros;
    SshKexHashV.update_args.len = 12u;
    SshKexHash.update(digest);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.exchange_hash, SERVER_SLOT));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(expected), SshTransportV.kexhash.hash_len);
    TEST_ASSERT_EQUAL_MEMORY(expected, SshTransportV.kexhash.hash, EMBED_SIZEOF(expected));
}

// The state of the server in front of its KEXDH reply for method @p method and host key @p hostkey.
static void kexdh_ready(SshKexAlg method, SshHostkeyAlg hostkey)
{
    static const embed_u8 base[32] = {9u};
    TEST_ASSERT_EQUAL_INT(0, kexdh_gives(SSH_KEX_CURVE25519, base, EMBED_SIZEOF(base), EMBED_SIZEOF(base), 0u));
    end_begins(SERVER_SLOT);
    ssh_sess[SERVER_SLOT].kex_alg = method;
    ssh_sess[SERVER_SLOT].hostkey_alg = hostkey;
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kex_generate, SERVER_SLOT));
}

// A host key that this end does not hold gives no blob or no signature. A reply that does not fit gives no reply. Each
// fails the exchange, and no key set becomes active.
void test_a_reply_that_the_server_cannot_make_fails_the_exchange(void)
{
    TEST_ASSERT_FALSE(ssh_host_pubkey.loaded);
    kexdh_ready(SSH_KEX_CURVE25519, SSH_HOSTKEY_RSA_SHA256);
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexdh_reply, SERVER_SLOT));
    kexdh_ready(SSH_KEX_CURVE25519, SSH_HOSTKEY_ED25519);
    SshTransportV.out_args.cap = 64u;
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexdh_reply, SERVER_SLOT));
    TEST_ASSERT_FALSE(ssh_keys[SERVER_SLOT][0].active || ssh_keys[SERVER_SLOT][1].active);
    SshTransportV.out_args.cap = EMBED_SIZEOF(s_reply);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexdh_reply, SERVER_SLOT));
}

// Installs a key set of cipher @p cipher in both directions of the server.
static void keys_install(embed_u8 cipher)
{
    static const embed_u8 secret[256] = {[255] = 7u};
    static const embed_u8 hash[32] = {3u};
    ssh_sess[SERVER_SLOT].cipher_alg_c2s = cipher;
    ssh_sess[SERVER_SLOT].cipher_alg_s2c = cipher;
    const SshKdfInputs in = {.K_be = secret, .H = hash, .session_id = hash, .h_len = 32u, .sid_len = 32u};
    ssh_kex_install_keys(SERVER_SLOT, &in);
}

// The two NEWKEYS of one exchange. The server sends its own first.
static void newkeys_both(void)
{
    ssh_sess[SERVER_SLOT].phase = SSH_PHASE_NEWKEYS;
    (void)entry_gives(SshTransport.newkeys_sent, SERVER_SLOT);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.newkeys_complete, SERVER_SLOT));
}

// RFC 4253 sec 7.3 and sec 9: a new exchange replaces each key. The old set becomes zero after both directions left it.
void test_the_old_keys_go_after_both_newkeys(void)
{
    static const embed_u8 ciphers[] = {SSH_CIPHER_AES256GCM, SSH_CIPHER_AES256GCM, SSH_CIPHER_CHACHA20POLY1305,
                                       SSH_CIPHER_AES256CTR};
    for (embed_word k = 0u; k < EMBED_SIZEOF(ciphers); k++)
    {
        const embed_u8 before = ssh_sess[SERVER_SLOT].out.epoch;
        keys_install(ciphers[k]);
        TEST_ASSERT_TRUE(ssh_keys[SERVER_SLOT][1u - before].active);
        newkeys_both();
        TEST_ASSERT_EQUAL_UINT8(1u - before, ssh_sess[SERVER_SLOT].out.epoch);
        TEST_ASSERT_EQUAL_UINT8(1u - before, ssh_sess[SERVER_SLOT].in.epoch);
        TEST_ASSERT_TRUE(ssh_keys[SERVER_SLOT][1u - before].active);
        TEST_ASSERT_FALSE(ssh_keys[SERVER_SLOT][before].active);
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, ssh_keys[SERVER_SLOT][before].chacha_key_c2s, SSH_EPOCH_STRIDE);
    }
}

// With the NEWKEYS of the peer first, the outbound direction still uses the old set. Thus the set stays.
void test_the_old_keys_stay_while_one_direction_uses_them(void)
{
    keys_install(SSH_CIPHER_AES256GCM);
    newkeys_both();
    const embed_u8 old = ssh_sess[SERVER_SLOT].out.epoch;
    keys_install(SSH_CIPHER_AES256GCM);
    keys_install(SSH_CIPHER_AES256GCM); // an exchange that starts again writes over the keys that no direction reads
    TEST_ASSERT_TRUE(ssh_keys[SERVER_SLOT][old].active);
    ssh_sess[SERVER_SLOT].phase = SSH_PHASE_NEWKEYS;
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.newkeys_complete, SERVER_SLOT));
    TEST_ASSERT_TRUE(ssh_keys[SERVER_SLOT][old].active);
    TEST_ASSERT_EQUAL_UINT8(old, ssh_sess[SERVER_SLOT].out.epoch);
}

// The wire of a connection holds a bounded count of packets. A packet that does not fit goes nowhere, and the ones in
// front of it stay.
void test_a_full_wire_refuses_a_packet(void)
{
    static embed_u8 s_payload[SSH_PKT_BUF_SIZE];
    const SshDir plain = {EMBED_FALSE, 0};
    s_payload[0] = SSH_MSG_IGNORE;
    unsigned sent = 0u;
    while (sent < 100u && ssh_pkt_emit(SERVER_SLOT, s_payload, EMBED_SIZEOF(s_payload), &plain) == 0)
    {
        sent++;
    }
    TEST_ASSERT_TRUE(sent >= 2u && sent < 100u);
    TEST_ASSERT_EQUAL_UINT32(sent, ssh_pkt[SERVER_SLOT].seq_no_send);
    TEST_ASSERT_TRUE(ssh_pkt[SERVER_SLOT].tx_len <= SSH_WIRE_CAP);
}

// RFC 4253 sec 7.2: the first exchange hash is the session identifier, and no later one changes it.
void test_the_session_identifier_latches_one_time(void)
{
    static const embed_u8 first[32] = {1u};
    static const embed_u8 second[32] = {2u};
    embed_word len = 0u;
    ssh_session_id_latch(SERVER_SLOT, EMBED_NULL, 32u);
    ssh_session_id_latch(SERVER_SLOT, first, 0u);
    ssh_session_id_latch(SERVER_SLOT, first, SSH_KEXHASH_MAX_LEN + 1u);
    TEST_ASSERT_NULL(ssh_session_id(SERVER_SLOT, &len));
    ssh_session_id_latch(SERVER_SLOT, first, EMBED_SIZEOF(first));
    ssh_session_id_latch(SERVER_SLOT, second, EMBED_SIZEOF(second));
    TEST_ASSERT_EQUAL_MEMORY(first, ssh_session_id(SERVER_SLOT, &len), EMBED_SIZEOF(first));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(first), len);
    TEST_ASSERT_NULL(ssh_session_id(SERVER_SLOT, EMBED_NULL));
    TEST_ASSERT_NULL(ssh_session_id(MAX_SSH_CONNS, &len));

    ssh_sess[SERVER_SLOT] = (SshSession){0}; // a connection with no storage
    ssh_session_id_latch(SERVER_SLOT, first, EMBED_SIZEOF(first));
    TEST_ASSERT_NULL(ssh_session_id(SERVER_SLOT, &len));
}

// RFC 4253 sec 11.1 and sec 11.4: a DISCONNECT or an UNIMPLEMENTED that has no place to go fails.
void test_a_message_with_no_output_fails(void)
{
    embed_word len = 0u;
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_unimplemented(MAX_SSH_CONNS, s_reply, &len, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_unimplemented(SERVER_SLOT, EMBED_NULL, &len, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_unimplemented(SERVER_SLOT, s_reply, EMBED_NULL, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_unimplemented(SERVER_SLOT, s_reply, &len, SSH_UNIMPLEMENTED_LEN - 1u));
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_unimplemented(SERVER_SLOT, s_reply, &len, SSH_UNIMPLEMENTED_LEN));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_build_disconnect(2u, "bye", 3u, EMBED_NULL, &len, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_build_disconnect(2u, "bye", 3u, s_reply, EMBED_NULL, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_build_disconnect(2u, EMBED_NULL, 3u, s_reply, &len, EMBED_SIZEOF(s_reply)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_build_disconnect(2u, "bye", 3u, s_reply, &len, 15u));
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_build_disconnect(2u, "bye", 3u, s_reply, &len, 16u));
}

// The phase of a connection says which message can come. Each message of an exchange fails outside its phase, and so
// does a request for a service that the server does not have (RFC 4253 sec 10).
void test_a_message_out_of_its_phase_is_refused(void)
{
    static const embed_u8 bad_service[] = {SSH_MSG_SERVICE_REQUEST, 0u, 0u, 0u, 3u, 'f', 't', 'p'};
    static const embed_u8 init[] = {SSH_MSG_KEXDH_INIT, 0u, 0u, 0u, 0u};
    static const embed_u8 newkeys[] = {SSH_MSG_NEWKEYS};
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_dispatch(SERVER_SLOT, init[0], init, EMBED_SIZEOF(init)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_dispatch(SERVER_SLOT, newkeys[0], newkeys, EMBED_SIZEOF(newkeys)));
    TEST_ASSERT_EQUAL_INT(-1,
                          ssh_transport_dispatch(SERVER_SLOT, bad_service[0], bad_service, EMBED_SIZEOF(bad_service)));
    ssh_sess[SERVER_SLOT].phase = SSH_PHASE_SERVICE;
    TEST_ASSERT_EQUAL_INT(-1,
                          ssh_transport_dispatch(SERVER_SLOT, bad_service[0], bad_service, EMBED_SIZEOF(bad_service)));
    TEST_ASSERT_EQUAL_INT(SSH_PHASE_SERVICE, ssh_sess[SERVER_SLOT].phase);
}

// RFC 4253 sec 7.1: after a wrong guess, the server ignores the next packet of the exchange, and only that one.
void test_a_wrong_guess_costs_one_packet(void)
{
    static const embed_u8 init[] = {SSH_MSG_KEXDH_INIT, 0u, 0u, 0u, 0u};
    ssh_sess[SERVER_SLOT].kex_alg = SSH_KEX_CURVE25519;
    ssh_sess[SERVER_SLOT].phase = SSH_PHASE_DH_INIT;
    ssh_sess[SERVER_SLOT].drop_guessed_kex_pkt = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(0, ssh_transport_dispatch(SERVER_SLOT, init[0], init, EMBED_SIZEOF(init)));
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_dispatch(SERVER_SLOT, init[0], init, EMBED_SIZEOF(init)));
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

// A plaintext cellblock with no room for the reply fails the dispatch.
void test_a_full_pool_fails_the_dispatch(void)
{
    static const embed_u8 ignore[] = {SSH_MSG_IGNORE, 0u, 0u, 0u, 0u};
    TEST_ASSERT_EQUAL_INT(0, ssh_transport_dispatch(SERVER_SLOT, ignore[0], ignore, EMBED_SIZEOF(ignore)));
    const embed_word held = pool_fill();
    const int refused = ssh_transport_dispatch(SERVER_SLOT, ignore[0], ignore, EMBED_SIZEOF(ignore));
    pool_empty(held);
    TEST_ASSERT_EQUAL_INT(-1, refused);
    TEST_ASSERT_EQUAL_INT(0, ssh_transport_dispatch(SERVER_SLOT, ignore[0], ignore, EMBED_SIZEOF(ignore)));
}

// A string of the peer that is longer than sec 4.2 permits (255 octets with its CR LF) ends the connection.
void test_an_identification_string_that_is_too_long_is_refused(void)
{
    static char s_line[SSH_VERSION_CONTENT_MAX + 2u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_line, .val = 'x', .bytes = EMBED_SIZEOF(s_line));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_line, .src = "SSH-2.0-", .bytes = 8u);
    s_line[SSH_VERSION_CONTENT_MAX] = '\n';
    TEST_ASSERT_EQUAL_INT(1, ident_gives(SERVER_SLOT, s_line, SSH_VERSION_CONTENT_MAX + 1u));
    s_line[SSH_VERSION_CONTENT_MAX] = 'x';
    s_line[SSH_VERSION_CONTENT_MAX + 1u] = '\n';
    TEST_ASSERT_EQUAL_INT(-1, ident_gives(SERVER_SLOT, s_line, EMBED_SIZEOF(s_line)));
}

// Sec 11.1: a DISCONNECT of the peer ends the connection. A key set for a connection past the pool goes nowhere.
void test_a_disconnect_ends_the_connection(void)
{
    static const embed_u8 bye[] = {SSH_MSG_DISCONNECT, 0u, 0u, 0u, 11u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const SshKdfInputs none = {0};
    TEST_ASSERT_EQUAL_INT(-1, ssh_transport_dispatch(SERVER_SLOT, bye[0], bye, EMBED_SIZEOF(bye)));
    ssh_kex_install_keys(MAX_SSH_CONNS, &none);
}

// The server reads one plaintext packet with the @p len octets at @p payload. The packet has 32 octets.
static int server_reads(const embed_u8 *payload, embed_word len)
{
    static embed_u8 s_packet[32];
    const SshDir plain = {EMBED_FALSE, 0};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_packet, .val = 0, .bytes = EMBED_SIZEOF(s_packet));
    s_packet[3] = 28u;
    // Explicit cast narrows the padding, which is 27 octets or fewer
    s_packet[4] = (embed_u8)(27u - len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_packet + 5, .src = payload, .bytes = len);
    s_handled = 0u;
    return ssh_pkt_recv(SERVER_SLOT, s_packet, EMBED_SIZEOF(s_packet), count_message, &plain);
}

// RFC 4253 sec 6.2 and RFC 1950: the payload is one part of a zlib stream. A part with no message is not an error. A
// bad block ends the connection. A pool with no room does not, because the state of the connection has the room.
void test_a_bad_compressed_payload_ends_the_connection(void)
{
    // A stored block with SSH_MSG_IGNORE and an empty string, then an empty stored block (RFC 1951 sec 3.2.4)
    static const embed_u8 good[] = {0x78u, 0x9Cu, 0x00u, 0x05u, 0x00u, 0xFAu, 0xFFu, SSH_MSG_IGNORE, 0u,
                                    0u,    0u,    0u,    0x00u, 0x00u, 0x00u, 0xFFu, 0xFFu};
    static const embed_u8 flush[] = {0x78u, 0x9Cu, 0x00u, 0x00u, 0x00u, 0xFFu, 0xFFu};
    static const embed_u8 bad[] = {0x78u, 0x9Cu, 0x07u, 0x00u}; // block type 3 does not exist
    Comp.set_c2s(protocore_ssh_comp_span(), SERVER_SLOT, SSH_COMP_ZLIB);
    Comp.newkeys_received(protocore_ssh_comp_span(), SERVER_SLOT);
    TEST_ASSERT_EQUAL_INT(0, server_reads(flush, EMBED_SIZEOF(flush)));
    TEST_ASSERT_EQUAL_UINT(0u, s_handled);
    Comp.newkeys_received(protocore_ssh_comp_span(), SERVER_SLOT);
    TEST_ASSERT_EQUAL_INT(0, server_reads(good, EMBED_SIZEOF(good)));
    TEST_ASSERT_EQUAL_UINT(1u, s_handled);
    Comp.newkeys_received(protocore_ssh_comp_span(), SERVER_SLOT);
    TEST_ASSERT_EQUAL_INT(-1, server_reads(bad, EMBED_SIZEOF(bad)));

    end_begins(SERVER_SLOT);
    Comp.set_c2s(protocore_ssh_comp_span(), SERVER_SLOT, SSH_COMP_ZLIB);
    Comp.newkeys_received(protocore_ssh_comp_span(), SERVER_SLOT);
    const embed_word held = pool_fill();
    const int taken = server_reads(good, EMBED_SIZEOF(good));
    pool_empty(held);
    TEST_ASSERT_EQUAL_INT(0, taken);
    TEST_ASSERT_EQUAL_UINT(1u, s_handled);
}

// The server reads one plaintext packet with a zlib stream that decompresses to @p len octets. The stream has one
// stored block, and an empty one after it (RFC 1951 sec 3.2.4).
static int server_reads_stored(embed_word len)
{
    static embed_u8 s_packet[SSH_RFC_MAX_PACKET];
    const SshDir plain = {EMBED_FALSE, 0};
    const embed_word payload = 7u + len + 5u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_packet, .val = 0, .bytes = EMBED_SIZEOF(s_packet));
    write_u32_be(s_packet, (embed_u32)(1u + payload + 8u));
    s_packet[4] = 8u;
    s_packet[5] = 0x78u;
    s_packet[6] = 0x9Cu;
    // Explicit casts take the two octets of the length and of its complement, low octet first
    s_packet[8] = (embed_u8)len;
    s_packet[9] = (embed_u8)(len >> 8);
    s_packet[10] = (embed_u8)~len;
    s_packet[11] = (embed_u8)(~len >> 8);
    s_packet[12] = SSH_MSG_IGNORE;
    s_packet[12u + len + 3u] = 0xFFu;
    s_packet[12u + len + 4u] = 0xFFu;
    Comp.newkeys_received(protocore_ssh_comp_span(), SERVER_SLOT);
    s_handled = 0u;
    return ssh_pkt_recv(SERVER_SLOT, s_packet, 5u + payload + 8u, count_message, &plain);
}

// RFC 4253 sec 6.1: the bound of 32768 octets is on the uncompressed payload.
void test_a_compressed_payload_of_32768_octets_arrives(void)
{
    Comp.set_c2s(protocore_ssh_comp_span(), SERVER_SLOT, SSH_COMP_ZLIB);
    TEST_ASSERT_EQUAL_INT(0, server_reads_stored(SSH_RFC_MAX_PAYLOAD));
    TEST_ASSERT_EQUAL_UINT(1u, s_handled);
    TEST_ASSERT_EQUAL_INT(-1, server_reads_stored(SSH_RFC_MAX_PAYLOAD + 1u));
    TEST_ASSERT_EQUAL_UINT(0u, s_handled);
}

// A compressed payload can be longer than the payload. An output with no room for it, and a pool with no cell for it,
// each send nothing.
void test_a_compressed_payload_with_no_room_is_not_sent(void)
{
    static const embed_u8 payload[] = {SSH_MSG_IGNORE, 0u, 0u, 0u, 0u};
    const SshDir plain = {EMBED_FALSE, 0};
    embed_word len = 0u;
    Comp.set_s2c(protocore_ssh_comp_span(), SERVER_SLOT, SSH_COMP_ZLIB);
    Comp.newkeys_sent(protocore_ssh_comp_span(), SERVER_SLOT);
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_send(SERVER_SLOT, payload, 1u, s_reply, &len, SSH_WIRE_PAYLOAD_OFF + 1u, &plain));
    const embed_word held = pool_fill();
    const int refused =
        ssh_pkt_send(SERVER_SLOT, payload, EMBED_SIZEOF(payload), s_reply, &len, EMBED_SIZEOF(s_reply), &plain);
    pool_empty(held);
    TEST_ASSERT_EQUAL_INT(-1, refused);
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[SERVER_SLOT].seq_no_send);
    Comp.newkeys_sent(protocore_ssh_comp_span(), SERVER_SLOT);
    TEST_ASSERT_EQUAL_INT(
        0, ssh_pkt_send(SERVER_SLOT, payload, EMBED_SIZEOF(payload), s_reply, &len, EMBED_SIZEOF(s_reply), &plain));
}

// FIPS 186-5 sec 6.4.1: a P-256 private key is in [1, n-1]. A key of zero installs no host key. The server cannot sign
// with a key that it does not hold, thus the exchange fails. With the scalar 1, it signs.
void test_an_ecdsa_host_key_out_of_range_is_refused(void)
{
    embed_u8 scalar[IDEMIP_ECDSA_P256_SECRET_LEN] = {0u};
    protocore_ssh_hostkey_ecdsa_set(scalar);
    TEST_ASSERT_FALSE(protocore_ssh_hostkey_ecdsa_available());
    kexdh_ready(SSH_KEX_CURVE25519, SSH_HOSTKEY_ECDSA_NISTP256);
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexdh_reply, SERVER_SLOT));
    scalar[IDEMIP_ECDSA_P256_SECRET_LEN - 1u] = 1u;
    protocore_ssh_hostkey_ecdsa_set(scalar);
    TEST_ASSERT_TRUE(protocore_ssh_hostkey_ecdsa_available());
    kexdh_ready(SSH_KEX_CURVE25519, SSH_HOSTKEY_ECDSA_NISTP256);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexdh_reply, SERVER_SLOT));
}

// Each direction can have its own cipher (RFC 4253 sec 7.1). An exchange that starts again writes over the keys that
// it derived before, for each pair of ciphers.
void test_an_exchange_can_start_again_with_mixed_ciphers(void)
{
    static const embed_u8 pairs[][2] = {{SSH_CIPHER_AES256GCM, SSH_CIPHER_AES256CTR},
                                        {SSH_CIPHER_AES256CTR, SSH_CIPHER_AES256GCM},
                                        {SSH_CIPHER_CHACHA20POLY1305, SSH_CIPHER_CHACHA20POLY1305}};
    static const embed_u8 secret[256] = {[255] = 7u};
    static const embed_u8 hash[32] = {3u};
    const SshKdfInputs in = {.K_be = secret, .H = hash, .session_id = hash, .h_len = 32u, .sid_len = 32u};
    for (embed_word k = 0u; k < 2u * (EMBED_SIZEOF(pairs) / EMBED_SIZEOF(pairs[0])); k++)
    {
        const embed_u8 *const pair = pairs[k / 2u];
        ssh_sess[SERVER_SLOT].cipher_alg_c2s = pair[0];
        ssh_sess[SERVER_SLOT].cipher_alg_s2c = pair[1];
        ssh_kex_install_keys(SERVER_SLOT, &in);
        const SshKeyMat *const keys = &ssh_keys[SERVER_SLOT][1u - ssh_sess[SERVER_SLOT].out.epoch];
        TEST_ASSERT_TRUE(keys->active);
        TEST_ASSERT_EQUAL_UINT8(pair[0], keys->cipher_mode_c2s);
        TEST_ASSERT_EQUAL_UINT8(pair[1], keys->cipher_mode_s2c);
    }
    for (embed_word k = 0u; k < EMBED_SIZEOF(pairs) / EMBED_SIZEOF(pairs[0]); k++)
    {
        ssh_sess[SERVER_SLOT].cipher_alg_c2s = pairs[k][0];
        ssh_sess[SERVER_SLOT].cipher_alg_s2c = pairs[k][1];
        ssh_kex_install_keys(SERVER_SLOT, &in);
        newkeys_both();
        TEST_ASSERT_FALSE(ssh_keys[SERVER_SLOT][1u - ssh_sess[SERVER_SLOT].in.epoch].active);
    }
}

// RFC 8308 sec 2.4: the server sends SSH_MSG_EXT_INFO after its first NEWKEYS. A later exchange does not send it again.
// Sec 2.1: a client that does not name ext-info-c does not get it.
void test_ext_info_goes_out_one_time(void)
{
    static const embed_u8 newkeys[] = {SSH_MSG_NEWKEYS};
    keys_install(SSH_CIPHER_CHACHA20POLY1305);
    ssh_sess[SERVER_SLOT].phase = SSH_PHASE_NEWKEYS;
    (void)entry_gives(SshTransport.newkeys_sent, SERVER_SLOT);
    TEST_ASSERT_EQUAL_INT(0, ssh_transport_dispatch(SERVER_SLOT, newkeys[0], newkeys, EMBED_SIZEOF(newkeys)));
    TEST_ASSERT_FALSE(ssh_sess[SERVER_SLOT].ext_info_sent);
    for (unsigned exchange = 0u; exchange < 2u; exchange++)
    {
        ssh_sess[SERVER_SLOT].ext_info_enabled = EMBED_TRUE;
        keys_install(SSH_CIPHER_CHACHA20POLY1305);
        ssh_sess[SERVER_SLOT].phase = SSH_PHASE_NEWKEYS;
        (void)entry_gives(SshTransport.newkeys_sent, SERVER_SLOT);
        const embed_u32 sent = ssh_pkt[SERVER_SLOT].seq_no_send;
        TEST_ASSERT_EQUAL_INT(0, ssh_transport_dispatch(SERVER_SLOT, newkeys[0], newkeys, EMBED_SIZEOF(newkeys)));
        TEST_ASSERT_TRUE(ssh_sess[SERVER_SLOT].ext_info_sent);
        if (exchange != 0u)
        {
            TEST_ASSERT_EQUAL_UINT32(sent, ssh_pkt[SERVER_SLOT].seq_no_send);
        }
    }
}

// Read the string at @p at of s_reply, and give its length. @p at moves behind it.
static embed_word reply_string(embed_word *at, const embed_u8 **out)
{
    const embed_u8 *const head = s_reply + *at;
    const embed_word len = ((embed_word)head[2] << 8) | head[3]; // no string of a reply has 65536 octets
    *out = head + 4;
    *at += 4u + len;
    return len;
}

// The server makes its KEXDH reply with host key @p alg. K_S goes to @p ks. True when the signature of the reply is
// good for the exchange hash, which is also the session identifier here.
static embed_bool reply_verifies(SshHostkeyAlg alg, const embed_u8 **ks, embed_word *ks_len)
{
    kexdh_ready(SSH_KEX_CURVE25519, alg);
    TEST_ASSERT_EQUAL_INT(0, entry_gives(SshTransport.kexdh_reply, SERVER_SLOT));
    embed_word at = 1u;
    const embed_u8 *point = EMBED_NULL;
    const embed_u8 *sig = EMBED_NULL;
    *ks_len = reply_string(&at, ks);
    TEST_ASSERT_EQUAL_size_t(32u, reply_string(&at, &point));
    const embed_word sig_len = reply_string(&at, &sig);
    TEST_ASSERT_EQUAL_size_t(SshTransportV.out_args.out_len, at);
    embed_word id_len = 0u;
    const embed_u8 *const id = ssh_session_id(SERVER_SLOT, &id_len);
    TEST_ASSERT_NOT_NULL(id);
    ssh_pkt_slot_storage(&ssh_pkt[CLIENT_SLOT]);
    ssh_sess[CLIENT_SLOT].hostkey_alg = alg;
    return ssh_hostkey_verify(CLIENT_SLOT, *ks, *ks_len, sig, sig_len, id, id_len);
}

// RFC 8332 sec 3: one RSA key signs with rsa-sha2-256 and with rsa-sha2-512. The client checks each signature.
void test_an_rsa_host_key_signs_with_each_hash(void)
{
    const embed_u8 *ks = EMBED_NULL;
    embed_word ks_len = 0u;
    TEST_ASSERT_TRUE(protocore_nvs_put_blob(PROTOCORE_SSH_HOST_KEY_NS, PROTOCORE_SSH_HOST_KEY_ITEM, SSH_RSA_PKCS1_DER,
                                            EMBED_SIZEOF(SSH_RSA_PKCS1_DER)));
    SshRsa.load_pubkey(protocore_ssh_rsa_span());
    TEST_ASSERT_EQUAL_INT(0, SshRsaV.n);
    const embed_bool sha256 = reply_verifies(SSH_HOSTKEY_RSA_SHA256, &ks, &ks_len);
    const embed_bool sha512 = reply_verifies(SSH_HOSTKEY_RSA_SHA512, &ks, &ks_len);
    (void)protocore_nvs_clear(PROTOCORE_SSH_HOST_KEY_NS);
    SshRsa.load_pubkey(protocore_ssh_rsa_span());
    TEST_ASSERT_FALSE(ssh_host_pubkey.loaded);
    TEST_ASSERT_TRUE(sha256);
    TEST_ASSERT_TRUE(sha512);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(SSH_RSA_BLOB), ks_len);
    TEST_ASSERT_EQUAL_MEMORY(SSH_RSA_BLOB, ks, ks_len);
}

// With no memory for the work on a public key, the setter of a host key changes nothing.
void test_a_full_pool_sets_no_host_key(void)
{
    static const embed_u8 FIRST[32] = {0x21u};
    static const embed_u8 SECOND[32] = {0x22u};
    static const SshHostkeyAlg ALGS[2] = {SSH_HOSTKEY_ED25519, SSH_HOSTKEY_ECDSA_NISTP256};
    static embed_u8 s_before[2][256];
    static void *s_cells[512];
    embed_word before_len[2];
    const embed_u8 *ks = EMBED_NULL;
    embed_word ks_len = 0u;
    protocore_ssh_hostkey_ed25519_set(FIRST);
    protocore_ssh_hostkey_ecdsa_set(FIRST);
    for (embed_word k = 0u; k < 2u; k++)
    {
        TEST_ASSERT_TRUE(reply_verifies(ALGS[k], &ks, &before_len[k]));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_before[k], .src = ks, .bytes = before_len[k]);
    }
    embed_word taken = 0u;
    for (embed_word size = 65536u; size >= 256u; size /= 2u)
    {
        for (void *cell = protocore_secure_guard()->temporary_buf_alloc(size, protocore_secure_owner());
             cell != EMBED_NULL && taken < 511u;
             cell = protocore_secure_guard()->temporary_buf_alloc(size, protocore_secure_owner()))
        {
            s_cells[taken] = cell;
            taken++;
        }
    }
    protocore_ssh_hostkey_ed25519_set(SECOND);
    protocore_ssh_hostkey_ecdsa_set(SECOND);
    while (taken > 0u)
    {
        taken--;
        protocore_secure_guard()->buf_release(s_cells[taken], protocore_secure_owner());
    }
    for (embed_word k = 0u; k < 2u; k++)
    {
        TEST_ASSERT_TRUE(reply_verifies(ALGS[k], &ks, &ks_len));
        TEST_ASSERT_EQUAL_size_t(before_len[k], ks_len);
        TEST_ASSERT_EQUAL_MEMORY(s_before[k], ks, ks_len);
    }
}

// The public half of an RSA key makes the blob K_S, and the private half makes the signature. With the public half
// only, the exchange fails.
void test_half_of_an_rsa_key_fails_the_exchange(void)
{
    kexdh_ready(SSH_KEX_CURVE25519, SSH_HOSTKEY_RSA_SHA256);
    ssh_host_pubkey.loaded = EMBED_TRUE;
    const int refused = entry_gives(SshTransport.kexdh_reply, SERVER_SLOT);
    ssh_host_pubkey.loaded = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(-1, refused);
}

// A P-256 exchange needs a private key in 1 to n - 1 (FIPS 186-5 sec 6.4.1). With zero in its place, the server
// refuses a good public value of the client.
void test_a_p256_exchange_with_no_private_key_fails(void)
{
    static const embed_u8 one[IDEMIP_ECDSA_P256_SECRET_LEN] = {[IDEMIP_ECDSA_P256_SECRET_LEN - 1u] = 1u};
    embed_u8 point[IDEMIP_ECDSA_P256_PUBLIC_LEN];
    ssh_pkt_slot_storage(&ssh_pkt[SERVER_SLOT]);
    EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 key_work[IDEMIP_ECDSA_P256_WORK_BYTES];
    TEST_ASSERT_TRUE(ecdsa_p256.public_key(key_work, one, point));
    TEST_ASSERT_EQUAL_INT(0, kexdh_gives(SSH_KEX_ECDH_NISTP256, point, EMBED_SIZEOF(point), EMBED_SIZEOF(point), 0u));
    end_begins(SERVER_SLOT);
    ssh_sess[SERVER_SLOT].kex_alg = SSH_KEX_ECDH_NISTP256;
    ssh_sess[SERVER_SLOT].hostkey_alg = SSH_HOSTKEY_ED25519;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ssh_sess[SERVER_SLOT].ecdh_sk, .val = 0,
               .bytes = IDEMIP_ECDSA_P256_SECRET_LEN);
    TEST_ASSERT_EQUAL_INT(-1, entry_gives(SshTransport.kexdh_reply, SERVER_SLOT));
}

// One long message by the head that this end keeps, and the short message that must draw the same answer.
typedef struct
{
    const embed_u8 *head;
    embed_word head_len;
    const embed_u8 *want; // EMBED_NULL where the connection must end
    embed_word want_len;
} ShortForm;

#define SHORT_FORM(head_, want_) {(head_), EMBED_SIZEOF(head_), (want_), EMBED_SIZEOF(want_)}
#define NO_SHORT_FORM(head_) {(head_), EMBED_SIZEOF(head_), EMBED_NULL, 0u}

// A long message keeps the fields that its answer needs: the channel, the want_reply flag, the window. Each name in it
// becomes empty, and no request has an empty name.
void test_a_long_message_has_a_short_form(void)
{
    static const embed_u8 GLOBAL[] = {80u, 0u, 0u, 0u, 2u, 'a', 'b', 1u, 9u, 9u};
    static const embed_u8 GLOBAL_WANT[] = {80u, 0u, 0u, 0u, 0u, 1u};
    static const embed_u8 GLOBAL_NAME[] = {80u, 0u, 0u, 0u, 65u, 'a', 'b', 1u};
    static const embed_u8 GLOBAL_CUT[] = {80u, 0u, 0u, 0u};
    static const embed_u8 GLOBAL_NO_FLAG[] = {80u, 0u, 0u, 0u, 2u, 'a', 'b'};
    static const embed_u8 REQUEST[] = {98u, 0u, 0u, 0u, 7u, 0u, 0u, 0u, 3u, 'e', 'n', 'v', 0u, 1u, 2u};
    static const embed_u8 REQUEST_WANT[] = {98u, 0u, 0u, 0u, 7u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 REQUEST_CUT[] = {98u, 0u, 0u, 0u, 7u, 0u, 0u, 0u};
    static const embed_u8 OPEN[] = {90u, 0u, 0u, 0u, 1u, 'x', 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 0u};
    static const embed_u8 OPEN_WANT[] = {90u, 0u, 0u, 0u, 0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u};
    static const embed_u8 OPEN_CUT[] = {90u, 0u, 0u, 0u, 1u, 'x', 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u};
    static const embed_u8 OPEN_NAME[] = {90u, 0u, 0u, 1u, 0u, 'x'};
    static const embed_u8 OPEN_NO_TYPE[] = {90u, 0u, 0u};
    static const embed_u8 CONFIRM[] = {91u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u, 99u};
    static const embed_u8 CONFIRM_WANT[] = {91u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u};
    static const embed_u8 CONFIRM_CUT[] = {91u, 1u, 2u, 3u};
    static const embed_u8 FAILURE[] = {92u, 0u, 0u, 0u, 3u, 0u, 0u, 0u, 2u, 0u, 0u, 99u, 0u, 'n', 'o'};
    static const embed_u8 FAILURE_WANT[] = {92u, 0u, 0u, 0u, 3u, 0u, 0u, 0u, 2u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 FAILURE_CUT[] = {92u, 0u, 0u, 0u, 3u};
    static const embed_u8 LOGIN[] = {50u, 0u, 0u, 0u, 1u, 'u'};
    static const embed_u8 LOGIN_WANT[] = {50u, 0u,  0u,  0u,  0u,  0u,  0u,  0u, 14u, 's', 's', 'h', '-', 'c', 'o', 'n',
                                          'n', 'e', 'c', 't', 'i', 'o', 'n', 0u, 0u,  0u,  4u,  'n', 'o', 'n', 'e'};
    static const embed_u8 SERVICE[] = {5u, 0u, 0u, 1u, 0u, 's'};
    static const embed_u8 SERVICE_WANT[] = {5u, 0u, 0u, 0u, 0u};
    static const embed_u8 RESPONSE[] = {61u, 0u, 0u, 0u, 1u, 0u, 0u, 1u, 0u};
    static const embed_u8 RESPONSE_WANT[] = {61u, 0u, 0u, 0u, 0u};
    static const embed_u8 DEBUGGING[] = {4u, 0u, 0u, 0u, 1u};
    static const embed_u8 DEBUGGING_WANT[] = {4u};
    static const embed_u8 UNKNOWN[] = {200u, 1u, 2u};
    static const embed_u8 UNKNOWN_WANT[] = {200u};
    static const embed_u8 DATA[] = {94u, 0u, 0u, 0u, 1u, 0u, 0u, 127u, 0u};
    static const embed_u8 KEXDH[] = {30u, 0u, 0u, 127u, 0u};
    static const ShortForm FORMS[] = {
        SHORT_FORM(GLOBAL, GLOBAL_WANT),
        NO_SHORT_FORM(GLOBAL_NAME),
        NO_SHORT_FORM(GLOBAL_CUT),
        NO_SHORT_FORM(GLOBAL_NO_FLAG),
        SHORT_FORM(REQUEST, REQUEST_WANT),
        NO_SHORT_FORM(REQUEST_CUT),
        SHORT_FORM(OPEN, OPEN_WANT),
        NO_SHORT_FORM(OPEN_CUT),
        NO_SHORT_FORM(OPEN_NAME),
        NO_SHORT_FORM(OPEN_NO_TYPE),
        SHORT_FORM(CONFIRM, CONFIRM_WANT),
        NO_SHORT_FORM(CONFIRM_CUT),
        SHORT_FORM(FAILURE, FAILURE_WANT),
        NO_SHORT_FORM(FAILURE_CUT),
        SHORT_FORM(LOGIN, LOGIN_WANT),
        SHORT_FORM(SERVICE, SERVICE_WANT),
        SHORT_FORM(RESPONSE, RESPONSE_WANT),
        SHORT_FORM(DEBUGGING, DEBUGGING_WANT),
        SHORT_FORM(UNKNOWN, UNKNOWN_WANT),
        NO_SHORT_FORM(DATA),
        NO_SHORT_FORM(KEXDH),
    };
    for (embed_word f = 0u; f < EMBED_SIZEOF(FORMS) / EMBED_SIZEOF(FORMS[0]); f++)
    {
        embed_word len = 0u;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_message, .src = FORMS[f].head, .bytes = FORMS[f].head_len);
        const embed_bool has = protocore_ssh_short_form(s_message, s_message, FORMS[f].head_len, &len);
        TEST_ASSERT_EQUAL_MESSAGE(FORMS[f].want != EMBED_NULL, has, "a message has the wrong outcome");
        if (has)
        {
            TEST_ASSERT_EQUAL_size_t(FORMS[f].want_len, len);
            TEST_ASSERT_EQUAL_MEMORY(FORMS[f].want, s_message, len);
        }
    }
}
