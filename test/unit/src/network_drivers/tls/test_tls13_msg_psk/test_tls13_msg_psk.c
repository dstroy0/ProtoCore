// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the resumption messages of TLS 1.3 (network_drivers/tls/tls13_msg/tls13_msg.h): the pre_shared_key
// extension of a ClientHello (RFC 8446 sec 4.2.11), and the NewSessionTicket (sec 4.6.1).
//
// The builder of the client makes each whole message. The cases then cut it at each octet, or give it a list that the
// builder does not make. RFC 8446 sec 6.2 has a decode_error for a message with a length that is not correct.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"

#include <unity.h>

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

// The offset of the extensions length in a ClientHello of the builder with no session ID and one suite.
#define HELLO_EXTENSIONS_AT 45u

// The binder length of a SHA-256 suite.
#define BINDER_LENGTH 32u

#define IDENTITY_LENGTH 5u

// The octets of a pre_shared_key with one identity: its header, the identities and the binders.
#define PSK_EXTENSION_LENGTH (4u + 2u + 2u + IDENTITY_LENGTH + 4u + 2u + 1u + BINDER_LENGTH)

static embed_u8 g_hello[512];
static embed_word g_hello_length;
static Tls13ClientHello g_parsed;

static embed_word uint16_at(const embed_u8 *octets)
{
    return ((embed_word)octets[0] << 8u) | (embed_word)octets[1];
}

static void uint16_put(embed_u8 *at, embed_word value)
{
    // Explicit casts keep each octet of a length that two octets hold
    at[0] = (embed_u8)(value >> 8u);
    at[1] = (embed_u8)value;
}

static void hello_build(void)
{
    static const embed_u8 RANDOM[32] = {0x91};
    static const embed_u8 SHARE[32] = {0x99};
    static const embed_u8 IDENTITY[IDENTITY_LENGTH] = {'i', 'd', 'e', 'n', 't'};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &Tls13MsgV.build_client_hello_args, .val = 0,
               .bytes = EMBED_SIZEOF(Tls13MsgV.build_client_hello_args));
    Tls13MsgV.build_client_hello_args.out = g_hello;
    Tls13MsgV.build_client_hello_args.cap = EMBED_SIZEOF(g_hello);
    Tls13MsgV.build_client_hello_args.random = RANDOM;
    Tls13MsgV.build_client_hello_args.share = SHARE;
    Tls13MsgV.build_client_hello_args.share_len = EMBED_SIZEOF(SHARE);
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_client_hello_args.psk_identity = IDENTITY;
    Tls13MsgV.build_client_hello_args.psk_identity_length = EMBED_SIZEOF(IDENTITY);
    Tls13MsgV.build_client_hello_args.psk_obfuscated_age = 0x01020304u;
    Tls13MsgV.build_client_hello_args.psk_binder_length = BINDER_LENGTH;
    Tls13Msg.build_client_hello(tls13_msg_work);
    g_hello_length = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, g_hello_length);
}

void setUp(void)
{
    hello_build();
}

void tearDown(void)
{
}

// Give the hello @p length octets, with the two lengths around its extensions in step, and parse it.
static embed_bool hello_parses(embed_word length)
{
    g_hello[1] = 0u;
    uint16_put(g_hello + 2u, length - 4u);
    uint16_put(g_hello + HELLO_EXTENSIONS_AT, length - HELLO_EXTENSIONS_AT - 2u);
    Tls13MsgV.parse_client_hello_args.msg = g_hello;
    Tls13MsgV.parse_client_hello_args.len = length;
    Tls13MsgV.parse_client_hello_args.out = &g_parsed;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    return Tls13MsgV.ok;
}

// The place of the pre_shared_key extension, which ends the hello.
static embed_u8 *psk_extension(void)
{
    embed_u8 *const at = g_hello + g_hello_length - PSK_EXTENSION_LENGTH;
    TEST_ASSERT_EQUAL_HEX16(0x0029u, uint16_at(at));
    return at;
}

// Put @p body in the place of the pre_shared_key body, and parse the hello.
static embed_bool psk_parses(const embed_u8 *body, embed_word length)
{
    hello_build();
    embed_u8 *const at = psk_extension();
    uint16_put(at + 2u, length);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at + 4u, .src = body, .bytes = length);
    return hello_parses((embed_word)(at - g_hello) + 4u + length);
}

void test_rfc8446_s4_2_11_an_offer_reads_back(void)
{
    TEST_ASSERT_TRUE(hello_parses(g_hello_length));
    TEST_ASSERT_TRUE(g_parsed.offers_psk_dhe_ke);
    TEST_ASSERT_EQUAL_size_t(IDENTITY_LENGTH, g_parsed.psk_identity_length);
    TEST_ASSERT_EQUAL_MEMORY("ident", g_parsed.psk_identity, IDENTITY_LENGTH);
    TEST_ASSERT_EQUAL_HEX32(0x01020304u, g_parsed.psk_obfuscated_age);
    TEST_ASSERT_EQUAL_size_t(BINDER_LENGTH, g_parsed.psk_binder_length);
    TEST_ASSERT_EQUAL_size_t(g_hello_length - BINDER_LENGTH - 3u, g_parsed.psk_binders_offset);
}

// The parser refuses each offer that ends inside a field. The length of the extension and those around it give the cut.
void test_rfc8446_s4_2_11_an_offer_that_ends_in_a_field_is_refused(void)
{
    const embed_word start = (embed_word)(psk_extension() - g_hello);
    for (embed_word body = 0u; body < PSK_EXTENSION_LENGTH - 4u; body++)
    {
        hello_build();
        uint16_put(g_hello + start + 2u, body);
        TEST_ASSERT_FALSE_MESSAGE(hello_parses(start + 4u + body), "an offer cut inside a field was accepted");
    }
}

// sec 4.2.11: identities<7..2^16-1> and binders<33..2^16-1>, one binder for each identity.
void test_rfc8446_s4_2_11_the_lists_of_an_offer_agree(void)
{
    // Two identities of one octet, and two binders of 32 octets
    static embed_u8 body[2u + 14u + 2u + 2u * (1u + BINDER_LENGTH)] = {0u, 14u, 0u, 1u, 'a', 0u, 0u, 0u,  1u, 0u,
                                                                       1u, 'b', 0u, 0u, 0u,  2u, 0u, 66u, 32u};
    body[2u + 14u + 2u + 1u + BINDER_LENGTH] = BINDER_LENGTH;
    TEST_ASSERT_TRUE(psk_parses(body, EMBED_SIZEOF(body)));
    // The parser gives the first of each list
    TEST_ASSERT_EQUAL_size_t(1u, g_parsed.psk_identity_length);
    TEST_ASSERT_EQUAL_UINT8('a', g_parsed.psk_identity[0]);
    TEST_ASSERT_EQUAL_HEX32(1u, g_parsed.psk_obfuscated_age);

    // Two identities and one binder
    body[17] = 1u + BINDER_LENGTH;
    TEST_ASSERT_FALSE(psk_parses(body, EMBED_SIZEOF(body) - 1u - BINDER_LENGTH));

    // No identity and no binder
    static const embed_u8 EMPTY[4] = {0u};
    TEST_ASSERT_FALSE(psk_parses(EMPTY, EMBED_SIZEOF(EMPTY)));

    // A binder shorter than the smallest hash
    static const embed_u8 SHORT[2u + 7u + 2u + 32u] = {0u, 7u, 0u, 1u, 'a', 0u, 0u, 0u, 0u, 0u, 32u, 31u};
    TEST_ASSERT_FALSE(psk_parses(SHORT, EMBED_SIZEOF(SHORT)));

    // An identity whose age runs past the list of identities, into the binders
    static const embed_u8 PAST[2u + 7u + 2u + 33u] = {0u, 5u, 0u, 1u, 'a', 0u, 0u, 0u, 0u, 0u, 33u, 32u};
    TEST_ASSERT_FALSE(psk_parses(PAST, EMBED_SIZEOF(PAST)));
}

// sec 4.2.11: the pre_shared_key extension is the last one. An extension after it makes the hello illegal.
void test_rfc8446_s4_2_11_an_offer_is_the_last_extension(void)
{
    g_hello[g_hello_length] = 0x7Fu;
    g_hello[g_hello_length + 1u] = 0u;
    uint16_put(g_hello + g_hello_length + 2u, 0u);
    TEST_ASSERT_FALSE(hello_parses(g_hello_length + 4u));
}

// sec 4.2.9: psk_key_exchange_modes has a list of 1 to 255 modes. A list with no psk_dhe_ke gives no resumption. The
// parser refuses a list that does not fit its extension.
void test_rfc8446_s4_2_9_the_key_exchange_modes(void)
{
    static const struct
    {
        embed_u8 body[3];
        embed_u8 length;
        embed_bool offers;
        embed_bool good;
    } MODES[] = {
        {{1u, 1u}, 2u, EMBED_TRUE, EMBED_TRUE},  {{2u, 0u, 1u}, 3u, EMBED_TRUE, EMBED_TRUE},
        {{1u, 0u}, 2u, EMBED_FALSE, EMBED_TRUE}, {{0u}, 1u, EMBED_FALSE, EMBED_FALSE},
        {{0u}, 0u, EMBED_FALSE, EMBED_FALSE},    {{5u, 1u}, 2u, EMBED_FALSE, EMBED_FALSE},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(MODES) / EMBED_SIZEOF(MODES[0]); k++)
    {
        embed_u8 *const at = g_hello + HELLO_EXTENSIONS_AT + 2u;
        uint16_put(at, 0x002Du);
        uint16_put(at + 2u, MODES[k].length);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at + 4u, .src = MODES[k].body, .bytes = EMBED_SIZEOF(MODES[k].body));
        TEST_ASSERT_EQUAL(MODES[k].good, hello_parses(HELLO_EXTENSIONS_AT + 2u + 4u + MODES[k].length));
        TEST_ASSERT_EQUAL(MODES[k].offers, g_parsed.offers_psk_dhe_ke);
    }
}

// Build a ticket message into @p out. The result is its length.
static embed_word ticket_build(embed_u8 *out, embed_word cap, embed_word nonce_length, embed_word ticket_length)
{
    static const embed_u8 OCTETS[256] = {0x5Au};
    Tls13MsgV.build_new_session_ticket_args.out = out;
    Tls13MsgV.build_new_session_ticket_args.cap = cap;
    Tls13MsgV.build_new_session_ticket_args.lifetime_seconds = 0x00093A80u;
    Tls13MsgV.build_new_session_ticket_args.age_add = 0xA1B2C3D4u;
    Tls13MsgV.build_new_session_ticket_args.nonce = OCTETS;
    Tls13MsgV.build_new_session_ticket_args.nonce_length = nonce_length;
    Tls13MsgV.build_new_session_ticket_args.ticket = OCTETS;
    Tls13MsgV.build_new_session_ticket_args.ticket_length = ticket_length;
    Tls13Msg.build_new_session_ticket(tls13_msg_work);
    return Tls13MsgV.n;
}

static embed_bool ticket_parses(const embed_u8 *message, embed_word length, Tls13NewSessionTicket *ticket)
{
    Tls13MsgV.parse_new_session_ticket_args.msg = message;
    Tls13MsgV.parse_new_session_ticket_args.len = length;
    Tls13MsgV.parse_new_session_ticket_args.out = ticket;
    Tls13Msg.parse_new_session_ticket(tls13_msg_work);
    return Tls13MsgV.ok;
}

// sec 4.6.1: the ticket reads back. The parser refuses each message that ends inside a field, and writes nothing.
void test_rfc8446_s4_6_1_a_ticket_reads_back_and_no_part_of_it_does(void)
{
    embed_u8 message[64];
    Tls13NewSessionTicket ticket = {0};
    const embed_word length = ticket_build(message, EMBED_SIZEOF(message), 2u, 8u);
    TEST_ASSERT_EQUAL_size_t(4u + 4u + 4u + 1u + 2u + 2u + 8u + 2u, length);
    TEST_ASSERT_TRUE(ticket_parses(message, length, &ticket));
    TEST_ASSERT_EQUAL_UINT32(604800u, ticket.lifetime_seconds);
    TEST_ASSERT_EQUAL_HEX32(0xA1B2C3D4u, ticket.age_add);
    TEST_ASSERT_EQUAL_size_t(8u, ticket.ticket_length);

    Tls13NewSessionTicket untouched = {0};
    for (embed_word cut = 0u; cut < length; cut++)
    {
        if (cut >= 4u)
        {
            // Explicit cast narrows a length below 64
            message[3] = (embed_u8)(cut - 4u);
        }
        TEST_ASSERT_FALSE_MESSAGE(ticket_parses(message, cut, &untouched), "a cut ticket was accepted");
    }
    TEST_ASSERT_NULL(untouched.ticket);
    TEST_ASSERT_EQUAL_UINT32(0u, untouched.lifetime_seconds);

    // One octet after the extensions
    message[3] = (embed_u8)(length - 3u);
    message[length] = 0u;
    TEST_ASSERT_FALSE(ticket_parses(message, length + 1u, &untouched));

    // sec 4.6.1: opaque ticket<1..2^16-1>
    TEST_ASSERT_EQUAL_size_t(length, ticket_build(message, EMBED_SIZEOF(message), 2u, 8u));
    uint16_put(message + 15u, 0u);
    uint16_put(message + 17u, 6u);
    TEST_ASSERT_FALSE(ticket_parses(message, length, &untouched));
}

// The builder refuses a length that the field does not hold, and a buffer that the message does not fit.
void test_rfc8446_s4_6_1_the_builder_refuses_a_bad_length(void)
{
    embed_u8 message[64];
    TEST_ASSERT_EQUAL_size_t(0u, ticket_build(message, EMBED_SIZEOF(message), 256u, 8u));
    TEST_ASSERT_EQUAL_size_t(0u, ticket_build(message, EMBED_SIZEOF(message), 2u, 0u));
    TEST_ASSERT_EQUAL_size_t(0u, ticket_build(message, EMBED_SIZEOF(message), 2u, 65536u));
    for (embed_word cap = 0u; cap < 27u; cap++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, ticket_build(message, cap, 2u, 8u));
    }
    TEST_ASSERT_EQUAL_size_t(27u, ticket_build(message, 27u, 2u, 8u));
}
