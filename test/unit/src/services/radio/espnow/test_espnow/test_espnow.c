// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the ESP-NOW envelope codec and peer registry
// (services/radio/espnow/espnow.h).
//
// No published standard governs this envelope. ESP-NOW is Espressif's own connectionless
// peer-to-peer protocol, and the three-octet magic / type / length header on it is this library's.
// Thus the expectations here are PROPERTIES and not spec vectors, with one exception. Espressif
// publishes the v1 ESP-NOW payload limit as 250 octets (ESP_NOW_MAX_DATA_LEN). The reason is the
// Length field of an IEEE 802.11 vendor-specific element, which is one octet. The case
// test_payload_cap_is_the_radio_limit_less_the_header checks that the cap of the module is that
// limit less the header, and not a number of its own.
//
// test_decode_requires_the_declared_length_exactly is the main property. The envelope lets a
// receiver reject a truncated frame. A decoder that accepts a short or padded one gives the
// application a payload whose length it never verified.

#include "memoria_operor/memoria_operor.h"
#include "services/radio/espnow/espnow.h"

#include <unity.h>

void setUp(void)
{
    Espnow.peers_reset(protocore_espnow_span());
}
void tearDown(void)
{
}

// The envelope is magic, type, declared length, then the payload verbatim.
void test_envelope_field_layout(void)
{
    static const embed_u8 PAYLOAD[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    embed_u8 out[16];
    EspnowV.encode_args.type = 0x42;
    EspnowV.encode_args.payload = PAYLOAD;
    EspnowV.encode_args.len = EMBED_SIZEOF(PAYLOAD);
    EspnowV.encode_args.out = out;
    EspnowV.encode_args.cap = EMBED_SIZEOF(out);
    Espnow.encode(protocore_espnow_span());
    const embed_word n = EspnowV.n;
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_ESPNOW_HDR + EMBED_SIZEOF(PAYLOAD), n);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_ESPNOW_MAGIC, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x42, out[1]);
    TEST_ASSERT_EQUAL_HEX8(EMBED_SIZEOF(PAYLOAD), out[2]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, out + PROTOCORE_ESPNOW_HDR, EMBED_SIZEOF(PAYLOAD));

    // A message with no payload is the header alone.
    EspnowV.encode_args.type = 0x01;
    EspnowV.encode_args.payload = EMBED_NULL;
    EspnowV.encode_args.len = 0;
    EspnowV.encode_args.out = out;
    EspnowV.encode_args.cap = EMBED_SIZEOF(out);
    Espnow.encode(protocore_espnow_span());
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_ESPNOW_HDR, EspnowV.n);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[2]);
}

// Encode then decode returns the type, the length and the payload octets unchanged. The payload
// points into the caller's own buffer and not into a copy.
void test_encode_decode_round_trip(void)
{
    static const embed_u8 PAYLOAD[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    embed_u8 wire[32];
    for (embed_word len = 0; len <= EMBED_SIZEOF(PAYLOAD); len++)
    {
        EspnowV.encode_args.type = 0x7F;
        EspnowV.encode_args.payload = PAYLOAD;
        EspnowV.encode_args.len = len;
        EspnowV.encode_args.out = wire;
        EspnowV.encode_args.cap = EMBED_SIZEOF(wire);
        Espnow.encode(protocore_espnow_span());
        const embed_word n = EspnowV.n;
        TEST_ASSERT_EQUAL_size_t(PROTOCORE_ESPNOW_HDR + len, n);

        embed_u8 type = 0;
        const embed_u8 *payload = EMBED_NULL;
        embed_word plen = 99;
        EspnowV.decode_args.buf = wire;
        EspnowV.decode_args.len = n;
        EspnowV.decode_args.type = &type;
        EspnowV.decode_args.payload = &payload;
        EspnowV.decode_args.plen = &plen;
        Espnow.decode(protocore_espnow_span());
        TEST_ASSERT_TRUE(EspnowV.ok);
        TEST_ASSERT_EQUAL_HEX8(0x7F, type);
        TEST_ASSERT_EQUAL_size_t(len, plen);
        TEST_ASSERT_EQUAL_PTR(wire + PROTOCORE_ESPNOW_HDR, payload);
        if (len)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, payload, len);
        }
    }
}

// The declared length must match the octets that arrived, exactly: a frame cut short and a frame
// with anything after the payload are both refused.
void test_decode_requires_the_declared_length_exactly(void)
{
    static const embed_u8 PAYLOAD[4] = {1, 2, 3, 4};
    embed_u8 wire[16];
    EspnowV.encode_args.type = 0x10;
    EspnowV.encode_args.payload = PAYLOAD;
    EspnowV.encode_args.len = EMBED_SIZEOF(PAYLOAD);
    EspnowV.encode_args.out = wire;
    EspnowV.encode_args.cap = EMBED_SIZEOF(wire);
    Espnow.encode(protocore_espnow_span());
    const embed_word n = EspnowV.n;

    embed_u8 type;
    const embed_u8 *payload;
    embed_word plen;
    EspnowV.decode_args.buf = wire;
    EspnowV.decode_args.len = n;
    EspnowV.decode_args.type = &type;
    EspnowV.decode_args.payload = &payload;
    EspnowV.decode_args.plen = &plen;
    Espnow.decode(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
    EspnowV.decode_args.buf = wire;
    EspnowV.decode_args.len = n - 1;
    EspnowV.decode_args.type = &type;
    EspnowV.decode_args.payload = &payload;
    EspnowV.decode_args.plen = &plen;
    Espnow.decode(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok); // one octet short
    EspnowV.decode_args.buf = wire;
    EspnowV.decode_args.len = n + 1;
    EspnowV.decode_args.type = &type;
    EspnowV.decode_args.payload = &payload;
    EspnowV.decode_args.plen = &plen;
    Espnow.decode(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok); // one octet extra

    // The decode checks the declared length itself, and not only the octet count.
    wire[2] = 3;
    EspnowV.decode_args.buf = wire;
    EspnowV.decode_args.len = n;
    EspnowV.decode_args.type = &type;
    EspnowV.decode_args.payload = &payload;
    EspnowV.decode_args.plen = &plen;
    Espnow.decode(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
    wire[2] = 5;
    EspnowV.decode_args.buf = wire;
    EspnowV.decode_args.len = n;
    EspnowV.decode_args.type = &type;
    EspnowV.decode_args.payload = &payload;
    EspnowV.decode_args.plen = &plen;
    Espnow.decode(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
}

// A frame that does not start with the magic octet is not this envelope. Thus the decoder refuses
// it, and does not read it as a different frame.
void test_decode_requires_the_magic_octet(void)
{
    static const embed_u8 PAYLOAD[2] = {0xAA, 0xBB};
    embed_u8 wire[16];
    EspnowV.encode_args.type = 0x01;
    EspnowV.encode_args.payload = PAYLOAD;
    EspnowV.encode_args.len = EMBED_SIZEOF(PAYLOAD);
    EspnowV.encode_args.out = wire;
    EspnowV.encode_args.cap = EMBED_SIZEOF(wire);
    Espnow.encode(protocore_espnow_span());
    const embed_word n = EspnowV.n;

    embed_u8 type;
    const embed_u8 *payload;
    embed_word plen;
    for (unsigned v = 0; v < 256; v++)
    {
        wire[0] = (embed_u8)v;
        EspnowV.decode_args.buf = wire;
        EspnowV.decode_args.len = n;
        EspnowV.decode_args.type = &type;
        EspnowV.decode_args.payload = &payload;
        EspnowV.decode_args.plen = &plen;
        Espnow.decode(protocore_espnow_span());
        const embed_bool ok = EspnowV.ok;
        if (v == PROTOCORE_ESPNOW_MAGIC)
        {
            TEST_ASSERT_TRUE(ok);
        }
        else
        {
            TEST_ASSERT_FALSE(ok);
        }
    }
}

// Fewer octets than the header cannot carry a declared length at all.
void test_decode_fails_closed(void)
{
    static const embed_u8 SHORT[2] = {PROTOCORE_ESPNOW_MAGIC, 0x01};
    embed_u8 type;
    const embed_u8 *payload;
    embed_word plen;
    EspnowV.decode_args.buf = SHORT;
    EspnowV.decode_args.len = EMBED_SIZEOF(SHORT);
    EspnowV.decode_args.type = &type;
    EspnowV.decode_args.payload = &payload;
    EspnowV.decode_args.plen = &plen;
    Espnow.decode(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
    EspnowV.decode_args.buf = EMBED_NULL;
    EspnowV.decode_args.len = 8;
    EspnowV.decode_args.type = &type;
    EspnowV.decode_args.payload = &payload;
    EspnowV.decode_args.plen = &plen;
    Espnow.decode(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);

    // Every output is optional: a caller that wants only the verdict passes none of them.
    static const embed_u8 OK3[3] = {PROTOCORE_ESPNOW_MAGIC, 0x05, 0x00};
    EspnowV.decode_args.buf = OK3;
    EspnowV.decode_args.len = EMBED_SIZEOF(OK3);
    EspnowV.decode_args.type = EMBED_NULL;
    EspnowV.decode_args.payload = EMBED_NULL;
    EspnowV.decode_args.plen = EMBED_NULL;
    Espnow.decode(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
}

// Espressif publishes the v1 ESP-NOW data limit as 250 octets. Thus the application payload this
// envelope can carry is 250 - 3 = 247, and one octet more has no encoding.
static embed_u8 g_max[PROTOCORE_ESPNOW_MAX_PAYLOAD + 1];
static embed_u8 g_frame[PROTOCORE_ESPNOW_MAX_PAYLOAD + PROTOCORE_ESPNOW_HDR + 1];
void test_payload_cap_is_the_radio_limit_less_the_header(void)
{
    TEST_ASSERT_EQUAL_INT(3, PROTOCORE_ESPNOW_HDR);
    TEST_ASSERT_EQUAL_INT(250 - PROTOCORE_ESPNOW_HDR, PROTOCORE_ESPNOW_MAX_PAYLOAD);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_max), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(g_max)));
    EspnowV.encode_args.type = 0x01;
    EspnowV.encode_args.payload = g_max;
    EspnowV.encode_args.len = PROTOCORE_ESPNOW_MAX_PAYLOAD;
    EspnowV.encode_args.out = g_frame;
    EspnowV.encode_args.cap = EMBED_SIZEOF(g_frame);
    Espnow.encode(protocore_espnow_span());
    const embed_word n = EspnowV.n;
    TEST_ASSERT_EQUAL_size_t(250, n);
    // The declared length still fits the one octet that carries it.
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_ESPNOW_MAX_PAYLOAD, g_frame[2]);

    EspnowV.encode_args.type = 0x01;
    EspnowV.encode_args.payload = g_max;
    EspnowV.encode_args.len = PROTOCORE_ESPNOW_MAX_PAYLOAD + 1;
    EspnowV.encode_args.out = g_frame;
    EspnowV.encode_args.cap = EMBED_SIZEOF(g_frame);
    Espnow.encode(protocore_espnow_span());
    TEST_ASSERT_EQUAL_size_t(0, EspnowV.n);
}

// The encoder writes a frame whole or not at all. A region that cannot hold header plus payload
// gets nothing, and not a truncated envelope with a false length.
void test_encode_fails_closed(void)
{
    static const embed_u8 PAYLOAD[4] = {1, 2, 3, 4};
    embed_u8 out[8];
    EspnowV.encode_args.type = 0x01;
    EspnowV.encode_args.payload = PAYLOAD;
    EspnowV.encode_args.len = 4;
    EspnowV.encode_args.out = EMBED_NULL;
    EspnowV.encode_args.cap = EMBED_SIZEOF(out);
    Espnow.encode(protocore_espnow_span());
    TEST_ASSERT_EQUAL_size_t(0, EspnowV.n);
    EspnowV.encode_args.type = 0x01;
    EspnowV.encode_args.payload = PAYLOAD;
    EspnowV.encode_args.len = 4;
    EspnowV.encode_args.out = out;
    EspnowV.encode_args.cap = 6;
    Espnow.encode(protocore_espnow_span());
    TEST_ASSERT_EQUAL_size_t(0, EspnowV.n); // needs 7
    EspnowV.encode_args.type = 0x01;
    EspnowV.encode_args.payload = PAYLOAD;
    EspnowV.encode_args.len = 4;
    EspnowV.encode_args.out = out;
    EspnowV.encode_args.cap = 7;
    Espnow.encode(protocore_espnow_span());
    TEST_ASSERT_EQUAL_size_t(7, EspnowV.n);
    // A payload length without a payload is a refusal. The frame then holds no octets that the call did not write.
    EspnowV.encode_args.payload = EMBED_NULL;
    Espnow.encode(protocore_espnow_span());
    TEST_ASSERT_EQUAL_size_t(0, EspnowV.n);
}

// A membership test or a remove with no address finds nothing.
void test_a_peer_call_without_an_address_finds_nothing(void)
{
    EspnowV.peer_has_args.mac = EMBED_NULL;
    Espnow.peer_has(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
    EspnowV.peer_remove_args.mac = EMBED_NULL;
    Espnow.peer_remove(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
}

// The registry answers membership, and takes the same address twice with no growth. It gives the
// address back on a remove.
void test_peer_registry_membership(void)
{
    static const embed_u8 A[6] = {0x24, 0x6F, 0x28, 0x01, 0x02, 0x03};
    static const embed_u8 B[6] = {0x24, 0x6F, 0x28, 0x01, 0x02, 0x04}; // one octet apart

    Espnow.peer_count(protocore_espnow_span());
    TEST_ASSERT_EQUAL_INT(0, EspnowV.n);
    EspnowV.peer_has_args.mac = A;
    Espnow.peer_has(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);

    EspnowV.peer_add_args.mac = A;
    Espnow.peer_add(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
    EspnowV.peer_has_args.mac = A;
    Espnow.peer_has(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
    EspnowV.peer_has_args.mac = B;
    Espnow.peer_has(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok); // a near miss is not a match
    Espnow.peer_count(protocore_espnow_span());
    TEST_ASSERT_EQUAL_INT(1, EspnowV.n);

    EspnowV.peer_add_args.mac = A;
    Espnow.peer_add(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok); // idempotent
    Espnow.peer_count(protocore_espnow_span());
    TEST_ASSERT_EQUAL_INT(1, EspnowV.n);

    EspnowV.peer_add_args.mac = B;
    Espnow.peer_add(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
    Espnow.peer_count(protocore_espnow_span());
    TEST_ASSERT_EQUAL_INT(2, EspnowV.n);

    EspnowV.peer_remove_args.mac = A;
    Espnow.peer_remove(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
    EspnowV.peer_has_args.mac = A;
    Espnow.peer_has(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
    EspnowV.peer_has_args.mac = B;
    Espnow.peer_has(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
    EspnowV.peer_remove_args.mac = A;
    Espnow.peer_remove(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok); // already gone
    Espnow.peer_count(protocore_espnow_span());
    TEST_ASSERT_EQUAL_INT(1, EspnowV.n);

    Espnow.peers_reset(protocore_espnow_span());
    Espnow.peer_count(protocore_espnow_span());
    TEST_ASSERT_EQUAL_INT(0, EspnowV.n);
    EspnowV.peer_has_args.mac = B;
    Espnow.peer_has(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
}

// The build fixes the size of the table, and the table has no heap behind it. Thus it refuses one
// past its size, and a freed entry takes a new address.
void test_peer_registry_is_bounded(void)
{
    embed_u8 mac[6] = {0x02, 0, 0, 0, 0, 0};
    for (int i = 0; i < PROTOCORE_ESPNOW_MAX_PEERS; i++)
    {
        mac[5] = (embed_u8)i;
        EspnowV.peer_add_args.mac = mac;
        Espnow.peer_add(protocore_espnow_span());
        TEST_ASSERT_TRUE(EspnowV.ok);
    }
    Espnow.peer_count(protocore_espnow_span());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_ESPNOW_MAX_PEERS, EspnowV.n);

    mac[5] = (embed_u8)PROTOCORE_ESPNOW_MAX_PEERS;
    EspnowV.peer_add_args.mac = mac;
    Espnow.peer_add(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok); // full

    mac[5] = 0;
    EspnowV.peer_remove_args.mac = mac;
    Espnow.peer_remove(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
    mac[5] = (embed_u8)PROTOCORE_ESPNOW_MAX_PEERS;
    EspnowV.peer_add_args.mac = mac;
    Espnow.peer_add(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok); // the freed entry takes it

    EspnowV.peer_add_args.mac = EMBED_NULL;
    Espnow.peer_add(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
}

// IEEE 802 broadcast: every octet of the group address is one.
void test_broadcast_address_is_all_ones(void)
{
    for (int i = 0; i < 6; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0xFF, PROTOCORE_ESPNOW_BROADCAST[i]);
    }
}

// This build has no radio. Thus the module never transmits. The two send calls answer no, and do
// not claim that a frame went out. Bring-up answers no as well. A peer add still reaches the
// registry, and the registry has no radio under it.
void test_radio_binding_reports_no_radio(void)
{
    static const embed_u8 MAC[6] = {0x24, 0x6F, 0x28, 0x11, 0x22, 0x33};
    static const embed_u8 PAYLOAD[2] = {1, 2};
    EspnowV.begin_args.channel = 1;
    EspnowV.begin_args.cb = EMBED_NULL;
    Espnow.begin(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
    EspnowV.send_args.mac = MAC;
    EspnowV.send_args.type = 0x01;
    EspnowV.send_args.payload = PAYLOAD;
    EspnowV.send_args.len = EMBED_SIZEOF(PAYLOAD);
    Espnow.send(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);
    EspnowV.broadcast_args.type = 0x01;
    EspnowV.broadcast_args.payload = PAYLOAD;
    EspnowV.broadcast_args.len = EMBED_SIZEOF(PAYLOAD);
    Espnow.broadcast(protocore_espnow_span());
    TEST_ASSERT_FALSE(EspnowV.ok);

    EspnowV.add_peer_args.mac = MAC;
    Espnow.add_peer(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
    EspnowV.peer_has_args.mac = MAC;
    Espnow.peer_has(protocore_espnow_span());
    TEST_ASSERT_TRUE(EspnowV.ok);
}
