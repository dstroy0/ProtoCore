// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the ESP packet transform (services/system/esp/esp.h).
//
// RFC 4303 sec 2 fixes the packet. It has the SPI, the Sequence Number, and the explicit IV that RFC 4106 puts in the
// Payload Data. Then come Padding, Pad Length and Next Header, then the ICV. The second bullet of sec 2.4 requires Pad
// Length and Next Header at the right edge of a 4-byte word. It names the default padding contents as the monotonic
// sequence 1, 2, 3, and so on.
//
// The main case is test_rfc4303_packet_layout. It reads every cleartext field off the wire at the offset that the RFC
// gives it, and checks the padding that the RFC prescribes. Thus no expectation here comes from a run of the codec. The
// check of the ciphertext itself is the property that an AEAD must have. Any single flipped bit anywhere in the packet
// must fail the ICV.

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // protocore_secure_guard: the pool of the AES-GCM context
#include "services/system/esp/esp/esp.h"

#include <unity.h>

static embed_u8 esp_work[16]; // the borrow an entry takes; Esp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static const embed_u8 KEY[PROTOCORE_ESP_KEY_LEN] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
                                                    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                                                    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const embed_u8 SALT[PROTOCORE_ESP_SALT_LEN] = {0xca, 0xfe, 0xba, 0xbe};
static const embed_u8 IV[PROTOCORE_ESP_IV_LEN] = {0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88};

// RFC 4303 sec 2.4: the Pad Length and Next Header fields sit at the right edge of a 4-byte word. The padding
// computation covers the Payload Data, with the IV. The IV is 8 octets. Thus the pad count is the count that brings
// payload + 2 up to a multiple of four.
static embed_word pad_for(embed_word payload_len)
{
    return (4u - ((payload_len + 2u) & 3u)) & 3u;
}

// RFC 4303 sec 2: SPI(4) | Seq(4) | IV(8) | ciphertext | ICV(16).
static embed_word packet_len_for(embed_word payload_len)
{
    return PROTOCORE_ESP_HDR_LEN + PROTOCORE_ESP_IV_LEN + payload_len + pad_for(payload_len) + 2 +
           PROTOCORE_ESP_ICV_LEN;
}

static embed_u32 be32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

// The main case. The cleartext fields sit where RFC 4303 sec 2 puts them, and the packet has the length that the sec
// 2.4 alignment rule implies. The trailer carries the padding that the RFC prescribes.
void test_rfc4303_packet_layout(void)
{
    static const embed_word LENGTHS[8] = {0, 1, 2, 3, 4, 5, 16, 64};
    for (unsigned i = 0; i < 8; i++)
    {
        const embed_word plen = LENGTHS[i];
        embed_u8 payload[64];
        for (embed_word k = 0; k < plen; k++)
        {
            payload[k] = (embed_u8)(0xA0 + k);
        }

        embed_u8 packet[192];
        embed_word esp_n = Esp.gcm_encapsulate(esp_work, 0x11223344u, 0x00000001u, KEY, SALT, IV, 4,
                                               plen ? payload : EMBED_NULL, plen, packet, EMBED_SIZEOF(packet));
        embed_word n = esp_n;
        TEST_ASSERT_EQUAL_UINT32((embed_u32)packet_len_for(plen), (embed_u32)n);

        // sec 2.1 SPI and sec 2.2 Sequence Number are on the wire in network byte order.
        TEST_ASSERT_EQUAL_HEX32(0x11223344u, be32(packet));
        TEST_ASSERT_EQUAL_HEX32(0x00000001u, be32(packet + 4));
        // RFC 4106 sec 3: the explicit IV follows the ESP header, in the clear.
        TEST_ASSERT_EQUAL_HEX8_ARRAY(IV, packet + PROTOCORE_ESP_HDR_LEN, PROTOCORE_ESP_IV_LEN);
        // The ciphertext ends on a 4-byte boundary so the ICV does too.
        TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)((n - PROTOCORE_ESP_ICV_LEN) % 4u));

        embed_u32 spi = 0;
        embed_u32 seq = 0;
        embed_u8 next_header = 0;
        const embed_u8 *out = EMBED_NULL;
        embed_word out_len = 0;
        embed_bool esp_ok =
            Esp.gcm_decapsulate(esp_work, KEY, SALT, packet, n, &spi, &seq, &next_header, &out, &out_len);
        TEST_ASSERT_TRUE(esp_ok);
        TEST_ASSERT_EQUAL_HEX32(0x11223344u, spi);
        TEST_ASSERT_EQUAL_HEX32(0x00000001u, seq);
        TEST_ASSERT_EQUAL_UINT8(4, next_header);
        TEST_ASSERT_EQUAL_UINT32((embed_u32)plen, (embed_u32)out_len);
        if (plen)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, out, plen);
        }

        // Sec 2.4: the first padding byte after the plaintext has the number 1. The padding bytes after it make a
        // monotonic sequence: 1, 2, 3, and so on. Then come the Pad Length and the Next Header.
        const embed_u8 *trailer = out + plen;
        const embed_word pad = pad_for(plen);
        for (embed_word k = 0; k < pad; k++)
        {
            TEST_ASSERT_EQUAL_UINT8((embed_u8)(k + 1), trailer[k]);
        }
        TEST_ASSERT_EQUAL_UINT8((embed_u8)pad, trailer[pad]);
        TEST_ASSERT_EQUAL_UINT8(4, trailer[pad + 1]);
    }
}

// The transform carries the SPI, the sequence number and the Next Header value from its arguments, over their whole
// ranges.
void test_header_fields_round_trip(void)
{
    static const embed_u32 SPIS[4] = {0x00000001u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu};
    static const embed_u32 SEQS[4] = {1u, 2u, 0x7FFFFFFFu, 0xFFFFFFFFu};
    static const embed_u8 NEXT[4] = {4, 6, 41, 59}; // IPv4, TCP, IPv6, no next header

    static const embed_u8 PAYLOAD[5] = {1, 2, 3, 4, 5};
    for (unsigned i = 0; i < 4; i++)
    {
        embed_u8 packet[128];
        embed_word esp_n = Esp.gcm_encapsulate(esp_work, SPIS[i], SEQS[i], KEY, SALT, IV, NEXT[i], PAYLOAD,
                                               EMBED_SIZEOF(PAYLOAD), packet, EMBED_SIZEOF(packet));
        embed_word n = esp_n;
        TEST_ASSERT_EQUAL_UINT32((embed_u32)packet_len_for(EMBED_SIZEOF(PAYLOAD)), (embed_u32)n);
        TEST_ASSERT_EQUAL_HEX32(SPIS[i], be32(packet));
        TEST_ASSERT_EQUAL_HEX32(SEQS[i], be32(packet + 4));

        embed_u32 spi = 0;
        embed_u32 seq = 0;
        embed_u8 nh = 0;
        const embed_u8 *out = EMBED_NULL;
        embed_word out_len = 0;
        embed_bool esp_ok = Esp.gcm_decapsulate(esp_work, KEY, SALT, packet, n, &spi, &seq, &nh, &out, &out_len);
        TEST_ASSERT_TRUE(esp_ok);
        TEST_ASSERT_EQUAL_HEX32(SPIS[i], spi);
        TEST_ASSERT_EQUAL_HEX32(SEQS[i], seq);
        TEST_ASSERT_EQUAL_UINT8(NEXT[i], nh);
        TEST_ASSERT_EQUAL_UINT32(5, (embed_u32)out_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, out, 5);
    }
}

// The AEAD property that RFC 4303 sec 3.4.4 depends on: the ICV authenticates every octet of the packet. Thus a flip of
// any single bit must fail the check, in the header, the IV, the ciphertext or the ICV.
void test_every_bit_is_authenticated(void)
{
    static const embed_u8 PAYLOAD[8] = {0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce};
    embed_u8 good[128];
    embed_word esp_n = Esp.gcm_encapsulate(esp_work, 0x0a0b0c0du, 7u, KEY, SALT, IV, 4, PAYLOAD, EMBED_SIZEOF(PAYLOAD),
                                           good, EMBED_SIZEOF(good));
    embed_word n = esp_n;
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n);

    for (embed_word byte = 0; byte < n; byte++)
    {
        for (unsigned bit = 0; bit < 8; bit += 3) // bits 0, 3, 6 of every octet
        {
            embed_u8 packet[128];
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (packet), .src = (good), .bytes = (n));
            packet[byte] ^= (embed_u8)(1u << bit);

            embed_u32 spi = 0;
            embed_u32 seq = 0;
            embed_u8 nh = 0;
            const embed_u8 *out = (const embed_u8 *)1;
            embed_word out_len = 99;
            embed_bool esp_ok = Esp.gcm_decapsulate(esp_work, KEY, SALT, packet, n, &spi, &seq, &nh, &out, &out_len);
            TEST_ASSERT_FALSE(esp_ok);
        }
    }
}

// The wrong key or the wrong salt is the wrong SA: neither can open the packet.
void test_a_different_key_or_salt_cannot_open_the_packet(void)
{
    static const embed_u8 PAYLOAD[4] = {1, 2, 3, 4};
    embed_u8 packet[128];
    embed_u8 scratch[128];
    embed_word esp_n = Esp.gcm_encapsulate(esp_work, 1u, 1u, KEY, SALT, IV, 4, PAYLOAD, EMBED_SIZEOF(PAYLOAD), packet,
                                           EMBED_SIZEOF(packet));
    embed_word n = esp_n;

    embed_u8 other_key[PROTOCORE_ESP_KEY_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (other_key), .src = (KEY), .bytes = (EMBED_SIZEOF(other_key)));
    other_key[31] ^= 0x01;
    embed_u8 other_salt[PROTOCORE_ESP_SALT_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (other_salt), .src = (SALT), .bytes = (EMBED_SIZEOF(other_salt)));
    other_salt[0] ^= 0x01;

    embed_u32 spi = 0;
    embed_u32 seq = 0;
    embed_u8 nh = 0;
    const embed_u8 *out = EMBED_NULL;
    embed_word out_len = 0;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (scratch), .src = (packet), .bytes = (n));
    embed_bool esp_ok = Esp.gcm_decapsulate(esp_work, other_key, SALT, scratch, n, &spi, &seq, &nh, &out, &out_len);
    TEST_ASSERT_FALSE(esp_ok);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (scratch), .src = (packet), .bytes = (n));
    esp_ok = Esp.gcm_decapsulate(esp_work, KEY, other_salt, scratch, n, &spi, &seq, &nh, &out, &out_len);
    TEST_ASSERT_FALSE(esp_ok);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (scratch), .src = (packet), .bytes = (n));
    esp_ok = Esp.gcm_decapsulate(esp_work, KEY, SALT, scratch, n, &spi, &seq, &nh, &out, &out_len);
    TEST_ASSERT_TRUE(esp_ok);
}

// The nonce is the salt concatenated with the explicit IV (RFC 4106 sec 4). Thus two packets built
// with different IVs under one key differ in their ciphertext even for identical plaintext.
void test_the_iv_selects_the_nonce(void)
{
    static const embed_u8 PAYLOAD[16] = {0};
    embed_u8 iv2[PROTOCORE_ESP_IV_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (iv2), .src = (IV), .bytes = (EMBED_SIZEOF(iv2)));
    iv2[7] ^= 0x01;

    embed_u8 a[128];
    embed_u8 b[128];
    embed_word esp_n =
        Esp.gcm_encapsulate(esp_work, 1u, 1u, KEY, SALT, IV, 4, PAYLOAD, EMBED_SIZEOF(PAYLOAD), a, EMBED_SIZEOF(a));
    embed_word na = esp_n;
    esp_n =
        Esp.gcm_encapsulate(esp_work, 1u, 1u, KEY, SALT, iv2, 4, PAYLOAD, EMBED_SIZEOF(PAYLOAD), b, EMBED_SIZEOF(b));
    embed_word nb = esp_n;
    TEST_ASSERT_EQUAL_UINT32((embed_u32)na, (embed_u32)nb);
    const embed_word ct = PROTOCORE_ESP_HDR_LEN + PROTOCORE_ESP_IV_LEN;
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a + ct), .other = (b + ct), .bytes = (na - ct))) !=
                     0);

    // The same IV under the same key and sequence number is deterministic.
    embed_u8 again[128];
    esp_n = Esp.gcm_encapsulate(esp_work, 1u, 1u, KEY, SALT, IV, 4, PAYLOAD, EMBED_SIZEOF(PAYLOAD), again,
                                EMBED_SIZEOF(again));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)na, (embed_u32)esp_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(a, again, na);
}

// SPI and Sequence Number are the additional authenticated data. Thus a packet with an edit to its header no longer
// verifies, even with no change to the ciphertext.
void test_header_is_additional_authenticated_data(void)
{
    static const embed_u8 PAYLOAD[4] = {9, 9, 9, 9};
    embed_u8 packet[128];
    embed_word esp_n = Esp.gcm_encapsulate(esp_work, 0x01020304u, 5u, KEY, SALT, IV, 4, PAYLOAD, EMBED_SIZEOF(PAYLOAD),
                                           packet, EMBED_SIZEOF(packet));
    embed_word n = esp_n;
    packet[3] ^= 0xFF; // rewrite the low SPI octet only

    embed_u32 spi = 0;
    embed_u32 seq = 0;
    embed_u8 nh = 0;
    const embed_u8 *out = EMBED_NULL;
    embed_word out_len = 0;
    embed_bool esp_ok = Esp.gcm_decapsulate(esp_work, KEY, SALT, packet, n, &spi, &seq, &nh, &out, &out_len);
    TEST_ASSERT_FALSE(esp_ok);
}

// A packet shorter than the fields that RFC 4303 sec 2 requires cannot be one. The codec refuses an output buffer
// shorter than the packet, and does not write part of it.
void test_bounds_are_refused(void)
{
    static const embed_u8 PAYLOAD[4] = {1, 2, 3, 4};
    embed_u8 packet[128];
    const embed_word want = packet_len_for(EMBED_SIZEOF(PAYLOAD));
    embed_word esp_n =
        Esp.gcm_encapsulate(esp_work, 1u, 1u, KEY, SALT, IV, 4, PAYLOAD, EMBED_SIZEOF(PAYLOAD), packet, want - 1);
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)esp_n);
    esp_n = Esp.gcm_encapsulate(esp_work, 1u, 1u, KEY, SALT, IV, 4, PAYLOAD, EMBED_SIZEOF(PAYLOAD), packet, want);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)want, (embed_u32)esp_n);

    embed_u32 spi = 0;
    embed_u32 seq = 0;
    embed_u8 nh = 0;
    const embed_u8 *out = EMBED_NULL;
    embed_word out_len = 0;
    // Header + IV + ICV with no room for even the Pad Length and Next Header.
    embed_u8 tiny[PROTOCORE_ESP_HDR_LEN + PROTOCORE_ESP_IV_LEN + PROTOCORE_ESP_ICV_LEN] = {0};
    embed_bool esp_ok =
        Esp.gcm_decapsulate(esp_work, KEY, SALT, tiny, EMBED_SIZEOF(tiny), &spi, &seq, &nh, &out, &out_len);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.gcm_decapsulate(esp_work, KEY, SALT, tiny, 0, &spi, &seq, &nh, &out, &out_len);
    TEST_ASSERT_FALSE(esp_ok);
    // A truncated but otherwise valid packet fails too.
    esp_ok = Esp.gcm_decapsulate(esp_work, KEY, SALT, packet, want - 1, &spi, &seq, &nh, &out, &out_len);
    TEST_ASSERT_FALSE(esp_ok);
}

// --- RFC 4303 sec 3.4.3 anti-replay ------------------------------------------------------------

// Sec 3.3.3: the first packet sent on a given SA contains a sequence number of 1. Thus 0 is never a valid received
// sequence number.
void test_replay_rejects_sequence_zero(void)
{
    EspReplay r;
    Esp.replay_init(esp_work, &r);
    embed_bool esp_ok = Esp.replay_check(esp_work, &r, 0u);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 1u);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 0u);
    TEST_ASSERT_FALSE(esp_ok);
}

// Sec 3.4.3: the receiver MUST verify the Sequence Number of each packet. It must not duplicate the Sequence Number of
// any other packet received during the life of this SA.
void test_replay_rejects_a_duplicate(void)
{
    EspReplay r;
    Esp.replay_init(esp_work, &r);
    embed_bool esp_ok = Esp.replay_check(esp_work, &r, 1u);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 1u);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 2u);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 2u);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 1u);
    TEST_ASSERT_FALSE(esp_ok);
}

// The window accepts an out-of-order packet inside the window once, and only once.
void test_replay_accepts_reordering_inside_the_window(void)
{
    EspReplay r;
    Esp.replay_init(esp_work, &r);
    embed_bool esp_ok = Esp.replay_check(esp_work, &r, 10u);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 7u);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 9u);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 8u);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 9u);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 10u);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 11u);
    TEST_ASSERT_TRUE(esp_ok);
}

// The window is exactly PROTOCORE_ESP_REPLAY_WINDOW packets wide: with the highest at N, N-63 is still inside it and
// N-64 is off the left edge.
void test_replay_window_width(void)
{
    EspReplay r;
    Esp.replay_init(esp_work, &r);
    const embed_u32 top = 1000u;
    embed_bool esp_ok = Esp.replay_check(esp_work, &r, top);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, top - (PROTOCORE_ESP_REPLAY_WINDOW - 1));
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, top - PROTOCORE_ESP_REPLAY_WINDOW);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, top - PROTOCORE_ESP_REPLAY_WINDOW - 1);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &r, 1u);
    TEST_ASSERT_FALSE(esp_ok);
}

// A move of the window past its own width discards the old bitmap, and leaves no stale bits. A jump forward must not
// make an unseen sequence number look like a duplicate.
void test_replay_window_advances_cleanly(void)
{
    EspReplay r;
    Esp.replay_init(esp_work, &r);
    for (embed_u32 s = 1; s <= 20; s++)
    {
        embed_bool esp_ok = Esp.replay_check(esp_work, &r, s);
        TEST_ASSERT_TRUE(esp_ok);
    }
    embed_bool esp_ok = Esp.replay_check(esp_work, &r, 5000u);
    TEST_ASSERT_TRUE(esp_ok); // a large jump forward
    for (embed_u32 s = 5000u - (PROTOCORE_ESP_REPLAY_WINDOW - 1); s < 5000u; s++)
    {
        embed_bool esp_ok = Esp.replay_check(esp_work, &r, s);
        TEST_ASSERT_TRUE(esp_ok); // none of these was ever seen
    }
    for (embed_u32 s = 5000u - (PROTOCORE_ESP_REPLAY_WINDOW - 1); s <= 5000u; s++)
    {
        embed_bool esp_ok = Esp.replay_check(esp_work, &r, s);
        TEST_ASSERT_FALSE(esp_ok); // now every one is a duplicate
    }
}

// The window accepts a monotone stream end to end. That is the usual case, and the window must never break it.
void test_replay_accepts_a_monotone_stream(void)
{
    EspReplay r;
    Esp.replay_init(esp_work, &r);
    for (embed_u32 s = 1; s <= 500u; s++)
    {
        embed_bool esp_ok = Esp.replay_check(esp_work, &r, s);
        TEST_ASSERT_TRUE(esp_ok);
    }
    for (embed_u32 s = 500u; s > 500u - PROTOCORE_ESP_REPLAY_WINDOW; s--)
    {
        embed_bool esp_ok = Esp.replay_check(esp_work, &r, s);
        TEST_ASSERT_FALSE(esp_ok);
    }
}

// A window with no packet yet accepts the first one that it sees, whatever its sequence number. The reason is that sec
// 3.4.3 starts the counter at zero when the SA starts.
void test_replay_first_packet_may_be_any_sequence(void)
{
    EspReplay r;
    Esp.replay_init(esp_work, &r);
    TEST_ASSERT_FALSE(r.seen_any);
    embed_bool esp_ok = Esp.replay_check(esp_work, &r, 0xFFFFFFFFu);
    TEST_ASSERT_TRUE(esp_ok);
    TEST_ASSERT_TRUE(r.seen_any);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, r.highest);
    esp_ok = Esp.replay_check(esp_work, &r, 0xFFFFFFFFu);
    TEST_ASSERT_FALSE(esp_ok);
}

// The size of the largest borrow that the secure pool can give now.
static embed_word secure_room(void)
{
    embed_word lo = 0u;
    embed_word hi = protocore_secure_guard()->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_secure_guard()->temporary_buf_alloc(mid, protocore_secure_owner());
        protocore_secure_guard()->buf_release(p, protocore_secure_owner());
        if (p != EMBED_NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// The AES-GCM context comes from the secure pool. With no room for it, the encapsulate gives 0 and leaves no
// plaintext in the buffer. The decapsulate refuses a good packet, and gives no payload.
void test_a_full_secure_pool_fails_each_transform_closed(void)
{
    static const embed_u8 PAYLOAD[8] = {0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce};
    embed_u8 good[128];
    const embed_word n = Esp.gcm_encapsulate(esp_work, 0x0a0b0c0du, 7u, KEY, SALT, IV, 4, PAYLOAD,
                                             EMBED_SIZEOF(PAYLOAD), good, EMBED_SIZEOF(good));
    TEST_ASSERT_EQUAL_size_t(packet_len_for(EMBED_SIZEOF(PAYLOAD)), n);

    embed_u8 sealed[128];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = sealed, .val = 0xA5, .bytes = EMBED_SIZEOF(sealed));
    embed_u8 packet[128];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet, .src = good, .bytes = n);
    embed_u32 spi = 0u;
    embed_u32 seq = 0u;
    embed_u8 nh = 0u;
    const embed_u8 *out = EMBED_NULL;
    embed_word out_len = 0u;

    void *const hog = protocore_secure_guard()->temporary_buf_alloc(secure_room(), protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const embed_word full_n = Esp.gcm_encapsulate(esp_work, 0x0a0b0c0du, 7u, KEY, SALT, IV, 4, PAYLOAD,
                                                  EMBED_SIZEOF(PAYLOAD), sealed, EMBED_SIZEOF(sealed));
    const embed_bool opened = Esp.gcm_decapsulate(esp_work, KEY, SALT, packet, n, &spi, &seq, &nh, &out, &out_len);
    protocore_secure_guard()->buf_release(hog, protocore_secure_owner());

    TEST_ASSERT_EQUAL_size_t(0u, full_n);
    TEST_ASSERT_EQUAL_size_t(n, EMBED_CALL(memor.run, MemoriaCfg, .src = sealed, .bytes = n, .val = 0));
    TEST_ASSERT_FALSE(opened);
    TEST_ASSERT_NULL(out);

    // With room again, the same packet opens.
    const embed_bool reopened = Esp.gcm_decapsulate(esp_work, KEY, SALT, packet, n, &spi, &seq, &nh, &out, &out_len);
    TEST_ASSERT_TRUE(reopened);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, out, EMBED_SIZEOF(PAYLOAD));
}
