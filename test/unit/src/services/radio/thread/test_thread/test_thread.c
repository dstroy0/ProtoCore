// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Thread spinel / HDLC-lite framing codec (services/radio/thread/thread.h).
//
// RFC 1662 Appendix C gives the design of the FCS-16. The FCS over a frame and its own FCS gives one
// fixed pattern, the "good FCS" 0xf0b8. The case test_rfc1662_good_fcs_residue
// is the receiver's own acceptance test, and it takes its number from the RFC and not from this CRC.
// Thus an FCS with the wrong init, the wrong reflection, or the wrong final XOR cannot pass it.
// RFC 1662 sec 4.2 supplies the escape table verbatim. The spinel protocol reference supplies the
// packed-integer example, the header bit layout and the LAST_STATUS codes.

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h"
#include "services/radio/thread/thread.h"

#include <unity.h>

static uint8_t thread_work[16]; // the borrow an entry takes; Thread never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// The nine ASCII octets of the check value of each CRC catalog entry.
static const uint8_t CHECK9[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

// CRC-16/X-25, the HDLC FCS: catalog check value 0x906E over "123456789".
void test_x25_catalog_check_value(void)
{
    uint16_t thread_value = Thread.spinel_fcs(thread_work, CHECK9, sizeof(CHECK9));
    TEST_ASSERT_EQUAL_HEX16(0x906Eu, thread_value);
}

// RFC 1662 Appendix C: the receiver runs the FCS over the data AND the transmitted FCS field and
// gets the "good FCS" 0xf0b8. RFC 1662 sec C.2 complements the FCS before it sends it, and
// CRC-16/X-25 folds this step in as its final XOR. Thus this module's fcs() over the same span returns the
// complement of that constant: 0xf0b8 XOR 0xffff = 0x0f47.
void test_rfc1662_good_fcs_residue(void)
{
    static const uint8_t PAYLOADS[4][6] = {
        {0x80, 0x02, 0x02, 0x00, 0x00, 0x00},
        {0x81, 0x06, 0x01, 0x04, 0x03, 0x00},
        {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
    };
    for (embed_word i = 0; i < 4; i++)
    {
        uint8_t framed[8];
        uint16_t thread_value = Thread.spinel_fcs(thread_work, PAYLOADS[i], 6);
        const uint16_t fcs = thread_value;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (framed), .src = (PAYLOADS[i]), .bytes = (6));
        framed[6] = (uint8_t)(fcs & 0xFF); // low byte first on the wire
        framed[7] = (uint8_t)(fcs >> 8);
        uint16_t thread_value2 = Thread.spinel_fcs(thread_work, framed, 8);
        TEST_ASSERT_EQUAL_HEX16(0x0F47u, thread_value2);
    }
}

// RFC 1662 sec 4.2 prints the encodings: 0x7e -> 7d 5e, 0x7d -> 7d 5d, 0x11 -> 7d 31, 0x13 -> 7d 33.
// Those four are exactly the reserved set HDLC-lite stuffs.
void test_rfc1662_escape_table(void)
{
    static const uint8_t RESERVED[4] = {0x7E, 0x7D, 0x11, 0x13};
    static const uint8_t WANT[8] = {0x7D, 0x5E, 0x7D, 0x5D, 0x7D, 0x31, 0x7D, 0x33};
    uint8_t out[32];
    uint16_t thread_value = Thread.spinel_frame_encode(thread_work, RESERVED, 4, out, sizeof(out));
    const uint16_t n = thread_value;
    TEST_ASSERT_TRUE(n > 8);
    TEST_ASSERT_EQUAL_MEMORY(WANT, out, 8);
    TEST_ASSERT_EQUAL_HEX8(HDLC_FLAG, out[n - 1]); // the delimiter is never stuffed
    for (uint16_t i = 0; i + 1 < n; i++)
    {
        TEST_ASSERT_TRUE(out[i] != HDLC_FLAG); // and never appears inside the frame
    }
}

// Encode then decode returns the payload unchanged, and reports the whole frame consumed.
void test_frame_round_trip(void)
{
    static const uint8_t PAYLOAD[9] = {0x81, 0x06, 0x01, 0x7E, 0x7D, 0x11, 0x13, 0x00, 0xAA};
    uint8_t frame[64];
    uint16_t thread_value = Thread.spinel_frame_encode(thread_work, PAYLOAD, sizeof(PAYLOAD), frame, sizeof(frame));
    const uint16_t n = thread_value;
    TEST_ASSERT_TRUE(n > 0);

    uint8_t back[64];
    uint16_t back_len = 0;
    int thread_n = Thread.spinel_frame_decode(thread_work, frame, n, back, sizeof(back), &back_len);
    TEST_ASSERT_EQUAL_INT((int)n, thread_n);
    TEST_ASSERT_EQUAL_UINT16(sizeof(PAYLOAD), back_len);
    TEST_ASSERT_EQUAL_MEMORY(PAYLOAD, back, sizeof(PAYLOAD));
}

// One flipped bit anywhere in the frame body must fail the FCS.
void test_decode_rejects_a_corrupted_frame(void)
{
    static const uint8_t PAYLOAD[5] = {0x80, 0x02, 0x02, 0x01, 0x02};
    uint8_t frame[32];
    uint16_t thread_value = Thread.spinel_frame_encode(thread_work, PAYLOAD, sizeof(PAYLOAD), frame, sizeof(frame));
    const uint16_t n = thread_value;
    TEST_ASSERT_TRUE(n > 0);

    uint8_t back[32];
    uint16_t back_len = 0;
    for (uint16_t i = 0; i + 1 < n; i++)
    {
        uint8_t bad[32];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (frame), .bytes = (n));
        bad[i] = (uint8_t)(bad[i] ^ 0x01);
        if (bad[i] == HDLC_FLAG || bad[i] == HDLC_ESCAPE)
        {
            continue; // a flip that lands on a delimiter changes the framing, not the FCS
        }
        int thread_n = Thread.spinel_frame_decode(thread_work, bad, n, back, sizeof(back), &back_len);
        TEST_ASSERT_EQUAL_INT(-1, thread_n);
    }
}

// The decode tells a frame fault from "need more bytes": no flag yet is 0, a broken frame is -1.
void test_decode_framing_faults(void)
{
    uint8_t back[64];
    uint16_t back_len = 0;

    static const uint8_t NO_FLAG[4] = {0x01, 0x02, 0x03, 0x04};
    int thread_n = Thread.spinel_frame_decode(thread_work, NO_FLAG, sizeof(NO_FLAG), back, sizeof(back), &back_len);
    TEST_ASSERT_EQUAL_INT(0, thread_n);

    static const uint8_t DANGLING[3] = {0x01, HDLC_ESCAPE, HDLC_FLAG};
    int thread_n2 = Thread.spinel_frame_decode(thread_work, DANGLING, sizeof(DANGLING), back, sizeof(back), &back_len);
    TEST_ASSERT_EQUAL_INT(-1, thread_n2);

    static const uint8_t TOO_SHORT[2] = {0x01, HDLC_FLAG}; // one byte cannot hold a two-byte FCS
    int thread_n3 =
        Thread.spinel_frame_decode(thread_work, TOO_SHORT, sizeof(TOO_SHORT), back, sizeof(back), &back_len);
    TEST_ASSERT_EQUAL_INT(-1, thread_n3);

    // The decode refuses a payload that does not fit the caller's buffer, and does not cut it to fit.
    static const uint8_t PAYLOAD[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t frame[32];
    uint16_t thread_value = Thread.spinel_frame_encode(thread_work, PAYLOAD, sizeof(PAYLOAD), frame, sizeof(frame));
    const uint16_t n = thread_value;
    int thread_n4 = Thread.spinel_frame_decode(thread_work, frame, n, back, 4, &back_len);
    TEST_ASSERT_EQUAL_INT(-1, thread_n4);
}

// Encode refuses a payload past the configured maximum and a buffer with no room for the flag.
void test_encode_bounds(void)
{
    uint8_t big[PROTOCORE_THREAD_MAX_DATA + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (uint8_t)(0x41), .bytes = (sizeof(big)));
    uint8_t out[PROTOCORE_THREAD_MAX_DATA * 2 + 8];
    uint16_t thread_value = Thread.spinel_frame_encode(thread_work, big, sizeof(big), out, sizeof(out));
    TEST_ASSERT_EQUAL_UINT16(0, thread_value);

    // The encode writes the full frame or no frame: one octet short of the exact length writes nothing.
    static const uint8_t SMALL[4] = {1, 2, 3, 4};
    uint16_t thread_value2 = Thread.spinel_frame_encode(thread_work, SMALL, sizeof(SMALL), out, sizeof(out));
    const uint16_t exact = thread_value2;
    TEST_ASSERT_TRUE(exact >= 7); // 4 payload + FCS(2) + flag, more if the FCS needs stuffing
    uint16_t thread_value3 = Thread.spinel_frame_encode(thread_work, SMALL, sizeof(SMALL), out, (uint16_t)(exact - 1));
    TEST_ASSERT_EQUAL_UINT16(0, thread_value3);
    uint16_t thread_value4 = Thread.spinel_frame_encode(thread_work, SMALL, sizeof(SMALL), out, exact);
    TEST_ASSERT_EQUAL_UINT16(exact, thread_value4);
}

// The spinel reference gives one worked packed-integer example: 1337 => 0x0539 => [39 0A] => [B9 0A].
// The rest are the boundaries of the 7-bits-per-byte, little-endian, high-bit-continues definition:
//
// ```
//   127  = 0b1111111            -> one byte, no continuation           -> 7F
//   128  = 0b10000000           -> low 7 = 0, rest = 1                 -> 80 01
//   16383 = 0b11111111111111    -> low 7 = 0x7F, rest = 0x7F           -> FF 7F
//   16384 = 0b100000000000000   -> low 7 = 0, next 7 = 0, rest = 1     -> 80 80 01
//   0xFFFFFFFF = 32 ones        -> 4 full groups of 7 plus 4 bits left -> FF FF FF FF 0F
// ```
void test_spinel_packed_uint_vectors(void)
{
    struct
    {
        uint32_t value;
        uint8_t len;
        uint8_t bytes[5];
    } static const CASES[] = {
        {0u, 1, {0x00}},
        {1u, 1, {0x01}},
        {127u, 1, {0x7F}},
        {128u, 2, {0x80, 0x01}},
        {129u, 2, {0x81, 0x01}},
        {1337u, 2, {0xB9, 0x0A}},
        {16383u, 2, {0xFF, 0x7F}},
        {16384u, 3, {0x80, 0x80, 0x01}},
        {16385u, 3, {0x81, 0x80, 0x01}},
        {0xFFFFFFFFu, 5, {0xFF, 0xFF, 0xFF, 0xFF, 0x0F}},
    };
    for (embed_word i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++)
    {
        uint8_t out[5];
        uint8_t thread_u8 = Thread.spinel_pack_uint(thread_work, CASES[i].value, out, sizeof(out));
        TEST_ASSERT_EQUAL_UINT8(CASES[i].len, thread_u8);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(CASES[i].bytes, out, CASES[i].len);

        uint32_t back = 0;
        int thread_n = Thread.spinel_unpack_uint(thread_work, out, CASES[i].len, &back);
        TEST_ASSERT_EQUAL_INT(CASES[i].len, thread_n);
        TEST_ASSERT_EQUAL_UINT32(CASES[i].value, back);
    }
}

// A truncated packed integer asks for more bytes; one that needs a sixth group cannot be a uint32.
void test_spinel_packed_uint_faults(void)
{
    static const uint8_t TRUNCATED[2] = {0x80, 0x80}; // both continue, none terminates
    uint32_t v = 0;
    int thread_n = Thread.spinel_unpack_uint(thread_work, TRUNCATED, sizeof(TRUNCATED), &v);
    TEST_ASSERT_EQUAL_INT(0, thread_n);

    static const uint8_t OVERFLOWS[6] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x01};
    int thread_n2 = Thread.spinel_unpack_uint(thread_work, OVERFLOWS, sizeof(OVERFLOWS), &v);
    TEST_ASSERT_EQUAL_INT(-1, thread_n2);

    // A four-byte buffer cannot hold the five-byte encoding of a 32-bit value.
    uint8_t out[4];
    uint8_t thread_u8 = Thread.spinel_pack_uint(thread_work, 0xFFFFFFFFu, out, sizeof(out));
    TEST_ASSERT_EQUAL_UINT8(0, thread_u8);
}

// The spinel header byte is FLG(2) | NLI(2) | TID(4), most significant first, with FLG fixed at 0b10.
void test_spinel_header_bit_layout(void)
{
    for (uint8_t iid = 0; iid < 4; iid++)
    {
        for (uint8_t tid = 0; tid < 16; tid++)
        {
            const uint8_t h = protocore_spinel_header(iid, tid);
            TEST_ASSERT_EQUAL_UINT8(2, (uint8_t)(h >> 6)); // FLG == 0b10
            TEST_ASSERT_EQUAL_UINT8(iid, protocore_spinel_header_iid(h));
            TEST_ASSERT_EQUAL_UINT8(tid, protocore_spinel_header_tid(h));
        }
    }
    // Interface 0, transaction 1: 0b10 000 1 -> 0x81.
    TEST_ASSERT_EQUAL_HEX8(0x81, protocore_spinel_header(0, 1));
    // Interface 2, transaction 15: 0b10 | 10 | 1111 -> 0xAF.
    TEST_ASSERT_EQUAL_HEX8(0xAF, protocore_spinel_header(2, 15));
}

// A PROP_VALUE_GET of PROTOCOL_VERSION is header | CMD | PROP with both integers packed. Both fit a
// single byte here. Thus the payload is literally 81 02 01 and the parse reports a value offset of 3.
void test_spinel_command_build_and_parse(void)
{
    static const uint8_t WANT[3] = {0x81, SPINEL_CMD_PROP_VALUE_GET, SPINEL_PROP_PROTOCOL_VERSION};
    uint8_t out[16];
    uint16_t thread_value =
        Thread.spinel_command_build(thread_work, protocore_spinel_header(0, 1), SPINEL_CMD_PROP_VALUE_GET,
                                    SPINEL_PROP_PROTOCOL_VERSION, NULL, 0, out, sizeof(out));
    const uint16_t n = thread_value;
    TEST_ASSERT_EQUAL_UINT16(3, n);
    TEST_ASSERT_EQUAL_MEMORY(WANT, out, 3);

    uint8_t header = 0;
    uint32_t cmd = 0;
    uint32_t prop = 0;
    const uint8_t *value = NULL;
    uint16_t value_len = 0xFFFF;
    int thread_n = Thread.spinel_command_parse(thread_work, out, n, &header, &cmd, &prop, &value, &value_len);
    TEST_ASSERT_EQUAL_INT(3, thread_n);
    TEST_ASSERT_EQUAL_HEX8(0x81, header);
    TEST_ASSERT_EQUAL_UINT32(SPINEL_CMD_PROP_VALUE_GET, cmd);
    TEST_ASSERT_EQUAL_UINT32(SPINEL_PROP_PROTOCOL_VERSION, prop);
    TEST_ASSERT_EQUAL_UINT16(0, value_len);

    // Setting the PAN id: the property is 0x36, still one packed octet, and the value is the
    // uint16 0x1234 little-endian.
    uint16_t thread_value2 =
        Thread.spinel_command_build(thread_work, 0x82, SPINEL_CMD_PROP_VALUE_SET, SPINEL_PROP_MAC_15_4_PANID,
                                    (const uint8_t *)"\x34\x12", 2, out, sizeof(out));
    const uint16_t m = thread_value2;
    TEST_ASSERT_EQUAL_UINT16(5, m); // header + cmd(1) + prop(1) + value(2)
    int thread_n2 = Thread.spinel_command_parse(thread_work, out, m, &header, &cmd, &prop, &value, &value_len);
    TEST_ASSERT_EQUAL_INT(3, thread_n2);
    TEST_ASSERT_EQUAL_UINT32(SPINEL_PROP_MAC_15_4_PANID, prop);
    TEST_ASSERT_EQUAL_UINT16(2, value_len);
    TEST_ASSERT_EQUAL_HEX8(0x34, value[0]);

    // A property id past 127 needs two packed octets. Thus the value offset moves out by one: 0x100
    // is 0b1_0000000, low seven bits 0 with the continuation bit, then 1 -> 80 02.
    uint16_t thread_value3 = Thread.spinel_command_build(thread_work, 0x83, SPINEL_CMD_PROP_VALUE_IS, 0x100u,
                                                         (const uint8_t *)"\xAA", 1, out, sizeof(out));
    const uint16_t k = thread_value3;
    TEST_ASSERT_EQUAL_UINT16(5, k); // header + cmd(1) + prop(2) + value(1)
    TEST_ASSERT_EQUAL_HEX8(0x80, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x02, out[3]);
    int thread_n3 = Thread.spinel_command_parse(thread_work, out, k, &header, &cmd, &prop, &value, &value_len);
    TEST_ASSERT_EQUAL_INT(4, thread_n3);
    TEST_ASSERT_EQUAL_UINT32(0x100u, prop);
    TEST_ASSERT_EQUAL_UINT16(1, value_len);
    TEST_ASSERT_EQUAL_HEX8(0xAA, value[0]);
}

// A command payload survives the HDLC layer it rides in: build, frame, unframe, parse.
void test_spinel_command_through_hdlc(void)
{
    uint8_t cmdbuf[32];
    uint16_t thread_value =
        Thread.spinel_command_build(thread_work, protocore_spinel_header(0, 3), SPINEL_CMD_PROP_VALUE_SET,
                                    SPINEL_PROP_PHY_CHAN, (const uint8_t *)"\x0B", 1, cmdbuf, sizeof(cmdbuf));
    const uint16_t clen = thread_value;
    TEST_ASSERT_EQUAL_UINT16(4, clen);

    uint8_t frame[64];
    uint16_t thread_value2 = Thread.spinel_frame_encode(thread_work, cmdbuf, clen, frame, sizeof(frame));
    const uint16_t flen = thread_value2;
    TEST_ASSERT_TRUE(flen > 0);

    uint8_t payload[64];
    uint16_t plen = 0;
    int thread_n = Thread.spinel_frame_decode(thread_work, frame, flen, payload, sizeof(payload), &plen);
    TEST_ASSERT_EQUAL_INT((int)flen, thread_n);

    uint32_t cmd = 0;
    uint32_t prop = 0;
    const uint8_t *value = NULL;
    uint16_t value_len = 0;
    int thread_n2 = Thread.spinel_command_parse(thread_work, payload, plen, NULL, &cmd, &prop, &value, &value_len);
    TEST_ASSERT_TRUE(thread_n2 > 0);
    TEST_ASSERT_EQUAL_UINT32(SPINEL_CMD_PROP_VALUE_SET, cmd);
    TEST_ASSERT_EQUAL_UINT32(SPINEL_PROP_PHY_CHAN, prop);
    TEST_ASSERT_EQUAL_UINT16(1, value_len);
    TEST_ASSERT_EQUAL_HEX8(0x0B, value[0]); // 802.15.4 channel 11
}

// The spinel datatypes S, L, s, l are little-endian on the wire; E and 6 are 8 and 16 raw octets.
void test_spinel_value_wire_layout(void)
{
    uint8_t buf[64];
    SpinelWriter w;
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    Thread.spinel_put_u16(thread_work, &w, 0x1234);
    Thread.spinel_put_u32(thread_work, &w, 0x89ABCDEFu);
    Thread.spinel_put_i8(thread_work, &w, -1);
    Thread.spinel_put_i16(thread_work, &w, -2);
    uint16_t thread_value = Thread.spinel_writer_len(thread_work, &w);
    TEST_ASSERT_EQUAL_UINT16(9, thread_value);

    static const uint8_t WANT[9] = {0x34, 0x12, 0xEF, 0xCD, 0xAB, 0x89, 0xFF, 0xFE, 0xFF};
    TEST_ASSERT_EQUAL_MEMORY(WANT, buf, 9);

    SpinelReader r;
    Thread.spinel_reader_init(thread_work, &r, buf, 9);
    uint16_t u16 = 0;
    uint32_t u32 = 0;
    int8_t i8 = 0;
    int16_t i16 = 0;
    embed_bool thread_ok = Thread.spinel_get_u16(thread_work, &r, &u16);
    TEST_ASSERT_TRUE(thread_ok);
    embed_bool thread_ok2 = Thread.spinel_get_u32(thread_work, &r, &u32);
    TEST_ASSERT_TRUE(thread_ok2);
    embed_bool thread_ok3 = Thread.spinel_get_i8(thread_work, &r, &i8);
    TEST_ASSERT_TRUE(thread_ok3);
    embed_bool thread_ok4 = Thread.spinel_get_i16(thread_work, &r, &i16);
    TEST_ASSERT_TRUE(thread_ok4);
    TEST_ASSERT_EQUAL_HEX16(0x1234, u16);
    TEST_ASSERT_EQUAL_HEX32(0x89ABCDEFu, u32);
    TEST_ASSERT_EQUAL_INT8(-1, i8);
    TEST_ASSERT_EQUAL_INT16(-2, i16);
    embed_bool thread_ok5 = Thread.spinel_reader_ok(thread_work, &r);
    TEST_ASSERT_TRUE(thread_ok5);
}

// Every field a property value can carry survives a write then a read in the same order.
void test_spinel_value_round_trip(void)
{
    static const uint8_t EUI[8] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    static const uint8_t LL[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    static const uint8_t RAW[3] = {0xDE, 0xAD, 0xBE};

    uint8_t buf[96];
    SpinelWriter w;
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    Thread.spinel_put_bool(thread_work, &w, EMBED_TRUE);
    Thread.spinel_put_uint(thread_work, &w, 1337u);
    Thread.spinel_put_eui64(thread_work, &w, EUI);
    Thread.spinel_put_ipv6(thread_work, &w, LL);
    Thread.spinel_put_utf8(thread_work, &w, "OPENTHREAD");
    Thread.spinel_put_data_wlen(thread_work, &w, RAW, sizeof(RAW));
    Thread.spinel_put_data(thread_work, &w, RAW, sizeof(RAW));
    uint16_t thread_value = Thread.spinel_writer_len(thread_work, &w);
    const uint16_t n = thread_value;
    TEST_ASSERT_TRUE(n > 0);

    SpinelReader r;
    Thread.spinel_reader_init(thread_work, &r, buf, n);
    embed_bool b = EMBED_FALSE;
    uint32_t packed = 0;
    const uint8_t *eui = NULL;
    const uint8_t *ip6 = NULL;
    const char *s = NULL;
    uint16_t slen = 0;
    const uint8_t *d1 = NULL;
    uint16_t d1len = 0;
    const uint8_t *d2 = NULL;
    uint16_t d2len = 0;
    embed_bool thread_ok = Thread.spinel_get_bool(thread_work, &r, &b);
    TEST_ASSERT_TRUE(thread_ok);
    embed_bool thread_ok2 = Thread.spinel_get_uint(thread_work, &r, &packed);
    TEST_ASSERT_TRUE(thread_ok2);
    embed_bool thread_ok3 = Thread.spinel_get_eui64(thread_work, &r, &eui);
    TEST_ASSERT_TRUE(thread_ok3);
    embed_bool thread_ok4 = Thread.spinel_get_ipv6(thread_work, &r, &ip6);
    TEST_ASSERT_TRUE(thread_ok4);
    embed_bool thread_ok5 = Thread.spinel_get_utf8(thread_work, &r, &s, &slen);
    TEST_ASSERT_TRUE(thread_ok5);
    embed_bool thread_ok6 = Thread.spinel_get_data_wlen(thread_work, &r, &d1, &d1len);
    TEST_ASSERT_TRUE(thread_ok6);
    embed_bool thread_ok7 = Thread.spinel_get_data(thread_work, &r, &d2, &d2len);
    TEST_ASSERT_TRUE(thread_ok7);

    TEST_ASSERT_TRUE(b);
    TEST_ASSERT_EQUAL_UINT32(1337u, packed);
    TEST_ASSERT_EQUAL_MEMORY(EUI, eui, 8);
    TEST_ASSERT_EQUAL_MEMORY(LL, ip6, 16);
    TEST_ASSERT_EQUAL_UINT16(10, slen);
    TEST_ASSERT_EQUAL_MEMORY("OPENTHREAD", s, 10);
    TEST_ASSERT_EQUAL_UINT16(sizeof(RAW), d1len);
    TEST_ASSERT_EQUAL_MEMORY(RAW, d1, sizeof(RAW));
    TEST_ASSERT_EQUAL_UINT16(sizeof(RAW), d2len);
    TEST_ASSERT_EQUAL_MEMORY(RAW, d2, sizeof(RAW));
    embed_bool thread_ok8 = Thread.spinel_reader_ok(thread_work, &r);
    TEST_ASSERT_TRUE(thread_ok8);
}

// One read past the end latches err for the whole sequence. One write past cap makes the
// finished length 0. Thus a caller checks once at the end and not after each field.
void test_spinel_cursor_bounds_latch(void)
{
    static const uint8_t VALUE[3] = {0x01, 0x02, 0x03};
    SpinelReader r;
    Thread.spinel_reader_init(thread_work, &r, VALUE, sizeof(VALUE));
    uint32_t u32 = 0;
    embed_bool thread_ok = Thread.spinel_get_u32(thread_work, &r, &u32);
    TEST_ASSERT_FALSE(thread_ok); // 4 bytes wanted, 3 present
    embed_bool thread_ok2 = Thread.spinel_reader_ok(thread_work, &r);
    TEST_ASSERT_FALSE(thread_ok2);
    uint8_t u8 = 0;
    embed_bool thread_ok3 = Thread.spinel_get_u8(thread_work, &r, &u8);
    TEST_ASSERT_FALSE(thread_ok3); // stays latched
    embed_bool thread_ok4 = Thread.spinel_reader_ok(thread_work, &r);
    TEST_ASSERT_FALSE(thread_ok4);

    // A value with no NUL is not a UTF8 field.
    SpinelReader s;
    Thread.spinel_reader_init(thread_work, &s, (const uint8_t *)"abc", 3);
    const char *str = NULL;
    uint16_t slen = 0;
    embed_bool thread_ok5 = Thread.spinel_get_utf8(thread_work, &s, &str, &slen);
    TEST_ASSERT_FALSE(thread_ok5);
    embed_bool thread_ok6 = Thread.spinel_reader_ok(thread_work, &s);
    TEST_ASSERT_FALSE(thread_ok6);

    uint8_t small[3];
    SpinelWriter w;
    Thread.spinel_writer_init(thread_work, &w, small, sizeof(small));
    embed_bool thread_ok7 = Thread.spinel_put_u16(thread_work, &w, 0xBEEF);
    TEST_ASSERT_TRUE(thread_ok7);
    embed_bool thread_ok8 = Thread.spinel_put_u32(thread_work, &w, 0);
    TEST_ASSERT_FALSE(thread_ok8); // 4 more, 1 left
    uint16_t thread_value = Thread.spinel_writer_len(thread_work, &w);
    TEST_ASSERT_EQUAL_UINT16(0, thread_value);
}

// The registry maps a property id to its name and its leading datatype; anything unlisted is UNKNOWN.
void test_spinel_property_registry(void)
{
    const SpinelPropInfo *thread_ptr = Thread.spinel_prop_lookup(thread_work, SPINEL_PROP_NCP_VERSION);
    const SpinelPropInfo *e = thread_ptr;
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_STRING("NCP_VERSION", e->name);
    TEST_ASSERT_EQUAL_CHAR('U', e->type); // a UTF8 string

    const SpinelPropInfo *thread_ptr2 = Thread.spinel_prop_lookup(thread_work, SPINEL_PROP_IPV6_LL_ADDR);
    e = thread_ptr2;
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_CHAR('6', e->type); // a 16-octet IPv6 address

    const SpinelPropInfo *thread_ptr3 = Thread.spinel_prop_lookup(thread_work, 0xFFFFu);
    TEST_ASSERT_NULL(thread_ptr3);
    const char *thread_text = Thread.spinel_prop_name(thread_work, 0xFFFFu);
    TEST_ASSERT_EQUAL_STRING("UNKNOWN", thread_text);
    const char *thread_text2 = Thread.spinel_prop_name(thread_work, SPINEL_PROP_LAST_STATUS);
    TEST_ASSERT_EQUAL_STRING("LAST_STATUS", thread_text2);
}

// LAST_STATUS carries a packed integer. The spinel status registry puts the reset causes in one
// block, SPINEL_STATUS_RESET__BEGIN = 112 up to SPINEL_STATUS_RESET__END = 128 exclusive. Thus all
// sixteen name RESET - RESET_WATCHDOG at 120 among them - and 111 and 128 are outside it.
void test_spinel_status_names(void)
{
    const char *thread_text = Thread.spinel_status_name(thread_work, SPINEL_STATUS_OK);
    TEST_ASSERT_EQUAL_STRING("OK", thread_text);
    const char *thread_text2 = Thread.spinel_status_name(thread_work, SPINEL_STATUS_PARSE_ERROR);
    TEST_ASSERT_EQUAL_STRING("PARSE_ERROR", thread_text2);
    const char *thread_text3 = Thread.spinel_status_name(thread_work, SPINEL_STATUS_EMPTY);
    TEST_ASSERT_EQUAL_STRING("EMPTY", thread_text3);

    TEST_ASSERT_EQUAL_INT(112, SPINEL_STATUS_RESET_POWER_ON);
    TEST_ASSERT_EQUAL_INT(128, SPINEL_STATUS_RESET_END);
    for (uint32_t s = SPINEL_STATUS_RESET_POWER_ON; s < SPINEL_STATUS_RESET_END; s++)
    {
        const char *thread_text = Thread.spinel_status_name(thread_work, s);
        TEST_ASSERT_EQUAL_STRING("RESET", thread_text);
    }
    const char *thread_text4 = Thread.spinel_status_name(thread_work, 114u);
    TEST_ASSERT_EQUAL_STRING("RESET", thread_text4); // RESET_SOFTWARE
    const char *thread_text5 = Thread.spinel_status_name(thread_work, 120u);
    TEST_ASSERT_EQUAL_STRING("RESET", thread_text5); // RESET_WATCHDOG

    const char *thread_text6 = Thread.spinel_status_name(thread_work, SPINEL_STATUS_RESET_POWER_ON - 1);
    TEST_ASSERT_EQUAL_STRING("UNKNOWN", thread_text6);
    const char *thread_text7 = Thread.spinel_status_name(thread_work, SPINEL_STATUS_RESET_END);
    TEST_ASSERT_EQUAL_STRING("UNKNOWN", thread_text7);
}

// An NCP sends an unsolicited PROP_VALUE_IS(LAST_STATUS) after a reset. This case follows the path from
// UART bytes to a status name. The status is a packed integer inside the value.
void test_spinel_last_status_decode(void)
{
    uint8_t value[5];
    uint8_t thread_u8 = Thread.spinel_pack_uint(thread_work, SPINEL_STATUS_RESET_POWER_ON, value, sizeof(value));
    const uint8_t vlen = thread_u8;
    TEST_ASSERT_EQUAL_UINT8(1, vlen); // 112 < 128. Thus one byte

    uint8_t cmdbuf[16];
    uint16_t thread_value =
        Thread.spinel_command_build(thread_work, protocore_spinel_header(0, 0), SPINEL_CMD_PROP_VALUE_IS,
                                    SPINEL_PROP_LAST_STATUS, value, vlen, cmdbuf, sizeof(cmdbuf));
    const uint16_t clen = thread_value;
    uint8_t frame[32];
    uint16_t thread_value2 = Thread.spinel_frame_encode(thread_work, cmdbuf, clen, frame, sizeof(frame));
    const uint16_t flen = thread_value2;

    uint8_t payload[32];
    uint16_t plen = 0;
    int thread_n = Thread.spinel_frame_decode(thread_work, frame, flen, payload, sizeof(payload), &plen);
    TEST_ASSERT_EQUAL_INT((int)flen, thread_n);

    uint32_t cmd = 0;
    uint32_t prop = 0;
    const uint8_t *val = NULL;
    uint16_t val_len = 0;
    int thread_n2 = Thread.spinel_command_parse(thread_work, payload, plen, NULL, &cmd, &prop, &val, &val_len);
    TEST_ASSERT_TRUE(thread_n2 > 0);
    TEST_ASSERT_EQUAL_UINT32(SPINEL_CMD_PROP_VALUE_IS, cmd);
    TEST_ASSERT_EQUAL_UINT32(SPINEL_PROP_LAST_STATUS, prop);

    SpinelReader r;
    Thread.spinel_reader_init(thread_work, &r, val, val_len);
    uint32_t status = 0;
    embed_bool thread_ok = Thread.spinel_get_uint(thread_work, &r, &status);
    TEST_ASSERT_TRUE(thread_ok);
    TEST_ASSERT_EQUAL_UINT32(SPINEL_STATUS_RESET_POWER_ON, status);
    const char *thread_text = Thread.spinel_status_name(thread_work, status);
    TEST_ASSERT_EQUAL_STRING("RESET", thread_text);
}

// Each entry refuses a NULL buffer, and never writes through it or reads from it.
void test_null_arguments_are_refused(void)
{
    uint8_t out[16];
    uint8_t thread_u8 = Thread.spinel_pack_uint(thread_work, 1, NULL, 4);
    TEST_ASSERT_EQUAL_UINT8(0, thread_u8);
    int thread_n = Thread.spinel_unpack_uint(thread_work, NULL, 4, NULL);
    TEST_ASSERT_EQUAL_INT(0, thread_n);
    uint16_t thread_value = Thread.spinel_frame_encode(thread_work, NULL, 4, out, sizeof(out));
    TEST_ASSERT_EQUAL_UINT16(0, thread_value);
    uint16_t thread_value2 = Thread.spinel_frame_encode(thread_work, out, 4, NULL, sizeof(out));
    TEST_ASSERT_EQUAL_UINT16(0, thread_value2);
    int thread_n2 = Thread.spinel_frame_decode(thread_work, NULL, 4, out, sizeof(out), NULL);
    TEST_ASSERT_EQUAL_INT(0, thread_n2);
    uint16_t thread_value3 = Thread.spinel_command_build(thread_work, 0x80, 1, 1, NULL, 3, out, sizeof(out));
    TEST_ASSERT_EQUAL_UINT16(0, thread_value3);
    int thread_n3 = Thread.spinel_command_parse(thread_work, NULL, 4, NULL, NULL, NULL, NULL, NULL);
    TEST_ASSERT_EQUAL_INT(-1, thread_n3);
    int thread_n4 = Thread.spinel_command_parse(thread_work, out, 0, NULL, NULL, NULL, NULL, NULL);
    TEST_ASSERT_EQUAL_INT(-1, thread_n4);
}

// A reserved octet needs two octets of room and a plain octet needs one. The frame is all or nothing: a cap that
// stops in the payload or in the FCS writes no frame.
void test_encode_refuses_each_short_room(void)
{
    static const uint8_t RESERVED[1] = {0x7E};
    static const uint8_t PLAIN[1] = {0x01};
    uint8_t out[16];
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_frame_encode(thread_work, RESERVED, 1, out, 1));
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_frame_encode(thread_work, PLAIN, 1, out, 0));
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_frame_encode(thread_work, PLAIN, 1, out, 1));
}

// A command that does not fit its buffer gives 0: no room for the command, for the property, or for the value.
void test_command_build_refuses_each_short_room(void)
{
    uint8_t out[8];
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_command_build(thread_work, 0x81, SPINEL_CMD_PROP_VALUE_GET,
                                                            SPINEL_PROP_LAST_STATUS, NULL, 0, out, 1));
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_command_build(thread_work, 0x81, SPINEL_CMD_PROP_VALUE_GET,
                                                            SPINEL_PROP_LAST_STATUS, NULL, 0, out, 2));
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_command_build(thread_work, 0x81, SPINEL_CMD_PROP_VALUE_SET,
                                                            SPINEL_PROP_PHY_CHAN, (const uint8_t *)"\x0B", 1, out, 3));
    TEST_ASSERT_EQUAL_UINT16(4, Thread.spinel_command_build(thread_work, 0x81, SPINEL_CMD_PROP_VALUE_SET,
                                                            SPINEL_PROP_PHY_CHAN, (const uint8_t *)"\x0B", 1, out, 4));
}

// A command with a truncated command integer or a truncated property integer does not parse.
void test_command_parse_refuses_a_truncated_integer(void)
{
    static const uint8_t NO_CMD[2] = {0x81, 0x80};
    static const uint8_t NO_PROP[3] = {0x81, SPINEL_CMD_PROP_VALUE_GET, 0x80};
    TEST_ASSERT_EQUAL_INT(
        -1, Thread.spinel_command_parse(thread_work, NO_CMD, sizeof(NO_CMD), NULL, NULL, NULL, NULL, NULL));
    TEST_ASSERT_EQUAL_INT(
        -1, Thread.spinel_command_parse(thread_work, NO_PROP, sizeof(NO_PROP), NULL, NULL, NULL, NULL, NULL));
}

// Each reader gives false on a value too short for it and latches the error. A NULL out reads the field and keeps
// nothing.
void test_each_reader_refuses_a_short_value(void)
{
    static const uint8_t SEVEN[15] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
    SpinelReader r;
    Thread.spinel_reader_init(thread_work, NULL, SEVEN, 1);
    Thread.spinel_reader_init(thread_work, &r, NULL, 4);
    TEST_ASSERT_FALSE(Thread.spinel_reader_ok(thread_work, &r));
    TEST_ASSERT_FALSE(Thread.spinel_reader_ok(thread_work, NULL));

    Thread.spinel_reader_init(thread_work, &r, SEVEN, 0);
    TEST_ASSERT_FALSE(Thread.spinel_get_bool(thread_work, &r, NULL));
    Thread.spinel_reader_init(thread_work, &r, SEVEN, 0);
    TEST_ASSERT_FALSE(Thread.spinel_get_u8(thread_work, &r, NULL));
    Thread.spinel_reader_init(thread_work, &r, SEVEN, 0);
    TEST_ASSERT_FALSE(Thread.spinel_get_i8(thread_work, &r, NULL));
    Thread.spinel_reader_init(thread_work, &r, SEVEN, 1);
    TEST_ASSERT_FALSE(Thread.spinel_get_i16(thread_work, &r, NULL));
    Thread.spinel_reader_init(thread_work, &r, SEVEN, 3);
    TEST_ASSERT_FALSE(Thread.spinel_get_i32(thread_work, &r, NULL));
    Thread.spinel_reader_init(thread_work, &r, SEVEN, 7);
    TEST_ASSERT_FALSE(Thread.spinel_get_eui64(thread_work, &r, NULL));
    Thread.spinel_reader_init(thread_work, &r, SEVEN, 15);
    TEST_ASSERT_FALSE(Thread.spinel_get_ipv6(thread_work, &r, NULL));
    TEST_ASSERT_FALSE(Thread.spinel_reader_ok(thread_work, &r));

    // The reader of each fixed width takes its octets with a NULL out.
    Thread.spinel_reader_init(thread_work, &r, SEVEN, 15);
    TEST_ASSERT_TRUE(Thread.spinel_get_bool(thread_work, &r, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_u8(thread_work, &r, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_i8(thread_work, &r, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_u16(thread_work, &r, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_i16(thread_work, &r, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_u32(thread_work, &r, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_i32(thread_work, &r, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_reader_ok(thread_work, &r));
}

// A packed integer, a UTF-8 text and a data field each refuse a reader that already has its error. A truncated
// packed integer latches the error.
void test_variable_readers_refuse_a_latched_or_short_value(void)
{
    static const uint8_t TRUNCATED[1] = {0x80};
    SpinelReader r;
    uint32_t v = 0;
    const char *s = NULL;
    const uint8_t *d = NULL;
    uint16_t n = 0;

    TEST_ASSERT_FALSE(Thread.spinel_get_uint(thread_work, NULL, &v));
    Thread.spinel_reader_init(thread_work, &r, TRUNCATED, sizeof(TRUNCATED));
    TEST_ASSERT_FALSE(Thread.spinel_get_uint(thread_work, &r, &v));
    TEST_ASSERT_FALSE(Thread.spinel_reader_ok(thread_work, &r));
    TEST_ASSERT_FALSE(Thread.spinel_get_uint(thread_work, &r, &v));
    TEST_ASSERT_FALSE(Thread.spinel_get_utf8(thread_work, &r, &s, &n));
    TEST_ASSERT_FALSE(Thread.spinel_get_data(thread_work, &r, &d, &n));
    TEST_ASSERT_FALSE(Thread.spinel_get_data_wlen(thread_work, &r, &d, &n));

    // A UTF-8 text at the end of its value has no NUL.
    Thread.spinel_reader_init(thread_work, &r, (const uint8_t *)"", 0);
    TEST_ASSERT_FALSE(Thread.spinel_get_utf8(thread_work, &r, &s, &n));

    // The length of a data field says 4 octets, and 1 follows it.
    static const uint8_t SHORT_DATA[3] = {0x04, 0x00, 0xAA};
    Thread.spinel_reader_init(thread_work, &r, SHORT_DATA, sizeof(SHORT_DATA));
    TEST_ASSERT_FALSE(Thread.spinel_get_data_wlen(thread_work, &r, &d, &n));
    Thread.spinel_reader_init(thread_work, &r, SHORT_DATA, 1);
    TEST_ASSERT_FALSE(Thread.spinel_get_data_wlen(thread_work, &r, &d, &n));

    // Each variable reader takes its field with NULL outs.
    static const uint8_t FIELDS[8] = {0x81, 0x01, 'h', 'i', 0x00, 0x01, 0x00, 0x55};
    Thread.spinel_reader_init(thread_work, &r, FIELDS, sizeof(FIELDS));
    TEST_ASSERT_TRUE(Thread.spinel_get_uint(thread_work, &r, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_utf8(thread_work, &r, NULL, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_data_wlen(thread_work, &r, NULL, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_get_data(thread_work, &r, NULL, NULL));
    TEST_ASSERT_TRUE(Thread.spinel_reader_ok(thread_work, &r));
}

// The datatype l is a signed 32-bit integer, little-endian on the wire.
void test_spinel_i32_wire_layout(void)
{
    static const uint8_t WANT[4] = {0xFE, 0xFF, 0xFF, 0xFF};
    uint8_t buf[4];
    SpinelWriter w;
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    Thread.spinel_put_i32(thread_work, &w, -2);
    TEST_ASSERT_EQUAL_UINT16(4, Thread.spinel_writer_len(thread_work, &w));
    TEST_ASSERT_EQUAL_MEMORY(WANT, buf, 4);

    SpinelReader r;
    int32_t v = 0;
    Thread.spinel_reader_init(thread_work, &r, buf, 4);
    TEST_ASSERT_TRUE(Thread.spinel_get_i32(thread_work, &r, &v));
    TEST_ASSERT_EQUAL_INT32(-2, v);
}

// Each writer gives false with no room and latches the error. A NULL source with octets to write is a refusal.
void test_each_writer_refuses_no_room(void)
{
    static const uint8_t EUI[8] = {0};
    static const uint8_t IP6[16] = {0};
    uint8_t buf[4];
    SpinelWriter w;

    Thread.spinel_writer_init(thread_work, NULL, buf, sizeof(buf));
    Thread.spinel_writer_init(thread_work, &w, NULL, 4);
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_writer_len(thread_work, &w));
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_writer_len(thread_work, NULL));

    Thread.spinel_writer_init(thread_work, &w, buf, 0);
    TEST_ASSERT_FALSE(Thread.spinel_put_bool(thread_work, &w, EMBED_TRUE));
    Thread.spinel_writer_init(thread_work, &w, buf, 0);
    TEST_ASSERT_FALSE(Thread.spinel_put_u8(thread_work, &w, 1));
    Thread.spinel_writer_init(thread_work, &w, buf, 1);
    TEST_ASSERT_FALSE(Thread.spinel_put_u16(thread_work, &w, 1));
    Thread.spinel_writer_init(thread_work, &w, buf, 1);
    TEST_ASSERT_FALSE(Thread.spinel_put_uint(thread_work, &w, 128u));
    TEST_ASSERT_FALSE(Thread.spinel_put_uint(thread_work, &w, 1u));
    TEST_ASSERT_FALSE(Thread.spinel_put_uint(thread_work, NULL, 1u));
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    TEST_ASSERT_FALSE(Thread.spinel_put_eui64(thread_work, &w, EUI));
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    TEST_ASSERT_FALSE(Thread.spinel_put_ipv6(thread_work, &w, IP6));
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    TEST_ASSERT_FALSE(Thread.spinel_put_utf8(thread_work, &w, "abcd"));
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    TEST_ASSERT_FALSE(Thread.spinel_put_data(thread_work, &w, IP6, 5));
    Thread.spinel_writer_init(thread_work, &w, buf, 1);
    TEST_ASSERT_FALSE(Thread.spinel_put_data_wlen(thread_work, &w, IP6, 1));
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    TEST_ASSERT_FALSE(Thread.spinel_put_data_wlen(thread_work, &w, IP6, 3));

    // A NULL source latches the error, also on a NULL writer.
    TEST_ASSERT_FALSE(Thread.spinel_put_eui64(thread_work, NULL, NULL));
    TEST_ASSERT_FALSE(Thread.spinel_put_ipv6(thread_work, NULL, NULL));
    TEST_ASSERT_FALSE(Thread.spinel_put_utf8(thread_work, NULL, NULL));
    TEST_ASSERT_FALSE(Thread.spinel_put_data(thread_work, NULL, NULL, 1));
    const uint8_t *const nothing[4] = {NULL, NULL, NULL, NULL};
    for (embed_word i = 0; i < 4; i++)
    {
        Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
        embed_bool written = EMBED_TRUE;
        if (i == 0)
        {
            written = Thread.spinel_put_eui64(thread_work, &w, nothing[i]);
        }
        else if (i == 1)
        {
            written = Thread.spinel_put_ipv6(thread_work, &w, nothing[i]);
        }
        else if (i == 2)
        {
            written = Thread.spinel_put_utf8(thread_work, &w, (const char *)nothing[i]);
        }
        else
        {
            written = Thread.spinel_put_data(thread_work, &w, nothing[i], 1);
        }
        TEST_ASSERT_FALSE(written);
        TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_writer_len(thread_work, &w));
    }

    // A data field with its length gives true when it fits, and an empty data field writes nothing.
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    TEST_ASSERT_TRUE(Thread.spinel_put_data_wlen(thread_work, &w, IP6, 2));
    TEST_ASSERT_TRUE(Thread.spinel_put_data(thread_work, &w, NULL, 0));
    TEST_ASSERT_EQUAL_UINT16(4, Thread.spinel_writer_len(thread_work, &w));
}

// Each property of the registry gives its own name. An id in a gap of the registry is UNKNOWN.
void test_each_property_names_itself(void)
{
    static const struct
    {
        uint32_t id;
        const char *name;
    } PROPS[] = {
        {SPINEL_PROP_LAST_STATUS, "LAST_STATUS"},
        {SPINEL_PROP_PROTOCOL_VERSION, "PROTOCOL_VERSION"},
        {SPINEL_PROP_NCP_VERSION, "NCP_VERSION"},
        {SPINEL_PROP_INTERFACE_TYPE, "INTERFACE_TYPE"},
        {SPINEL_PROP_VENDOR_ID, "VENDOR_ID"},
        {SPINEL_PROP_CAPS, "CAPS"},
        {SPINEL_PROP_INTERFACE_COUNT, "INTERFACE_COUNT"},
        {SPINEL_PROP_HWADDR, "HWADDR"},
        {SPINEL_PROP_LOCK, "LOCK"},
        {SPINEL_PROP_PHY_ENABLED, "PHY_ENABLED"},
        {SPINEL_PROP_PHY_CHAN, "PHY_CHAN"},
        {SPINEL_PROP_PHY_CHAN_SUPPORTED, "PHY_CHAN_SUPPORTED"},
        {SPINEL_PROP_PHY_FREQ, "PHY_FREQ"},
        {SPINEL_PROP_PHY_TX_POWER, "PHY_TX_POWER"},
        {SPINEL_PROP_PHY_RSSI, "PHY_RSSI"},
        {SPINEL_PROP_MAC_SCAN_STATE, "MAC_SCAN_STATE"},
        {SPINEL_PROP_MAC_SCAN_MASK, "MAC_SCAN_MASK"},
        {SPINEL_PROP_MAC_SCAN_PERIOD, "MAC_SCAN_PERIOD"},
        {SPINEL_PROP_MAC_15_4_LADDR, "MAC_15_4_LADDR"},
        {SPINEL_PROP_MAC_15_4_SADDR, "MAC_15_4_SADDR"},
        {SPINEL_PROP_MAC_15_4_PANID, "MAC_15_4_PANID"},
        {SPINEL_PROP_NET_SAVED, "NET_SAVED"},
        {SPINEL_PROP_NET_IF_UP, "NET_IF_UP"},
        {SPINEL_PROP_NET_STACK_UP, "NET_STACK_UP"},
        {SPINEL_PROP_NET_ROLE, "NET_ROLE"},
        {SPINEL_PROP_NET_NETWORK_NAME, "NET_NETWORK_NAME"},
        {SPINEL_PROP_NET_XPANID, "NET_XPANID"},
        {SPINEL_PROP_NET_NETWORK_KEY, "NET_NETWORK_KEY"},
        {SPINEL_PROP_IPV6_LL_ADDR, "IPV6_LL_ADDR"},
        {SPINEL_PROP_IPV6_ML_ADDR, "IPV6_ML_ADDR"},
        {SPINEL_PROP_STREAM_DEBUG, "STREAM_DEBUG"},
        {SPINEL_PROP_STREAM_RAW, "STREAM_RAW"},
        {SPINEL_PROP_STREAM_NET, "STREAM_NET"},
    };
    for (embed_word i = 0; i < sizeof(PROPS) / sizeof(PROPS[0]); i++)
    {
        TEST_ASSERT_EQUAL_STRING(PROPS[i].name, Thread.spinel_prop_name(thread_work, PROPS[i].id));
    }
    static const uint32_t GAPS[6] = {7u, 0x24u, 0x33u, 0x47u, 0x62u, 0x73u};
    for (embed_word i = 0; i < sizeof(GAPS) / sizeof(GAPS[0]); i++)
    {
        TEST_ASSERT_NULL(Thread.spinel_prop_lookup(thread_work, GAPS[i]));
    }
}

// The spinel protocol reference numbers the LAST_STATUS codes 0 to 15 in this order.
void test_each_status_code_names_itself(void)
{
    static const char *const NAMES[16] = {
        "OK",
        "FAILURE",
        "UNIMPLEMENTED",
        "INVALID_ARGUMENT",
        "INVALID_STATE",
        "INVALID_COMMAND",
        "INVALID_INTERFACE",
        "INTERNAL_ERROR",
        "SECURITY_ERROR",
        "PARSE_ERROR",
        "IN_PROGRESS",
        "NOMEM",
        "BUSY",
        "PROP_NOT_FOUND",
        "DROPPED",
        "EMPTY",
    };
    for (uint32_t code = 0; code < 16u; code++)
    {
        TEST_ASSERT_EQUAL_STRING(NAMES[code], Thread.spinel_status_name(thread_work, code));
    }
    TEST_ASSERT_EQUAL_STRING("UNKNOWN", Thread.spinel_status_name(thread_work, 16u));
}

// The decode drops a frame longer than PROTOCORE_THREAD_MAX_DATA and its FCS. An escape with no room for its octet
// drops the frame too.
void test_decode_drops_a_frame_past_its_bound(void)
{
    uint8_t raw[PROTOCORE_THREAD_MAX_DATA + 8];
    uint8_t back[PROTOCORE_THREAD_MAX_DATA + 8];
    uint16_t back_len = 0;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = raw, .val = 0x41u, .bytes = PROTOCORE_THREAD_MAX_DATA + 3u);
    raw[PROTOCORE_THREAD_MAX_DATA + 3] = HDLC_FLAG;
    TEST_ASSERT_EQUAL_INT(-1, Thread.spinel_frame_decode(thread_work, raw, PROTOCORE_THREAD_MAX_DATA + 4u, back,
                                                         sizeof(back), &back_len));

    EMBED_CALL(memor.set, MemoriaCfg, .dst = raw, .val = 0x41u, .bytes = PROTOCORE_THREAD_MAX_DATA + 2u);
    raw[PROTOCORE_THREAD_MAX_DATA + 2] = HDLC_ESCAPE;
    raw[PROTOCORE_THREAD_MAX_DATA + 3] = 0x5E;
    raw[PROTOCORE_THREAD_MAX_DATA + 4] = HDLC_FLAG;
    TEST_ASSERT_EQUAL_INT(-1, Thread.spinel_frame_decode(thread_work, raw, PROTOCORE_THREAD_MAX_DATA + 5u, back,
                                                         sizeof(back), &back_len));
}

// The largest single cell that the plaintext cellblock can still give, found by a bisection. Each cell of the
// bisection goes back at once.
static embed_word plain_room(void)
{
    embed_word lo = 0;
    embed_word hi = protocore_plain_guard()->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_plain_guard()->temporary_buf_alloc(mid, protocore_plain_owner());
        protocore_plain_guard()->buf_release(p, protocore_plain_owner());
        if (p != NULL)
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

// A decode with no room in the plaintext cellblock drops the frame with -1 and writes no payload. With the room back,
// the same frame decodes.
void test_decode_with_a_full_pool_drops_the_frame(void)
{
    static const uint8_t PAYLOAD[3] = {0x81, SPINEL_CMD_PROP_VALUE_GET, SPINEL_PROP_LAST_STATUS};
    uint8_t frame[16];
    const uint16_t n = Thread.spinel_frame_encode(thread_work, PAYLOAD, sizeof(PAYLOAD), frame, sizeof(frame));
    TEST_ASSERT_TRUE(n > 0);

    uint8_t back[16];
    uint16_t back_len = 0xFFFFu;
    void *const hog = protocore_plain_guard()->temporary_buf_alloc(plain_room(), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    TEST_ASSERT_EQUAL_INT(-1, Thread.spinel_frame_decode(thread_work, frame, n, back, sizeof(back), &back_len));
    TEST_ASSERT_EQUAL_UINT16(0xFFFFu, back_len);
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());

    TEST_ASSERT_EQUAL_INT((int)n, Thread.spinel_frame_decode(thread_work, frame, n, back, sizeof(back), &back_len));
    TEST_ASSERT_EQUAL_UINT16(sizeof(PAYLOAD), back_len);
    TEST_ASSERT_EQUAL_MEMORY(PAYLOAD, back, sizeof(PAYLOAD));
}

// A command of more than 256 octets parses: each packed integer reads from a window of at most 255 octets.
void test_command_parse_reads_a_long_value(void)
{
    static uint8_t command[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = command, .val = 0x5Au, .bytes = sizeof(command));
    command[0] = 0x81;
    command[1] = SPINEL_CMD_PROP_VALUE_IS;
    command[2] = SPINEL_PROP_STREAM_RAW;
    uint32_t cmd = 0;
    uint32_t prop = 0;
    const uint8_t *value = NULL;
    uint16_t value_len = 0;
    TEST_ASSERT_EQUAL_INT(
        3, Thread.spinel_command_parse(thread_work, command, sizeof(command), NULL, &cmd, &prop, &value, &value_len));
    TEST_ASSERT_EQUAL_UINT32(SPINEL_PROP_STREAM_RAW, prop);
    TEST_ASSERT_EQUAL_UINT16(sizeof(command) - 3u, value_len);

    uint8_t u8 = 0;
    SpinelReader r;
    Thread.spinel_reader_init(thread_work, &r, value, value_len);
    TEST_ASSERT_TRUE(Thread.spinel_get_u8(thread_work, &r, &u8));
    TEST_ASSERT_EQUAL_HEX8(0x5A, u8);
}

// A text of 0xFFFF octets and its NUL does not fit a value of 0xFFFF octets. The writer refuses it.
void test_put_utf8_refuses_a_text_past_a_value(void)
{
    static char text[0x10000];
    static uint8_t buf[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = text, .val = (uint8_t)'a', .bytes = 0xFFFFu);
    text[0xFFFF] = '\0';
    SpinelWriter w;
    Thread.spinel_writer_init(thread_work, &w, buf, sizeof(buf));
    TEST_ASSERT_FALSE(Thread.spinel_put_utf8(thread_work, &w, text));
    TEST_ASSERT_EQUAL_UINT16(0, Thread.spinel_writer_len(thread_work, &w));
}
