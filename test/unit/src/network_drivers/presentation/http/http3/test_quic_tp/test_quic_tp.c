// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the QUIC transport-parameter codec
// (network_drivers/presentation/http/http3/quic_tp.h).
//
// RFC 9000 sec 18.2 publishes each parameter's identifier and its value-when-absent, and those two
// tables are what a peer's stack assumes about ours. test_rfc9000_18_2_defaults and
// test_hand_built_wire_string are the load-bearing cases: the first asserts every default the
// section states verbatim, the second parses an ID/Length/Value string written out by hand from the
// sec 18 figure so the parser is checked against the spec's byte layout, not against our encoder.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_tp/quic_tp.h"

#include <unity.h>

static embed_u8 quic_tp_work[16]; // the borrow an entry takes; QuicTp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 9000 sec 18.2, one clause per line:
//
// ```
//   "Transport parameters have a default value of 0 if the transport parameter is absent, unless
//    otherwise stated."
//   max_udp_payload_size: "The default for this parameter is the maximum permitted UDP payload
//    of 65527."
//   ack_delay_exponent:   "If this value is absent, a default value of 3 is assumed".
//   max_ack_delay:        "If this value is absent, a default of 25 milliseconds is assumed."
//   active_connection_id_limit: "If this transport parameter is absent, a default of 2 is assumed."
// ```
void test_rfc9000_18_2_defaults(void)
{
    QuicTransportParams tp;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&tp), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(tp)));
    QuicTp.defaults(quic_tp_work, &tp);

    TEST_ASSERT_EQUAL_UINT64(0u, tp.max_idle_timeout);
    TEST_ASSERT_EQUAL_UINT64(65527u, tp.max_udp_payload_size);
    TEST_ASSERT_EQUAL_UINT64(0u, tp.initial_max_data);
    TEST_ASSERT_EQUAL_UINT64(0u, tp.initial_max_sd_bidi_local);
    TEST_ASSERT_EQUAL_UINT64(0u, tp.initial_max_sd_bidi_remote);
    TEST_ASSERT_EQUAL_UINT64(0u, tp.initial_max_sd_uni);
    TEST_ASSERT_EQUAL_UINT64(0u, tp.initial_max_streams_bidi);
    TEST_ASSERT_EQUAL_UINT64(0u, tp.initial_max_streams_uni);
    TEST_ASSERT_EQUAL_UINT64(3u, tp.ack_delay_exponent);
    TEST_ASSERT_EQUAL_UINT64(25u, tp.max_ack_delay);
    TEST_ASSERT_EQUAL_UINT64(2u, tp.active_connection_id_limit);
    TEST_ASSERT_FALSE(tp.disable_active_migration);
    TEST_ASSERT_FALSE(tp.has_original_dcid);
    TEST_ASSERT_FALSE(tp.has_initial_scid);
    TEST_ASSERT_FALSE(tp.has_retry_scid);

    // An empty parameter string leaves every default in place: nothing present, nothing overridden.
    QuicTransportParams parsed;
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, EMBED_NULL, 0, &parsed);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_EQUAL_UINT64(65527u, parsed.max_udp_payload_size);
    TEST_ASSERT_EQUAL_UINT64(3u, parsed.ack_delay_exponent);
    TEST_ASSERT_EQUAL_UINT64(25u, parsed.max_ack_delay);
    TEST_ASSERT_EQUAL_UINT64(2u, parsed.active_connection_id_limit);
}

// RFC 9000 sec 18 Figure 21: "Transport Parameter { Transport Parameter ID (i), Transport Parameter
// Length (i), Transport Parameter Value (..) }", every (i) field a sec 16 varint.
//
// Written out by hand from that figure and the sec 18.2 identifier list:
//
// ```
//   0x01 0x02 0x67 0x10   max_idle_timeout      = varint(0x2710)  = 10000 ms
//   0x03 0x02 0x45 0xc0   max_udp_payload_size  = varint(0x05c0)  = 1472
//   0x04 0x04 0x80 0x01 0x00 0x00
//                         initial_max_data      = varint(0x010000) = 65536
//   0x0a 0x01 0x00        ack_delay_exponent    = varint(0)       = 0
//   0x0b 0x01 0x0a        max_ack_delay         = varint(10)      = 10 ms
//   0x0c 0x00             disable_active_migration, "a zero-length value"
//   0x0e 0x01 0x04        active_connection_id_limit = varint(4)
//   0x0f 0x04 de ad be ef initial_source_connection_id (4 octets)
// ```
//
// The two-byte varints follow Table 4: 0x6710 is prefix 01 over 0x2710, 0x45c0 is prefix 01 over
// 0x05c0. The four-byte one is prefix 10 over 0x00010000.
void test_hand_built_wire_string(void)
{
    static const embed_u8 WIRE[] = {
        0x01, 0x02, 0x67, 0x10,             // max_idle_timeout = 10000
        0x03, 0x02, 0x45, 0xc0,             // max_udp_payload_size = 1472
        0x04, 0x04, 0x80, 0x01, 0x00, 0x00, // initial_max_data = 65536
        0x0a, 0x01, 0x00,                   // ack_delay_exponent = 0
        0x0b, 0x01, 0x0a,                   // max_ack_delay = 10
        0x0c, 0x00,                         // disable_active_migration
        0x0e, 0x01, 0x04,                   // active_connection_id_limit = 4
        0x0f, 0x04, 0xde, 0xad, 0xbe, 0xef, // initial_source_connection_id
    };
    static const embed_u8 SCID[4] = {0xde, 0xad, 0xbe, 0xef};

    QuicTransportParams tp;
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, WIRE, EMBED_SIZEOF(WIRE), &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_EQUAL_UINT64(10000u, tp.max_idle_timeout);
    TEST_ASSERT_EQUAL_UINT64(1472u, tp.max_udp_payload_size);
    TEST_ASSERT_EQUAL_UINT64(65536u, tp.initial_max_data);
    TEST_ASSERT_EQUAL_UINT64(0u, tp.ack_delay_exponent);
    TEST_ASSERT_EQUAL_UINT64(10u, tp.max_ack_delay);
    TEST_ASSERT_TRUE(tp.disable_active_migration);
    TEST_ASSERT_EQUAL_UINT64(4u, tp.active_connection_id_limit);
    TEST_ASSERT_TRUE(tp.has_initial_scid);
    TEST_ASSERT_EQUAL_UINT8(4u, tp.initial_scid_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SCID, tp.initial_scid, 4);

    // Nothing named in the string keeps its sec 18.2 default.
    TEST_ASSERT_EQUAL_UINT64(0u, tp.initial_max_streams_bidi);
    TEST_ASSERT_FALSE(tp.has_original_dcid);
    TEST_ASSERT_FALSE(tp.has_retry_scid);
}

// Encode then parse must return every value handed in: the identity a peer's stack depends on.
void test_encode_parse_round_trip(void)
{
    QuicTransportParams out;
    QuicTp.defaults(quic_tp_work, &out);
    out.has_original_dcid = EMBED_TRUE;
    out.original_dcid_len = 8;
    for (embed_u8 i = 0; i < 8; i++)
    {
        out.original_dcid[i] = (embed_u8)(0x10 + i);
    }
    out.has_initial_scid = EMBED_TRUE;
    // sec 17.2: "In QUIC version 1, this value MUST NOT exceed 20 bytes."
    out.initial_scid_len = QUIC_MAX_CID_LEN;
    for (embed_u8 i = 0; i < QUIC_MAX_CID_LEN; i++)
    {
        out.initial_scid[i] = (embed_u8)(0xA0 + i);
    }
    out.has_retry_scid = EMBED_TRUE;
    out.retry_scid_len = 1;
    out.retry_scid[0] = 0x5a;

    out.max_idle_timeout = 30000;
    out.max_udp_payload_size = 1200; // sec 18.2: "Values below 1200 are invalid". Thus 1200 is legal
    out.initial_max_data = 1048576;
    out.initial_max_sd_bidi_local = 262144;
    out.initial_max_sd_bidi_remote = 131072;
    out.initial_max_sd_uni = 65536;
    out.initial_max_streams_bidi = 100;
    out.initial_max_streams_uni = 3;
    out.active_connection_id_limit = 8;
    out.disable_active_migration = EMBED_TRUE;

    embed_u8 wire[512];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &out, wire, EMBED_SIZEOF(wire));
    embed_word n = quic_tp_n;
    TEST_ASSERT_TRUE(n > 0);

    QuicTransportParams in;
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, wire, n, &in);
    TEST_ASSERT_TRUE(quic_tp_ok);

    TEST_ASSERT_TRUE(in.has_original_dcid);
    TEST_ASSERT_EQUAL_UINT8(8u, in.original_dcid_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(out.original_dcid, in.original_dcid, 8);
    TEST_ASSERT_TRUE(in.has_initial_scid);
    TEST_ASSERT_EQUAL_UINT8(QUIC_MAX_CID_LEN, in.initial_scid_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(out.initial_scid, in.initial_scid, QUIC_MAX_CID_LEN);
    TEST_ASSERT_TRUE(in.has_retry_scid);
    TEST_ASSERT_EQUAL_UINT8(1u, in.retry_scid_len);
    TEST_ASSERT_EQUAL_HEX8(0x5a, in.retry_scid[0]);

    TEST_ASSERT_EQUAL_UINT64(30000u, in.max_idle_timeout);
    TEST_ASSERT_EQUAL_UINT64(1200u, in.max_udp_payload_size);
    TEST_ASSERT_EQUAL_UINT64(1048576u, in.initial_max_data);
    TEST_ASSERT_EQUAL_UINT64(262144u, in.initial_max_sd_bidi_local);
    TEST_ASSERT_EQUAL_UINT64(131072u, in.initial_max_sd_bidi_remote);
    TEST_ASSERT_EQUAL_UINT64(65536u, in.initial_max_sd_uni);
    TEST_ASSERT_EQUAL_UINT64(100u, in.initial_max_streams_bidi);
    TEST_ASSERT_EQUAL_UINT64(3u, in.initial_max_streams_uni);
    TEST_ASSERT_EQUAL_UINT64(8u, in.active_connection_id_limit);
    TEST_ASSERT_TRUE(in.disable_active_migration);
}

// sec 18.2: disable_active_migration "is included if the endpoint does not support active
// connection migration". Absent from the encoding when the flag is clear. Thus the peer's parse of
// our own output leaves the flag false.
void test_migration_flag_is_absent_when_clear(void)
{
    QuicTransportParams out;
    QuicTp.defaults(quic_tp_work, &out);
    out.disable_active_migration = EMBED_FALSE;

    embed_u8 wire[256];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &out, wire, EMBED_SIZEOF(wire));
    embed_word n = quic_tp_n;
    TEST_ASSERT_TRUE(n > 0);

    QuicTransportParams in;
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, wire, n, &in);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_FALSE(in.disable_active_migration);
}

// sec 18.1: "Transport parameters with an identifier of the form 31 * N + 27 ... are reserved to
// exercise the requirement that unknown transport parameters be ignored." N = 0, 1, 2 give 27, 58
// and 89; each carries arbitrary bytes and must not disturb the parse of a real parameter beside it.
void test_reserved_ids_are_ignored(void)
{
    static const embed_u8 WIRE[] = {
        0x1b, 0x03, 0xde, 0xad, 0xbe, // id 27  = 31*0 + 27, three arbitrary octets
        0x0b, 0x01, 0x0a,             // max_ack_delay = 10
        0x40, 0x3a, 0x00,             // id 58  = 31*1 + 27, zero length (2-byte varint id)
        0x40, 0x59, 0x01, 0xff,       // id 89  = 31*2 + 27, one octet
        0x0e, 0x01, 0x02,             // active_connection_id_limit = 2
    };
    QuicTransportParams tp;
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, WIRE, EMBED_SIZEOF(WIRE), &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_EQUAL_UINT64(10u, tp.max_ack_delay);
    TEST_ASSERT_EQUAL_UINT64(2u, tp.active_connection_id_limit);
}

// The sec 18.2 legality limits, each asserted at the first illegal value and at the last legal one.
void test_out_of_range_values_are_rejected(void)
{
    QuicTransportParams tp;

    // "Values above 20 are invalid" (ack_delay_exponent).
    static const embed_u8 EXP20[] = {0x0a, 0x01, 0x14};
    static const embed_u8 EXP21[] = {0x0a, 0x01, 0x15};
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, EXP20, EMBED_SIZEOF(EXP20), &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_EQUAL_UINT64(20u, tp.ack_delay_exponent);
    quic_tp_ok = QuicTp.parse(quic_tp_work, EXP21, EMBED_SIZEOF(EXP21), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);

    // "Values of 2^14 or greater are invalid" (max_ack_delay). 2^14-1 = 16383 = varint 0x7fff,
    // 2^14 = 16384 = varint 0x80004000.
    static const embed_u8 DELAY_MAX[] = {0x0b, 0x02, 0x7f, 0xff};
    static const embed_u8 DELAY_OVER[] = {0x0b, 0x04, 0x80, 0x00, 0x40, 0x00};
    quic_tp_ok = QuicTp.parse(quic_tp_work, DELAY_MAX, EMBED_SIZEOF(DELAY_MAX), &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_EQUAL_UINT64(16383u, tp.max_ack_delay);
    quic_tp_ok = QuicTp.parse(quic_tp_work, DELAY_OVER, EMBED_SIZEOF(DELAY_OVER), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);

    // "Values below 1200 are invalid" (max_udp_payload_size). 1200 = 0x4b0 -> varint 0x44b0,
    // 1199 = 0x4af -> varint 0x44af.
    static const embed_u8 MPS_1200[] = {0x03, 0x02, 0x44, 0xb0};
    static const embed_u8 MPS_1199[] = {0x03, 0x02, 0x44, 0xaf};
    quic_tp_ok = QuicTp.parse(quic_tp_work, MPS_1200, EMBED_SIZEOF(MPS_1200), &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_EQUAL_UINT64(1200u, tp.max_udp_payload_size);
    quic_tp_ok = QuicTp.parse(quic_tp_work, MPS_1199, EMBED_SIZEOF(MPS_1199), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);

    // "The value of the active_connection_id_limit parameter MUST be at least 2."
    static const embed_u8 CID_2[] = {0x0e, 0x01, 0x02};
    static const embed_u8 CID_1[] = {0x0e, 0x01, 0x01};
    static const embed_u8 CID_0[] = {0x0e, 0x01, 0x00};
    quic_tp_ok = QuicTp.parse(quic_tp_work, CID_2, EMBED_SIZEOF(CID_2), &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    quic_tp_ok = QuicTp.parse(quic_tp_work, CID_1, EMBED_SIZEOF(CID_1), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);
    quic_tp_ok = QuicTp.parse(quic_tp_work, CID_0, EMBED_SIZEOF(CID_0), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);

    // "This parameter is a zero-length value" (disable_active_migration).
    static const embed_u8 MIG_OK[] = {0x0c, 0x00};
    static const embed_u8 MIG_BAD[] = {0x0c, 0x01, 0x00};
    quic_tp_ok = QuicTp.parse(quic_tp_work, MIG_OK, EMBED_SIZEOF(MIG_OK), &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    quic_tp_ok = QuicTp.parse(quic_tp_work, MIG_BAD, EMBED_SIZEOF(MIG_BAD), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);
}

// sec 17.2: a version 1 connection ID "MUST NOT exceed 20 bytes". 20 parses, 21 does not.
void test_oversized_connection_id_is_rejected(void)
{
    embed_u8 wire[3 + QUIC_MAX_CID_LEN + 1];
    QuicTransportParams tp;

    wire[0] = QUIC_TP_INITIAL_SCID;
    wire[1] = QUIC_MAX_CID_LEN; // varint(20), one byte
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (wire + 2), .val = (embed_u8)(0x11), .bytes = (QUIC_MAX_CID_LEN));
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, wire, 2 + QUIC_MAX_CID_LEN, &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_EQUAL_UINT8(QUIC_MAX_CID_LEN, tp.initial_scid_len);

    wire[1] = QUIC_MAX_CID_LEN + 1;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (wire + 2), .val = (embed_u8)(0x11), .bytes = (QUIC_MAX_CID_LEN + 1));
    quic_tp_ok = QuicTp.parse(quic_tp_work, wire, 3 + QUIC_MAX_CID_LEN, &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);

    // A zero-length connection ID is legal: sec 18.2 speaks of "an endpoint [that] issues a
    // zero-length connection ID".
    static const embed_u8 ZERO[] = {QUIC_TP_INITIAL_SCID, 0x00};
    quic_tp_ok = QuicTp.parse(quic_tp_work, ZERO, EMBED_SIZEOF(ZERO), &tp);
    TEST_ASSERT_TRUE(quic_tp_ok);
    TEST_ASSERT_TRUE(tp.has_initial_scid);
    TEST_ASSERT_EQUAL_UINT8(0u, tp.initial_scid_len);
}

// sec 7.4: "An endpoint MUST NOT send a parameter more than once in a given transport parameters
// extension. An endpoint SHOULD treat receipt of duplicate transport parameters as a connection
// error of type TRANSPORT_PARAMETER_ERROR."
void test_duplicate_parameter_is_rejected(void)
{
    static const embed_u8 DUP[] = {
        0x0b, 0x01, 0x0a, // max_ack_delay = 10
        0x0b, 0x01, 0x14, // max_ack_delay again
    };
    static const embed_u8 DUP_CID[] = {
        0x0f, 0x01, 0xaa, // initial_source_connection_id
        0x0f, 0x01, 0xbb, // and again
    };
    QuicTransportParams tp;
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, DUP, EMBED_SIZEOF(DUP), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);
    quic_tp_ok = QuicTp.parse(quic_tp_work, DUP_CID, EMBED_SIZEOF(DUP_CID), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);
}

// A Length field that runs past the end of the string, and a value whose varint does not fill the
// declared length, are both malformed and not partly accepted.
void test_malformed_encoding_is_rejected(void)
{
    QuicTransportParams tp;

    // Length says 4, only 2 octets follow.
    static const embed_u8 OVERRUN[] = {0x04, 0x04, 0x00, 0x00};
    embed_bool quic_tp_ok = QuicTp.parse(quic_tp_work, OVERRUN, EMBED_SIZEOF(OVERRUN), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);

    // An ID with no Length after it.
    static const embed_u8 NO_LEN[] = {0x04};
    quic_tp_ok = QuicTp.parse(quic_tp_work, NO_LEN, EMBED_SIZEOF(NO_LEN), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);

    // A varint-valued parameter whose value varint consumes fewer octets than Length declares.
    static const embed_u8 SHORT_VALUE[] = {0x04, 0x02, 0x01, 0x01};
    quic_tp_ok = QuicTp.parse(quic_tp_work, SHORT_VALUE, EMBED_SIZEOF(SHORT_VALUE), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);

    // A varint-valued parameter with a zero-length value has no varint at all.
    static const embed_u8 EMPTY_VALUE[] = {0x04, 0x00};
    quic_tp_ok = QuicTp.parse(quic_tp_work, EMPTY_VALUE, EMBED_SIZEOF(EMPTY_VALUE), &tp);
    TEST_ASSERT_FALSE(quic_tp_ok);
}

// A destination too small for the whole parameter set writes nothing and not a truncated one:
// half a transport-parameter string is a different set of limits.
void test_encode_refuses_a_short_buffer(void)
{
    QuicTransportParams tp;
    QuicTp.defaults(quic_tp_work, &tp);
    tp.has_original_dcid = EMBED_TRUE;
    tp.original_dcid_len = QUIC_MAX_CID_LEN;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (tp.original_dcid), .val = (embed_u8)(0x22), .bytes = (QUIC_MAX_CID_LEN));

    embed_u8 big[256];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &tp, big, EMBED_SIZEOF(big));
    embed_word n = quic_tp_n;
    TEST_ASSERT_TRUE(n > 0);

    embed_u8 small[8];
    quic_tp_n = QuicTp.encode(quic_tp_work, &tp, small, EMBED_SIZEOF(small));
    TEST_ASSERT_EQUAL_UINT(0u, quic_tp_n);

    // One octet short of what it needs is still a refusal; exactly enough is not.
    embed_u8 exact[256];
    quic_tp_n = QuicTp.encode(quic_tp_work, &tp, exact, n - 1);
    TEST_ASSERT_EQUAL_UINT(0u, quic_tp_n);
    quic_tp_n = QuicTp.encode(quic_tp_work, &tp, exact, n);
    TEST_ASSERT_EQUAL_UINT(n, quic_tp_n);
}

// Each length of the output below the whole one gives no octet, for a set with each parameter. A limit past 62 bits has
// no varint (RFC 9000 sec 16), and the encode refuses it.
void test_encode_refuses_each_short_buffer(void)
{
    QuicTransportParams tp;
    QuicTp.defaults(quic_tp_work, &tp);
    tp.has_original_dcid = EMBED_TRUE;
    tp.original_dcid_len = 8u;
    tp.has_initial_scid = EMBED_TRUE;
    tp.initial_scid_len = 4u;
    tp.has_retry_scid = EMBED_TRUE;
    tp.retry_scid_len = 0u;
    tp.disable_active_migration = EMBED_TRUE;
    embed_u8 out[256];
    const embed_word whole = QuicTp.encode(quic_tp_work, &tp, out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(whole > 0u);
    for (embed_word cap = 0u; cap < whole; cap++)
    {
        TEST_ASSERT_EQUAL_UINT(0u, QuicTp.encode(quic_tp_work, &tp, out, cap));
    }
    TEST_ASSERT_EQUAL_UINT(whole, QuicTp.encode(quic_tp_work, &tp, out, whole));
    tp.initial_max_data = 1ull << 62;
    TEST_ASSERT_EQUAL_UINT(0u, QuicTp.encode(quic_tp_work, &tp, out, EMBED_SIZEOF(out)));
}

// RFC 9000 sec 4.6: a count of streams past 2^60 is not valid. A varint that ends early is no value, also for the
// parameters with a range.
void test_each_value_with_a_range_needs_a_varint(void)
{
    static const embed_u8 RANGED[] = {QUIC_TP_MAX_UDP_PAYLOAD_SIZE,    QUIC_TP_INITIAL_MAX_STREAMS_BIDI,
                                      QUIC_TP_INITIAL_MAX_STREAMS_UNI, QUIC_TP_ACK_DELAY_EXPONENT,
                                      QUIC_TP_MAX_ACK_DELAY,           QUIC_TP_ACTIVE_CID_LIMIT};
    QuicTransportParams tp;
    for (embed_word i = 0u; i < EMBED_SIZEOF(RANGED); i++)
    {
        const embed_u8 wire[3] = {RANGED[i], 0x01u, 0x40u}; // a varint of two octets with one octet
        TEST_ASSERT_FALSE(QuicTp.parse(quic_tp_work, wire, EMBED_SIZEOF(wire), &tp));
    }
    for (embed_u8 id = QUIC_TP_INITIAL_MAX_STREAMS_BIDI; id <= QUIC_TP_INITIAL_MAX_STREAMS_UNI; id++)
    {
        embed_u8 wire[10] = {id, 0x08u, 0xD0u}; // 2^60
        TEST_ASSERT_TRUE(QuicTp.parse(quic_tp_work, wire, EMBED_SIZEOF(wire), &tp));
        wire[9] = 1u;
        TEST_ASSERT_FALSE(QuicTp.parse(quic_tp_work, wire, EMBED_SIZEOF(wire), &tp));
    }
    static const embed_u8 CUT_ID[] = {0x40u}; // an id of two octets with one octet
    TEST_ASSERT_FALSE(QuicTp.parse(quic_tp_work, CUT_ID, EMBED_SIZEOF(CUT_ID), &tp));
}

// RFC 9000 sec 18.2: four parameters come from a server only. The parse reports them.
void test_a_parameter_of_a_server_is_reported(void)
{
    static const embed_u8 SERVER_ONLY[] = {QUIC_TP_ORIGINAL_DCID, QUIC_TP_STATELESS_RESET_TOKEN,
                                           PROTOCORE_QUIC_TP_PREF_ADDRESS, QUIC_TP_RETRY_SCID};
    QuicTransportParams tp;
    for (embed_word i = 0u; i < EMBED_SIZEOF(SERVER_ONLY); i++)
    {
        const embed_u8 wire[3] = {SERVER_ONLY[i], 0x01u, 0x07u};
        TEST_ASSERT_TRUE(QuicTp.parse(quic_tp_work, wire, EMBED_SIZEOF(wire), &tp));
        TEST_ASSERT_TRUE(tp.server_only);
    }
    static const embed_u8 OF_BOTH[] = {QUIC_TP_INITIAL_SCID, 0x01u, 0x07u};
    TEST_ASSERT_TRUE(QuicTp.parse(quic_tp_work, OF_BOTH, EMBED_SIZEOF(OF_BOTH), &tp));
    TEST_ASSERT_FALSE(tp.server_only);
}
