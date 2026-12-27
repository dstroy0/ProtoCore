// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the PTPv2 message codec (network_drivers/application/ptp/ptp.h).
//
// IEEE 1588-2008 is a paid document, and is not in this tree. The tested wire format comes from
// IEEE Std 802.1AS-2020 (standards.ieee.org GET program). That is a published profile of IEEE Std
// 1588, and it reproduces the PTP data types and the common message header verbatim. Every case
// that uses it cites its clause numbers.
//
// The two main cases rest on values that the document prints in full:
//
// ```
//   test_correction_field_published_example - 802.1AS-2020 6.4.3.3: "2.5 ns is expressed as
//     0x0000 0000 0002 8000", repeated in 11.4.2.6.
//   test_timestamp_published_example - 802.1AS-2020 6.4.3.4: "+2.000000001 seconds is represented
//     by seconds = 0x0000 0000 0002 and nanoseconds = 0x0000 0001".
// ```
//
// The header and body offsets come from Table 10-7 (PTP message header), Table 10-11
// (Announce), Table 11-8 (Sync), Table 11-10 (Follow_Up), Table 11-12 (Pdelay_Req), Table 11-13
// (Pdelay_Resp) and Table 11-14 (Pdelay_Resp_Follow_Up). The octet order is 6.4.4.3 / 6.4.4.4: the
// most significant octet is nearest the start of the PDU.
//
// RFC 8877 sec 4.3 also publishes the 48-bit-seconds + 32-bit-nanoseconds timestamp, an 80-bit
// format with Nanoseconds from 0 to (10^9)-1. The E2E offset and delay equations come from RFC 5905
// sec 8 (docs/learn/rfc/text/rfc5905.txt), with the derivation on the case. The P2P link delay is
// 802.1AS-2020 Equation (11-1). Ports 319 and 320 are the ptp-event and ptp-general assignments in
// the IANA Service Name and Transport Protocol Port Number Registry.
//
// What has no source. 802.1AS uses only the peer-delay mechanism. Thus it publishes no messageType
// number for Delay_Req or Delay_Resp, and no body layout for them. IEEE 1588-2008 Table 19 and Tables
// 27 to 31 have them, and are not available. Thus the test asserts those two enumerators only through
// the published event/general rule of 11.4.2.2. It asserts the Delay_Resp body as the PortIdentity
// structure of 6.4.3.7 plus a round trip, and never as a number from ptp.h.
//
// No document says anything about a negative nanosecond input to a host helper. Thus
// test_a_negative_instant_still_yields_a_well_formed_timestamp asserts only that the output is a
// legal Timestamp.
//
// Scope note: the module implements plain IEEE 1588-2008, and not the gPTP profile. Thus the test
// does not assert the profile-only additions of 802.1AS: minorVersionPTP = 1, the 32-octet Follow_Up
// information TLV, the path trace TLV, and majorSdoId = 0x1.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ptp/ptp.h"

#include <unity.h>

static embed_u8 ptp_work[16]; // the borrow an entry takes; Ptp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static const embed_u8 CLOCK_ID[8] = {0x00, 0x1B, 0x19, 0xFF, 0xFE, 0x00, 0x00, 0x01};
static const embed_u8 REQ_ID[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22};

static void base_header(protocore_ptp_header *h)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*h)));
    h->version = 2;
    h->domain = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (h->clock_identity), .src = (CLOCK_ID), .bytes = (8));
    h->port_number = 1;
    h->sequence_id = 0x1234;
    h->log_interval = -3;
}

// 6.4.4.4: a multi-octet numeric field puts its most significant octet nearest the start of the PDU.
static embed_u16 be16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}

// 802.1AS-2020 6.4.3.4 prints one example of the Timestamp type:
//
// ```
//   "+2.000000001 seconds is represented by seconds = 0x0000 0000 0002 and nanoseconds = 0x0000 0001"
// ```
//
// 2.000000001 s in signed nanoseconds is 2 * 10^9 + 1 = 2000000001.
void test_timestamp_published_example(void)
{
    protocore_ptp_timestamp ts;
    PtpV.ts_from_ns_args.ns = 2000000001LL;
    PtpV.ts_from_ns_args.ts = &ts;
    Ptp.ts_from_ns(ptp_work);
    TEST_ASSERT_EQUAL_UINT64(0x000000000002ULL, ts.seconds);
    TEST_ASSERT_EQUAL_UINT32(0x00000001U, ts.nanoseconds);
    PtpV.ts_to_ns_args.ts = &ts;
    Ptp.ts_to_ns(ptp_work);
    TEST_ASSERT_EQUAL_INT64(2000000001LL, PtpV.value);

    // 6.4.3.4 struct Timestamp {UInteger48 seconds; UInteger32 nanoseconds;}, written per 6.4.4.5
    // (first member nearest the start, no padding) and 6.4.4.4. Thus 6 octets then 4 octets.
    embed_u8 w[PROTOCORE_PTP_TS_LEN];
    PtpV.ts_write_args.p = w;
    PtpV.ts_write_args.ts = &ts;
    Ptp.ts_write(ptp_work);
    static const embed_u8 WANT[10] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, w, EMBED_SIZEOF(WANT));
}

// RFC 8877 sec 4.3: PTP uses an 80-bit timestamp format. 80 bits = 10 octets. The low 32 bits are
// Nanoseconds, and the other 48 are Seconds. 802.1AS-2020 6.4.3.4 gives the same split by type.
void test_timestamp_octet_layout(void)
{
    TEST_ASSERT_EQUAL_size_t(10, (embed_word)PROTOCORE_PTP_TS_LEN);

    protocore_ptp_timestamp ts;
    ts.seconds = 0x010203040506ULL;
    ts.nanoseconds = 0x0708090AU;
    embed_u8 w[PROTOCORE_PTP_TS_LEN];
    PtpV.ts_write_args.p = w;
    PtpV.ts_write_args.ts = &ts;
    Ptp.ts_write(ptp_work);
    static const embed_u8 WANT[10] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, w, EMBED_SIZEOF(WANT));

    protocore_ptp_timestamp back;
    PtpV.ts_read_args.p = w;
    PtpV.ts_read_args.ts = &back;
    Ptp.ts_read(ptp_work);
    TEST_ASSERT_EQUAL_UINT64(0x010203040506ULL, back.seconds);
    TEST_ASSERT_EQUAL_UINT32(0x0708090AU, back.nanoseconds);

    // The widest value each member holds: 2^48-1 seconds and 10^9-1 nanoseconds.
    ts.seconds = 0xFFFFFFFFFFFFULL;
    ts.nanoseconds = 999999999U;
    PtpV.ts_write_args.p = w;
    PtpV.ts_write_args.ts = &ts;
    Ptp.ts_write(ptp_work);
    PtpV.ts_read_args.p = w;
    PtpV.ts_read_args.ts = &back;
    Ptp.ts_read(ptp_work);
    TEST_ASSERT_EQUAL_UINT64(0xFFFFFFFFFFFFULL, back.seconds);
    TEST_ASSERT_EQUAL_UINT32(999999999U, back.nanoseconds);
}

// 802.1AS-2020 6.4.3.4: "The nanoseconds member is always less than 10^9". Thus the split of an
// instant into (seconds, nanoseconds) is unique and the conversion is invertible.
void test_nanosecond_conversion_is_exact_and_carries_at_one_second(void)
{
    static const embed_i64 NS[] = {0, 1, 999999999LL, 1000000000LL, 1000000001LL, 1234567890123456789LL};
    for (embed_word i = 0; i < EMBED_SIZEOF(NS) / EMBED_SIZEOF(NS[0]); i++)
    {
        protocore_ptp_timestamp ts;
        PtpV.ts_from_ns_args.ns = NS[i];
        PtpV.ts_from_ns_args.ts = &ts;
        Ptp.ts_from_ns(ptp_work);
        TEST_ASSERT_TRUE(ts.nanoseconds < 1000000000U);
        PtpV.ts_to_ns_args.ts = &ts;
        Ptp.ts_to_ns(ptp_work);
        TEST_ASSERT_EQUAL_INT64(NS[i], PtpV.value);
    }

    // 1500000000 ns = 1 * 10^9 + 500000000.
    protocore_ptp_timestamp ts;
    PtpV.ts_from_ns_args.ns = 1500000000LL;
    PtpV.ts_from_ns_args.ts = &ts;
    Ptp.ts_from_ns(ptp_work);
    TEST_ASSERT_EQUAL_UINT64(1, ts.seconds);
    TEST_ASSERT_EQUAL_UINT32(500000000U, ts.nanoseconds);
}

// 6.4.3.4 makes Timestamp a positive time with respect to the epoch, over unsigned members. Thus a
// negative instant has no representation, and no document states what a converter must give for
// one. The test asserts only that the output has a correct form. The converter must not give back a
// nanoseconds member of one second or more.
void test_a_negative_instant_still_yields_a_well_formed_timestamp(void)
{
    protocore_ptp_timestamp ts;

    PtpV.ts_from_ns_args.ns = -1;
    PtpV.ts_from_ns_args.ts = &ts;
    Ptp.ts_from_ns(ptp_work);
    TEST_ASSERT_TRUE(ts.nanoseconds < 1000000000U);

    PtpV.ts_from_ns_args.ns = -1000000001LL;
    PtpV.ts_from_ns_args.ts = &ts;
    Ptp.ts_from_ns(ptp_work);
    TEST_ASSERT_TRUE(ts.nanoseconds < 1000000000U);

    PtpV.ts_from_ns_args.ns = -1234567890123456789LL;
    PtpV.ts_from_ns_args.ts = &ts;
    Ptp.ts_from_ns(ptp_work);
    TEST_ASSERT_TRUE(ts.nanoseconds < 1000000000U);
}

// 802.1AS-2020 6.4.3.3: the TimeInterval type is a time interval in units of 2^-16 ns. Its example
// gives 2.5 ns as 0x0000 0000 0002 8000, and 11.4.2.6 repeats it for the correctionField.
// 2.5 * 65536 = 163840 = 0x28000, which is that value. The negative of the same interval, as an
// Integer64 in twos complement (6.4.2):
//
// ```
//   2^64 - 0x28000 = 0xFFFFFFFFFFFD8000.
// ```
void test_correction_field_published_example(void)
{
    protocore_ptp_header h;
    base_header(&h);
    h.message_type = PROTOCORE_PTP_SYNC;
    h.correction = 0x0000000000028000LL;
    TEST_ASSERT_EQUAL_INT64(163840LL, h.correction);

    embed_u8 buf[PROTOCORE_PTP_HEADER_LEN];
    PtpV.build_header_args.buf = buf;
    PtpV.build_header_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_header_args.h = &h;
    PtpV.build_header_args.body_len = 0;
    Ptp.build_header(ptp_work);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_PTP_HEADER_LEN, PtpV.n);

    // Table 10-7 puts correctionField at offset 8, 8 octets, most significant octet first (6.4.4.4).
    static const embed_u8 WANT[8] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x80, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf + 8, 8);

    protocore_ptp_header back;
    PtpV.parse_header_args.s = buf;
    PtpV.parse_header_args.len = EMBED_SIZEOF(buf);
    PtpV.parse_header_args.h = &back;
    Ptp.parse_header(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_INT64(0x0000000000028000LL, back.correction);

    h.correction = -163840LL;
    PtpV.build_header_args.buf = buf;
    PtpV.build_header_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_header_args.h = &h;
    PtpV.build_header_args.body_len = 0;
    Ptp.build_header(ptp_work);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_PTP_HEADER_LEN, PtpV.n);
    static const embed_u8 WANT_NEG[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFD, 0x80, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_NEG, buf + 8, 8);
    PtpV.parse_header_args.s = buf;
    PtpV.parse_header_args.len = EMBED_SIZEOF(buf);
    PtpV.parse_header_args.h = &back;
    Ptp.parse_header(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_INT64(-163840LL, back.correction);
}

// 802.1AS-2020 Table 10-7 (PTP message header), octets and offset:
//
// ```
//   majorSdoId (bits 7..4) + messageType (bits 3..0)   1   0
//   minorVersionPTP (bits 7..4) + versionPTP (3..0)    1   1
//   messageLength                                      2   2
//   domainNumber                                       1   4
//   minorSdoId                                         1   5
//   flags                                              2   6
//   correctionField                                    8   8
//   messageTypeSpecific                                4   16
//   sourcePortIdentity                                 10  20
//   sequenceId                                         2   30
//   controlField                                       1   32
//   logMessageInterval                                 1   33
// ```
//
// 33 + 1 = 34 octets. sourcePortIdentity is a PortIdentity (6.4.3.7). That is a ClockIdentity, an
// Octet8 (6.4.3.6), then the UInteger16 portNumber. The layout is first member first, with no
// padding (6.4.4.5). Thus the clock identity is 20..27, and the port number is 28..29.
void test_common_header_field_offsets(void)
{
    protocore_ptp_header h;
    base_header(&h);
    h.message_type = PROTOCORE_PTP_ANNOUNCE; // 0xB, Table 10-8
    h.transport_specific = 0x1;              // majorSdoId
    h.domain = 0x2A;
    h.flags = 0x0208;
    h.correction = 0;
    h.port_number = 0x0003;
    h.sequence_id = 0x1234;
    h.control = 0x05;
    h.log_interval = -3;

    embed_u8 buf[PROTOCORE_PTP_HEADER_LEN];
    TEST_ASSERT_EQUAL_size_t(34, (embed_word)PROTOCORE_PTP_HEADER_LEN);
    PtpV.build_header_args.buf = buf;
    PtpV.build_header_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_header_args.h = &h;
    PtpV.build_header_args.body_len = 30;
    Ptp.build_header(ptp_work);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_PTP_HEADER_LEN, PtpV.n);

    // 6.4.4.4: when one octet holds several fields, the bit positions in the octet stay as they are.
    // Thus octet 0 is (majorSdoId << 4) | messageType = (0x1 << 4) | 0xB = 0x1B.
    TEST_ASSERT_EQUAL_HEX8(0x1B, buf[0]);
    // 10.6.2.2.4: versionPTP is 2. The module is IEEE 1588-2008, where the nibble above it is a
    // reserved field, and goes out as 0. Thus octet 1 is 0x02.
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1]);
    // 10.6.2.2.5: messageLength is "the total number of octets that form the PTP message",
    // 34 + 30 = 64.
    TEST_ASSERT_EQUAL_UINT16(64, be16(buf + 2));
    TEST_ASSERT_EQUAL_HEX8(0x2A, buf[4]);
    // 8.1: the value of minorSdoId for a gPTP domain is 0x00. Its NOTE 2 records that the same octet
    // was a reserved field, sent as 0, before minorSdoId existed.
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[5]);
    TEST_ASSERT_EQUAL_UINT16(0x0208, be16(buf + 6));
    // 10.6.2.2.10: messageTypeSpecific goes out with all bits of the field 0. Zero in octets 16..19
    // also fixes the end of correctionField at 15, and the start of sourcePortIdentity at 20.
    for (int i = 16; i < 20; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, buf[i]);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CLOCK_ID, buf + 20, 8);
    TEST_ASSERT_EQUAL_UINT16(0x0003, be16(buf + 28));
    TEST_ASSERT_EQUAL_UINT16(0x1234, be16(buf + 30));
    TEST_ASSERT_EQUAL_HEX8(0x05, buf[32]);
    // logMessageInterval is an Integer8 (10.6.2.2.14) in twos complement (6.4.2): -3 is 256-3 = 0xFD.
    TEST_ASSERT_EQUAL_HEX8(0xFD, buf[33]);
}

// Every header field survives a build/parse pair with no change, also the extremes of each width.
void test_header_round_trip(void)
{
    protocore_ptp_header h;
    base_header(&h);
    h.message_type = PROTOCORE_PTP_DELAY_RESP;
    h.transport_specific = 0xF;
    h.domain = 17;
    h.flags = 0xBEEF;
    h.correction = -1;
    h.port_number = 0xFFFF;
    h.sequence_id = 0xFFFF;
    h.control = 0x03;
    h.log_interval = -128;

    embed_u8 buf[PROTOCORE_PTP_HEADER_LEN];
    PtpV.build_header_args.buf = buf;
    PtpV.build_header_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_header_args.h = &h;
    PtpV.build_header_args.body_len = 20;
    Ptp.build_header(ptp_work);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_PTP_HEADER_LEN, PtpV.n);

    protocore_ptp_header g;
    PtpV.parse_header_args.s = buf;
    PtpV.parse_header_args.len = EMBED_SIZEOF(buf);
    PtpV.parse_header_args.h = &g;
    Ptp.parse_header(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PTP_DELAY_RESP, g.message_type);
    TEST_ASSERT_EQUAL_UINT8(0xF, g.transport_specific);
    TEST_ASSERT_EQUAL_UINT8(2, g.version);
    TEST_ASSERT_EQUAL_UINT16(54, g.message_length); // 34 + 20
    TEST_ASSERT_EQUAL_UINT8(17, g.domain);
    TEST_ASSERT_EQUAL_HEX16(0xBEEF, g.flags);
    TEST_ASSERT_EQUAL_INT64(-1, g.correction);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CLOCK_ID, g.clock_identity, 8);
    TEST_ASSERT_EQUAL_UINT16(0xFFFF, g.port_number);
    TEST_ASSERT_EQUAL_UINT16(0xFFFF, g.sequence_id);
    TEST_ASSERT_EQUAL_HEX8(0x03, g.control);
    TEST_ASSERT_EQUAL_INT8(-128, g.log_interval);
}

// 802.1AS-2020 Table 11-5 (Values for messageType field):
//
// ```
//   Sync 0x0, Pdelay_Req 0x2, Pdelay_Resp 0x3, Follow_Up 0x8, Pdelay_Resp_Follow_Up 0xA.
// ```
//
// Table 10-8 adds Announce 0xB.
void test_message_type_values(void)
{
    TEST_ASSERT_EQUAL_UINT8(0x0, PROTOCORE_PTP_SYNC);
    TEST_ASSERT_EQUAL_UINT8(0x2, PROTOCORE_PTP_PDELAY_REQ);
    TEST_ASSERT_EQUAL_UINT8(0x3, PROTOCORE_PTP_PDELAY_RESP);
    TEST_ASSERT_EQUAL_UINT8(0x8, PROTOCORE_PTP_FOLLOW_UP);
    TEST_ASSERT_EQUAL_UINT8(0xA, PROTOCORE_PTP_PDELAY_RESP_FOLLOW_UP);
    TEST_ASSERT_EQUAL_UINT8(0xB, PROTOCORE_PTP_ANNOUNCE);
}

// 11.4.2.2: the most significant bit of the message ID field divides the field in half. It is 0 for
// event messages, and 1 for general messages. Table 10-10 puts Delay_Req in the Event class.
// Delay_Resp answers it, and thus is General, as every reply in the request-response pair is.
// 802.1AS publishes no number for either. Thus the test asserts only this class bit for them.
void test_event_and_general_message_classes(void)
{
    TEST_ASSERT_EQUAL_UINT8(0, PROTOCORE_PTP_SYNC & 0x8);
    TEST_ASSERT_EQUAL_UINT8(0, PROTOCORE_PTP_DELAY_REQ & 0x8);
    TEST_ASSERT_EQUAL_UINT8(0, PROTOCORE_PTP_PDELAY_REQ & 0x8);
    TEST_ASSERT_EQUAL_UINT8(0, PROTOCORE_PTP_PDELAY_RESP & 0x8);
    TEST_ASSERT_EQUAL_UINT8(8, PROTOCORE_PTP_FOLLOW_UP & 0x8);
    TEST_ASSERT_EQUAL_UINT8(8, PROTOCORE_PTP_DELAY_RESP & 0x8);
    TEST_ASSERT_EQUAL_UINT8(8, PROTOCORE_PTP_PDELAY_RESP_FOLLOW_UP & 0x8);
    TEST_ASSERT_EQUAL_UINT8(8, PROTOCORE_PTP_ANNOUNCE & 0x8);

    // No two enumerators share a number. Thus a parsed low nibble names one message.
    static const embed_u8 ALL[8] = {PROTOCORE_PTP_SYNC,
                                    PROTOCORE_PTP_DELAY_REQ,
                                    PROTOCORE_PTP_PDELAY_REQ,
                                    PROTOCORE_PTP_PDELAY_RESP,
                                    PROTOCORE_PTP_FOLLOW_UP,
                                    PROTOCORE_PTP_DELAY_RESP,
                                    PROTOCORE_PTP_PDELAY_RESP_FOLLOW_UP,
                                    PROTOCORE_PTP_ANNOUNCE};
    for (embed_word i = 0; i < 8; i++)
    {
        TEST_ASSERT_TRUE(ALL[i] < 0x10);
        for (embed_word j = i + 1; j < 8; j++)
        {
            TEST_ASSERT_NOT_EQUAL_UINT8(ALL[i], ALL[j]);
        }
    }
}

// Message sizes, from the sum of the octet columns of the 802.1AS-2020 tables. 10.6.2.2.5 makes
// messageLength the total octet count of the message:
//
// ```
//   Table 11-8  Sync (twoStep)          34 header + 10 = 44
//   Table 11-10 Follow_Up               34 header + 10 preciseOriginTimestamp = 44 fixed fields
//   Table 11-12 Pdelay_Req              34 + 10 + 10 = 54
//   Table 11-13 Pdelay_Resp             34 + 10 requestReceiptTimestamp + 10 PortIdentity = 54
//   Table 11-14 Pdelay_Resp_Follow_Up   34 + 10 responseOriginTimestamp + 10 PortIdentity = 54
//   Table 10-11 Announce                34 + 10 + 2 + 1 + 1 + 4 + 1 + 8 + 2 + 1 = 64
// ```
//
// Delay_Req and Delay_Resp are not in 802.1AS. The test asserts only that their lengths equal those
// of the messages above with the same shape. Delay_Req carries one Timestamp, as Sync does.
// Delay_Resp carries a Timestamp plus a PortIdentity, as Pdelay_Resp does.
void test_message_lengths(void)
{
    protocore_ptp_header h;
    base_header(&h);
    protocore_ptp_timestamp ts = {12, 500};
    protocore_ptp_announce a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    a.origin = ts;
    embed_u8 buf[128];

    PtpV.build_sync_args.buf = buf;
    PtpV.build_sync_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_sync_args.h = &h;
    PtpV.build_sync_args.origin = &ts;
    Ptp.build_sync(ptp_work);
    TEST_ASSERT_EQUAL_size_t(44, PtpV.n);
    TEST_ASSERT_EQUAL_UINT16(44, be16(buf + 2));

    PtpV.build_follow_up_args.buf = buf;
    PtpV.build_follow_up_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_follow_up_args.h = &h;
    PtpV.build_follow_up_args.precise = &ts;
    Ptp.build_follow_up(ptp_work);
    TEST_ASSERT_EQUAL_size_t(44, PtpV.n);
    TEST_ASSERT_EQUAL_UINT16(44, be16(buf + 2));

    PtpV.build_pdelay_req_args.buf = buf;
    PtpV.build_pdelay_req_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_req_args.h = &h;
    PtpV.build_pdelay_req_args.origin = &ts;
    Ptp.build_pdelay_req(ptp_work);
    TEST_ASSERT_EQUAL_size_t(54, PtpV.n);
    TEST_ASSERT_EQUAL_UINT16(54, be16(buf + 2));

    PtpV.build_pdelay_resp_args.buf = buf;
    PtpV.build_pdelay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_args.h = &h;
    PtpV.build_pdelay_resp_args.recv = &ts;
    PtpV.build_pdelay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_args.req_port = 7;
    Ptp.build_pdelay_resp(ptp_work);
    TEST_ASSERT_EQUAL_size_t(54, PtpV.n);
    TEST_ASSERT_EQUAL_UINT16(54, be16(buf + 2));

    PtpV.build_pdelay_resp_follow_up_args.buf = buf;
    PtpV.build_pdelay_resp_follow_up_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_follow_up_args.h = &h;
    PtpV.build_pdelay_resp_follow_up_args.origin = &ts;
    PtpV.build_pdelay_resp_follow_up_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_follow_up_args.req_port = 7;
    Ptp.build_pdelay_resp_follow_up(ptp_work);
    TEST_ASSERT_EQUAL_size_t(54, PtpV.n);
    TEST_ASSERT_EQUAL_UINT16(54, be16(buf + 2));

    PtpV.build_announce_args.buf = buf;
    PtpV.build_announce_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_announce_args.h = &h;
    PtpV.build_announce_args.a = &a;
    Ptp.build_announce(ptp_work);
    TEST_ASSERT_EQUAL_size_t(64, PtpV.n);
    TEST_ASSERT_EQUAL_UINT16(64, be16(buf + 2));

    PtpV.build_sync_args.buf = buf;
    PtpV.build_sync_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_sync_args.h = &h;
    PtpV.build_sync_args.origin = &ts;
    Ptp.build_sync(ptp_work);
    const embed_word sync_len = PtpV.n;
    PtpV.build_delay_req_args.buf = buf;
    PtpV.build_delay_req_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_delay_req_args.h = &h;
    PtpV.build_delay_req_args.origin = &ts;
    Ptp.build_delay_req(ptp_work);
    TEST_ASSERT_EQUAL_size_t(sync_len, PtpV.n);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)sync_len, be16(buf + 2));

    PtpV.build_pdelay_resp_args.buf = buf;
    PtpV.build_pdelay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_args.h = &h;
    PtpV.build_pdelay_resp_args.recv = &ts;
    PtpV.build_pdelay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_args.req_port = 7;
    Ptp.build_pdelay_resp(ptp_work);
    const embed_word presp_len = PtpV.n;
    PtpV.build_delay_resp_args.buf = buf;
    PtpV.build_delay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_delay_resp_args.h = &h;
    PtpV.build_delay_resp_args.recv = &ts;
    PtpV.build_delay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_delay_resp_args.req_port = 7;
    Ptp.build_delay_resp(ptp_work);
    TEST_ASSERT_EQUAL_size_t(presp_len, PtpV.n);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)presp_len, be16(buf + 2));
}

// Table 11-8 puts the message's one Timestamp at offset 34, straight after the header, and
// Table 11-10 does the same for Follow_Up. The value written there is the value read back.
void test_timestamp_message_build_and_parse(void)
{
    protocore_ptp_header h;
    base_header(&h);
    protocore_ptp_timestamp ts = {0x0000000012345678ULL, 987654321U};
    embed_u8 buf[64];

    // An entry takes the borrow, and reports on the namespace. Thus the three builders cannot be in
    // one function-pointer table. The loop calls each in its own arm, and compares the results.
    static const embed_u8 TYPES[] = {PROTOCORE_PTP_SYNC, PROTOCORE_PTP_DELAY_REQ, PROTOCORE_PTP_FOLLOW_UP};
    for (embed_word i = 0; i < EMBED_SIZEOF(TYPES) / EMBED_SIZEOF(TYPES[0]); i++)
    {
        if (TYPES[i] == PROTOCORE_PTP_SYNC)
        {
            PtpV.build_sync_args.buf = buf;
            PtpV.build_sync_args.cap = EMBED_SIZEOF(buf);
            PtpV.build_sync_args.h = &h;
            PtpV.build_sync_args.origin = &ts;
            Ptp.build_sync(ptp_work);
        }
        else if (TYPES[i] == PROTOCORE_PTP_DELAY_REQ)
        {
            PtpV.build_delay_req_args.buf = buf;
            PtpV.build_delay_req_args.cap = EMBED_SIZEOF(buf);
            PtpV.build_delay_req_args.h = &h;
            PtpV.build_delay_req_args.origin = &ts;
            Ptp.build_delay_req(ptp_work);
        }
        else
        {
            PtpV.build_follow_up_args.buf = buf;
            PtpV.build_follow_up_args.cap = EMBED_SIZEOF(buf);
            PtpV.build_follow_up_args.h = &h;
            PtpV.build_follow_up_args.precise = &ts;
            Ptp.build_follow_up(ptp_work);
        }
        embed_word n = PtpV.n;
        TEST_ASSERT_EQUAL_size_t(44, n);
        TEST_ASSERT_EQUAL_UINT8(TYPES[i], buf[0] & 0x0F);

        protocore_ptp_timestamp on_wire;
        PtpV.ts_read_args.p = buf + PROTOCORE_PTP_HEADER_LEN;
        PtpV.ts_read_args.ts = &on_wire;
        Ptp.ts_read(ptp_work);
        TEST_ASSERT_EQUAL_UINT64(ts.seconds, on_wire.seconds);
        TEST_ASSERT_EQUAL_UINT32(ts.nanoseconds, on_wire.nanoseconds);

        protocore_ptp_header g;
        protocore_ptp_timestamp got;
        PtpV.parse_timestamp_msg_args.s = buf;
        PtpV.parse_timestamp_msg_args.len = n;
        PtpV.parse_timestamp_msg_args.h = &g;
        PtpV.parse_timestamp_msg_args.ts = &got;
        Ptp.parse_timestamp_msg(ptp_work);
        TEST_ASSERT_TRUE(PtpV.ok);
        TEST_ASSERT_EQUAL_UINT8(TYPES[i], g.message_type);
        TEST_ASSERT_EQUAL_UINT64(ts.seconds, got.seconds);
        TEST_ASSERT_EQUAL_UINT32(ts.nanoseconds, got.nanoseconds);
    }

    // An Announce is not one of the three. Thus the single-timestamp parse must refuse it.
    protocore_ptp_announce a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    PtpV.build_announce_args.buf = buf;
    PtpV.build_announce_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_announce_args.h = &h;
    PtpV.build_announce_args.a = &a;
    Ptp.build_announce(ptp_work);
    embed_word n = PtpV.n;
    protocore_ptp_header g;
    protocore_ptp_timestamp got;
    PtpV.parse_timestamp_msg_args.s = buf;
    PtpV.parse_timestamp_msg_args.len = n;
    PtpV.parse_timestamp_msg_args.h = &g;
    PtpV.parse_timestamp_msg_args.ts = &got;
    Ptp.parse_timestamp_msg(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);
}

// IEEE 1588-2008 Table 30, the Delay_Resp body, is not available. The test asserts the PortIdentity
// structure of 802.1AS-2020 6.4.3.7 after a 10-octet Timestamp, plus a round trip. The structure is
// ClockIdentity Octet8, then UInteger16 portNumber, first member first and no padding per 6.4.4.5.
// Table 11-13 publishes exactly that pair at offsets 34 and 44 for Pdelay_Resp.
void test_delay_resp_body(void)
{
    protocore_ptp_header h;
    base_header(&h);
    protocore_ptp_timestamp t4 = {1000, 250000000U};
    embed_u8 buf[64];
    PtpV.build_delay_resp_args.buf = buf;
    PtpV.build_delay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_delay_resp_args.h = &h;
    PtpV.build_delay_resp_args.recv = &t4;
    PtpV.build_delay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_delay_resp_args.req_port = 0x0007;
    Ptp.build_delay_resp(ptp_work);
    embed_word n = PtpV.n;
    TEST_ASSERT_EQUAL_size_t(54, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ_ID, buf + 44, 8);
    TEST_ASSERT_EQUAL_UINT16(0x0007, be16(buf + 52));

    protocore_ptp_header g;
    protocore_ptp_delay_resp out;
    PtpV.parse_delay_resp_args.s = buf;
    PtpV.parse_delay_resp_args.len = n;
    PtpV.parse_delay_resp_args.h = &g;
    PtpV.parse_delay_resp_args.out = &out;
    Ptp.parse_delay_resp(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PTP_DELAY_RESP, g.message_type);
    TEST_ASSERT_EQUAL_UINT64(1000, out.receive.seconds);
    TEST_ASSERT_EQUAL_UINT32(250000000U, out.receive.nanoseconds);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ_ID, out.req_clock_id, 8);
    TEST_ASSERT_EQUAL_UINT16(0x0007, out.req_port);

    protocore_ptp_timestamp ts = {0, 0};
    PtpV.build_sync_args.buf = buf;
    PtpV.build_sync_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_sync_args.h = &h;
    PtpV.build_sync_args.origin = &ts;
    Ptp.build_sync(ptp_work);
    embed_word sn = PtpV.n;
    PtpV.parse_delay_resp_args.s = buf;
    PtpV.parse_delay_resp_args.len = sn;
    PtpV.parse_delay_resp_args.h = &g;
    PtpV.parse_delay_resp_args.out = &out;
    Ptp.parse_delay_resp(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);
}

// Table 11-12: a Pdelay_Req is header(34) + reserved(10) at offset 34 + reserved(10) at offset 44.
// 11.4.1: reserved fields go out with all bits of the field 0. Table 11-13 and Table 11-14 put
// requestReceiptTimestamp / responseOriginTimestamp at offset 34, and requestingPortIdentity at
// offset 44. 11.4.6.2.2 / 11.4.7.2.2 make that identity the sourcePortIdentity of the Pdelay_Req
// that the message answers.
void test_peer_delay_messages(void)
{
    protocore_ptp_header h;
    base_header(&h);
    embed_u8 buf[64];

    protocore_ptp_timestamp origin = {0, 0};
    PtpV.build_pdelay_req_args.buf = buf;
    PtpV.build_pdelay_req_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_req_args.h = &h;
    PtpV.build_pdelay_req_args.origin = &origin;
    Ptp.build_pdelay_req(ptp_work);
    embed_word n = PtpV.n;
    TEST_ASSERT_EQUAL_size_t(54, n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PTP_PDELAY_REQ, buf[0] & 0x0F);
    for (embed_word i = 44; i < 54; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, buf[i]);
    }
    protocore_ptp_header g;
    protocore_ptp_timestamp got;
    PtpV.parse_pdelay_req_args.s = buf;
    PtpV.parse_pdelay_req_args.len = n;
    PtpV.parse_pdelay_req_args.h = &g;
    PtpV.parse_pdelay_req_args.ts = &got;
    Ptp.parse_pdelay_req(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PTP_PDELAY_REQ, g.message_type);

    protocore_ptp_timestamp t2 = {5, 6};
    PtpV.build_pdelay_resp_args.buf = buf;
    PtpV.build_pdelay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_args.h = &h;
    PtpV.build_pdelay_resp_args.recv = &t2;
    PtpV.build_pdelay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_args.req_port = 0x0042;
    Ptp.build_pdelay_resp(ptp_work);
    n = PtpV.n;
    TEST_ASSERT_EQUAL_size_t(54, n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PTP_PDELAY_RESP, buf[0] & 0x0F);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ_ID, buf + 44, 8);
    TEST_ASSERT_EQUAL_UINT16(0x0042, be16(buf + 52));
    protocore_ptp_pdelay_resp pr;
    PtpV.parse_pdelay_resp_args.s = buf;
    PtpV.parse_pdelay_resp_args.len = n;
    PtpV.parse_pdelay_resp_args.h = &g;
    PtpV.parse_pdelay_resp_args.out = &pr;
    Ptp.parse_pdelay_resp(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_UINT64(5, pr.timestamp.seconds);
    TEST_ASSERT_EQUAL_UINT32(6, pr.timestamp.nanoseconds);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ_ID, pr.req_clock_id, 8);
    TEST_ASSERT_EQUAL_UINT16(0x0042, pr.req_port);

    // 0x3 and 0xA are different messages. Thus neither parse accepts the other's frame.
    PtpV.parse_pdelay_resp_follow_up_args.s = buf;
    PtpV.parse_pdelay_resp_follow_up_args.len = n;
    PtpV.parse_pdelay_resp_follow_up_args.h = &g;
    PtpV.parse_pdelay_resp_follow_up_args.out = &pr;
    Ptp.parse_pdelay_resp_follow_up(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);

    protocore_ptp_timestamp t3 = {7, 8};
    PtpV.build_pdelay_resp_follow_up_args.buf = buf;
    PtpV.build_pdelay_resp_follow_up_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_follow_up_args.h = &h;
    PtpV.build_pdelay_resp_follow_up_args.origin = &t3;
    PtpV.build_pdelay_resp_follow_up_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_follow_up_args.req_port = 0x0042;
    Ptp.build_pdelay_resp_follow_up(ptp_work);
    n = PtpV.n;
    TEST_ASSERT_EQUAL_size_t(54, n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PTP_PDELAY_RESP_FOLLOW_UP, buf[0] & 0x0F);
    PtpV.parse_pdelay_resp_follow_up_args.s = buf;
    PtpV.parse_pdelay_resp_follow_up_args.len = n;
    PtpV.parse_pdelay_resp_follow_up_args.h = &g;
    PtpV.parse_pdelay_resp_follow_up_args.out = &pr;
    Ptp.parse_pdelay_resp_follow_up(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_UINT64(7, pr.timestamp.seconds);
    TEST_ASSERT_EQUAL_UINT32(8, pr.timestamp.nanoseconds);
    PtpV.parse_pdelay_resp_args.s = buf;
    PtpV.parse_pdelay_resp_args.len = n;
    PtpV.parse_pdelay_resp_args.h = &g;
    PtpV.parse_pdelay_resp_args.out = &pr;
    Ptp.parse_pdelay_resp(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);
}

// 802.1AS-2020 Table 11-12 sets the Pdelay_Req message at header(34) + reserved(10) at 34 + reserved(10) at 44. Thus
// the message is 54 octets, and the parser refuses a frame of 53.
void test_pdelay_req_frame_is_fifty_four_octets(void)
{
    protocore_ptp_header h;
    base_header(&h);
    protocore_ptp_timestamp origin = {0, 0};
    embed_u8 buf[64];
    PtpV.build_pdelay_req_args.buf = buf;
    PtpV.build_pdelay_req_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_req_args.h = &h;
    PtpV.build_pdelay_req_args.origin = &origin;
    Ptp.build_pdelay_req(ptp_work);
    embed_word n = PtpV.n;
    TEST_ASSERT_EQUAL_size_t(54, n);

    protocore_ptp_header g;
    protocore_ptp_timestamp got;
    PtpV.parse_pdelay_req_args.s = buf;
    PtpV.parse_pdelay_req_args.len = 54;
    PtpV.parse_pdelay_req_args.h = &g;
    PtpV.parse_pdelay_req_args.ts = &got;
    Ptp.parse_pdelay_req(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    for (embed_word len = 0; len < 54; len++)
    {
        PtpV.parse_pdelay_req_args.s = buf;
        PtpV.parse_pdelay_req_args.len = len;
        PtpV.parse_pdelay_req_args.h = &g;
        PtpV.parse_pdelay_req_args.ts = &got;
        Ptp.parse_pdelay_req(ptp_work);
        TEST_ASSERT_FALSE(PtpV.ok);
    }
}

// 802.1AS-2020 Table 10-11 (Announce message fields), octets and offset:
//
// ```
//   header                  34  0
//   reserved                10  34
//   currentUtcOffset        2   44
//   reserved                1   46
//   grandmasterPriority1    1   47
//   grandmasterClockQuality 4   48
//   grandmasterPriority2    1   52
//   grandmasterIdentity     8   53
//   stepsRemoved            2   61
//   timeSource              1   63
// ```
//
// grandmasterClockQuality is a ClockQuality (6.4.3.8): UInteger8 clockClass, Enumeration8
// clockAccuracy, UInteger16 offsetScaledLogVariance. Thus 48, 49, and 50..51. The gPTP profile
// reserves octets 34..43. IEEE 1588-2008 puts originTimestamp there, and the module writes it. Thus
// the test only does a round trip of those ten octets, and does not pin them to a value.
void test_announce_body_offsets(void)
{
    protocore_ptp_header h;
    base_header(&h);
    protocore_ptp_announce a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    a.origin.seconds = 0x0000AABBCCDDULL;
    a.origin.nanoseconds = 0x11223344U;
    a.utc_offset = 37;
    a.gm_priority1 = 128;
    a.gm_clock_class = 6;
    a.gm_clock_accuracy = 0x21;
    a.gm_variance = 0x436A;
    a.gm_priority2 = 128;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (a.gm_identity), .src = (REQ_ID), .bytes = (8));
    a.steps_removed = 3;
    a.time_source = 0x20;

    embed_u8 buf[80];
    PtpV.build_announce_args.buf = buf;
    PtpV.build_announce_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_announce_args.h = &h;
    PtpV.build_announce_args.a = &a;
    Ptp.build_announce(ptp_work);
    embed_word n = PtpV.n;
    TEST_ASSERT_EQUAL_size_t(64, n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PTP_ANNOUNCE, buf[0] & 0x0F);
    TEST_ASSERT_EQUAL_UINT16(37, be16(buf + 44));
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[46]);
    TEST_ASSERT_EQUAL_HEX8(128, buf[47]);
    TEST_ASSERT_EQUAL_HEX8(6, buf[48]);
    TEST_ASSERT_EQUAL_HEX8(0x21, buf[49]);
    TEST_ASSERT_EQUAL_UINT16(0x436A, be16(buf + 50));
    TEST_ASSERT_EQUAL_HEX8(128, buf[52]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ_ID, buf + 53, 8);
    TEST_ASSERT_EQUAL_UINT16(3, be16(buf + 61));
    TEST_ASSERT_EQUAL_HEX8(0x20, buf[63]);

    protocore_ptp_header g;
    protocore_ptp_announce got;
    PtpV.parse_announce_args.s = buf;
    PtpV.parse_announce_args.len = n;
    PtpV.parse_announce_args.h = &g;
    PtpV.parse_announce_args.out = &got;
    Ptp.parse_announce(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_UINT64(0x0000AABBCCDDULL, got.origin.seconds);
    TEST_ASSERT_EQUAL_UINT32(0x11223344U, got.origin.nanoseconds);
    TEST_ASSERT_EQUAL_INT16(37, got.utc_offset);
    TEST_ASSERT_EQUAL_UINT8(128, got.gm_priority1);
    TEST_ASSERT_EQUAL_UINT8(6, got.gm_clock_class);
    TEST_ASSERT_EQUAL_UINT8(0x21, got.gm_clock_accuracy);
    TEST_ASSERT_EQUAL_UINT16(0x436A, got.gm_variance);
    TEST_ASSERT_EQUAL_UINT8(128, got.gm_priority2);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(REQ_ID, got.gm_identity, 8);
    TEST_ASSERT_EQUAL_UINT16(3, got.steps_removed);
    TEST_ASSERT_EQUAL_UINT8(0x20, got.time_source);
}

// 10.6.3.2.1 gives currentUtcOffset the type Integer16, and 6.4.2 puts signed integers in twos
// complement. Thus -1 is 2^16 - 1 = 0xFFFF over the two octets at offset 44.
void test_announce_utc_offset_is_signed(void)
{
    protocore_ptp_header h;
    base_header(&h);
    protocore_ptp_announce a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    a.utc_offset = -1;
    embed_u8 buf[80];
    PtpV.build_announce_args.buf = buf;
    PtpV.build_announce_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_announce_args.h = &h;
    PtpV.build_announce_args.a = &a;
    Ptp.build_announce(ptp_work);
    embed_word n = PtpV.n;
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[44]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[45]);

    protocore_ptp_header g;
    protocore_ptp_announce got;
    PtpV.parse_announce_args.s = buf;
    PtpV.parse_announce_args.len = n;
    PtpV.parse_announce_args.h = &g;
    PtpV.parse_announce_args.out = &got;
    Ptp.parse_announce(ptp_work);
    TEST_ASSERT_TRUE(PtpV.ok);
    TEST_ASSERT_EQUAL_INT16(-1, got.utc_offset);
}

// 10.6.2.2.4: "For transmitted messages, the value shall be 2". Octet 1 low nibble, Table 10-7.
void test_builders_stamp_version_two(void)
{
    protocore_ptp_header h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    protocore_ptp_timestamp ts = {1, 2};
    protocore_ptp_announce a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    embed_u8 buf[80];

    PtpV.build_sync_args.buf = buf;
    PtpV.build_sync_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_sync_args.h = &h;
    PtpV.build_sync_args.origin = &ts;
    Ptp.build_sync(ptp_work);
    TEST_ASSERT_EQUAL_size_t(44, PtpV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1] & 0x0F);
    PtpV.build_delay_req_args.buf = buf;
    PtpV.build_delay_req_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_delay_req_args.h = &h;
    PtpV.build_delay_req_args.origin = &ts;
    Ptp.build_delay_req(ptp_work);
    TEST_ASSERT_EQUAL_size_t(44, PtpV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1] & 0x0F);
    PtpV.build_follow_up_args.buf = buf;
    PtpV.build_follow_up_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_follow_up_args.h = &h;
    PtpV.build_follow_up_args.precise = &ts;
    Ptp.build_follow_up(ptp_work);
    TEST_ASSERT_EQUAL_size_t(44, PtpV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1] & 0x0F);
    PtpV.build_delay_resp_args.buf = buf;
    PtpV.build_delay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_delay_resp_args.h = &h;
    PtpV.build_delay_resp_args.recv = &ts;
    PtpV.build_delay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_delay_resp_args.req_port = 1;
    Ptp.build_delay_resp(ptp_work);
    TEST_ASSERT_EQUAL_size_t(54, PtpV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1] & 0x0F);
    PtpV.build_pdelay_req_args.buf = buf;
    PtpV.build_pdelay_req_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_req_args.h = &h;
    PtpV.build_pdelay_req_args.origin = &ts;
    Ptp.build_pdelay_req(ptp_work);
    TEST_ASSERT_EQUAL_size_t(54, PtpV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1] & 0x0F);
    PtpV.build_pdelay_resp_args.buf = buf;
    PtpV.build_pdelay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_args.h = &h;
    PtpV.build_pdelay_resp_args.recv = &ts;
    PtpV.build_pdelay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_args.req_port = 1;
    Ptp.build_pdelay_resp(ptp_work);
    TEST_ASSERT_EQUAL_size_t(54, PtpV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1] & 0x0F);
    PtpV.build_pdelay_resp_follow_up_args.buf = buf;
    PtpV.build_pdelay_resp_follow_up_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_follow_up_args.h = &h;
    PtpV.build_pdelay_resp_follow_up_args.origin = &ts;
    PtpV.build_pdelay_resp_follow_up_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_follow_up_args.req_port = 1;
    Ptp.build_pdelay_resp_follow_up(ptp_work);
    TEST_ASSERT_EQUAL_size_t(54, PtpV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1] & 0x0F);
    PtpV.build_announce_args.buf = buf;
    PtpV.build_announce_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_announce_args.h = &h;
    PtpV.build_announce_args.a = &a;
    Ptp.build_announce(ptp_work);
    TEST_ASSERT_EQUAL_size_t(64, PtpV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02, buf[1] & 0x0F);
}

// RFC 5905 sec 8 (docs/learn/rfc/text/rfc5905.txt lines 1597-1604) publishes the two-way exchange
// equations. A is the requester, and B is the responder:
//
// ```
//     T1 = A transmit, T2 = B receive, T3 = B transmit, T4 = A receive
//     theta = T(B) - T(A) = 1/2 * [(T2-T1) + (T3-T4)]
//     delta = T(ABA)      = (T4-T1) - (T3-T2)
// ```
//
// PTP names the same four instants. The instant t1 is the Sync egress at the master, and t2 the
// Sync ingress at the slave. The instant t3 is the Delay_Req egress at the slave, and t4 the
// Delay_Req ingress at the master.
// With the slave as A and the master as B, the Delay_Req is the A-to-B leg, and the Sync is the
// B-to-A leg. The substitution gives:
//
// ```
//     T1 = t3, T2 = t4, T3 = t1, T4 = t2
//     theta = 1/2 * [(t4-t3) + (t1-t2)] = -1/2 * [(t2-t1) - (t4-t3)]
//     delta =        (t2-t3) - (t1-t4)  =        (t2-t1) + (t4-t3)
// ```
//
// theta is master minus slave. Thus offsetFromMaster, which is slave minus master, is -theta. And
// meanPathDelay is half of the round trip:
//
// ```
//     offsetFromMaster = ((t2-t1) - (t4-t3)) / 2
//     meanPathDelay    = ((t2-t1) + (t4-t3)) / 2
// ```
//
// Each case below builds t2 and t4 from a chosen delay d and offset o. Thus the test knows the two
// results before the call:
//
// ```
//     t2 = t1 + d + o and t4 = t3 + d - o give (t2-t1) = d+o and (t4-t3) = d-o, hence
//     offset = ((d+o) - (d-o))/2 = o and delay = ((d+o) + (d-o))/2 = d.
// ```
void test_offset_and_delay_from_the_four_timestamps(void)
{
    struct
    {
        embed_i64 t1, d, o;
    } static const CASES[] = {
        {1000000000LL, 5000LL, 1234000LL},
        {1000000000LL, 5000LL, -1234000LL},
        {0LL, 5000LL, 0LL},
        {0LL, 0LL, 7LL},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        const embed_i64 t1 = CASES[i].t1;
        const embed_i64 t2 = t1 + CASES[i].d + CASES[i].o;
        const embed_i64 t3 = t1 + 2000000LL;
        const embed_i64 t4 = t3 + CASES[i].d - CASES[i].o;
        protocore_ptp_sync s;
        PtpV.compute_args.t1 = t1;
        PtpV.compute_args.t2 = t2;
        PtpV.compute_args.t3 = t3;
        PtpV.compute_args.t4 = t4;
        PtpV.compute_args.out = &s;
        Ptp.compute(ptp_work);
        TEST_ASSERT_EQUAL_INT64(CASES[i].o, s.offset_ns);
        TEST_ASSERT_EQUAL_INT64(CASES[i].d, s.delay_ns);
    }
}

// The same two equations on four literal instants. Thus the arithmetic is visible without the loop:
//
// ```
//   t1 = 1000000000, t2 = 1001239000, t3 = 1002000000, t4 = 1000771000
//   (t2-t1) =  1239000
//   (t4-t3) = -1229000
//   offset  = ( 1239000 - (-1229000)) / 2 = 2468000 / 2 = 1234000
//   delay   = ( 1239000 + (-1229000)) / 2 =   10000 / 2 =    5000
// ```
void test_offset_and_delay_worked_example(void)
{
    protocore_ptp_sync s;
    PtpV.compute_args.t1 = 1000000000LL;
    PtpV.compute_args.t2 = 1001239000LL;
    PtpV.compute_args.t3 = 1002000000LL;
    PtpV.compute_args.t4 = 1000771000LL;
    PtpV.compute_args.out = &s;
    Ptp.compute(ptp_work);
    TEST_ASSERT_EQUAL_INT64(1234000LL, s.offset_ns);
    TEST_ASSERT_EQUAL_INT64(5000LL, s.delay_ns);
}

// 802.1AS-2020 11.1.2, Equation (11-1). The instant t1 is the Pdelay_Req egress, and t2 its
// ingress at the peer. The instant t3 is the Pdelay_Resp egress at the peer, and t4 its ingress:
//
// ```
//     D = ((t4 - t1) - (t3 - t2)) / 2
// With t2 = t1 + d + o and t4 = t3 + d - o for any peer offset o:
//     (t4 - t1) = t3 + d - o - t1
//     (t3 - t2) = t3 - t1 - d - o
//     difference = 2d. Thus D = d whatever o is.
// ```
void test_peer_link_delay_is_independent_of_the_peer_offset(void)
{
    const embed_i64 d = 7500LL;
    const embed_i64 t1 = 0LL;
    const embed_i64 t3 = 3500000LL;

    const embed_i64 o1 = 3000000LL;
    PtpV.compute_link_delay_args.t1 = t1;
    PtpV.compute_link_delay_args.t2 = t1 + d + o1;
    PtpV.compute_link_delay_args.t3 = t3;
    PtpV.compute_link_delay_args.t4 = t3 + d - o1;
    Ptp.compute_link_delay(ptp_work);
    TEST_ASSERT_EQUAL_INT64(d, PtpV.value);

    const embed_i64 o2 = -12345678LL;
    PtpV.compute_link_delay_args.t1 = t1;
    PtpV.compute_link_delay_args.t2 = t1 + d + o2;
    PtpV.compute_link_delay_args.t3 = t3;
    PtpV.compute_link_delay_args.t4 = t3 + d - o2;
    Ptp.compute_link_delay(ptp_work);
    TEST_ASSERT_EQUAL_INT64(d, PtpV.value);

    PtpV.compute_link_delay_args.t1 = t1;
    PtpV.compute_link_delay_args.t2 = t1 + d;
    PtpV.compute_link_delay_args.t3 = t3;
    PtpV.compute_link_delay_args.t4 = t3 + d;
    Ptp.compute_link_delay(ptp_work);
    TEST_ASSERT_EQUAL_INT64(d, PtpV.value);
}

// A buffer one octet short of the message the table fixes cannot hold it, in either direction, and
// a null pointer is not a buffer.
void test_short_buffers_are_refused(void)
{
    protocore_ptp_header h;
    base_header(&h);
    protocore_ptp_timestamp ts = {1, 2};
    protocore_ptp_announce a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    embed_u8 buf[80];

    PtpV.build_header_args.buf = buf;
    PtpV.build_header_args.cap = 33;
    PtpV.build_header_args.h = &h;
    PtpV.build_header_args.body_len = 0;
    Ptp.build_header(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_header_args.buf = EMBED_NULL;
    PtpV.build_header_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_header_args.h = &h;
    PtpV.build_header_args.body_len = 0;
    Ptp.build_header(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_header_args.buf = buf;
    PtpV.build_header_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_header_args.h = EMBED_NULL;
    PtpV.build_header_args.body_len = 0;
    Ptp.build_header(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_sync_args.buf = buf;
    PtpV.build_sync_args.cap = 43;
    PtpV.build_sync_args.h = &h;
    PtpV.build_sync_args.origin = &ts;
    Ptp.build_sync(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_delay_req_args.buf = buf;
    PtpV.build_delay_req_args.cap = 43;
    PtpV.build_delay_req_args.h = &h;
    PtpV.build_delay_req_args.origin = &ts;
    Ptp.build_delay_req(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_follow_up_args.buf = buf;
    PtpV.build_follow_up_args.cap = 43;
    PtpV.build_follow_up_args.h = &h;
    PtpV.build_follow_up_args.precise = &ts;
    Ptp.build_follow_up(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_delay_resp_args.buf = buf;
    PtpV.build_delay_resp_args.cap = 53;
    PtpV.build_delay_resp_args.h = &h;
    PtpV.build_delay_resp_args.recv = &ts;
    PtpV.build_delay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_delay_resp_args.req_port = 1;
    Ptp.build_delay_resp(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_delay_resp_args.buf = buf;
    PtpV.build_delay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_delay_resp_args.h = &h;
    PtpV.build_delay_resp_args.recv = &ts;
    PtpV.build_delay_resp_args.req_clock_id = EMBED_NULL;
    PtpV.build_delay_resp_args.req_port = 1;
    Ptp.build_delay_resp(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_pdelay_req_args.buf = buf;
    PtpV.build_pdelay_req_args.cap = 53;
    PtpV.build_pdelay_req_args.h = &h;
    PtpV.build_pdelay_req_args.origin = &ts;
    Ptp.build_pdelay_req(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_pdelay_resp_args.buf = buf;
    PtpV.build_pdelay_resp_args.cap = 53;
    PtpV.build_pdelay_resp_args.h = &h;
    PtpV.build_pdelay_resp_args.recv = &ts;
    PtpV.build_pdelay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_args.req_port = 1;
    Ptp.build_pdelay_resp(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_pdelay_resp_follow_up_args.buf = buf;
    PtpV.build_pdelay_resp_follow_up_args.cap = 53;
    PtpV.build_pdelay_resp_follow_up_args.h = &h;
    PtpV.build_pdelay_resp_follow_up_args.origin = &ts;
    PtpV.build_pdelay_resp_follow_up_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_follow_up_args.req_port = 1;
    Ptp.build_pdelay_resp_follow_up(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);
    PtpV.build_announce_args.buf = buf;
    PtpV.build_announce_args.cap = 63;
    PtpV.build_announce_args.h = &h;
    PtpV.build_announce_args.a = &a;
    Ptp.build_announce(ptp_work);
    TEST_ASSERT_EQUAL_size_t(0, PtpV.n);

    protocore_ptp_header g;
    protocore_ptp_timestamp got;
    protocore_ptp_delay_resp dr;
    protocore_ptp_announce an;
    protocore_ptp_pdelay_resp pr;

    PtpV.parse_header_args.s = buf;
    PtpV.parse_header_args.len = 33;
    PtpV.parse_header_args.h = &g;
    Ptp.parse_header(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);
    PtpV.parse_header_args.s = EMBED_NULL;
    PtpV.parse_header_args.len = 34;
    PtpV.parse_header_args.h = &g;
    Ptp.parse_header(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);

    PtpV.build_sync_args.buf = buf;
    PtpV.build_sync_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_sync_args.h = &h;
    PtpV.build_sync_args.origin = &ts;
    Ptp.build_sync(ptp_work);
    embed_word n = PtpV.n;
    PtpV.parse_timestamp_msg_args.s = buf;
    PtpV.parse_timestamp_msg_args.len = n - 1;
    PtpV.parse_timestamp_msg_args.h = &g;
    PtpV.parse_timestamp_msg_args.ts = &got;
    Ptp.parse_timestamp_msg(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);

    PtpV.build_delay_resp_args.buf = buf;
    PtpV.build_delay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_delay_resp_args.h = &h;
    PtpV.build_delay_resp_args.recv = &ts;
    PtpV.build_delay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_delay_resp_args.req_port = 1;
    Ptp.build_delay_resp(ptp_work);
    n = PtpV.n;
    PtpV.parse_delay_resp_args.s = buf;
    PtpV.parse_delay_resp_args.len = n - 1;
    PtpV.parse_delay_resp_args.h = &g;
    PtpV.parse_delay_resp_args.out = &dr;
    Ptp.parse_delay_resp(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);

    PtpV.build_announce_args.buf = buf;
    PtpV.build_announce_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_announce_args.h = &h;
    PtpV.build_announce_args.a = &a;
    Ptp.build_announce(ptp_work);
    n = PtpV.n;
    PtpV.parse_announce_args.s = buf;
    PtpV.parse_announce_args.len = n - 1;
    PtpV.parse_announce_args.h = &g;
    PtpV.parse_announce_args.out = &an;
    Ptp.parse_announce(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);

    PtpV.build_pdelay_resp_args.buf = buf;
    PtpV.build_pdelay_resp_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_args.h = &h;
    PtpV.build_pdelay_resp_args.recv = &ts;
    PtpV.build_pdelay_resp_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_args.req_port = 1;
    Ptp.build_pdelay_resp(ptp_work);
    n = PtpV.n;
    PtpV.parse_pdelay_resp_args.s = buf;
    PtpV.parse_pdelay_resp_args.len = n - 1;
    PtpV.parse_pdelay_resp_args.h = &g;
    PtpV.parse_pdelay_resp_args.out = &pr;
    Ptp.parse_pdelay_resp(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);

    PtpV.build_pdelay_resp_follow_up_args.buf = buf;
    PtpV.build_pdelay_resp_follow_up_args.cap = EMBED_SIZEOF(buf);
    PtpV.build_pdelay_resp_follow_up_args.h = &h;
    PtpV.build_pdelay_resp_follow_up_args.origin = &ts;
    PtpV.build_pdelay_resp_follow_up_args.req_clock_id = REQ_ID;
    PtpV.build_pdelay_resp_follow_up_args.req_port = 1;
    Ptp.build_pdelay_resp_follow_up(ptp_work);
    n = PtpV.n;
    PtpV.parse_pdelay_resp_follow_up_args.s = buf;
    PtpV.parse_pdelay_resp_follow_up_args.len = n - 1;
    PtpV.parse_pdelay_resp_follow_up_args.h = &g;
    PtpV.parse_pdelay_resp_follow_up_args.out = &pr;
    Ptp.parse_pdelay_resp_follow_up(ptp_work);
    TEST_ASSERT_FALSE(PtpV.ok);
}

// IANA Service Name and Transport Protocol Port Number Registry, entries registered 2010-07-27:
//
// ```
//   ptp-event   319 udp  PTP Event
//   ptp-general 320 udp  PTP General
// ```
void test_transport_ports(void)
{
    TEST_ASSERT_EQUAL_UINT16(319, PROTOCORE_PTP_EVENT_PORT);
    TEST_ASSERT_EQUAL_UINT16(320, PROTOCORE_PTP_GENERAL_PORT);
}

/** @brief The octets of the longest message, an Announce. */
#define PTP_LONGEST (PROTOCORE_PTP_HEADER_LEN + 30u)

/** @brief The values of the messageType field, which has four bits. */
#define PTP_MESSAGE_TYPES 16u

/** @brief The entries that build a message, in the order of build_one. */
#define PTP_BUILDERS 8u

/** @brief The entries that parse a message, in the order of parse_one. */
#define PTP_PARSERS 6u

// Builds message @p kind and returns its length. @p body is the timestamp, or the body of the Announce for kind 7.
static embed_word build_one(unsigned kind, embed_u8 *buf, const protocore_ptp_header *h, const void *body,
                            const embed_u8 *id)
{
    PtpV.n = PTP_LONGEST + 1u;
    switch (kind)
    {
    case 0u:
        PtpV.build_sync_args = (PtpBuildSyncArgs){.buf = buf, .cap = PTP_LONGEST, .h = h, .origin = body};
        Ptp.build_sync(ptp_work);
        break;
    case 1u:
        PtpV.build_delay_req_args = (PtpBuildDelayReqArgs){.buf = buf, .cap = PTP_LONGEST, .h = h, .origin = body};
        Ptp.build_delay_req(ptp_work);
        break;
    case 2u:
        PtpV.build_follow_up_args = (PtpBuildFollowUpArgs){.buf = buf, .cap = PTP_LONGEST, .h = h, .precise = body};
        Ptp.build_follow_up(ptp_work);
        break;
    case 3u:
        PtpV.build_pdelay_req_args = (PtpBuildPdelayReqArgs){.buf = buf, .cap = PTP_LONGEST, .h = h, .origin = body};
        Ptp.build_pdelay_req(ptp_work);
        break;
    case 4u:
        PtpV.build_delay_resp_args = (PtpBuildDelayRespArgs){
            .buf = buf, .cap = PTP_LONGEST, .h = h, .recv = body, .req_clock_id = id, .req_port = 1u};
        Ptp.build_delay_resp(ptp_work);
        break;
    case 5u:
        PtpV.build_pdelay_resp_args = (PtpBuildPdelayRespArgs){
            .buf = buf, .cap = PTP_LONGEST, .h = h, .recv = body, .req_clock_id = id, .req_port = 1u};
        Ptp.build_pdelay_resp(ptp_work);
        break;
    case 6u:
        PtpV.build_pdelay_resp_follow_up_args = (PtpBuildPdelayRespFollowUpArgs){
            .buf = buf, .cap = PTP_LONGEST, .h = h, .origin = body, .req_clock_id = id, .req_port = 1u};
        Ptp.build_pdelay_resp_follow_up(ptp_work);
        break;
    default:
        PtpV.build_announce_args = (PtpBuildAnnounceArgs){.buf = buf, .cap = PTP_LONGEST, .h = h, .a = body};
        Ptp.build_announce(ptp_work);
        break;
    }
    return PtpV.n;
}

// Parses @p len octets of @p s with entry @p kind. A clear @p out gives the entry no place for the body.
static embed_bool parse_one(unsigned kind, const embed_u8 *s, embed_word len, protocore_ptp_header *h, embed_bool out)
{
    static protocore_ptp_timestamp ts;
    static protocore_ptp_delay_resp delay;
    static protocore_ptp_pdelay_resp pdelay;
    static protocore_ptp_announce announce;
    PtpV.ok = EMBED_TRUE;
    switch (kind)
    {
    case 0u:
        PtpV.parse_timestamp_msg_args =
            (PtpParseTimestampMsgArgs){.s = s, .len = len, .h = h, .ts = out ? &ts : EMBED_NULL};
        Ptp.parse_timestamp_msg(ptp_work);
        break;
    case 1u:
        PtpV.parse_delay_resp_args =
            (PtpParseDelayRespArgs){.s = s, .len = len, .h = h, .out = out ? &delay : EMBED_NULL};
        Ptp.parse_delay_resp(ptp_work);
        break;
    case 2u:
        PtpV.parse_pdelay_req_args = (PtpParsePdelayReqArgs){.s = s, .len = len, .h = h, .ts = out ? &ts : EMBED_NULL};
        Ptp.parse_pdelay_req(ptp_work);
        break;
    case 3u:
        PtpV.parse_pdelay_resp_args =
            (PtpParsePdelayRespArgs){.s = s, .len = len, .h = h, .out = out ? &pdelay : EMBED_NULL};
        Ptp.parse_pdelay_resp(ptp_work);
        break;
    case 4u:
        PtpV.parse_pdelay_resp_follow_up_args =
            (PtpParsePdelayRespFollowUpArgs){.s = s, .len = len, .h = h, .out = out ? &pdelay : EMBED_NULL};
        Ptp.parse_pdelay_resp_follow_up(ptp_work);
        break;
    default:
        PtpV.parse_announce_args =
            (PtpParseAnnounceArgs){.s = s, .len = len, .h = h, .out = out ? &announce : EMBED_NULL};
        Ptp.parse_announce(ptp_work);
        break;
    }
    return PtpV.ok;
}

// A builder with no buffer, no header or no body gives no message. A header with version 0 gives a message of
// version 2. Kinds 4 to 6 name the port that asked, and need its clock identity.
void test_each_builder_refuses_an_absent_operand(void)
{
    protocore_ptp_header h;
    base_header(&h);
    const protocore_ptp_timestamp ts = {.seconds = 1u, .nanoseconds = 2u};
    const protocore_ptp_announce announce = {.gm_priority1 = 1u};
    embed_u8 buf[PTP_LONGEST];
    for (unsigned kind = 0u; kind < PTP_BUILDERS; kind++)
    {
        const void *const body = kind == PTP_BUILDERS - 1u ? (const void *)&announce : (const void *)&ts;
        h.version = 0u;
        const embed_word length = build_one(kind, buf, &h, body, REQ_ID);
        TEST_ASSERT_EQUAL_size_t(be16(buf + 2), length);
        TEST_ASSERT_EQUAL_HEX8(2u, buf[1]);
        h.version = 3u;
        TEST_ASSERT_EQUAL_size_t(length, build_one(kind, buf, &h, body, REQ_ID));
        TEST_ASSERT_EQUAL_HEX8(3u, buf[1]);
        TEST_ASSERT_EQUAL_size_t(0u, build_one(kind, EMBED_NULL, &h, body, REQ_ID));
        TEST_ASSERT_EQUAL_size_t(0u, build_one(kind, buf, EMBED_NULL, body, REQ_ID));
        TEST_ASSERT_EQUAL_size_t(0u, build_one(kind, buf, &h, EMBED_NULL, REQ_ID));
        const embed_bool names_port = (embed_bool)(kind >= 4u && kind <= 6u);
        TEST_ASSERT_EQUAL_size_t(names_port ? 0u : length, build_one(kind, buf, &h, body, EMBED_NULL));
    }
}

// Each parser takes its own message types and no other one. It refuses each length below its message, an absent
// message, an absent header and an absent place for the body.
void test_each_parser_refuses_other_types_and_short_messages(void)
{
    static const embed_u16 TYPES[PTP_PARSERS] = {(1u << PROTOCORE_PTP_SYNC) | (1u << PROTOCORE_PTP_DELAY_REQ) |
                                                     (1u << PROTOCORE_PTP_FOLLOW_UP),
                                                 1u << PROTOCORE_PTP_DELAY_RESP,
                                                 1u << PROTOCORE_PTP_PDELAY_REQ,
                                                 1u << PROTOCORE_PTP_PDELAY_RESP,
                                                 1u << PROTOCORE_PTP_PDELAY_RESP_FOLLOW_UP,
                                                 1u << PROTOCORE_PTP_ANNOUNCE};
    static const embed_word LENGTHS[PTP_PARSERS] = {44u, 54u, 54u, 54u, 54u, 64u};
    embed_u8 buf[PTP_LONGEST] = {0u, 2u};
    protocore_ptp_header h;
    for (unsigned kind = 0u; kind < PTP_PARSERS; kind++)
    {
        for (unsigned type = 0u; type < PTP_MESSAGE_TYPES; type++)
        {
            // Explicit cast narrows a type below 16
            buf[0] = (embed_u8)type;
            const embed_bool own = (embed_bool)(((TYPES[kind] >> type) & 1u) != 0u);
            TEST_ASSERT_EQUAL(own, parse_one(kind, buf, EMBED_SIZEOF(buf), &h, EMBED_TRUE));
            for (embed_word len = 0u; own && len < EMBED_SIZEOF(buf); len++)
            {
                TEST_ASSERT_EQUAL(len >= LENGTHS[kind], parse_one(kind, buf, len, &h, EMBED_TRUE));
            }
            TEST_ASSERT_FALSE(parse_one(kind, buf, EMBED_SIZEOF(buf), &h, EMBED_FALSE));
            TEST_ASSERT_FALSE(parse_one(kind, buf, EMBED_SIZEOF(buf), EMBED_NULL, EMBED_TRUE));
            TEST_ASSERT_FALSE(parse_one(kind, EMBED_NULL, EMBED_SIZEOF(buf), &h, EMBED_TRUE));
        }
    }
}

// The slave math with no place for the result does nothing.
void test_the_slave_math_needs_a_place_for_its_result(void)
{
    PtpV.compute_args = (PtpComputeArgs){.t1 = 1, .t2 = 2, .t3 = 3, .t4 = 4, .out = EMBED_NULL};
    Ptp.compute(ptp_work);
    protocore_ptp_sync out = {.offset_ns = 7, .delay_ns = 7};
    PtpV.compute_args.out = &out;
    Ptp.compute(ptp_work);
    TEST_ASSERT_EQUAL_INT64(0, out.offset_ns);
    TEST_ASSERT_EQUAL_INT64(1, out.delay_ns);
}
