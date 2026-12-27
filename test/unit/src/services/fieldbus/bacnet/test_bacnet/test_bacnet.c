// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the BACnet/IP BVLC + NPDU + APDU codec (services/fieldbus/bacnet/bacnet.h).
//
// Each device on a network answers a Who-Is that goes to each network. ASHRAE 135 gives its twelve octets, and the case
// test_global_broadcast_who_is_datagram compares them. Annex J has the BVLL header: 0x81, Original-Broadcast-NPDU, and
// the length of the whole BVLL. Clause 6 has the NPDU: version 1, the destination bit, DNET 0xFFFF, DLEN 0 and the hop
// count. Clause 21 has the APDU of an unconfirmed request.
//
// The suite computes each tag octet from the layout of clause 20.2.1.3. The tag number is in bits 7..4, the class in
// bit 3, and the length in bits 2..0.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/bacnet/bacnet.h"

#include <unity.h>

static embed_u8 bacnet_work[16]; // the borrow an entry takes; Bacnet never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Clause 6.2.2 NPCI control bits and Annex J's BVLC constants.
void test_published_constants(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x81u, BVLC_TYPE_BIP);
    TEST_ASSERT_EQUAL_INT(4, BVLC_HEADER_SIZE);
    TEST_ASSERT_EQUAL_HEX8(0x0Au, BVLC_FUNC_ORIGINAL_UNICAST);
    TEST_ASSERT_EQUAL_HEX8(0x0Bu, BVLC_FUNC_ORIGINAL_BROADCAST);
    TEST_ASSERT_EQUAL_HEX8(0x01u, NPDU_VERSION);
    TEST_ASSERT_EQUAL_HEX8(0x80u, NPCI_NETWORK_MSG);
    TEST_ASSERT_EQUAL_HEX8(0x20u, NPCI_DEST_PRESENT);
    TEST_ASSERT_EQUAL_HEX8(0x08u, NPCI_SRC_PRESENT);
    TEST_ASSERT_EQUAL_HEX8(0x04u, NPCI_EXPECTING_REPLY);
    TEST_ASSERT_EQUAL_HEX8(0x03u, NPCI_PRIORITY_MASK);
    // The device / object instance is a 22-bit field. Thus 4194303 is the largest legal one.
    TEST_ASSERT_EQUAL_HEX32(0x3FFFFFu, BACNET_MAX_INSTANCE);
    TEST_ASSERT_EQUAL_UINT32(4194303u, BACNET_MAX_INSTANCE);
}

// The whole datagram, octet by octet:
//
// ```
//   81            BVLC type, BACnet/IP
//   0B            Original-Broadcast-NPDU
//   00 0C         BVLL length 12, big-endian, counting these four octets
//   01            NPDU version
//   20            NPCI: destination present, priority Normal, no reply expected
//   FF FF         DNET 0xFFFF, the global broadcast network
//   00            DLEN 0. Thus no DADR follows: broadcast on the remote network
//   FF            hop count 255
//   10            APDU: PDU type 1 (unconfirmed request) in the high nibble, no flags
//   08            service choice 8 = Who-Is
// ```
void test_global_broadcast_who_is_datagram(void)
{
    static const embed_u8 WANT[12] = {0x81, 0x0B, 0x00, 0x0C, 0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF, 0x10, 0x08};

    embed_u8 apdu[8];
    BacnetV.apdu_build_who_is_args.buf = apdu;
    BacnetV.apdu_build_who_is_args.cap = EMBED_SIZEOF(apdu);
    BacnetV.apdu_build_who_is_args.low_limit = 0;
    BacnetV.apdu_build_who_is_args.high_limit = 0;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_FALSE;
    Bacnet.apdu_build_who_is(bacnet_work);
    embed_word alen = BacnetV.n;
    TEST_ASSERT_EQUAL_size_t(2u, alen);

    embed_u8 npdu[32];
    BacnetV.npdu_build_args.buf = npdu;
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(npdu);
    BacnetV.npdu_build_args.expecting_reply = EMBED_FALSE;
    BacnetV.npdu_build_args.priority = NPDU_PRIO_NORMAL;
    BacnetV.npdu_build_args.has_dest = EMBED_TRUE;
    BacnetV.npdu_build_args.dnet = 0xFFFFu;
    BacnetV.npdu_build_args.dadr = EMBED_NULL;
    BacnetV.npdu_build_args.dadr_len = 0;
    BacnetV.npdu_build_args.hop_count = 255;
    BacnetV.npdu_build_args.apdu = apdu;
    BacnetV.npdu_build_args.apdu_len = alen;
    Bacnet.npdu_build(bacnet_work);
    embed_word nlen = BacnetV.n;
    TEST_ASSERT_EQUAL_size_t(8u, nlen);

    embed_u8 frame[64];
    BacnetV.bvlc_build_args.buf = frame;
    BacnetV.bvlc_build_args.cap = EMBED_SIZEOF(frame);
    BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_BROADCAST;
    BacnetV.bvlc_build_args.npdu = npdu;
    BacnetV.bvlc_build_args.npdu_len = nlen;
    Bacnet.bvlc_build(bacnet_work);
    embed_word flen = BacnetV.n;
    TEST_ASSERT_EQUAL_size_t(12u, flen);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, frame, 12);
}

// The BVLL length counts the 4-octet header itself. Thus parsing it back gives the NPDU slice.
void test_bvlc_length_covers_the_whole_bvll(void)
{
    static const embed_u8 NPDU[6] = {0x01, 0x00, 0x10, 0x08, 0xAA, 0xBB};
    embed_u8 frame[32];
    BacnetV.bvlc_build_args.buf = frame;
    BacnetV.bvlc_build_args.cap = EMBED_SIZEOF(frame);
    BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_UNICAST;
    BacnetV.bvlc_build_args.npdu = NPDU;
    BacnetV.bvlc_build_args.npdu_len = EMBED_SIZEOF(NPDU);
    Bacnet.bvlc_build(bacnet_work);
    embed_word n = BacnetV.n;
    TEST_ASSERT_EQUAL_size_t(10u, n);
    TEST_ASSERT_EQUAL_HEX8(0x00u, frame[2]); // 10 = 0x000A, big-endian
    TEST_ASSERT_EQUAL_HEX8(0x0Au, frame[3]);

    embed_u8 function = 0;
    const embed_u8 *slice = EMBED_NULL;
    embed_word slice_len = 0;
    BacnetV.bvlc_parse_args.buf = frame;
    BacnetV.bvlc_parse_args.len = n;
    BacnetV.bvlc_parse_args.function = &function;
    BacnetV.bvlc_parse_args.npdu = &slice;
    BacnetV.bvlc_parse_args.npdu_len = &slice_len;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_HEX8(BVLC_FUNC_ORIGINAL_UNICAST, function);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(NPDU), slice_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NPDU, slice, EMBED_SIZEOF(NPDU));

    // The parse cuts a datagram longer than the declared BVLL to that length, and drops the rest.
    embed_u8 padded[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (padded), .src = (frame), .bytes = (n));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (padded + n), .val = (embed_u8)(0x77), .bytes = (8));
    BacnetV.bvlc_parse_args.buf = padded;
    BacnetV.bvlc_parse_args.len = n + 8;
    BacnetV.bvlc_parse_args.function = &function;
    BacnetV.bvlc_parse_args.npdu = &slice;
    BacnetV.bvlc_parse_args.npdu_len = &slice_len;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(NPDU), slice_len);
}

// A BVLL that is not BACnet/IP, or whose length lies, is refused.
void test_bvlc_refusals(void)
{
    embed_u8 frame[8] = {0x81, 0x0A, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08};
    embed_u8 function;
    const embed_u8 *slice;
    embed_word slice_len;

    frame[0] = 0x82; // not the BACnet/IP type
    BacnetV.bvlc_parse_args.buf = frame;
    BacnetV.bvlc_parse_args.len = EMBED_SIZEOF(frame);
    BacnetV.bvlc_parse_args.function = &function;
    BacnetV.bvlc_parse_args.npdu = &slice;
    BacnetV.bvlc_parse_args.npdu_len = &slice_len;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
    frame[0] = 0x81;

    frame[3] = 0x03; // a length below the header size cannot be right
    BacnetV.bvlc_parse_args.buf = frame;
    BacnetV.bvlc_parse_args.len = EMBED_SIZEOF(frame);
    BacnetV.bvlc_parse_args.function = &function;
    BacnetV.bvlc_parse_args.npdu = &slice;
    BacnetV.bvlc_parse_args.npdu_len = &slice_len;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    frame[3] = 0x40; // a length larger than what arrived
    BacnetV.bvlc_parse_args.buf = frame;
    BacnetV.bvlc_parse_args.len = EMBED_SIZEOF(frame);
    BacnetV.bvlc_parse_args.function = &function;
    BacnetV.bvlc_parse_args.npdu = &slice;
    BacnetV.bvlc_parse_args.npdu_len = &slice_len;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    BacnetV.bvlc_parse_args.buf = frame;
    BacnetV.bvlc_parse_args.len = 3;
    BacnetV.bvlc_parse_args.function = &function;
    BacnetV.bvlc_parse_args.npdu = &slice;
    BacnetV.bvlc_parse_args.npdu_len = &slice_len;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
    BacnetV.bvlc_parse_args.buf = EMBED_NULL;
    BacnetV.bvlc_parse_args.len = EMBED_SIZEOF(frame);
    BacnetV.bvlc_parse_args.function = &function;
    BacnetV.bvlc_parse_args.npdu = &slice;
    BacnetV.bvlc_parse_args.npdu_len = &slice_len;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    embed_u8 out[8];
    BacnetV.bvlc_build_args.buf = out;
    BacnetV.bvlc_build_args.cap = 5;
    BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_UNICAST;
    BacnetV.bvlc_build_args.npdu = frame;
    BacnetV.bvlc_build_args.npdu_len = 4;
    Bacnet.bvlc_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n); // 4+4 > 5
    BacnetV.bvlc_build_args.buf = EMBED_NULL;
    BacnetV.bvlc_build_args.cap = EMBED_SIZEOF(out);
    BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_UNICAST;
    BacnetV.bvlc_build_args.npdu = frame;
    BacnetV.bvlc_build_args.npdu_len = 4;
    Bacnet.bvlc_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.bvlc_build_args.buf = out;
    BacnetV.bvlc_build_args.cap = EMBED_SIZEOF(out);
    BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_UNICAST;
    BacnetV.bvlc_build_args.npdu = EMBED_NULL;
    BacnetV.bvlc_build_args.npdu_len = 4;
    Bacnet.bvlc_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
}

// The NPCI control octet carries the priority in its low two bits and ORs in the flag bits. Thus a
// life-safety message expecting a reply with no destination reads 0x04 | 0x03 = 0x07.
void test_npci_control_octet_is_assembled_from_the_bits(void)
{
    static const embed_u8 APDU[2] = {0x10, 0x08};
    embed_u8 buf[32];

    BacnetV.npdu_build_args.buf = buf;
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(buf);
    BacnetV.npdu_build_args.expecting_reply = EMBED_TRUE;
    BacnetV.npdu_build_args.priority = NPDU_PRIO_LIFE_SAFETY;
    BacnetV.npdu_build_args.has_dest = EMBED_FALSE;
    BacnetV.npdu_build_args.dnet = 0;
    BacnetV.npdu_build_args.dadr = EMBED_NULL;
    BacnetV.npdu_build_args.dadr_len = 0;
    BacnetV.npdu_build_args.hop_count = 0;
    BacnetV.npdu_build_args.apdu = APDU;
    BacnetV.npdu_build_args.apdu_len = EMBED_SIZEOF(APDU);
    Bacnet.npdu_build(bacnet_work);
    embed_word n = BacnetV.n;
    TEST_ASSERT_EQUAL_size_t(4u, n);
    TEST_ASSERT_EQUAL_HEX8(NPDU_VERSION, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x07u, buf[1]);

    BacnetV.npdu_build_args.buf = buf;
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(buf);
    BacnetV.npdu_build_args.expecting_reply = EMBED_FALSE;
    BacnetV.npdu_build_args.priority = NPDU_PRIO_URGENT;
    BacnetV.npdu_build_args.has_dest = EMBED_FALSE;
    BacnetV.npdu_build_args.dnet = 0;
    BacnetV.npdu_build_args.dadr = EMBED_NULL;
    BacnetV.npdu_build_args.dadr_len = 0;
    BacnetV.npdu_build_args.hop_count = 0;
    BacnetV.npdu_build_args.apdu = APDU;
    BacnetV.npdu_build_args.apdu_len = EMBED_SIZEOF(APDU);
    Bacnet.npdu_build(bacnet_work);
    n = BacnetV.n;
    TEST_ASSERT_EQUAL_HEX8(0x01u, buf[1]);

    // Only the low two bits of the priority argument reach the octet.
    BacnetV.npdu_build_args.buf = buf;
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(buf);
    BacnetV.npdu_build_args.expecting_reply = EMBED_FALSE;
    BacnetV.npdu_build_args.priority = 0xFCu;
    BacnetV.npdu_build_args.has_dest = EMBED_FALSE;
    BacnetV.npdu_build_args.dnet = 0;
    BacnetV.npdu_build_args.dadr = EMBED_NULL;
    BacnetV.npdu_build_args.dadr_len = 0;
    BacnetV.npdu_build_args.hop_count = 0;
    BacnetV.npdu_build_args.apdu = APDU;
    BacnetV.npdu_build_args.apdu_len = EMBED_SIZEOF(APDU);
    Bacnet.npdu_build(bacnet_work);
    n = BacnetV.n;
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[1]);
    TEST_ASSERT_EQUAL_size_t(4u, n);
}

// A directed NPDU: DNET, a one-octet DADR, then the hop count, then the APDU.
void test_npdu_with_a_destination_address(void)
{
    static const embed_u8 APDU[2] = {0x10, 0x08};
    static const embed_u8 DADR[1] = {0x0A};
    embed_u8 buf[32];
    BacnetV.npdu_build_args.buf = buf;
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(buf);
    BacnetV.npdu_build_args.expecting_reply = EMBED_TRUE;
    BacnetV.npdu_build_args.priority = NPDU_PRIO_NORMAL;
    BacnetV.npdu_build_args.has_dest = EMBED_TRUE;
    BacnetV.npdu_build_args.dnet = 0x0005u;
    BacnetV.npdu_build_args.dadr = DADR;
    BacnetV.npdu_build_args.dadr_len = 1;
    BacnetV.npdu_build_args.hop_count = 254;
    BacnetV.npdu_build_args.apdu = APDU;
    BacnetV.npdu_build_args.apdu_len = EMBED_SIZEOF(APDU);
    Bacnet.npdu_build(bacnet_work);
    embed_word n = BacnetV.n;
    // version + control + DNET(2) + DLEN(1) + DADR(1) + hop(1) + APDU(2)
    TEST_ASSERT_EQUAL_size_t(9u, n);

    static const embed_u8 WANT[9] = {0x01, 0x24, 0x00, 0x05, 0x01, 0x0A, 0xFE, 0x10, 0x08};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 9);

    NpduInfo info;
    BacnetV.npdu_parse_args.buf = buf;
    BacnetV.npdu_parse_args.len = n;
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_TRUE(info.dest_present);
    TEST_ASSERT_FALSE(info.src_present);
    TEST_ASSERT_FALSE(info.network_message);
    TEST_ASSERT_EQUAL_HEX16(0x0005u, info.dnet);
    TEST_ASSERT_EQUAL_UINT8(254u, info.hop_count);
    TEST_ASSERT_EQUAL_size_t(2u, info.apdu_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(APDU, info.apdu, 2);
}

// Clause 6.2.2 orders the fields DNET/DLEN/DADR, then SNET/SLEN/SADR, then the hop count. A parser
// that reads the hop count before the source fields mistakes SNET's high octet for it and then
// slices the APDU three octets early.
void test_hop_count_follows_the_source_fields(void)
{
    static const embed_u8 NPDU[14] = {
        0x01, 0x28,                   // version, control: destination + source present
        0x00, 0x05, 0x01, 0x0A,       // DNET 5, DLEN 1, DADR 0x0A
        0x00, 0x03, 0x02, 0xAA, 0xBB, // SNET 3, SLEN 2, SADR AA BB
        0xFE,                         // hop count
        0x10, 0x08,                   // APDU
    };
    NpduInfo info;
    BacnetV.npdu_parse_args.buf = NPDU;
    BacnetV.npdu_parse_args.len = EMBED_SIZEOF(NPDU);
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_TRUE(info.dest_present);
    TEST_ASSERT_TRUE(info.src_present);
    TEST_ASSERT_EQUAL_HEX16(0x0005u, info.dnet);
    TEST_ASSERT_EQUAL_HEX16(0x0003u, info.snet);
    TEST_ASSERT_EQUAL_UINT8(0xFEu, info.hop_count);
    TEST_ASSERT_EQUAL_size_t(2u, info.apdu_len);
    TEST_ASSERT_EQUAL_HEX8(0x10u, info.apdu[0]);
    TEST_ASSERT_EQUAL_HEX8(0x08u, info.apdu[1]);
}

// A version octet other than 1 is refused, and addressing that runs off the buffer with it.
void test_npdu_refusals(void)
{
    NpduInfo info;
    static const embed_u8 BAD_VERSION[4] = {0x02, 0x00, 0x10, 0x08};
    BacnetV.npdu_parse_args.buf = BAD_VERSION;
    BacnetV.npdu_parse_args.len = EMBED_SIZEOF(BAD_VERSION);
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    static const embed_u8 SHORT_DEST[4] = {0x01, 0x20, 0x00, 0x05}; // claims a destination, DLEN missing
    BacnetV.npdu_parse_args.buf = SHORT_DEST;
    BacnetV.npdu_parse_args.len = EMBED_SIZEOF(SHORT_DEST);
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    static const embed_u8 LYING_DLEN[6] = {0x01, 0x20, 0x00, 0x05, 0x10, 0xAA}; // DLEN 16, one octet present
    BacnetV.npdu_parse_args.buf = LYING_DLEN;
    BacnetV.npdu_parse_args.len = EMBED_SIZEOF(LYING_DLEN);
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    static const embed_u8 NO_HOP[5] = {0x01, 0x20, 0x00, 0x05, 0x00}; // destination present, hop count missing
    BacnetV.npdu_parse_args.buf = NO_HOP;
    BacnetV.npdu_parse_args.len = EMBED_SIZEOF(NO_HOP);
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    static const embed_u8 SHORT_SRC[6] = {0x01, 0x08, 0x00, 0x03, 0x04, 0xAA}; // SLEN 4, one octet present
    BacnetV.npdu_parse_args.buf = SHORT_SRC;
    BacnetV.npdu_parse_args.len = EMBED_SIZEOF(SHORT_SRC);
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    BacnetV.npdu_parse_args.buf = BAD_VERSION;
    BacnetV.npdu_parse_args.len = 1;
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
    BacnetV.npdu_parse_args.buf = EMBED_NULL;
    BacnetV.npdu_parse_args.len = 4;
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    embed_u8 out[4];
    static const embed_u8 APDU[2] = {0x10, 0x08};
    BacnetV.npdu_build_args.buf = out;
    BacnetV.npdu_build_args.cap = 3;
    BacnetV.npdu_build_args.expecting_reply = EMBED_FALSE;
    BacnetV.npdu_build_args.priority = 0;
    BacnetV.npdu_build_args.has_dest = EMBED_FALSE;
    BacnetV.npdu_build_args.dnet = 0;
    BacnetV.npdu_build_args.dadr = EMBED_NULL;
    BacnetV.npdu_build_args.dadr_len = 0;
    BacnetV.npdu_build_args.hop_count = 0;
    BacnetV.npdu_build_args.apdu = APDU;
    BacnetV.npdu_build_args.apdu_len = 2;
    Bacnet.npdu_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.npdu_build_args.buf = out;
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(out);
    BacnetV.npdu_build_args.expecting_reply = EMBED_FALSE;
    BacnetV.npdu_build_args.priority = 0;
    BacnetV.npdu_build_args.has_dest = EMBED_FALSE;
    BacnetV.npdu_build_args.dnet = 0;
    BacnetV.npdu_build_args.dadr = EMBED_NULL;
    BacnetV.npdu_build_args.dadr_len = 0;
    BacnetV.npdu_build_args.hop_count = 0;
    BacnetV.npdu_build_args.apdu = EMBED_NULL;
    BacnetV.npdu_build_args.apdu_len = 2;
    Bacnet.npdu_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
}

// A network-layer NSDU sets the top NPCI bit, and the parser must report it and not handing the
// payload to an application that would read it as an APDU.
void test_network_layer_message_is_flagged(void)
{
    static const embed_u8 NPDU[4] = {0x01, 0x80, 0x00, 0x01}; // control 0x80, then a network message
    NpduInfo info;
    BacnetV.npdu_parse_args.buf = NPDU;
    BacnetV.npdu_parse_args.len = EMBED_SIZEOF(NPDU);
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_TRUE(info.network_message);
    TEST_ASSERT_FALSE(info.dest_present);
    TEST_ASSERT_EQUAL_size_t(2u, info.apdu_len);
}

// Who-Is with a device-instance range: the limits are context-tagged unsigned integers, minimal
// length. Tag octet = (tag number << 4) | 0x08 for context class | value octet count. Thus tag 0 with
// one octet is 0x09 and tag 1 with one octet is 0x19.
void test_who_is_with_limits_uses_context_tags(void)
{
    embed_u8 buf[16];
    BacnetV.apdu_build_who_is_args.buf = buf;
    BacnetV.apdu_build_who_is_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_who_is_args.low_limit = 1;
    BacnetV.apdu_build_who_is_args.high_limit = 100;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_TRUE;
    Bacnet.apdu_build_who_is(bacnet_work);
    embed_word n = BacnetV.n;
    static const embed_u8 WANT[6] = {0x10, 0x08, 0x09, 0x01, 0x19, 0x64}; // 100 = 0x64
    TEST_ASSERT_EQUAL_size_t(6u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 6);

    // The length field is the octet count. Thus 4194303 = 0x3FFFFF takes three and the tag reads
    // (1 << 4) | 0x08 | 3 = 0x1B. Zero still takes one octet.
    BacnetV.apdu_build_who_is_args.buf = buf;
    BacnetV.apdu_build_who_is_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_who_is_args.low_limit = 0;
    BacnetV.apdu_build_who_is_args.high_limit = BACNET_MAX_INSTANCE;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_TRUE;
    Bacnet.apdu_build_who_is(bacnet_work);
    n = BacnetV.n;
    static const embed_u8 WIDE[8] = {0x10, 0x08, 0x09, 0x00, 0x1B, 0x3F, 0xFF, 0xFF};
    TEST_ASSERT_EQUAL_size_t(8u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WIDE, buf, 8);

    // Out-of-range or inverted limits are refused and not emitted.
    BacnetV.apdu_build_who_is_args.low_limit = BACNET_MAX_INSTANCE + 1;
    BacnetV.apdu_build_who_is_args.high_limit = BACNET_MAX_INSTANCE + 1;
    Bacnet.apdu_build_who_is(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_who_is_args.buf = buf;
    BacnetV.apdu_build_who_is_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_who_is_args.low_limit = 0;
    BacnetV.apdu_build_who_is_args.high_limit = BACNET_MAX_INSTANCE + 1;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_TRUE;
    Bacnet.apdu_build_who_is(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_who_is_args.buf = buf;
    BacnetV.apdu_build_who_is_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_who_is_args.low_limit = 100;
    BacnetV.apdu_build_who_is_args.high_limit = 1;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_TRUE;
    Bacnet.apdu_build_who_is(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_who_is_args.buf = buf;
    BacnetV.apdu_build_who_is_args.cap = 5;
    BacnetV.apdu_build_who_is_args.low_limit = 1;
    BacnetV.apdu_build_who_is_args.high_limit = 100;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_TRUE;
    Bacnet.apdu_build_who_is(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_who_is_args.buf = EMBED_NULL;
    BacnetV.apdu_build_who_is_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_who_is_args.low_limit = 0;
    BacnetV.apdu_build_who_is_args.high_limit = 0;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_FALSE;
    Bacnet.apdu_build_who_is(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
}

// I-Am answers Who-Is with four application-tagged values. The object identifier is application
// tag 12 with four value octets. Thus its tag octet is (12 << 4) | 0 | 4 = 0xC4, and the value is
// (object type << 22) | instance: Device is type 8. Thus 8 * 2^22 = 0x02000000, plus instance 260
// (0x104) = 0x02000104.
void test_i_am_object_identifier_packs_type_and_instance(void)
{
    embed_u8 buf[32];
    BacnetV.apdu_build_i_am_args.buf = buf;
    BacnetV.apdu_build_i_am_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_i_am_args.device_instance = 260;
    BacnetV.apdu_build_i_am_args.max_apdu = 1476;
    BacnetV.apdu_build_i_am_args.segmentation = 0;
    BacnetV.apdu_build_i_am_args.vendor_id = 260;
    Bacnet.apdu_build_i_am(bacnet_work);
    embed_word n = BacnetV.n;
    static const embed_u8 WANT[15] = {
        0x10, 0x00,                   // unconfirmed request, service choice 0 = I-Am
        0xC4, 0x02, 0x00, 0x01, 0x04, // application tag 12, length 4, object id
        0x22, 0x05, 0xC4,             // application tag 2 (unsigned), length 2, 1476 = 0x05C4
        0x91, 0x00,                   // application tag 9 (enumerated), length 1, segmented-both
        0x22, 0x01, 0x04,             // application tag 2, length 2, vendor 260 = 0x0104
    };
    TEST_ASSERT_EQUAL_size_t(15u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 15);

    // A vendor id below 256 needs one value octet. Thus the tag octet drops to 0x21.
    BacnetV.apdu_build_i_am_args.buf = buf;
    BacnetV.apdu_build_i_am_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_i_am_args.device_instance = 0;
    BacnetV.apdu_build_i_am_args.max_apdu = 50;
    BacnetV.apdu_build_i_am_args.segmentation = 3;
    BacnetV.apdu_build_i_am_args.vendor_id = 7;
    Bacnet.apdu_build_i_am(bacnet_work);
    n = BacnetV.n;
    static const embed_u8 SMALL[13] = {0x10, 0x00, 0xC4, 0x02, 0x00, 0x00, 0x00, 0x21, 0x32, 0x91, 0x03, 0x21, 0x07};
    TEST_ASSERT_EQUAL_size_t(13u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SMALL, buf, 13);

    BacnetV.apdu_build_i_am_args.buf = buf;
    BacnetV.apdu_build_i_am_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_i_am_args.device_instance = BACNET_MAX_INSTANCE + 1;
    BacnetV.apdu_build_i_am_args.max_apdu = 50;
    BacnetV.apdu_build_i_am_args.segmentation = 0;
    BacnetV.apdu_build_i_am_args.vendor_id = 7;
    Bacnet.apdu_build_i_am(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_i_am_args.buf = buf;
    BacnetV.apdu_build_i_am_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_i_am_args.device_instance = 0;
    BacnetV.apdu_build_i_am_args.max_apdu = 50;
    BacnetV.apdu_build_i_am_args.segmentation = 4;
    BacnetV.apdu_build_i_am_args.vendor_id = 7;
    Bacnet.apdu_build_i_am(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n); // segmentation is 0..3
    BacnetV.apdu_build_i_am_args.buf = buf;
    BacnetV.apdu_build_i_am_args.cap = 12;
    BacnetV.apdu_build_i_am_args.device_instance = 0;
    BacnetV.apdu_build_i_am_args.max_apdu = 50;
    BacnetV.apdu_build_i_am_args.segmentation = 3;
    BacnetV.apdu_build_i_am_args.vendor_id = 7;
    Bacnet.apdu_build_i_am(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_i_am_args.buf = EMBED_NULL;
    BacnetV.apdu_build_i_am_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_i_am_args.device_instance = 0;
    BacnetV.apdu_build_i_am_args.max_apdu = 50;
    BacnetV.apdu_build_i_am_args.segmentation = 0;
    BacnetV.apdu_build_i_am_args.vendor_id = 7;
    Bacnet.apdu_build_i_am(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
}

// ReadProperty is a confirmed request: PDU type 0 in the high nibble, the max-segments/max-APDU
// octet, the invoke id, service choice 12, then the object identifier as context tag 0 (tag octet
// (0 << 4) | 0x08 | 4 = 0x0C) and the property identifier as context tag 1.
void test_read_property_request(void)
{
    embed_u8 buf[24];
    BacnetV.apdu_build_read_property_args.buf = buf;
    BacnetV.apdu_build_read_property_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_read_property_args.invoke_id = 1;
    BacnetV.apdu_build_read_property_args.max_resp = 0x05;
    BacnetV.apdu_build_read_property_args.object_type = BACNET_OBJ_ANALOG_INPUT;
    BacnetV.apdu_build_read_property_args.object_instance = 5;
    BacnetV.apdu_build_read_property_args.property_id = BACNET_PROP_PRESENT_VALUE;
    Bacnet.apdu_build_read_property(bacnet_work);
    embed_word n = BacnetV.n;
    static const embed_u8 WANT[11] = {
        0x00, 0x05, 0x01, 0x0C,       // confirmed request, max-resp, invoke id 1, service choice 12
        0x0C, 0x00, 0x00, 0x00, 0x05, // context tag 0 length 4: analog-input (type 0), instance 5
        0x19, 0x55,                   // context tag 1 length 1: present-value = 85 = 0x55
    };
    TEST_ASSERT_EQUAL_size_t(11u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 11);
    TEST_ASSERT_EQUAL_INT(85, BACNET_PROP_PRESENT_VALUE);
    TEST_ASSERT_EQUAL_INT(12, BACNET_SVC_CONF_READ_PROPERTY);

    // Device object (type 8) instance 4194303, the top of the 22-bit field: 0x02000000 | 0x3FFFFF.
    BacnetV.apdu_build_read_property_args.buf = buf;
    BacnetV.apdu_build_read_property_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_read_property_args.invoke_id = 0x7F;
    BacnetV.apdu_build_read_property_args.max_resp = 0x00;
    BacnetV.apdu_build_read_property_args.object_type = BACNET_OBJ_DEVICE;
    BacnetV.apdu_build_read_property_args.object_instance = BACNET_MAX_INSTANCE;
    BacnetV.apdu_build_read_property_args.property_id = BACNET_PROP_OBJECT_NAME;
    Bacnet.apdu_build_read_property(bacnet_work);
    n = BacnetV.n;
    static const embed_u8 TOP[11] = {0x00, 0x00, 0x7F, 0x0C, 0x0C, 0x02, 0x3F, 0xFF, 0xFF, 0x19, 0x4D}; // 77 = 0x4D
    TEST_ASSERT_EQUAL_size_t(11u, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(TOP, buf, 11);

    BacnetV.apdu_build_read_property_args.buf = buf;
    BacnetV.apdu_build_read_property_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_read_property_args.invoke_id = 1;
    BacnetV.apdu_build_read_property_args.max_resp = 0;
    BacnetV.apdu_build_read_property_args.object_type = 0;
    BacnetV.apdu_build_read_property_args.object_instance = BACNET_MAX_INSTANCE + 1;
    BacnetV.apdu_build_read_property_args.property_id = 85;
    Bacnet.apdu_build_read_property(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_read_property_args.buf = buf;
    BacnetV.apdu_build_read_property_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_read_property_args.invoke_id = 1;
    BacnetV.apdu_build_read_property_args.max_resp = 0;
    BacnetV.apdu_build_read_property_args.object_type = 0x400u;
    BacnetV.apdu_build_read_property_args.object_instance = 5;
    BacnetV.apdu_build_read_property_args.property_id = 85;
    Bacnet.apdu_build_read_property(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_read_property_args.buf = buf;
    BacnetV.apdu_build_read_property_args.cap = 10;
    BacnetV.apdu_build_read_property_args.invoke_id = 1;
    BacnetV.apdu_build_read_property_args.max_resp = 0;
    BacnetV.apdu_build_read_property_args.object_type = 0;
    BacnetV.apdu_build_read_property_args.object_instance = 5;
    BacnetV.apdu_build_read_property_args.property_id = 85;
    Bacnet.apdu_build_read_property(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_read_property_args.buf = EMBED_NULL;
    BacnetV.apdu_build_read_property_args.cap = EMBED_SIZEOF(buf);
    BacnetV.apdu_build_read_property_args.invoke_id = 1;
    BacnetV.apdu_build_read_property_args.max_resp = 0;
    BacnetV.apdu_build_read_property_args.object_type = 0;
    BacnetV.apdu_build_read_property_args.object_instance = 5;
    BacnetV.apdu_build_read_property_args.property_id = 85;
    Bacnet.apdu_build_read_property(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
}

// The APDU header parser walks each supported PDU type to its service choice and slices what
// follows. The confirmed-request header is flags + max-resp + invoke id + choice; a simple ACK
// drops the max-resp octet; a complex ACK does too but keeps the invoke id.
void test_apdu_header_parse_per_pdu_type(void)
{
    BacnetApdu a;

    static const embed_u8 CONF[6] = {0x02, 0x05, 0x2A, 0x0C, 0xAA, 0xBB}; // SA set, invoke 42
    BacnetV.apdu_parse_args.apdu = CONF;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(CONF);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_UINT8(BACNET_PDU_CONFIRMED_REQUEST, a.pdu_type);
    TEST_ASSERT_TRUE(a.sa);
    TEST_ASSERT_FALSE(a.segmented);
    TEST_ASSERT_EQUAL_UINT8(42u, a.invoke_id);
    TEST_ASSERT_EQUAL_UINT8(12u, a.service_choice);
    TEST_ASSERT_EQUAL_size_t(2u, a.service_data_len);
    TEST_ASSERT_EQUAL_HEX8(0xAAu, a.service_data[0]);

    static const embed_u8 UNCONF[2] = {0x10, 0x08};
    BacnetV.apdu_parse_args.apdu = UNCONF;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(UNCONF);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_UINT8(BACNET_PDU_UNCONFIRMED_REQUEST, a.pdu_type);
    TEST_ASSERT_EQUAL_UINT8(BACNET_SVC_UN_WHO_IS, a.service_choice);
    TEST_ASSERT_EQUAL_size_t(0u, a.service_data_len);
    TEST_ASSERT_NULL(a.service_data);

    static const embed_u8 SIMPLE_ACK[3] = {0x20, 0x2A, 0x0F};
    BacnetV.apdu_parse_args.apdu = SIMPLE_ACK;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(SIMPLE_ACK);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_UINT8(BACNET_PDU_SIMPLE_ACK, a.pdu_type);
    TEST_ASSERT_EQUAL_UINT8(42u, a.invoke_id);
    TEST_ASSERT_EQUAL_UINT8(15u, a.service_choice);

    static const embed_u8 COMPLEX_ACK[4] = {0x30, 0x2A, 0x0C, 0x99};
    BacnetV.apdu_parse_args.apdu = COMPLEX_ACK;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(COMPLEX_ACK);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_UINT8(BACNET_PDU_COMPLEX_ACK, a.pdu_type);
    TEST_ASSERT_EQUAL_UINT8(42u, a.invoke_id);
    TEST_ASSERT_EQUAL_UINT8(12u, a.service_choice);
    TEST_ASSERT_EQUAL_size_t(1u, a.service_data_len);
}

// A segmented PDU carries a sequence number and a proposed window size between the invoke id and the
// service choice. Skipping them reads the sequence number as the service choice.
void test_segmented_pdu_skips_the_sequence_and_window(void)
{
    BacnetApdu a;
    // confirmed request, SEG | MOR set: flags, max-resp, invoke, sequence, window, choice, data
    static const embed_u8 SEG_REQ[8] = {0x0C, 0x05, 0x2A, 0x00, 0x04, 0x0C, 0xAA, 0xBB};
    BacnetV.apdu_parse_args.apdu = SEG_REQ;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(SEG_REQ);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_TRUE(a.segmented);
    TEST_ASSERT_TRUE(a.more_follows);
    TEST_ASSERT_EQUAL_UINT8(42u, a.invoke_id);
    TEST_ASSERT_EQUAL_UINT8(12u, a.service_choice);
    TEST_ASSERT_EQUAL_size_t(2u, a.service_data_len);

    // complex ACK, SEG set: flags, invoke, sequence, window, choice
    static const embed_u8 SEG_ACK[5] = {0x38, 0x2A, 0x01, 0x04, 0x0C};
    BacnetV.apdu_parse_args.apdu = SEG_ACK;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(SEG_ACK);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_TRUE(a.segmented);
    TEST_ASSERT_EQUAL_UINT8(42u, a.invoke_id);
    TEST_ASSERT_EQUAL_UINT8(12u, a.service_choice);
    TEST_ASSERT_EQUAL_size_t(0u, a.service_data_len);

    BacnetV.apdu_parse_args.apdu = SEG_REQ;
    BacnetV.apdu_parse_args.len = 5;
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok); // the choice octet is missing
    BacnetV.apdu_parse_args.apdu = SEG_ACK;
    BacnetV.apdu_parse_args.len = 4;
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
}

// Types this header decoder does not cover are refused and not reported with a garbage choice.
void test_unsupported_pdu_types_and_short_buffers(void)
{
    BacnetApdu a;
    static const embed_u8 SEGMENT_ACK[4] = {0x40, 0x00, 0x2A, 0x00};
    static const embed_u8 ERROR_PDU[4] = {0x50, 0x2A, 0x0C, 0x00};
    static const embed_u8 REJECT[3] = {0x60, 0x2A, 0x01};
    static const embed_u8 ABORT[3] = {0x70, 0x2A, 0x04};
    BacnetV.apdu_parse_args.apdu = SEGMENT_ACK;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(SEGMENT_ACK);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
    BacnetV.apdu_parse_args.apdu = ERROR_PDU;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(ERROR_PDU);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
    BacnetV.apdu_parse_args.apdu = REJECT;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(REJECT);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
    BacnetV.apdu_parse_args.apdu = ABORT;
    BacnetV.apdu_parse_args.len = EMBED_SIZEOF(ABORT);
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    static const embed_u8 CONF[4] = {0x00, 0x05, 0x2A, 0x0C};
    BacnetV.apdu_parse_args.apdu = CONF;
    BacnetV.apdu_parse_args.len = 2;
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok); // no invoke id
    BacnetV.apdu_parse_args.apdu = CONF;
    BacnetV.apdu_parse_args.len = 3;
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok); // no service choice
    BacnetV.apdu_parse_args.apdu = CONF;
    BacnetV.apdu_parse_args.len = 4;
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    BacnetV.apdu_parse_args.apdu = CONF;
    BacnetV.apdu_parse_args.len = 0;
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
    BacnetV.apdu_parse_args.apdu = EMBED_NULL;
    BacnetV.apdu_parse_args.len = 4;
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
    BacnetV.apdu_parse_args.apdu = CONF;
    BacnetV.apdu_parse_args.len = 4;
    BacnetV.apdu_parse_args.out = EMBED_NULL;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
}

// A Who-Is built, framed, sent and taken apart again yields the service choice it started as.
void test_datagram_round_trip(void)
{
    embed_u8 apdu[8];
    BacnetV.apdu_build_who_is_args.buf = apdu;
    BacnetV.apdu_build_who_is_args.cap = EMBED_SIZEOF(apdu);
    BacnetV.apdu_build_who_is_args.low_limit = 100;
    BacnetV.apdu_build_who_is_args.high_limit = 200;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_TRUE;
    Bacnet.apdu_build_who_is(bacnet_work);
    embed_word alen = BacnetV.n;
    embed_u8 npdu[32];
    BacnetV.npdu_build_args.buf = npdu;
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(npdu);
    BacnetV.npdu_build_args.expecting_reply = EMBED_FALSE;
    BacnetV.npdu_build_args.priority = NPDU_PRIO_NORMAL;
    BacnetV.npdu_build_args.has_dest = EMBED_TRUE;
    BacnetV.npdu_build_args.dnet = 0xFFFFu;
    BacnetV.npdu_build_args.dadr = EMBED_NULL;
    BacnetV.npdu_build_args.dadr_len = 0;
    BacnetV.npdu_build_args.hop_count = 255;
    BacnetV.npdu_build_args.apdu = apdu;
    BacnetV.npdu_build_args.apdu_len = alen;
    Bacnet.npdu_build(bacnet_work);
    embed_word nlen = BacnetV.n;
    embed_u8 frame[64];
    BacnetV.bvlc_build_args.buf = frame;
    BacnetV.bvlc_build_args.cap = EMBED_SIZEOF(frame);
    BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_BROADCAST;
    BacnetV.bvlc_build_args.npdu = npdu;
    BacnetV.bvlc_build_args.npdu_len = nlen;
    Bacnet.bvlc_build(bacnet_work);
    embed_word flen = BacnetV.n;

    embed_u8 function;
    const embed_u8 *slice;
    embed_word slice_len;
    BacnetV.bvlc_parse_args.buf = frame;
    BacnetV.bvlc_parse_args.len = flen;
    BacnetV.bvlc_parse_args.function = &function;
    BacnetV.bvlc_parse_args.npdu = &slice;
    BacnetV.bvlc_parse_args.npdu_len = &slice_len;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_HEX8(BVLC_FUNC_ORIGINAL_BROADCAST, function);

    NpduInfo info;
    BacnetV.npdu_parse_args.buf = slice;
    BacnetV.npdu_parse_args.len = slice_len;
    BacnetV.npdu_parse_args.out = &info;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, info.dnet);
    TEST_ASSERT_EQUAL_size_t(alen, info.apdu_len);

    BacnetApdu a;
    BacnetV.apdu_parse_args.apdu = info.apdu;
    BacnetV.apdu_parse_args.len = info.apdu_len;
    BacnetV.apdu_parse_args.out = &a;
    Bacnet.apdu_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    TEST_ASSERT_EQUAL_UINT8(BACNET_PDU_UNCONFIRMED_REQUEST, a.pdu_type);
    TEST_ASSERT_EQUAL_UINT8(BACNET_SVC_UN_WHO_IS, a.service_choice);
    TEST_ASSERT_EQUAL_size_t(4u, a.service_data_len); // the two context-tagged limits
}

// A caller that does not need an output gives EMBED_NULL for it. An NPDU of zero octets is a BVLL with a header only.
void test_bvlc_with_no_npdu_and_no_outputs(void)
{
    embed_u8 frame[BVLC_HEADER_SIZE];
    BacnetV.bvlc_build_args.buf = frame;
    BacnetV.bvlc_build_args.cap = EMBED_SIZEOF(frame);
    BacnetV.bvlc_build_args.function = BVLC_FUNC_ORIGINAL_UNICAST;
    BacnetV.bvlc_build_args.npdu = EMBED_NULL;
    BacnetV.bvlc_build_args.npdu_len = 0u;
    Bacnet.bvlc_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(frame), BacnetV.n);
    BacnetV.bvlc_parse_args.buf = frame;
    BacnetV.bvlc_parse_args.len = EMBED_SIZEOF(frame);
    BacnetV.bvlc_parse_args.function = EMBED_NULL;
    BacnetV.bvlc_parse_args.npdu = EMBED_NULL;
    BacnetV.bvlc_parse_args.npdu_len = EMBED_NULL;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.ok);
    BacnetV.bvlc_parse_args.len = EMBED_SIZEOF(frame) - 1u;
    Bacnet.bvlc_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);
}

// The length of a BVLL has 16 bits. A length near the top of embed_word does not wrap the test of the buffer, in the
// BVLL and in the NPDU.
void test_a_length_that_does_not_fit_is_refused(void)
{
    static const embed_u8 DATA[4] = {1, 2, 3, 4};
    static const embed_word LENGTHS[] = {0xFFFCu, PROTOCORE_WORD_MAX, PROTOCORE_WORD_MAX - 3u};
    embed_u8 out[16];
    for (embed_word i = 0u; i < EMBED_SIZEOF(LENGTHS) / EMBED_SIZEOF(LENGTHS[0]); i++)
    {
        BacnetV.bvlc_build_args.buf = out;
        BacnetV.bvlc_build_args.cap = PROTOCORE_WORD_MAX;
        BacnetV.bvlc_build_args.npdu = DATA;
        BacnetV.bvlc_build_args.npdu_len = LENGTHS[i];
        Bacnet.bvlc_build(bacnet_work);
        TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);

        BacnetV.npdu_build_args.buf = out;
        BacnetV.npdu_build_args.cap = EMBED_SIZEOF(out);
        BacnetV.npdu_build_args.has_dest = EMBED_TRUE;
        BacnetV.npdu_build_args.dadr = DATA;
        BacnetV.npdu_build_args.dadr_len = EMBED_SIZEOF(DATA);
        BacnetV.npdu_build_args.apdu = DATA;
        BacnetV.npdu_build_args.apdu_len = LENGTHS[i];
        Bacnet.npdu_build(bacnet_work);
        TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    }
    BacnetV.npdu_build_args.apdu_len = 0u;
    Bacnet.npdu_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(10u, BacnetV.n); // no APDU: a header with a destination
    BacnetV.npdu_build_args.cap = 9u;
    Bacnet.npdu_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.npdu_build_args.cap = EMBED_SIZEOF(out);
    BacnetV.npdu_build_args.dadr = EMBED_NULL;
    Bacnet.npdu_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.npdu_build_args.buf = EMBED_NULL;
    Bacnet.npdu_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.bvlc_build_args.npdu = EMBED_NULL;
    BacnetV.bvlc_build_args.npdu_len = 1u;
    Bacnet.bvlc_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.bvlc_build_args.buf = EMBED_NULL;
    Bacnet.bvlc_build(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
}

// Each part of a header that ends early is refused: an NPDU with a destination and a source, and each APDU header.
void test_each_cut_header_is_refused(void)
{
    static const embed_u8 NPDU[] = {0x01, 0x28, 0x00, 0x05, 0x01, 0xAA, 0x00, 0x03, 0x02, 0xBB, 0xCC, 0xFF};
    NpduInfo info;
    for (embed_word len = 0u; len <= EMBED_SIZEOF(NPDU); len++)
    {
        BacnetV.npdu_parse_args.buf = NPDU;
        BacnetV.npdu_parse_args.len = len;
        BacnetV.npdu_parse_args.out = &info;
        Bacnet.npdu_parse(bacnet_work);
        TEST_ASSERT_EQUAL(len == EMBED_SIZEOF(NPDU), BacnetV.ok);
    }
    BacnetV.npdu_parse_args.out = EMBED_NULL;
    Bacnet.npdu_parse(bacnet_work);
    TEST_ASSERT_FALSE(BacnetV.ok);

    // A confirmed request and a complex ACK with the segment octets, a simple ACK, and an unconfirmed request.
    static const embed_u8 CONFIRMED[] = {0x08, 0x05, 0x2A, 0x00, 0x04, 0x0C};
    static const embed_u8 COMPLEX[] = {0x38, 0x2A, 0x01, 0x04, 0x0C};
    static const embed_u8 SIMPLE[] = {0x20, 0x2A, 0x0C};
    static const embed_u8 UNCONFIRMED[] = {0x10, 0x08};
    static const struct
    {
        const embed_u8 *apdu;
        embed_word len;
    } EACH[] = {{CONFIRMED, EMBED_SIZEOF(CONFIRMED)},
                {COMPLEX, EMBED_SIZEOF(COMPLEX)},
                {SIMPLE, EMBED_SIZEOF(SIMPLE)},
                {UNCONFIRMED, EMBED_SIZEOF(UNCONFIRMED)}};
    BacnetApdu a;
    for (embed_word i = 0u; i < EMBED_SIZEOF(EACH) / EMBED_SIZEOF(EACH[0]); i++)
    {
        for (embed_word len = 0u; len <= EACH[i].len; len++)
        {
            BacnetV.apdu_parse_args.apdu = EACH[i].apdu;
            BacnetV.apdu_parse_args.len = len;
            BacnetV.apdu_parse_args.out = &a;
            Bacnet.apdu_parse(bacnet_work);
            TEST_ASSERT_EQUAL(len == EACH[i].len, BacnetV.ok);
        }
    }
}

// The high limit of a Who-Is is an instance of 22 bits, as the low limit is.
void test_who_is_refuses_a_high_limit_out_of_range(void)
{
    embed_u8 apdu[16];
    BacnetV.apdu_build_who_is_args.buf = apdu;
    BacnetV.apdu_build_who_is_args.cap = EMBED_SIZEOF(apdu);
    BacnetV.apdu_build_who_is_args.low_limit = 1u;
    BacnetV.apdu_build_who_is_args.high_limit = BACNET_MAX_INSTANCE + 1u;
    BacnetV.apdu_build_who_is_args.has_limits = EMBED_TRUE;
    Bacnet.apdu_build_who_is(bacnet_work);
    TEST_ASSERT_EQUAL_size_t(0u, BacnetV.n);
    BacnetV.apdu_build_who_is_args.high_limit = BACNET_MAX_INSTANCE;
    Bacnet.apdu_build_who_is(bacnet_work);
    TEST_ASSERT_TRUE(BacnetV.n > 0u);
}
