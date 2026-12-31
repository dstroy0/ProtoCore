// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the raw Layer-2 Ethernet frame codec (services/fieldbus/rawl2/rawl2.h).
//
// Two published tables carry this module. The IEEE Registration Authority's public EtherType
// listing assigns every ethertype the header names, and test_ethertype_registry checks each one
// against it. The frame check sequence is CRC-32/ISO-HDLC. Its published check value is 0xCBF43926 in
// the CRC catalog. That value is the CRC of the ASCII octets "123456789". test_fcs_published_check_value
// is the main case. A switch drops each frame whose FCS has a wrong reflection or a wrong init value.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/rawl2/rawl2.h"
#include "shared/octets/octets.h"

#include <unity.h>

static embed_u8 rawl2_work[16]; // the borrow an entry takes; Rawl2 never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static const embed_u8 DST[ETH_ALEN] = {0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00};
static const embed_u8 SRC[ETH_ALEN] = {0x00, 0x1B, 0x1B, 0x11, 0x22, 0x33};

// IEEE Registration Authority public EtherType listing.
void test_ethertype_registry(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0800, ETHERTYPE_IPV4);      // Xerox, IPv4 (RFC 894)
    TEST_ASSERT_EQUAL_HEX16(0x0806, ETHERTYPE_ARP);       // Symbolics, Address Resolution Protocol (RFC 826)
    TEST_ASSERT_EQUAL_HEX16(0x8100, ETH_TPID_8021Q);      // IEEE 802.1 Chair, Customer VLAN Tag (C-TAG)
    TEST_ASSERT_EQUAL_HEX16(0x8892, ETHERTYPE_PROFINET);  // PROFIBUS International
    TEST_ASSERT_EQUAL_HEX16(0x88B8, ETHERTYPE_GOOSE);     // IEC TC57, IEC 61850
    TEST_ASSERT_EQUAL_HEX16(0x88AB, ETHERTYPE_POWERLINK); // B&R Industrial Automation, ETHERNET Powerlink

    TEST_ASSERT_EQUAL_INT(6, ETH_ALEN);          // RFC 894: the Ethernet 48-bit address
    TEST_ASSERT_EQUAL_INT(14, ETH_HDR_LEN);      // dst(6) + src(6) + type(2)
    TEST_ASSERT_EQUAL_INT(18, ETH_VLAN_HDR_LEN); // ... + the 4-octet 802.1Q tag
}

// The Ethernet II header is destination MAC, source MAC, then a big-endian EtherType. RFC 894 fixes
// 0800h as the type of a frame that carries IPv4.
void test_ethernet_ii_header_layout(void)
{
    static const embed_u8 PAYLOAD[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    embed_u8 out[64];
    Rawl2V.build_args.dst = DST;
    Rawl2V.build_args.src = SRC;
    Rawl2V.build_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_args.payload = PAYLOAD;
    Rawl2V.build_args.payload_len = EMBED_SIZEOF(PAYLOAD);
    Rawl2V.build_args.out = out;
    Rawl2V.build_args.cap = EMBED_SIZEOF(out);
    Rawl2.build(rawl2_work);
    embed_word n = Rawl2V.n;
    TEST_ASSERT_EQUAL_UINT(ETH_HDR_LEN + EMBED_SIZEOF(PAYLOAD), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DST, out, ETH_ALEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SRC, out + ETH_ALEN, ETH_ALEN);
    TEST_ASSERT_EQUAL_HEX8(0x08, out[12]); // big-endian on the wire
    TEST_ASSERT_EQUAL_HEX8(0x00, out[13]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, out + ETH_HDR_LEN, EMBED_SIZEOF(PAYLOAD));

    EthFrame f;
    Rawl2V.parse_args.frame = out;
    Rawl2V.parse_args.len = n;
    Rawl2V.parse_args.out = &f;
    Rawl2.parse(rawl2_work);
    TEST_ASSERT_TRUE(Rawl2V.ok);
    TEST_ASSERT_FALSE(f.vlan);
    TEST_ASSERT_EQUAL_HEX16(ETHERTYPE_IPV4, f.ethertype);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DST, f.dst, ETH_ALEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SRC, f.src, ETH_ALEN);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PAYLOAD), f.payload_len);
    TEST_ASSERT_EQUAL_PTR(out + ETH_HDR_LEN, f.payload); // the payload points into the frame
}

// IEEE 802.1Q: the tag is a TPID of 8100h, then a TCI. The top three bits of the TCI are the PCP, the
// next bit is the DEI, and the low twelve are the VID. The customer EtherType moves four octets later.
void test_8021q_tag_layout(void)
{
    static const embed_u8 PAYLOAD[2] = {0xAA, 0xBB};
    embed_u8 out[64];
    Rawl2V.build_vlan_args.dst = DST;
    Rawl2V.build_vlan_args.src = SRC;
    Rawl2V.build_vlan_args.pcp = 6;
    Rawl2V.build_vlan_args.dei = EMBED_TRUE;
    Rawl2V.build_vlan_args.vid = 0x0ABC;
    Rawl2V.build_vlan_args.ethertype = ETHERTYPE_PROFINET;
    Rawl2V.build_vlan_args.payload = PAYLOAD;
    Rawl2V.build_vlan_args.payload_len = EMBED_SIZEOF(PAYLOAD);
    Rawl2V.build_vlan_args.out = out;
    Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
    Rawl2.build_vlan(rawl2_work);
    embed_word n = Rawl2V.n;
    TEST_ASSERT_EQUAL_UINT(ETH_VLAN_HDR_LEN + EMBED_SIZEOF(PAYLOAD), n);
    TEST_ASSERT_EQUAL_HEX8(0x81, out[12]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[13]);
    // PCP 6 = 110b, DEI 1, VID ABCh -> 1101 1010 1011 1100 = DABC
    TEST_ASSERT_EQUAL_HEX8(0xDA, out[14]);
    TEST_ASSERT_EQUAL_HEX8(0xBC, out[15]);
    TEST_ASSERT_EQUAL_HEX8(0x88, out[16]);
    TEST_ASSERT_EQUAL_HEX8(0x92, out[17]);

    EthFrame f;
    Rawl2V.parse_args.frame = out;
    Rawl2V.parse_args.len = n;
    Rawl2V.parse_args.out = &f;
    Rawl2.parse(rawl2_work);
    TEST_ASSERT_TRUE(Rawl2V.ok);
    TEST_ASSERT_TRUE(f.vlan);
    TEST_ASSERT_EQUAL_UINT8(6, f.pcp);
    TEST_ASSERT_EQUAL_UINT16(0x0ABC, f.vid);
    TEST_ASSERT_EQUAL_HEX16(ETHERTYPE_PROFINET, f.ethertype);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PAYLOAD), f.payload_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, f.payload, EMBED_SIZEOF(PAYLOAD));
}

// The PCP is three bits and the VID twelve. Thus each field's extremes must survive and neither may
// bleed into the other.
void test_vlan_tci_field_widths(void)
{
    embed_u8 out[32];
    EthFrame f;

    for (embed_u8 pcp = 0; pcp < 8; pcp++)
    {
        Rawl2V.build_vlan_args.dst = DST;
        Rawl2V.build_vlan_args.src = SRC;
        Rawl2V.build_vlan_args.pcp = pcp;
        Rawl2V.build_vlan_args.dei = EMBED_FALSE;
        Rawl2V.build_vlan_args.vid = 0x0FFF;
        Rawl2V.build_vlan_args.ethertype = ETHERTYPE_IPV4;
        Rawl2V.build_vlan_args.payload = EMBED_NULL;
        Rawl2V.build_vlan_args.payload_len = 0;
        Rawl2V.build_vlan_args.out = out;
        Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
        Rawl2.build_vlan(rawl2_work);
        TEST_ASSERT_EQUAL_UINT(ETH_VLAN_HDR_LEN, Rawl2V.n);
        Rawl2V.parse_args.frame = out;
        Rawl2V.parse_args.len = ETH_VLAN_HDR_LEN;
        Rawl2V.parse_args.out = &f;
        Rawl2.parse(rawl2_work);
        TEST_ASSERT_TRUE(Rawl2V.ok);
        TEST_ASSERT_EQUAL_UINT8(pcp, f.pcp);
        TEST_ASSERT_EQUAL_UINT16(0x0FFF, f.vid);
    }

    static const embed_u16 VIDS[5] = {0, 1, 100, 4094, 4095};
    for (embed_word i = 0; i < 5; i++)
    {
        Rawl2V.build_vlan_args.dst = DST;
        Rawl2V.build_vlan_args.src = SRC;
        Rawl2V.build_vlan_args.pcp = 0;
        Rawl2V.build_vlan_args.dei = EMBED_FALSE;
        Rawl2V.build_vlan_args.vid = VIDS[i];
        Rawl2V.build_vlan_args.ethertype = ETHERTYPE_IPV4;
        Rawl2V.build_vlan_args.payload = EMBED_NULL;
        Rawl2V.build_vlan_args.payload_len = 0;
        Rawl2V.build_vlan_args.out = out;
        Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
        Rawl2.build_vlan(rawl2_work);
        TEST_ASSERT_EQUAL_UINT(ETH_VLAN_HDR_LEN, Rawl2V.n);
        Rawl2V.parse_args.frame = out;
        Rawl2V.parse_args.len = ETH_VLAN_HDR_LEN;
        Rawl2V.parse_args.out = &f;
        Rawl2.parse(rawl2_work);
        TEST_ASSERT_TRUE(Rawl2V.ok);
        TEST_ASSERT_EQUAL_UINT16(VIDS[i], f.vid);
        TEST_ASSERT_EQUAL_UINT8(0, f.pcp);
    }

    // the DEI is bit 12 of the TCI and belongs to neither the PCP nor the VID
    Rawl2V.build_vlan_args.dst = DST;
    Rawl2V.build_vlan_args.src = SRC;
    Rawl2V.build_vlan_args.pcp = 0;
    Rawl2V.build_vlan_args.dei = EMBED_TRUE;
    Rawl2V.build_vlan_args.vid = 0;
    Rawl2V.build_vlan_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_vlan_args.payload = EMBED_NULL;
    Rawl2V.build_vlan_args.payload_len = 0;
    Rawl2V.build_vlan_args.out = out;
    Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
    Rawl2.build_vlan(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(ETH_VLAN_HDR_LEN, Rawl2V.n);
    TEST_ASSERT_EQUAL_HEX8(0x10, out[14]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[15]);
}

// A parser that reads the tag as a type would see 8100h. The two framings must stay distinct and
// each must round trip its own way, for every ethertype the raw-L2 protocols use.
void test_tagged_and_untagged_stay_distinct(void)
{
    static const embed_u16 TYPES[5] = {ETHERTYPE_IPV4, ETHERTYPE_ARP, ETHERTYPE_PROFINET, ETHERTYPE_GOOSE,
                                       ETHERTYPE_POWERLINK};
    static const embed_u8 PAYLOAD[3] = {1, 2, 3};
    embed_u8 plain[64], tagged[64];
    EthFrame a, b;

    for (embed_word i = 0; i < 5; i++)
    {
        Rawl2V.build_args.dst = DST;
        Rawl2V.build_args.src = SRC;
        Rawl2V.build_args.ethertype = TYPES[i];
        Rawl2V.build_args.payload = PAYLOAD;
        Rawl2V.build_args.payload_len = EMBED_SIZEOF(PAYLOAD);
        Rawl2V.build_args.out = plain;
        Rawl2V.build_args.cap = EMBED_SIZEOF(plain);
        Rawl2.build(rawl2_work);
        embed_word pn = Rawl2V.n;
        Rawl2V.build_vlan_args.dst = DST;
        Rawl2V.build_vlan_args.src = SRC;
        Rawl2V.build_vlan_args.pcp = 5;
        Rawl2V.build_vlan_args.dei = EMBED_FALSE;
        Rawl2V.build_vlan_args.vid = 42;
        Rawl2V.build_vlan_args.ethertype = TYPES[i];
        Rawl2V.build_vlan_args.payload = PAYLOAD;
        Rawl2V.build_vlan_args.payload_len = EMBED_SIZEOF(PAYLOAD);
        Rawl2V.build_vlan_args.out = tagged;
        Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(tagged);
        Rawl2.build_vlan(rawl2_work);
        embed_word tn = Rawl2V.n;
        TEST_ASSERT_EQUAL_UINT(tn, pn + 4); // the tag is exactly four octets longer

        Rawl2V.parse_args.frame = plain;
        Rawl2V.parse_args.len = pn;
        Rawl2V.parse_args.out = &a;
        Rawl2.parse(rawl2_work);
        TEST_ASSERT_TRUE(Rawl2V.ok);
        Rawl2V.parse_args.frame = tagged;
        Rawl2V.parse_args.len = tn;
        Rawl2V.parse_args.out = &b;
        Rawl2.parse(rawl2_work);
        TEST_ASSERT_TRUE(Rawl2V.ok);
        TEST_ASSERT_FALSE(a.vlan);
        TEST_ASSERT_TRUE(b.vlan);
        TEST_ASSERT_EQUAL_HEX16(TYPES[i], a.ethertype);
        TEST_ASSERT_EQUAL_HEX16(TYPES[i], b.ethertype);
        TEST_ASSERT_EQUAL_UINT(a.payload_len, b.payload_len);
        TEST_ASSERT_EQUAL_INT(0, ((int)(protocore_octets_eq(a.payload, b.payload, a.payload_len) ? 0 : 1)));
    }
}

// CRC-32/ISO-HDLC, the algorithm of the IEEE 802.3 frame check sequence, publishes a check value:
// the CRC of the nine ASCII octets "123456789" is 0xCBF43926.
void test_fcs_published_check_value(void)
{
    static const embed_u8 CHECK[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    Rawl2V.fcs_args.bytes = CHECK;
    Rawl2V.fcs_args.len = EMBED_SIZEOF(CHECK);
    Rawl2.fcs(rawl2_work);
    TEST_ASSERT_EQUAL_HEX32(0xCBF43926u, Rawl2V.u32);

    // the empty message: init FFFFFFFF with no octets folded in, then the final XOR of FFFFFFFF
    Rawl2V.fcs_args.bytes = CHECK;
    Rawl2V.fcs_args.len = 0;
    Rawl2.fcs(rawl2_work);
    TEST_ASSERT_EQUAL_HEX32(0x00000000u, Rawl2V.u32);

    // a single flipped bit at any position changes the FCS: the FCS exists for this
    embed_u8 flipped[9];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (flipped), .src = (CHECK), .bytes = (EMBED_SIZEOF(CHECK)));
    flipped[4] ^= 0x01;
    Rawl2V.fcs_args.bytes = flipped;
    Rawl2V.fcs_args.len = EMBED_SIZEOF(flipped);
    Rawl2.fcs(rawl2_work);
    TEST_ASSERT_TRUE(Rawl2V.u32 != 0xCBF43926u);
}

// A frame shorter than its own header is not a frame; a tagged frame cut inside the tag is not one
// either.
void test_parse_refuses_a_short_frame(void)
{
    embed_u8 out[64];
    EthFrame f;

    Rawl2V.build_args.dst = DST;
    Rawl2V.build_args.src = SRC;
    Rawl2V.build_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_args.payload = EMBED_NULL;
    Rawl2V.build_args.payload_len = 0;
    Rawl2V.build_args.out = out;
    Rawl2V.build_args.cap = EMBED_SIZEOF(out);
    Rawl2.build(rawl2_work);
    embed_word n = Rawl2V.n;
    TEST_ASSERT_EQUAL_UINT(ETH_HDR_LEN, n);
    for (embed_word i = 0; i < ETH_HDR_LEN; i++)
    {
        Rawl2V.parse_args.frame = out;
        Rawl2V.parse_args.len = i;
        Rawl2V.parse_args.out = &f;
        Rawl2.parse(rawl2_work);
        TEST_ASSERT_FALSE(Rawl2V.ok);
    }
    Rawl2V.parse_args.frame = out;
    Rawl2V.parse_args.len = ETH_HDR_LEN;
    Rawl2V.parse_args.out = &f;
    Rawl2.parse(rawl2_work);
    TEST_ASSERT_TRUE(Rawl2V.ok);
    TEST_ASSERT_EQUAL_UINT(0u, f.payload_len);

    Rawl2V.build_vlan_args.dst = DST;
    Rawl2V.build_vlan_args.src = SRC;
    Rawl2V.build_vlan_args.pcp = 0;
    Rawl2V.build_vlan_args.dei = EMBED_FALSE;
    Rawl2V.build_vlan_args.vid = 1;
    Rawl2V.build_vlan_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_vlan_args.payload = EMBED_NULL;
    Rawl2V.build_vlan_args.payload_len = 0;
    Rawl2V.build_vlan_args.out = out;
    Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
    Rawl2.build_vlan(rawl2_work);
    n = Rawl2V.n;
    TEST_ASSERT_EQUAL_UINT(ETH_VLAN_HDR_LEN, n);
    for (embed_word i = ETH_HDR_LEN; i < ETH_VLAN_HDR_LEN; i++)
    {
        Rawl2V.parse_args.frame = out;
        Rawl2V.parse_args.len = i;
        Rawl2V.parse_args.out = &f;
        Rawl2.parse(rawl2_work);
        TEST_ASSERT_FALSE(Rawl2V.ok); // the tag says that more octets follow
    }
    Rawl2V.parse_args.frame = out;
    Rawl2V.parse_args.len = ETH_VLAN_HDR_LEN;
    Rawl2V.parse_args.out = &f;
    Rawl2.parse(rawl2_work);
    TEST_ASSERT_TRUE(Rawl2V.ok);

    Rawl2V.parse_args.frame = EMBED_NULL;
    Rawl2V.parse_args.len = ETH_HDR_LEN;
    Rawl2V.parse_args.out = &f;
    Rawl2.parse(rawl2_work);
    TEST_ASSERT_FALSE(Rawl2V.ok);
    Rawl2V.parse_args.frame = out;
    Rawl2V.parse_args.len = ETH_HDR_LEN;
    Rawl2V.parse_args.out = EMBED_NULL;
    Rawl2.parse(rawl2_work);
    TEST_ASSERT_FALSE(Rawl2V.ok);
}

// A builder with less room than the frame needs writes nothing. The builder refuses a null address,
// and a nonzero payload length with a null pointer. It does not dereference either.
void test_build_refuses_bad_arguments(void)
{
    static const embed_u8 PAYLOAD[4] = {1, 2, 3, 4};
    embed_u8 out[64];

    // An output one octet too short, and each shorter one, with no tag and with one
    for (embed_word cap = 0; cap < ETH_HDR_LEN + EMBED_SIZEOF(PAYLOAD); cap++)
    {
        Rawl2V.build_args.dst = DST;
        Rawl2V.build_args.src = SRC;
        Rawl2V.build_args.ethertype = ETHERTYPE_IPV4;
        Rawl2V.build_args.payload = PAYLOAD;
        Rawl2V.build_args.payload_len = EMBED_SIZEOF(PAYLOAD);
        Rawl2V.build_args.out = out;
        Rawl2V.build_args.cap = cap;
        Rawl2.build(rawl2_work);
        TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    }
    for (embed_word cap = 0; cap < ETH_VLAN_HDR_LEN + EMBED_SIZEOF(PAYLOAD); cap++)
    {
        Rawl2V.build_vlan_args.dst = DST;
        Rawl2V.build_vlan_args.src = SRC;
        Rawl2V.build_vlan_args.pcp = 0;
        Rawl2V.build_vlan_args.dei = EMBED_FALSE;
        Rawl2V.build_vlan_args.vid = 1;
        Rawl2V.build_vlan_args.ethertype = ETHERTYPE_IPV4;
        Rawl2V.build_vlan_args.payload = PAYLOAD;
        Rawl2V.build_vlan_args.payload_len = EMBED_SIZEOF(PAYLOAD);
        Rawl2V.build_vlan_args.out = out;
        Rawl2V.build_vlan_args.cap = cap;
        Rawl2.build_vlan(rawl2_work);
        TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    }

    // One absent argument at a time
    Rawl2V.build_args.dst = EMBED_NULL;
    Rawl2V.build_args.src = SRC;
    Rawl2V.build_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_args.payload = EMBED_NULL;
    Rawl2V.build_args.payload_len = 0;
    Rawl2V.build_args.out = out;
    Rawl2V.build_args.cap = EMBED_SIZEOF(out);
    Rawl2.build(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    Rawl2V.build_args.dst = DST;
    Rawl2V.build_args.src = EMBED_NULL;
    Rawl2V.build_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_args.payload = EMBED_NULL;
    Rawl2V.build_args.payload_len = 0;
    Rawl2V.build_args.out = out;
    Rawl2V.build_args.cap = EMBED_SIZEOF(out);
    Rawl2.build(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    Rawl2V.build_args.dst = DST;
    Rawl2V.build_args.src = SRC;
    Rawl2V.build_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_args.payload = EMBED_NULL;
    Rawl2V.build_args.payload_len = 0;
    Rawl2V.build_args.out = EMBED_NULL;
    Rawl2V.build_args.cap = EMBED_SIZEOF(out);
    Rawl2.build(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    Rawl2V.build_args.dst = DST;
    Rawl2V.build_args.src = SRC;
    Rawl2V.build_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_args.payload = EMBED_NULL;
    Rawl2V.build_args.payload_len = 4;
    Rawl2V.build_args.out = out;
    Rawl2V.build_args.cap = EMBED_SIZEOF(out);
    Rawl2.build(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    Rawl2V.build_vlan_args.dst = EMBED_NULL;
    Rawl2V.build_vlan_args.src = SRC;
    Rawl2V.build_vlan_args.pcp = 0;
    Rawl2V.build_vlan_args.dei = EMBED_FALSE;
    Rawl2V.build_vlan_args.vid = 1;
    Rawl2V.build_vlan_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_vlan_args.payload = EMBED_NULL;
    Rawl2V.build_vlan_args.payload_len = 0;
    Rawl2V.build_vlan_args.out = out;
    Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
    Rawl2.build_vlan(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    Rawl2V.build_vlan_args.dst = DST;
    Rawl2V.build_vlan_args.src = SRC;
    Rawl2V.build_vlan_args.pcp = 0;
    Rawl2V.build_vlan_args.dei = EMBED_FALSE;
    Rawl2V.build_vlan_args.vid = 1;
    Rawl2V.build_vlan_args.ethertype = ETHERTYPE_IPV4;
    Rawl2V.build_vlan_args.payload = EMBED_NULL;
    Rawl2V.build_vlan_args.payload_len = 4;
    Rawl2V.build_vlan_args.out = out;
    Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
    Rawl2.build_vlan(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    // A tagged frame needs a source address and a place to go.
    Rawl2V.build_vlan_args.dst = DST;
    Rawl2V.build_vlan_args.src = EMBED_NULL;
    Rawl2V.build_vlan_args.payload = EMBED_NULL;
    Rawl2V.build_vlan_args.payload_len = 0;
    Rawl2V.build_vlan_args.out = out;
    Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
    Rawl2.build_vlan(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
    Rawl2V.build_vlan_args.src = SRC;
    Rawl2V.build_vlan_args.out = EMBED_NULL;
    Rawl2.build_vlan(rawl2_work);
    TEST_ASSERT_EQUAL_UINT(0u, Rawl2V.n);
}

// A payload of any length up to the buffer comes back byte for byte, tagged or not.
void test_payload_round_trip(void)
{
    embed_u8 payload[64];
    for (embed_word i = 0; i < EMBED_SIZEOF(payload); i++)
    {
        payload[i] = (embed_u8)(i * 5 + 3);
    }
    embed_u8 out[128];
    EthFrame f;

    for (embed_word len = 0; len <= EMBED_SIZEOF(payload); len++)
    {
        Rawl2V.build_args.dst = DST;
        Rawl2V.build_args.src = SRC;
        Rawl2V.build_args.ethertype = ETHERTYPE_GOOSE;
        Rawl2V.build_args.payload = len ? payload : EMBED_NULL;
        Rawl2V.build_args.payload_len = len;
        Rawl2V.build_args.out = out;
        Rawl2V.build_args.cap = EMBED_SIZEOF(out);
        Rawl2.build(rawl2_work);
        embed_word n = Rawl2V.n;
        TEST_ASSERT_EQUAL_UINT(ETH_HDR_LEN + len, n);
        Rawl2V.parse_args.frame = out;
        Rawl2V.parse_args.len = n;
        Rawl2V.parse_args.out = &f;
        Rawl2.parse(rawl2_work);
        TEST_ASSERT_TRUE(Rawl2V.ok);
        TEST_ASSERT_EQUAL_UINT(len, f.payload_len);
        if (len)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, f.payload, len);
        }

        Rawl2V.build_vlan_args.dst = DST;
        Rawl2V.build_vlan_args.src = SRC;
        Rawl2V.build_vlan_args.pcp = 3;
        Rawl2V.build_vlan_args.dei = EMBED_FALSE;
        Rawl2V.build_vlan_args.vid = 7;
        Rawl2V.build_vlan_args.ethertype = ETHERTYPE_GOOSE;
        Rawl2V.build_vlan_args.payload = len ? payload : EMBED_NULL;
        Rawl2V.build_vlan_args.payload_len = len;
        Rawl2V.build_vlan_args.out = out;
        Rawl2V.build_vlan_args.cap = EMBED_SIZEOF(out);
        Rawl2.build_vlan(rawl2_work);
        n = Rawl2V.n;
        TEST_ASSERT_EQUAL_UINT(ETH_VLAN_HDR_LEN + len, n);
        Rawl2V.parse_args.frame = out;
        Rawl2V.parse_args.len = n;
        Rawl2V.parse_args.out = &f;
        Rawl2.parse(rawl2_work);
        TEST_ASSERT_TRUE(Rawl2V.ok);
        TEST_ASSERT_EQUAL_UINT(len, f.payload_len);
        if (len)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, f.payload, len);
        }
    }
}
