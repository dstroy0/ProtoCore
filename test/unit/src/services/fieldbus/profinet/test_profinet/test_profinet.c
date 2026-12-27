// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the PROFINET DCP frame codec (services/fieldbus/profinet/profinet.h).
//
// The main case is test_dcp_header_layout. A DCP PDU is a FrameID, then exactly ten header octets:
// ServiceID, ServiceType, Xid (4), ResponseDelayFactor (2), DCPDataLength (2), all big-endian. This
// fixes the offset of each field.
//
// The layout and the constants come from two implementations of
// IEC 61158-6-10. These are the Wireshark PROFINET dissector (plugins/profinet/packet-pn-dcp.c) and
// the rt-labs p-net pf_dcp_header_t struct. A DCPDataLength one field early makes a device read the
// block data as its own length. This case holds the codec against that.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/profinet/profinet.h"

#include <unity.h>

static embed_u8 profinet_work[16]; // the borrow an entry takes; Profinet never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// packet-pn-dcp.c PNDCP_SERVICE_ID_*, PNDCP_SERVICE_TYPE_*, PNDCP_OPTION_*, PNDCP_SUBOPTION_*.
void test_dcp_constants(void)
{
    TEST_ASSERT_EQUAL_HEX16(0xFEFC, PN_FRAMEID_DCP_HELLO);
    TEST_ASSERT_EQUAL_HEX16(0xFEFD, PN_FRAMEID_DCP_GETSET);
    TEST_ASSERT_EQUAL_HEX16(0xFEFE, PN_FRAMEID_DCP_IDENT_REQ);
    TEST_ASSERT_EQUAL_HEX16(0xFEFF, PN_FRAMEID_DCP_IDENT_RES);

    TEST_ASSERT_EQUAL_HEX8(0x03, PN_DCP_SERVICE_GET);
    TEST_ASSERT_EQUAL_HEX8(0x04, PN_DCP_SERVICE_SET);
    TEST_ASSERT_EQUAL_HEX8(0x05, PN_DCP_SERVICE_IDENTIFY);
    TEST_ASSERT_EQUAL_HEX8(0x00, PN_DCP_TYPE_REQUEST);
    TEST_ASSERT_EQUAL_HEX8(0x01, PN_DCP_TYPE_RESPONSE_SUCCESS);

    TEST_ASSERT_EQUAL_HEX8(0x01, PN_DCP_OPT_IP);
    TEST_ASSERT_EQUAL_HEX8(0x02, PN_DCP_SUB_IP_PARAM);
    TEST_ASSERT_EQUAL_HEX8(0x02, PN_DCP_OPT_DEVICE);
    TEST_ASSERT_EQUAL_HEX8(0x02, PN_DCP_SUB_DEV_NAME_OF_STATION);
    TEST_ASSERT_EQUAL_HEX8(0x03, PN_DCP_SUB_DEV_ID);
    TEST_ASSERT_EQUAL_HEX8(0xFF, PN_DCP_OPT_ALL);
    TEST_ASSERT_EQUAL_HEX8(0xFF, PN_DCP_SUB_ALL);
    TEST_ASSERT_EQUAL_INT(12, PN_DCP_HDR_LEN); // FrameID(2) + the 10-octet DCP header
}

// The header is FrameID(2) ServiceID(1) ServiceType(1) Xid(4) ResponseDelayFactor(2)
// DCPDataLength(2), every multi-octet field big-endian.
void test_dcp_header_layout(void)
{
    embed_u8 out[16];
    ProfinetV.dcp_header_args.frame_id = PN_FRAMEID_DCP_IDENT_REQ;
    ProfinetV.dcp_header_args.service_id = PN_DCP_SERVICE_IDENTIFY;
    ProfinetV.dcp_header_args.service_type = PN_DCP_TYPE_REQUEST;
    ProfinetV.dcp_header_args.xid = 0x11223344u;
    ProfinetV.dcp_header_args.response_delay = 0x0001;
    ProfinetV.dcp_header_args.data_length = 0x0008;
    ProfinetV.dcp_header_args.out = out;
    ProfinetV.dcp_header_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_header(profinet_work);
    embed_word n = ProfinetV.n;
    TEST_ASSERT_EQUAL_UINT(PN_DCP_HDR_LEN, n);
    static const embed_u8 WANT[12] = {
        0xFE, 0xFE,             // FrameID, DCP Identify request
        0x05,                   // ServiceID Identify
        0x00,                   // ServiceType Request
        0x11, 0x22, 0x33, 0x44, // Xid
        0x00, 0x01,             // ResponseDelayFactor
        0x00, 0x08,             // DCPDataLength
    };
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, PN_DCP_HDR_LEN);

    PnDcpHeader h;
    ProfinetV.dcp_parse_header_args.frame = out;
    ProfinetV.dcp_parse_header_args.len = n;
    ProfinetV.dcp_parse_header_args.out = &h;
    Profinet.dcp_parse_header(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    TEST_ASSERT_EQUAL_HEX16(PN_FRAMEID_DCP_IDENT_REQ, h.frame_id);
    TEST_ASSERT_EQUAL_HEX8(PN_DCP_SERVICE_IDENTIFY, h.service_id);
    TEST_ASSERT_EQUAL_HEX8(PN_DCP_TYPE_REQUEST, h.service_type);
    TEST_ASSERT_EQUAL_HEX32(0x11223344u, h.xid);
    TEST_ASSERT_EQUAL_UINT16(0x0001, h.response_delay);
    TEST_ASSERT_EQUAL_UINT16(0x0008, h.data_length);
}

// Each header field has its full width. Thus the extremes of each survive the round trip.
void test_dcp_header_field_widths(void)
{
    embed_u8 out[16];
    PnDcpHeader h;

    ProfinetV.dcp_header_args.frame_id = 0xFFFF;
    ProfinetV.dcp_header_args.service_id = 0xFF;
    ProfinetV.dcp_header_args.service_type = 0xFF;
    ProfinetV.dcp_header_args.xid = 0xFFFFFFFFu;
    ProfinetV.dcp_header_args.response_delay = 0xFFFF;
    ProfinetV.dcp_header_args.data_length = 0xFFFF;
    ProfinetV.dcp_header_args.out = out;
    ProfinetV.dcp_header_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_header(profinet_work);
    TEST_ASSERT_EQUAL_UINT(PN_DCP_HDR_LEN, ProfinetV.n);
    ProfinetV.dcp_parse_header_args.frame = out;
    ProfinetV.dcp_parse_header_args.len = PN_DCP_HDR_LEN;
    ProfinetV.dcp_parse_header_args.out = &h;
    Profinet.dcp_parse_header(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    TEST_ASSERT_EQUAL_HEX16(0xFFFF, h.frame_id);
    TEST_ASSERT_EQUAL_HEX8(0xFF, h.service_id);
    TEST_ASSERT_EQUAL_HEX8(0xFF, h.service_type);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, h.xid);
    TEST_ASSERT_EQUAL_UINT16(0xFFFF, h.response_delay);
    TEST_ASSERT_EQUAL_UINT16(0xFFFF, h.data_length);

    ProfinetV.dcp_header_args.frame_id = 0;
    ProfinetV.dcp_header_args.service_id = 0;
    ProfinetV.dcp_header_args.service_type = 0;
    ProfinetV.dcp_header_args.xid = 0;
    ProfinetV.dcp_header_args.response_delay = 0;
    ProfinetV.dcp_header_args.data_length = 0;
    ProfinetV.dcp_header_args.out = out;
    ProfinetV.dcp_header_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_header(profinet_work);
    TEST_ASSERT_EQUAL_UINT(PN_DCP_HDR_LEN, ProfinetV.n);
    ProfinetV.dcp_parse_header_args.frame = out;
    ProfinetV.dcp_parse_header_args.len = PN_DCP_HDR_LEN;
    ProfinetV.dcp_parse_header_args.out = &h;
    Profinet.dcp_parse_header(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    TEST_ASSERT_EQUAL_HEX32(0u, h.xid);
    TEST_ASSERT_EQUAL_UINT16(0, h.data_length);
}

// A DCP block is option(1) suboption(1) blockLength(2) then the value, and "if we have an odd
// number of bytes in this block, add a padding byte". blockLength does not count the pad. Thus an
// odd-length value makes a block one octet longer than the length field says.
void test_dcp_block_layout_and_padding(void)
{
    embed_u8 out[64];

    // "et200sp" is seven octets. Thus the block declares 7 and occupies 4 + 7 + 1 = 12
    const char *name = "et200sp";
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_DEVICE;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_DEV_NAME_OF_STATION;
    ProfinetV.dcp_block_args.value = (const embed_u8 *)name;
    ProfinetV.dcp_block_args.value_len = 7;
    ProfinetV.dcp_block_args.out = out;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_block(profinet_work);
    embed_word n = ProfinetV.n;
    TEST_ASSERT_EQUAL_UINT(12u, n);
    static const embed_u8 WANT[12] = {0x02, 0x02, 0x00, 0x07, 'e', 't', '2', '0', '0', 's', 'p', 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, 12);

    // an even-length value needs no pad: an IPParameter block is 12 octets of IP + mask + gateway
    static const embed_u8 IPPARAM[12] = {192, 168, 1, 85, 255, 255, 255, 0, 192, 168, 1, 1};
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_IP;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_IP_PARAM;
    ProfinetV.dcp_block_args.value = IPPARAM;
    ProfinetV.dcp_block_args.value_len = EMBED_SIZEOF(IPPARAM);
    ProfinetV.dcp_block_args.out = out;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_block(profinet_work);
    n = ProfinetV.n;
    TEST_ASSERT_EQUAL_UINT(16u, n);
    TEST_ASSERT_EQUAL_HEX8(PN_DCP_OPT_IP, out[0]);
    TEST_ASSERT_EQUAL_HEX8(PN_DCP_SUB_IP_PARAM, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x0C, out[3]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(IPPARAM, out + 4, EMBED_SIZEOF(IPPARAM));

    // an empty value block (the AllSelector an Identify-All request carries) is the 4 header octets
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_ALL;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_ALL;
    ProfinetV.dcp_block_args.value = EMBED_NULL;
    ProfinetV.dcp_block_args.value_len = 0;
    ProfinetV.dcp_block_args.out = out;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_block(profinet_work);
    n = ProfinetV.n;
    TEST_ASSERT_EQUAL_UINT(4u, n);
    static const embed_u8 ALL[4] = {0xFF, 0xFF, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ALL, out, 4);
}

// One block after another, and the walker stops on each in turn. The walker must step over the pad
// of the odd-length block. Otherwise it misreads each later block.
static struct
{
    int n;
    embed_u8 option[4];
    embed_u8 suboption[4];
    embed_word len[4];
    embed_u8 first[4];
} g_walk;

static void collect(embed_u8 option, embed_u8 suboption, const embed_u8 *value, embed_word value_len, void *arg)
{
    (void)arg;
    if (g_walk.n < 4)
    {
        g_walk.option[g_walk.n] = option;
        g_walk.suboption[g_walk.n] = suboption;
        g_walk.len[g_walk.n] = value_len;
        g_walk.first[g_walk.n] = value_len ? value[0] : 0;
        g_walk.n++;
    }
}

void test_dcp_walk_steps_over_the_pad(void)
{
    embed_u8 blocks[64];
    embed_word off = 0;
    const char *name = "plc1"; // even
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_DEVICE;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_DEV_NAME_OF_STATION;
    ProfinetV.dcp_block_args.value = (const embed_u8 *)name;
    ProfinetV.dcp_block_args.value_len = 4;
    ProfinetV.dcp_block_args.out = blocks + off;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(blocks) - off;
    Profinet.dcp_block(profinet_work);
    off += ProfinetV.n;
    static const embed_u8 DEVID[5] = {0x01, 0x2A, 0x03, 0x04, 0x05}; // odd. Thus this block has a pad
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_DEVICE;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_DEV_ID;
    ProfinetV.dcp_block_args.value = DEVID;
    ProfinetV.dcp_block_args.value_len = EMBED_SIZEOF(DEVID);
    ProfinetV.dcp_block_args.out = blocks + off;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(blocks) - off;
    Profinet.dcp_block(profinet_work);
    off += ProfinetV.n;
    static const embed_u8 IPPARAM[12] = {10, 0, 0, 5, 255, 255, 255, 0, 10, 0, 0, 1};
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_IP;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_IP_PARAM;
    ProfinetV.dcp_block_args.value = IPPARAM;
    ProfinetV.dcp_block_args.value_len = EMBED_SIZEOF(IPPARAM);
    ProfinetV.dcp_block_args.out = blocks + off;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(blocks) - off;
    Profinet.dcp_block(profinet_work);
    off += ProfinetV.n;
    TEST_ASSERT_EQUAL_UINT(8u + 10u + 16u, off);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_walk), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_walk)));
    ProfinetV.dcp_walk_args.blocks = blocks;
    ProfinetV.dcp_walk_args.len = off;
    ProfinetV.dcp_walk_args.cb = collect;
    ProfinetV.dcp_walk_args.arg = EMBED_NULL;
    Profinet.dcp_walk(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    TEST_ASSERT_EQUAL_INT(3, g_walk.n);

    TEST_ASSERT_EQUAL_HEX8(PN_DCP_OPT_DEVICE, g_walk.option[0]);
    TEST_ASSERT_EQUAL_HEX8(PN_DCP_SUB_DEV_NAME_OF_STATION, g_walk.suboption[0]);
    TEST_ASSERT_EQUAL_UINT(4u, g_walk.len[0]);
    TEST_ASSERT_EQUAL_HEX8('p', g_walk.first[0]);

    TEST_ASSERT_EQUAL_HEX8(PN_DCP_SUB_DEV_ID, g_walk.suboption[1]);
    TEST_ASSERT_EQUAL_UINT(5u, g_walk.len[1]); // the pad is not part of the value
    TEST_ASSERT_EQUAL_HEX8(0x01, g_walk.first[1]);

    TEST_ASSERT_EQUAL_HEX8(PN_DCP_OPT_IP, g_walk.option[2]);
    TEST_ASSERT_EQUAL_UINT(12u, g_walk.len[2]);
    TEST_ASSERT_EQUAL_HEX8(10, g_walk.first[2]);
}

// DCPBlockLength is 16 bits. Thus a value of 65536 octets is a refusal. A block with no value reaches the callback
// with no value pointer.
void test_dcp_block_length_bounds_and_an_empty_block_in_a_walk(void)
{
    static const embed_u8 ONE[1] = {0u};
    embed_u8 out[16];
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_DEVICE;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_DEV_ID;
    ProfinetV.dcp_block_args.value = ONE;
    ProfinetV.dcp_block_args.value_len = 0x10000u;
    ProfinetV.dcp_block_args.out = out;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_block(profinet_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfinetV.n);

    static const embed_u8 ALL[4] = {0xFF, 0xFF, 0x00, 0x00};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_walk), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_walk)));
    ProfinetV.dcp_walk_args.blocks = ALL;
    ProfinetV.dcp_walk_args.len = EMBED_SIZEOF(ALL);
    ProfinetV.dcp_walk_args.cb = collect;
    ProfinetV.dcp_walk_args.arg = EMBED_NULL;
    Profinet.dcp_walk(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    TEST_ASSERT_EQUAL_INT(1, g_walk.n);
    TEST_ASSERT_EQUAL_UINT(0u, g_walk.len[0]);
}

// A whole DCP Identify response, as a device answers one. The DCPDataLength of the header counts
// exactly the blocks after it, and the walk over those blocks reads exactly them.
void test_identify_response_frame(void)
{
    embed_u8 frame[128];
    const char *name = "et200sp";
    static const embed_u8 IPPARAM[12] = {192, 168, 1, 85, 255, 255, 255, 0, 192, 168, 1, 1};

    embed_u8 blocks[64];
    embed_word blen = 0;
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_DEVICE;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_DEV_NAME_OF_STATION;
    ProfinetV.dcp_block_args.value = (const embed_u8 *)name;
    ProfinetV.dcp_block_args.value_len = 7;
    ProfinetV.dcp_block_args.out = blocks + blen;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(blocks) - blen;
    Profinet.dcp_block(profinet_work);
    blen += ProfinetV.n;
    ProfinetV.dcp_block_args.option = PN_DCP_OPT_IP;
    ProfinetV.dcp_block_args.suboption = PN_DCP_SUB_IP_PARAM;
    ProfinetV.dcp_block_args.value = IPPARAM;
    ProfinetV.dcp_block_args.value_len = EMBED_SIZEOF(IPPARAM);
    ProfinetV.dcp_block_args.out = blocks + blen;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(blocks) - blen;
    Profinet.dcp_block(profinet_work);
    blen += ProfinetV.n;

    ProfinetV.dcp_header_args.frame_id = PN_FRAMEID_DCP_IDENT_RES;
    ProfinetV.dcp_header_args.service_id = PN_DCP_SERVICE_IDENTIFY;
    ProfinetV.dcp_header_args.service_type = PN_DCP_TYPE_RESPONSE_SUCCESS;
    ProfinetV.dcp_header_args.xid = 0x12345678u;
    ProfinetV.dcp_header_args.response_delay = 0;
    ProfinetV.dcp_header_args.data_length = (embed_u16)blen;
    ProfinetV.dcp_header_args.out = frame;
    ProfinetV.dcp_header_args.cap = EMBED_SIZEOF(frame);
    Profinet.dcp_header(profinet_work);
    embed_word hlen = ProfinetV.n;
    TEST_ASSERT_EQUAL_UINT(PN_DCP_HDR_LEN, hlen);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (frame + hlen), .src = (blocks), .bytes = (blen));

    PnDcpHeader h;
    ProfinetV.dcp_parse_header_args.frame = frame;
    ProfinetV.dcp_parse_header_args.len = hlen + blen;
    ProfinetV.dcp_parse_header_args.out = &h;
    Profinet.dcp_parse_header(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    TEST_ASSERT_EQUAL_HEX16(PN_FRAMEID_DCP_IDENT_RES, h.frame_id);
    TEST_ASSERT_EQUAL_HEX8(PN_DCP_TYPE_RESPONSE_SUCCESS, h.service_type);
    TEST_ASSERT_EQUAL_HEX32(0x12345678u, h.xid);
    TEST_ASSERT_EQUAL_UINT16(0, h.response_delay); // zero on a response
    TEST_ASSERT_EQUAL_UINT16((embed_u16)blen, h.data_length);
    TEST_ASSERT_EQUAL_UINT(hlen + h.data_length, hlen + blen);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_walk), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_walk)));
    ProfinetV.dcp_walk_args.blocks = frame + hlen;
    ProfinetV.dcp_walk_args.len = h.data_length;
    ProfinetV.dcp_walk_args.cb = collect;
    ProfinetV.dcp_walk_args.arg = EMBED_NULL;
    Profinet.dcp_walk(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    TEST_ASSERT_EQUAL_INT(2, g_walk.n);
    TEST_ASSERT_EQUAL_UINT(7u, g_walk.len[0]);
    TEST_ASSERT_EQUAL_UINT(12u, g_walk.len[1]);
}

// The walk refuses a block whose length runs past the end of the data, and does not read past it.
void test_dcp_walk_refuses_an_overrun(void)
{
    static const embed_u8 OVERRUN[8] = {0x02, 0x02, 0x00, 0x10, 'a', 'b', 'c', 'd'}; // claims 16, carries 4
    ProfinetV.dcp_walk_args.blocks = OVERRUN;
    ProfinetV.dcp_walk_args.len = EMBED_SIZEOF(OVERRUN);
    ProfinetV.dcp_walk_args.cb = collect;
    ProfinetV.dcp_walk_args.arg = EMBED_NULL;
    Profinet.dcp_walk(profinet_work);
    TEST_ASSERT_FALSE(ProfinetV.ok);

    // a last fragment shorter than a block header is simply the end of the blocks
    static const embed_u8 TRAILING[10] = {0x02, 0x02, 0x00, 0x04, 'p', 'l', 'c', '1', 0x02, 0x03};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_walk), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_walk)));
    ProfinetV.dcp_walk_args.blocks = TRAILING;
    ProfinetV.dcp_walk_args.len = EMBED_SIZEOF(TRAILING);
    ProfinetV.dcp_walk_args.cb = collect;
    ProfinetV.dcp_walk_args.arg = EMBED_NULL;
    Profinet.dcp_walk(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    TEST_ASSERT_EQUAL_INT(1, g_walk.n);

    // a null callback still validates the block chain
    ProfinetV.dcp_walk_args.blocks = TRAILING;
    ProfinetV.dcp_walk_args.len = 8;
    ProfinetV.dcp_walk_args.cb = EMBED_NULL;
    ProfinetV.dcp_walk_args.arg = EMBED_NULL;
    Profinet.dcp_walk(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    ProfinetV.dcp_walk_args.blocks = OVERRUN;
    ProfinetV.dcp_walk_args.len = EMBED_SIZEOF(OVERRUN);
    ProfinetV.dcp_walk_args.cb = EMBED_NULL;
    ProfinetV.dcp_walk_args.arg = EMBED_NULL;
    Profinet.dcp_walk(profinet_work);
    TEST_ASSERT_FALSE(ProfinetV.ok);
}

// Anything shorter than the header cannot be a DCP PDU, and a builder given less room writes
// nothing.
void test_bounds_refusals(void)
{
    embed_u8 out[16];
    PnDcpHeader h;
    static const embed_u8 VALUE[4] = {1, 2, 3, 4};

    for (embed_word cap = 0; cap < PN_DCP_HDR_LEN; cap++)
    {
        ProfinetV.dcp_header_args.frame_id = 0xFEFE;
        ProfinetV.dcp_header_args.service_id = 5;
        ProfinetV.dcp_header_args.service_type = 0;
        ProfinetV.dcp_header_args.xid = 0;
        ProfinetV.dcp_header_args.response_delay = 0;
        ProfinetV.dcp_header_args.data_length = 0;
        ProfinetV.dcp_header_args.out = out;
        ProfinetV.dcp_header_args.cap = cap;
        Profinet.dcp_header(profinet_work);
        TEST_ASSERT_EQUAL_UINT(0u, ProfinetV.n);
    }
    ProfinetV.dcp_header_args.frame_id = 0xFEFE;
    ProfinetV.dcp_header_args.service_id = 5;
    ProfinetV.dcp_header_args.service_type = 0;
    ProfinetV.dcp_header_args.xid = 0;
    ProfinetV.dcp_header_args.response_delay = 0;
    ProfinetV.dcp_header_args.data_length = 0;
    ProfinetV.dcp_header_args.out = EMBED_NULL;
    ProfinetV.dcp_header_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_header(profinet_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfinetV.n);

    for (embed_word cap = 0; cap < 8; cap++)
    {
        ProfinetV.dcp_block_args.option = 2;
        ProfinetV.dcp_block_args.suboption = 2;
        ProfinetV.dcp_block_args.value = VALUE;
        ProfinetV.dcp_block_args.value_len = EMBED_SIZEOF(VALUE);
        ProfinetV.dcp_block_args.out = out;
        ProfinetV.dcp_block_args.cap = cap;
        Profinet.dcp_block(profinet_work);
        TEST_ASSERT_EQUAL_UINT(0u, ProfinetV.n);
    }
    ProfinetV.dcp_block_args.option = 2;
    ProfinetV.dcp_block_args.suboption = 2;
    ProfinetV.dcp_block_args.value = VALUE;
    ProfinetV.dcp_block_args.value_len = EMBED_SIZEOF(VALUE);
    ProfinetV.dcp_block_args.out = out;
    ProfinetV.dcp_block_args.cap = 8;
    Profinet.dcp_block(profinet_work);
    TEST_ASSERT_EQUAL_UINT(8u, ProfinetV.n);
    ProfinetV.dcp_block_args.option = 2;
    ProfinetV.dcp_block_args.suboption = 2;
    ProfinetV.dcp_block_args.value = EMBED_NULL;
    ProfinetV.dcp_block_args.value_len = 4;
    ProfinetV.dcp_block_args.out = out;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_block(profinet_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfinetV.n);
    ProfinetV.dcp_block_args.option = 2;
    ProfinetV.dcp_block_args.suboption = 2;
    ProfinetV.dcp_block_args.value = VALUE;
    ProfinetV.dcp_block_args.value_len = EMBED_SIZEOF(VALUE);
    ProfinetV.dcp_block_args.out = EMBED_NULL;
    ProfinetV.dcp_block_args.cap = EMBED_SIZEOF(out);
    Profinet.dcp_block(profinet_work);
    TEST_ASSERT_EQUAL_UINT(0u, ProfinetV.n);

    embed_u8 frame[PN_DCP_HDR_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frame), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(frame)));
    for (embed_word n = 0; n < PN_DCP_HDR_LEN; n++)
    {
        ProfinetV.dcp_parse_header_args.frame = frame;
        ProfinetV.dcp_parse_header_args.len = n;
        ProfinetV.dcp_parse_header_args.out = &h;
        Profinet.dcp_parse_header(profinet_work);
        TEST_ASSERT_FALSE(ProfinetV.ok);
    }
    ProfinetV.dcp_parse_header_args.frame = frame;
    ProfinetV.dcp_parse_header_args.len = PN_DCP_HDR_LEN;
    ProfinetV.dcp_parse_header_args.out = &h;
    Profinet.dcp_parse_header(profinet_work);
    TEST_ASSERT_TRUE(ProfinetV.ok);
    ProfinetV.dcp_parse_header_args.frame = EMBED_NULL;
    ProfinetV.dcp_parse_header_args.len = PN_DCP_HDR_LEN;
    ProfinetV.dcp_parse_header_args.out = &h;
    Profinet.dcp_parse_header(profinet_work);
    TEST_ASSERT_FALSE(ProfinetV.ok);
    ProfinetV.dcp_parse_header_args.frame = frame;
    ProfinetV.dcp_parse_header_args.len = PN_DCP_HDR_LEN;
    ProfinetV.dcp_parse_header_args.out = EMBED_NULL;
    Profinet.dcp_parse_header(profinet_work);
    TEST_ASSERT_FALSE(ProfinetV.ok);
}
