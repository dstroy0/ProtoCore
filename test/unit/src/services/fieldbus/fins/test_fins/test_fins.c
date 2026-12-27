// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Omron FINS frame codec (services/fieldbus/fins/fins.h).
//
// The source is the FINS command reference of Omron (W342, section 5). A frame is a 10-octet routing
// header ICF RSV GCT DNA DA1 DA2 SNA SA1 SA2 SID, then MRC/SRC, then big-endian command parameters.
//
// The main case is test_memory_area_read_octets. Each FINS master sends MEMORY AREA READ (command
// code 0101). The reference gives its parameter block as memory-area code(1) + start address(3, a
// 2-octet word address then a bit) + number of items(2, big-endian). Each expected octet below comes
// from that table, and its comment shows the address arithmetic.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/fins/fins.h"

#include <unity.h>

static embed_u8 fins_work[16]; // the borrow an entry takes; Fins never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

#define FINS_AREA_DM_WORD 0x82u ///< DM Area, word access - the memory-area code from W342 section 5-2

// A master at node 2 that sends to node 1 unit 0 on the local network, service id 0.
static FinsHeader master_header(void)
{
    FinsHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    h.icf = FINS_ICF_COMMAND;
    h.rsv = 0x00;
    h.gct = 0x02;
    h.dna = 0x00;
    h.da1 = 0x01;
    h.da2 = 0x00;
    h.sna = 0x00;
    h.sa1 = 0x02;
    h.sa2 = 0x00;
    h.sid = 0x00;
    return h;
}

// The header is exactly ten octets. The reference publishes the ICF bit assignments, and the gateway
// count octet is always 0x02.
void test_published_header_constants(void)
{
    TEST_ASSERT_EQUAL_size_t(10u, (embed_word)FINS_HEADER_SIZE);
    // ICF bit 6 selects command(0) / response(1); bit 7 requests gateway use.
    TEST_ASSERT_EQUAL_HEX8(0x80u, FINS_ICF_COMMAND);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, FINS_ICF_RESPONSE);
    TEST_ASSERT_EQUAL_HEX8(0x40u, (embed_u8)(FINS_ICF_RESPONSE ^ FINS_ICF_COMMAND));
    // ICF bit 0 set means that the command needs no response.
    TEST_ASSERT_EQUAL_HEX8(0x01u, FINS_ICF_NO_RESPONSE);

    TEST_ASSERT_EQUAL_HEX8(0x01u, FINS_MRC_MEMORY_AREA);
    TEST_ASSERT_EQUAL_HEX8(0x01u, FINS_SRC_MEMORY_AREA_READ);
    TEST_ASSERT_EQUAL_HEX8(0x02u, FINS_SRC_MEMORY_AREA_WRITE);
    TEST_ASSERT_EQUAL_HEX8(0x04u, FINS_MRC_OPERATING_MODE);
    TEST_ASSERT_EQUAL_HEX8(0x01u, FINS_SRC_RUN);
    TEST_ASSERT_EQUAL_HEX8(0x02u, FINS_SRC_STOP);
    TEST_ASSERT_EQUAL_HEX8(0x02u, (embed_u8)FINS_RUN_MODE_MONITOR);
    TEST_ASSERT_EQUAL_HEX8(0x04u, (embed_u8)FINS_RUN_MODE_RUN);
}

// MEMORY AREA READ of 10 words from D100:
//
// ```
//   header  80 00 02 00 01 00 00 02 00 00
//   command 01 01                                       (MRC/SRC = 0101)
//   params  82        memory-area code, DM word
//           00 64     beginning word address, big-endian: D100 -> 100 -> 0x0064
//           00        bit number, 0 for a word read
//           00 0A     number of items, big-endian: 10 -> 0x000A
// ```
void test_memory_area_read_octets(void)
{
    static const embed_u8 WANT[18] = {
        0x80, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, // routing header
        0x01, 0x01,                                                 // MRC, SRC
        0x82, 0x00, 0x64, 0x00, 0x00, 0x0A,                         // area, address, bit, count
    };
    FinsHeader h = master_header();
    embed_u8 buf[32];
    FinsV.build_memory_area_read_args.buf = buf;
    FinsV.build_memory_area_read_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_memory_area_read_args.h = &h;
    FinsV.build_memory_area_read_args.area = FINS_AREA_DM_WORD;
    FinsV.build_memory_area_read_args.address = 100;
    FinsV.build_memory_area_read_args.bit = 0;
    FinsV.build_memory_area_read_args.count = 10;
    Fins.build_memory_area_read(fins_work);
    embed_word n = FinsV.n;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));
}

// MEMORY AREA WRITE (0102) repeats the read's six parameter octets and appends the write data, two
// big-endian octets per word item. Writing 0x1234 and 0x5678 to D100 is a count of 2 and 4 octets.
void test_memory_area_write_octets(void)
{
    static const embed_u8 DATA[4] = {0x12, 0x34, 0x56, 0x78};
    static const embed_u8 WANT[22] = {
        0x80, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, //
        0x01, 0x02,                                                 // MRC/SRC = 0102
        0x82, 0x00, 0x64, 0x00, 0x00, 0x02,                         // DM word, D100, bit 0, 2 items
        0x12, 0x34, 0x56, 0x78,                                     // the two words
    };
    FinsHeader h = master_header();
    embed_u8 buf[32];
    FinsV.build_memory_area_write_args.buf = buf;
    FinsV.build_memory_area_write_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_memory_area_write_args.h = &h;
    FinsV.build_memory_area_write_args.area = FINS_AREA_DM_WORD;
    FinsV.build_memory_area_write_args.address = 100;
    FinsV.build_memory_area_write_args.bit = 0;
    FinsV.build_memory_area_write_args.count = 2;
    FinsV.build_memory_area_write_args.data = DATA;
    FinsV.build_memory_area_write_args.data_len = EMBED_SIZEOF(DATA);
    Fins.build_memory_area_write(fins_work);
    embed_word n = FinsV.n;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));
}

// RUN (0401) carries the program number 0xFFFF (all programs) then the one-octet mode code; STOP
// (0402) carries no parameters at all. So it is header + MRC + SRC = 12 octets.
void test_operating_mode_commands(void)
{
    FinsHeader h = master_header();
    embed_u8 buf[32];

    FinsV.build_run_args.buf = buf;
    FinsV.build_run_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_run_args.h = &h;
    FinsV.build_run_args.mode = FINS_RUN_MODE_RUN;
    Fins.build_run(fins_work);
    TEST_ASSERT_EQUAL_size_t(15u, FinsV.n);
    static const embed_u8 RUN[5] = {0x04, 0x01, 0xFF, 0xFF, 0x04};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RUN, buf + FINS_HEADER_SIZE, EMBED_SIZEOF(RUN));

    FinsV.build_run_args.buf = buf;
    FinsV.build_run_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_run_args.h = &h;
    FinsV.build_run_args.mode = FINS_RUN_MODE_MONITOR;
    Fins.build_run(fins_work);
    TEST_ASSERT_EQUAL_size_t(15u, FinsV.n);
    TEST_ASSERT_EQUAL_HEX8(0x02u, buf[14]);

    FinsV.build_stop_args.buf = buf;
    FinsV.build_stop_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_stop_args.h = &h;
    Fins.build_stop(fins_work);
    TEST_ASSERT_EQUAL_size_t(12u, FinsV.n);
    static const embed_u8 STOP[2] = {0x04, 0x02};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(STOP, buf + FINS_HEADER_SIZE, EMBED_SIZEOF(STOP));
}

// Each routing octet survives build then parse, in its own position. A codec that swaps two fields
// still gives a round trip of a header with those two fields swapped. Thus each value here is
// distinct.
void test_header_round_trip(void)
{
    FinsHeader h;
    h.icf = 0x81;
    h.rsv = 0x00;
    h.gct = 0x02;
    h.dna = 0x03;
    h.da1 = 0x04;
    h.da2 = 0x05;
    h.sna = 0x06;
    h.sa1 = 0x07;
    h.sa2 = 0x08;
    h.sid = 0x09;

    static const embed_u8 PARAMS[3] = {0xAA, 0xBB, 0xCC};
    embed_u8 buf[32];
    FinsV.build_command_args.buf = buf;
    FinsV.build_command_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_command_args.h = &h;
    FinsV.build_command_args.mrc = 0x05;
    FinsV.build_command_args.src = 0x01;
    FinsV.build_command_args.params = PARAMS;
    FinsV.build_command_args.params_len = EMBED_SIZEOF(PARAMS);
    Fins.build_command(fins_work);
    embed_word n = FinsV.n;
    TEST_ASSERT_EQUAL_size_t(15u, n);

    FinsCommand c;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&c), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(c)));
    FinsV.parse_command_args.buf = buf;
    FinsV.parse_command_args.len = n;
    FinsV.parse_command_args.out = &c;
    Fins.parse_command(fins_work);
    TEST_ASSERT_TRUE(FinsV.ok);
    TEST_ASSERT_EQUAL_HEX8(h.icf, c.header.icf);
    TEST_ASSERT_EQUAL_HEX8(h.rsv, c.header.rsv);
    TEST_ASSERT_EQUAL_HEX8(h.gct, c.header.gct);
    TEST_ASSERT_EQUAL_HEX8(h.dna, c.header.dna);
    TEST_ASSERT_EQUAL_HEX8(h.da1, c.header.da1);
    TEST_ASSERT_EQUAL_HEX8(h.da2, c.header.da2);
    TEST_ASSERT_EQUAL_HEX8(h.sna, c.header.sna);
    TEST_ASSERT_EQUAL_HEX8(h.sa1, c.header.sa1);
    TEST_ASSERT_EQUAL_HEX8(h.sa2, c.header.sa2);
    TEST_ASSERT_EQUAL_HEX8(h.sid, c.header.sid);
    TEST_ASSERT_EQUAL_HEX8(0x05u, c.mrc);
    TEST_ASSERT_EQUAL_HEX8(0x01u, c.src);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PARAMS), c.params_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PARAMS, c.params, EMBED_SIZEOF(PARAMS));
}

// A response inserts a two-octet end code between the echoed command code and the data. MRES = 0
// and SRES = 0 is the only normal completion; anything else is an error the caller must see
// verbatim and not folded into a single flag.
void test_response_end_code(void)
{
    static const embed_u8 OK[16] = {
        0xC0, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, // response header, source/destination swapped
        0x01, 0x01,                                                 // echoed MRC/SRC
        0x00, 0x00,                                                 // MRES/SRES: normal completion
        0x12, 0x34,                                                 // one DM word
    };
    FinsResponse r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&r), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(r)));
    FinsV.parse_response_args.buf = OK;
    FinsV.parse_response_args.len = EMBED_SIZEOF(OK);
    FinsV.parse_response_args.out = &r;
    Fins.parse_response(fins_work);
    TEST_ASSERT_TRUE(FinsV.ok);
    TEST_ASSERT_EQUAL_HEX8(FINS_ICF_RESPONSE, r.header.icf);
    TEST_ASSERT_EQUAL_HEX8(0x01u, r.mrc);
    TEST_ASSERT_EQUAL_HEX8(0x01u, r.src);
    TEST_ASSERT_EQUAL_HEX8(0x00u, r.mres);
    TEST_ASSERT_EQUAL_HEX8(0x00u, r.sres);
    TEST_ASSERT_EQUAL_size_t(2u, r.data_len);
    TEST_ASSERT_EQUAL_HEX8(0x12u, r.data[0]);
    TEST_ASSERT_EQUAL_HEX8(0x34u, r.data[1]);

    embed_u8 err[14];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (err), .src = (OK), .bytes = (EMBED_SIZEOF(err)));
    err[12] = 0x11;
    err[13] = 0x01; // a non-zero end code, surfaced as its two octets
    FinsV.parse_response_args.buf = err;
    FinsV.parse_response_args.len = EMBED_SIZEOF(err);
    FinsV.parse_response_args.out = &r;
    Fins.parse_response(fins_work);
    TEST_ASSERT_TRUE(FinsV.ok);
    TEST_ASSERT_EQUAL_HEX8(0x11u, r.mres);
    TEST_ASSERT_EQUAL_HEX8(0x01u, r.sres);
    TEST_ASSERT_EQUAL_size_t(0u, r.data_len);
}

// A response is at least header + MRC + SRC + MRES + SRES = 14 octets, and a command at least
// header + MRC + SRC = 12. The parse refuses a frame one octet short of either, and reads nothing
// past it.
void test_parsers_refuse_short_frames(void)
{
    embed_u8 buf[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(buf)));

    FinsCommand c;
    FinsV.parse_command_args.buf = buf;
    FinsV.parse_command_args.len = 11;
    FinsV.parse_command_args.out = &c;
    Fins.parse_command(fins_work);
    TEST_ASSERT_FALSE(FinsV.ok);
    FinsV.parse_command_args.buf = buf;
    FinsV.parse_command_args.len = 12;
    FinsV.parse_command_args.out = &c;
    Fins.parse_command(fins_work);
    TEST_ASSERT_TRUE(FinsV.ok);
    TEST_ASSERT_EQUAL_size_t(0u, c.params_len);
    FinsV.parse_command_args.buf = EMBED_NULL;
    FinsV.parse_command_args.len = 12;
    FinsV.parse_command_args.out = &c;
    Fins.parse_command(fins_work);
    TEST_ASSERT_FALSE(FinsV.ok);
    FinsV.parse_command_args.buf = buf;
    FinsV.parse_command_args.len = 12;
    FinsV.parse_command_args.out = EMBED_NULL;
    Fins.parse_command(fins_work);
    TEST_ASSERT_FALSE(FinsV.ok);

    FinsResponse r;
    FinsV.parse_response_args.buf = buf;
    FinsV.parse_response_args.len = 13;
    FinsV.parse_response_args.out = &r;
    Fins.parse_response(fins_work);
    TEST_ASSERT_FALSE(FinsV.ok);
    FinsV.parse_response_args.buf = buf;
    FinsV.parse_response_args.len = 14;
    FinsV.parse_response_args.out = &r;
    Fins.parse_response(fins_work);
    TEST_ASSERT_TRUE(FinsV.ok);
    TEST_ASSERT_EQUAL_size_t(0u, r.data_len);
    FinsV.parse_response_args.buf = EMBED_NULL;
    FinsV.parse_response_args.len = 14;
    FinsV.parse_response_args.out = &r;
    Fins.parse_response(fins_work);
    TEST_ASSERT_FALSE(FinsV.ok);
    FinsV.parse_response_args.buf = buf;
    FinsV.parse_response_args.len = 14;
    FinsV.parse_response_args.out = EMBED_NULL;
    Fins.parse_response(fins_work);
    TEST_ASSERT_FALSE(FinsV.ok);
}

// A buffer one octet short of the whole frame yields 0, never a truncated command.
void test_builders_refuse_a_short_buffer(void)
{
    FinsHeader h = master_header();
    embed_u8 buf[32];
    static const embed_u8 DATA[4] = {0x12, 0x34, 0x56, 0x78};

    FinsV.build_memory_area_read_args.buf = buf;
    FinsV.build_memory_area_read_args.cap = 17;
    FinsV.build_memory_area_read_args.h = &h;
    FinsV.build_memory_area_read_args.area = FINS_AREA_DM_WORD;
    FinsV.build_memory_area_read_args.address = 100;
    FinsV.build_memory_area_read_args.bit = 0;
    FinsV.build_memory_area_read_args.count = 10;
    Fins.build_memory_area_read(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);
    FinsV.build_memory_area_read_args.buf = buf;
    FinsV.build_memory_area_read_args.cap = 18;
    FinsV.build_memory_area_read_args.h = &h;
    FinsV.build_memory_area_read_args.area = FINS_AREA_DM_WORD;
    FinsV.build_memory_area_read_args.address = 100;
    FinsV.build_memory_area_read_args.bit = 0;
    FinsV.build_memory_area_read_args.count = 10;
    Fins.build_memory_area_read(fins_work);
    TEST_ASSERT_EQUAL_size_t(18u, FinsV.n);

    // The prefix fits but the write data does not: the result is still 0, and no partial write without a header.
    FinsV.build_memory_area_write_args.buf = buf;
    FinsV.build_memory_area_write_args.cap = 21;
    FinsV.build_memory_area_write_args.h = &h;
    FinsV.build_memory_area_write_args.area = FINS_AREA_DM_WORD;
    FinsV.build_memory_area_write_args.address = 100;
    FinsV.build_memory_area_write_args.bit = 0;
    FinsV.build_memory_area_write_args.count = 2;
    FinsV.build_memory_area_write_args.data = DATA;
    FinsV.build_memory_area_write_args.data_len = EMBED_SIZEOF(DATA);
    Fins.build_memory_area_write(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);
    FinsV.build_memory_area_write_args.buf = buf;
    FinsV.build_memory_area_write_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_memory_area_write_args.h = &h;
    FinsV.build_memory_area_write_args.area = FINS_AREA_DM_WORD;
    FinsV.build_memory_area_write_args.address = 100;
    FinsV.build_memory_area_write_args.bit = 0;
    FinsV.build_memory_area_write_args.count = 2;
    FinsV.build_memory_area_write_args.data = EMBED_NULL;
    FinsV.build_memory_area_write_args.data_len = 4;
    Fins.build_memory_area_write(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);

    // The header and the prefix take 18 octets. Thus a capacity of 17 refuses the write before its data.
    FinsV.build_memory_area_write_args.buf = buf;
    FinsV.build_memory_area_write_args.cap = 17;
    FinsV.build_memory_area_write_args.h = &h;
    FinsV.build_memory_area_write_args.area = FINS_AREA_DM_WORD;
    FinsV.build_memory_area_write_args.address = 100;
    FinsV.build_memory_area_write_args.bit = 0;
    FinsV.build_memory_area_write_args.count = 2;
    FinsV.build_memory_area_write_args.data = DATA;
    FinsV.build_memory_area_write_args.data_len = EMBED_SIZEOF(DATA);
    Fins.build_memory_area_write(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);

    // A write with no data is the header and the prefix alone.
    FinsV.build_memory_area_write_args.buf = buf;
    FinsV.build_memory_area_write_args.cap = 18;
    FinsV.build_memory_area_write_args.h = &h;
    FinsV.build_memory_area_write_args.area = FINS_AREA_DM_WORD;
    FinsV.build_memory_area_write_args.address = 100;
    FinsV.build_memory_area_write_args.bit = 0;
    FinsV.build_memory_area_write_args.count = 0;
    FinsV.build_memory_area_write_args.data = EMBED_NULL;
    FinsV.build_memory_area_write_args.data_len = 0;
    Fins.build_memory_area_write(fins_work);
    TEST_ASSERT_EQUAL_size_t(18u, FinsV.n);

    FinsV.build_stop_args.buf = buf;
    FinsV.build_stop_args.cap = 11;
    FinsV.build_stop_args.h = &h;
    Fins.build_stop(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);
    FinsV.build_run_args.buf = buf;
    FinsV.build_run_args.cap = 14;
    FinsV.build_run_args.h = &h;
    FinsV.build_run_args.mode = FINS_RUN_MODE_RUN;
    Fins.build_run(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);
    FinsV.build_command_args.buf = EMBED_NULL;
    FinsV.build_command_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_command_args.h = &h;
    FinsV.build_command_args.mrc = 1;
    FinsV.build_command_args.src = 1;
    FinsV.build_command_args.params = EMBED_NULL;
    FinsV.build_command_args.params_len = 0;
    Fins.build_command(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);
    FinsV.build_command_args.buf = buf;
    FinsV.build_command_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_command_args.h = EMBED_NULL;
    FinsV.build_command_args.mrc = 1;
    FinsV.build_command_args.src = 1;
    FinsV.build_command_args.params = EMBED_NULL;
    FinsV.build_command_args.params_len = 0;
    Fins.build_command(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);
    FinsV.build_command_args.buf = buf;
    FinsV.build_command_args.cap = EMBED_SIZEOF(buf);
    FinsV.build_command_args.h = &h;
    FinsV.build_command_args.mrc = 1;
    FinsV.build_command_args.src = 1;
    FinsV.build_command_args.params = EMBED_NULL;
    FinsV.build_command_args.params_len = 3;
    Fins.build_command(fins_work);
    TEST_ASSERT_EQUAL_size_t(0u, FinsV.n);
}
