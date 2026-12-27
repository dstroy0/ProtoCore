// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IO-Link (SDCI) data-link message codec (services/fieldbus/iolink/iolink.h).
//
// The IO-Link Interface and System Specification, Annex A.1.6, states: a seed of 0x52 is XORed with
// the first octet of the message, every octet is XOR-processed, the check octet is included with
// its checksum bits set to "0", and the 8-bit result is compressed to 6 bits by equations (A.1):
//
// ```
//   D56 = D78 xor D58 xor D38 xor D18      D26 = D58 xor D48
//   D46 = D68 xor D48 xor D28 xor D08      D16 = D38 xor D28
//   D36 = D78 xor D68                      D06 = D18 xor D08
// ```
//
// test_type0_read_checksum is the load-bearing case: it folds a TYPE_0 master read message by those
// equations in the comment and asserts the octet that falls out. Thus a codec with the wrong seed,
// the wrong span or a transposed compression bit cannot reproduce it.

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/iolink/iolink.h"

#include <unity.h>

static embed_u8 iolink_work[16]; // the borrow an entry takes; Iolink never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Figure A.1: the MC octet is R/W in bit 7, communication channel in bits 6..5, address in bits
// 4..0. Table A.1 assigns the channels, Table A.2 the direction.
void test_mc_octet_fields(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x80u, IOL_MC_READ); // bit 7 set = read access
    TEST_ASSERT_EQUAL_HEX8(0x00u, IOL_MC_WRITE);
    TEST_ASSERT_EQUAL_UINT8(0u, IOL_CH_PROCESS);
    TEST_ASSERT_EQUAL_UINT8(1u, IOL_CH_PAGE);
    TEST_ASSERT_EQUAL_UINT8(2u, IOL_CH_DIAGNOSIS);
    TEST_ASSERT_EQUAL_UINT8(3u, IOL_CH_ISDU);

    // read, Page channel, address 0: 1 000 0 0000 -> 0x80 | (1 << 5) = 0xA0
    IolinkV.mc_args.read = EMBED_TRUE;
    IolinkV.mc_args.channel = IOL_CH_PAGE;
    IolinkV.mc_args.address = 0;
    Iolink.mc(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0xA0u, IolinkV.value);
    // write, ISDU channel, address 0x1F: (3 << 5) | 0x1F = 0x60 | 0x1F = 0x7F
    IolinkV.mc_args.read = EMBED_FALSE;
    IolinkV.mc_args.channel = IOL_CH_ISDU;
    IolinkV.mc_args.address = 0x1F;
    Iolink.mc(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x7Fu, IolinkV.value);
    // the address field is five bits. Thus bit 5 of a wider argument never leaks into the channel
    IolinkV.mc_args.read = EMBED_FALSE;
    IolinkV.mc_args.channel = IOL_CH_PROCESS;
    IolinkV.mc_args.address = 0x20;
    Iolink.mc(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, IolinkV.value);

    // Every field comes back out of every octet.
    for (unsigned v = 0; v < 256u; v++)
    {
        embed_u8 mc = (embed_u8)v;
        // One namespace, one result member. Thus each field is taken into a local before the next
        // call lands on it.
        IolinkV.mc_is_read_args.mc = mc;
        Iolink.mc_is_read(iolink_work);
        const embed_bool read = IolinkV.ok;

        IolinkV.mc_channel_args.mc = mc;
        Iolink.mc_channel(iolink_work);
        const embed_u8 channel = IolinkV.value;

        IolinkV.mc_address_args.mc = mc;
        Iolink.mc_address(iolink_work);
        const embed_u8 address = IolinkV.value;

        IolinkV.mc_args.read = read;
        IolinkV.mc_args.channel = channel;
        IolinkV.mc_args.address = address;
        Iolink.mc(iolink_work);
        TEST_ASSERT_EQUAL_HEX8(mc, IolinkV.value);
    }
}

// Figure A.2: the CKT octet carries the M-sequence type in bits 7..6 and the checksum in bits 5..0.
// Table A.3 defines types 0, 1 and 2; 3 is reserved.
void test_ckt_octet_fields(void)
{
    TEST_ASSERT_EQUAL_HEX8(0xC0u, IOL_CHECK_HIGH_MASK);
    TEST_ASSERT_EQUAL_HEX8(0x3Fu, IOL_CHECK_SUM_MASK);
    TEST_ASSERT_EQUAL_UINT8(0u, IOL_MSEQ_TYPE_0);
    TEST_ASSERT_EQUAL_UINT8(1u, IOL_MSEQ_TYPE_1);
    TEST_ASSERT_EQUAL_UINT8(2u, IOL_MSEQ_TYPE_2);

    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_0;
    IolinkV.ckt_args.checksum6 = 0;
    Iolink.ckt(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, IolinkV.value);
    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_1;
    IolinkV.ckt_args.checksum6 = 0;
    Iolink.ckt(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x40u, IolinkV.value);
    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_2;
    IolinkV.ckt_args.checksum6 = 0;
    Iolink.ckt(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x80u, IolinkV.value);
    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_1;
    IolinkV.ckt_args.checksum6 = 0x3F;
    Iolink.ckt(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x7Fu, IolinkV.value);
    // The checksum argument is six bits: a wider one never overwrites the type.
    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_1;
    IolinkV.ckt_args.checksum6 = 0xC0;
    Iolink.ckt(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x40u, IolinkV.value);
}

// Figure A.3: the CKS octet carries the Event flag in bit 7 (Table A.6), the PD status in bit 6
// (Table A.5, 1 = Process Data invalid) and the checksum in bits 5..0.
void test_cks_octet_fields(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x80u, IOL_CKS_EVENT);
    TEST_ASSERT_EQUAL_HEX8(0x40u, IOL_CKS_PD_INVALID);

    IolinkV.cks_args.event = EMBED_FALSE;
    IolinkV.cks_args.pd_invalid = EMBED_FALSE;
    IolinkV.cks_args.checksum6 = 0;
    Iolink.cks(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, IolinkV.value);
    IolinkV.cks_args.event = EMBED_TRUE;
    IolinkV.cks_args.pd_invalid = EMBED_FALSE;
    IolinkV.cks_args.checksum6 = 0;
    Iolink.cks(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x80u, IolinkV.value);
    IolinkV.cks_args.event = EMBED_FALSE;
    IolinkV.cks_args.pd_invalid = EMBED_TRUE;
    IolinkV.cks_args.checksum6 = 0;
    Iolink.cks(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x40u, IolinkV.value);
    IolinkV.cks_args.event = EMBED_TRUE;
    IolinkV.cks_args.pd_invalid = EMBED_TRUE;
    IolinkV.cks_args.checksum6 = 0;
    Iolink.cks(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, IolinkV.value);
    IolinkV.cks_args.event = EMBED_TRUE;
    IolinkV.cks_args.pd_invalid = EMBED_TRUE;
    IolinkV.cks_args.checksum6 = 0x3F;
    Iolink.cks(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, IolinkV.value);
}

// A TYPE_0 master read message is MC then CKT (Figure A.5). Reading address 0 of the Page channel:
//
// ```
//   MC  = read | Page << 5 | 0        = 0xA0
//   CKT = type 0 << 6 | checksum 0    = 0x00
// ```
//
// Checksum8 = seed 0x52 xor MC xor CKT = 0x52 ^ 0xA0 = 0xF2 = 1111 0010. Thus
//   D78..D08 = 1 1 1 1 0 0 1 0
//   D56 = D78^D58^D38^D18 = 1^1^0^1 = 1
//   D46 = D68^D48^D28^D08 = 1^1^0^0 = 0
//   D36 = D78^D68 = 1^1 = 0
//   D26 = D58^D48 = 1^1 = 0
//   D16 = D38^D28 = 0^0 = 0
//   D06 = D18^D08 = 1^0 = 1
// Checksum6 = 100001b = 0x21. Thus the finalized CKT is 0x00 | 0x21 = 0x21.
void test_type0_read_checksum(void)
{
    embed_u8 msg[2];
    IolinkV.mc_args.read = EMBED_TRUE;
    IolinkV.mc_args.channel = IOL_CH_PAGE;
    IolinkV.mc_args.address = 0;
    Iolink.mc(iolink_work);
    msg[0] = IolinkV.value;
    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_0;
    IolinkV.ckt_args.checksum6 = 0;
    Iolink.ckt(iolink_work);
    msg[1] = IolinkV.value;
    TEST_ASSERT_EQUAL_HEX8(0xA0u, msg[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, msg[1]);

    IolinkV.checksum6_args.msg = msg;
    IolinkV.checksum6_args.len = EMBED_SIZEOF(msg);
    Iolink.checksum6(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x21u, IolinkV.value);
    IolinkV.finalize_args.msg = msg;
    IolinkV.finalize_args.len = EMBED_SIZEOF(msg);
    IolinkV.finalize_args.check_idx = 1;
    Iolink.finalize(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x21u, IolinkV.value);
    TEST_ASSERT_EQUAL_HEX8(0x21u, msg[1]);
    IolinkV.verify_args.msg = msg;
    IolinkV.verify_args.len = EMBED_SIZEOF(msg);
    IolinkV.verify_args.check_idx = 1;
    Iolink.verify(iolink_work);
    TEST_ASSERT_TRUE(IolinkV.ok);
}

// A TYPE_0 master write message is MC, CKT, then one octet of On-request Data.
//   MC  = write | ISDU << 5 | 0x05 = 0x65
//   CKT = type 1 << 6 | 0          = 0x40
//   OD  = 0xAA
// Checksum8 = 0x52 ^ 0x65 ^ 0x40 ^ 0xAA = 0x37 ^ 0x40 ^ 0xAA = 0x77 ^ 0xAA = 0xDD = 1101 1101. Thus
//   D56 = 1^0^1^0 = 0   D46 = 1^1^1^1 = 0   D36 = 1^1 = 0
//   D26 = 0^1 = 1       D16 = 1^1 = 0       D06 = 0^1 = 1
// Checksum6 = 000101b = 0x05. Thus the finalized CKT is 0x40 | 0x05 = 0x45.
void test_type0_write_checksum(void)
{
    embed_u8 msg[3];
    IolinkV.mc_args.read = EMBED_FALSE;
    IolinkV.mc_args.channel = IOL_CH_ISDU;
    IolinkV.mc_args.address = 0x05;
    Iolink.mc(iolink_work);
    msg[0] = IolinkV.value;
    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_1;
    IolinkV.ckt_args.checksum6 = 0;
    Iolink.ckt(iolink_work);
    msg[1] = IolinkV.value;
    msg[2] = 0xAA;
    TEST_ASSERT_EQUAL_HEX8(0x65u, msg[0]);

    IolinkV.finalize_args.msg = msg;
    IolinkV.finalize_args.len = EMBED_SIZEOF(msg);
    IolinkV.finalize_args.check_idx = 1;
    Iolink.finalize(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x45u, IolinkV.value);
    IolinkV.verify_args.msg = msg;
    IolinkV.verify_args.len = EMBED_SIZEOF(msg);
    IolinkV.verify_args.check_idx = 1;
    Iolink.verify(iolink_work);
    TEST_ASSERT_TRUE(IolinkV.ok);
}

// The Device reply carries its checksum in the CKS octet. Thus the same procedure runs with the
// check octet at the end. A TYPE_0 read reply is OD then CKS, here with an Event pending:
//
// ```
//   OD  = 0x5A, CKS = Event | PD valid | 0 = 0x80
// ```
//
// Checksum8 = 0x52 ^ 0x5A ^ 0x80 = 0x08 ^ 0x80 = 0x88 = 1000 1000. Thus
//   D56 = 1^0^1^0 = 0   D46 = 0^0^0^0 = 0   D36 = 1^0 = 1
//   D26 = 0^0 = 0       D16 = 1^0 = 1       D06 = 0^0 = 0
// Checksum6 = 001010b = 0x0A. Thus the finalized CKS is 0x80 | 0x0A = 0x8A.
void test_device_reply_checksum(void)
{
    embed_u8 msg[2];
    msg[0] = 0x5A;
    IolinkV.cks_args.event = EMBED_TRUE;
    IolinkV.cks_args.pd_invalid = EMBED_FALSE;
    IolinkV.cks_args.checksum6 = 0;
    Iolink.cks(iolink_work);
    msg[1] = IolinkV.value;
    TEST_ASSERT_EQUAL_HEX8(0x80u, msg[1]);

    IolinkV.finalize_args.msg = msg;
    IolinkV.finalize_args.len = EMBED_SIZEOF(msg);
    IolinkV.finalize_args.check_idx = 1;
    Iolink.finalize(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x8Au, IolinkV.value);
    IolinkV.verify_args.msg = msg;
    IolinkV.verify_args.len = EMBED_SIZEOF(msg);
    IolinkV.verify_args.check_idx = 1;
    Iolink.verify(iolink_work);
    TEST_ASSERT_TRUE(IolinkV.ok);
    // Finalizing preserved the Event flag and not overwriting the whole octet.
    TEST_ASSERT_EQUAL_HEX8(IOL_CKS_EVENT, (embed_u8)(msg[1] & IOL_CHECK_HIGH_MASK));
}

// Finalize then verify holds for every check-octet position and every set of type / status bits,
// because the checksum is computed with those bits present and the checksum bits masked to zero.
void test_finalize_then_verify(void)
{
    static const embed_u8 HIGH[4] = {0x00, 0x40, 0x80, 0xC0};
    for (embed_word len = 1; len <= 6; len++)
    {
        for (embed_word idx = 0; idx < len; idx++)
        {
            for (embed_word h = 0; h < EMBED_SIZEOF(HIGH) / EMBED_SIZEOF(HIGH[0]); h++)
            {
                embed_u8 msg[6];
                for (embed_word i = 0; i < len; i++)
                {
                    msg[i] = (embed_u8)(0x11u * (i + 1u));
                }
                msg[idx] = HIGH[h];
                IolinkV.finalize_args.msg = msg;
                IolinkV.finalize_args.len = len;
                IolinkV.finalize_args.check_idx = idx;
                Iolink.finalize(iolink_work);
                (void)IolinkV.value;
                IolinkV.verify_args.msg = msg;
                IolinkV.verify_args.len = len;
                IolinkV.verify_args.check_idx = idx;
                Iolink.verify(iolink_work);
                TEST_ASSERT_TRUE(IolinkV.ok);
                TEST_ASSERT_EQUAL_HEX8(HIGH[h], (embed_u8)(msg[idx] & IOL_CHECK_HIGH_MASK));
            }
        }
    }
}

// Equations (A.1) pair every input bit with two distinct output bits: flipping D78 moves D56 and
// D36, D68 moves D46 and D36, and so on down to D08 moving D46 and D06. So a single-bit change
// anywhere in the message always changes Checksum 6, and every one of them is refused.
void test_single_bit_corruption_is_refused(void)
{
    embed_u8 good[5];
    IolinkV.mc_args.read = EMBED_TRUE;
    IolinkV.mc_args.channel = IOL_CH_PROCESS;
    IolinkV.mc_args.address = 0x03;
    Iolink.mc(iolink_work);
    good[0] = IolinkV.value;
    IolinkV.ckt_args.mseq_type = IOL_MSEQ_TYPE_2;
    IolinkV.ckt_args.checksum6 = 0;
    Iolink.ckt(iolink_work);
    good[1] = IolinkV.value;
    good[2] = 0x12;
    good[3] = 0x34;
    good[4] = 0x56;
    IolinkV.finalize_args.msg = good;
    IolinkV.finalize_args.len = EMBED_SIZEOF(good);
    IolinkV.finalize_args.check_idx = 1;
    Iolink.finalize(iolink_work);
    (void)IolinkV.value;
    IolinkV.verify_args.msg = good;
    IolinkV.verify_args.len = EMBED_SIZEOF(good);
    IolinkV.verify_args.check_idx = 1;
    Iolink.verify(iolink_work);
    TEST_ASSERT_TRUE(IolinkV.ok);

    for (embed_word i = 0; i < EMBED_SIZEOF(good); i++)
    {
        for (int bit = 0; bit < 8; bit++)
        {
            embed_u8 bad[5];
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (good), .bytes = (EMBED_SIZEOF(good)));
            bad[i] ^= (embed_u8)(1u << bit);
            IolinkV.verify_args.msg = bad;
            IolinkV.verify_args.len = EMBED_SIZEOF(bad);
            IolinkV.verify_args.check_idx = 1;
            Iolink.verify(iolink_work);
            TEST_ASSERT_FALSE(IolinkV.ok);
        }
    }
}

// A check index outside the message is refused and not read or written out of bounds.
void test_bounds_are_refused(void)
{
    embed_u8 msg[2] = {0xA0, 0x00};
    IolinkV.finalize_args.msg = msg;
    IolinkV.finalize_args.len = 2;
    IolinkV.finalize_args.check_idx = 2;
    Iolink.finalize(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, IolinkV.value);
    IolinkV.finalize_args.msg = EMBED_NULL;
    IolinkV.finalize_args.len = 2;
    IolinkV.finalize_args.check_idx = 0;
    Iolink.finalize(iolink_work);
    TEST_ASSERT_EQUAL_HEX8(0x00u, IolinkV.value);
    IolinkV.verify_args.msg = msg;
    IolinkV.verify_args.len = 2;
    IolinkV.verify_args.check_idx = 2;
    Iolink.verify(iolink_work);
    TEST_ASSERT_FALSE(IolinkV.ok);
    IolinkV.verify_args.msg = EMBED_NULL;
    IolinkV.verify_args.len = 2;
    IolinkV.verify_args.check_idx = 0;
    Iolink.verify(iolink_work);
    TEST_ASSERT_FALSE(IolinkV.ok);
    // The message was not touched by the refused calls.
    TEST_ASSERT_EQUAL_HEX8(0xA0u, msg[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, msg[1]);
}
