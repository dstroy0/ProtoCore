// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// ssh.c: the per-slot storage handed out by ssh_conn_slot(), and the region map
// common.h names over it (RFC 4253 sec 6.1 sizing).

#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/ssh.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// ---------------------------------------------------------------------------
// ssh_conn_slot: the two branches
// ---------------------------------------------------------------------------

void test_every_slot_in_range_has_storage(void)
{
    for (embed_u8 i = 0; i < MAX_SSH_CONNS; i++)
    {
        embed_u8 *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), i);
        TEST_ASSERT_NOT_NULL(ssh_ptr);
    }
}

// Out of range is null and not a wild pointer. Thus a bad slot index fails closed.
void test_slot_past_the_pool_is_null(void)
{
    embed_u8 *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), MAX_SSH_CONNS);
    TEST_ASSERT_NULL(ssh_ptr);
    ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), (embed_u8)(MAX_SSH_CONNS + 1u));
    TEST_ASSERT_NULL(ssh_ptr);
    ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), 0xFFu);
    TEST_ASSERT_NULL(ssh_ptr);
}

// The same slot always answers with the same base: the storage is fixed at build time, not handed
// out from a pool that could move it between calls.
void test_the_same_slot_answers_the_same_base(void)
{
    for (embed_u8 i = 0; i < MAX_SSH_CONNS; i++)
    {
        embed_u8 *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), i);
        const embed_u8 *first = ssh_ptr;
        ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), i);
        TEST_ASSERT_EQUAL_PTR(first, ssh_ptr);
    }
}

// Distinct slots are distinct spans, each in a cellblock of its own and at least a full borrow apart. Thus one
// connection cannot read or write the bytes of another by running off the end of its own.
void test_slots_are_distinct_and_at_least_one_borrow_apart(void)
{
    if (MAX_SSH_CONNS < 2u)
    {
        TEST_IGNORE_MESSAGE("pool holds one slot; nothing to separate");
    }
    for (embed_u8 i = 1; i < MAX_SSH_CONNS; i++)
    {
        embed_u8 *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), (embed_u8)(i - 1u));
        const embed_u8 *prev = ssh_ptr;
        ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), i);
        const embed_u8 *cur = ssh_ptr;
        TEST_ASSERT_NOT_EQUAL(prev, cur);
        // Explicit cast: the distance of two cells in one image, as an address width
        const embed_address low = (embed_address)(prev < cur ? prev : cur);
        const embed_address high = (embed_address)(prev < cur ? cur : prev);
        TEST_ASSERT_TRUE(high - low >= (embed_address)SSH_SLOT_BORROW);
    }
}

// Writing a slot end to end touches nothing outside it.
void test_writing_a_whole_slot_leaves_its_neighbour_alone(void)
{
    if (MAX_SSH_CONNS < 2u)
    {
        TEST_IGNORE_MESSAGE("pool holds one slot; nothing to separate");
    }
    embed_u8 *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), 0);
    embed_u8 *a = ssh_ptr;
    ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), 1);
    embed_u8 *b = ssh_ptr;

    for (embed_word k = 0; k < SSH_SLOT_BORROW; k++)
    {
        b[k] = 0xA5u;
    }
    for (embed_word k = 0; k < SSH_SLOT_BORROW; k++)
    {
        a[k] = 0x5Au;
    }
    for (embed_word k = 0; k < SSH_SLOT_BORROW; k++)
    {
        TEST_ASSERT_EQUAL_UINT8(0xA5u, b[k]);
    }
}

// ---------------------------------------------------------------------------
// The slot map: every region inside the borrow
// ---------------------------------------------------------------------------

void test_every_region_ends_within_the_borrow(void)
{
    TEST_ASSERT_TRUE(SSH_OFF_WIRE + SSH_WIRE_CAP <= SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_V_C < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_V_S < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_IDENT < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(PROTOCORE_SSH_OFF_OWN_KEXINIT < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(PROTOCORE_SSH_OFF_KEX_HASH < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_KEXINIT < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_CPUB < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_SESSION_ID < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_EPOCH_0 < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_EPOCH_1 < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_ECDH_SK < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_ECDH_PK < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_MAC_WORK < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_CRYPTO_WORK < SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(PROTOCORE_SSH_OFF_HELD + PROTOCORE_SSH_HELD_CAP <= SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_RX_READ + RX_BUF_SIZE <= SSH_SLOT_BORROW);
    TEST_ASSERT_TRUE(SSH_OFF_RX_ASM + SSH_RX_ASM_CAP <= SSH_SLOT_BORROW);
}

// The map is laid out in one direction, each offset starting where the one before it ended. Thus no
// two can alias.
void test_offsets_are_laid_out_in_ascending_order(void)
{
    // wire, then session: what outlives a single key exchange.
    TEST_ASSERT_TRUE(SSH_OFF_WIRE < SSH_OFF_V_C);
    TEST_ASSERT_TRUE(SSH_OFF_V_C < SSH_OFF_V_S);
    TEST_ASSERT_TRUE(SSH_OFF_V_S < SSH_OFF_SESSION_ID);
    TEST_ASSERT_TRUE(SSH_OFF_SESSION_ID < SSH_OFF_EPOCH_0);
    TEST_ASSERT_TRUE(SSH_OFF_EPOCH_0 < SSH_OFF_EPOCH_1);
    // exchange: live only from KEXINIT to NEWKEYS.
    TEST_ASSERT_TRUE(SSH_OFF_EPOCH_1 < SSH_OFF_IDENT);
    TEST_ASSERT_TRUE(SSH_OFF_IDENT < PROTOCORE_SSH_OFF_OWN_KEXINIT);
    TEST_ASSERT_TRUE(PROTOCORE_SSH_OFF_OWN_KEXINIT < PROTOCORE_SSH_OFF_KEX_HASH);
    TEST_ASSERT_TRUE(PROTOCORE_SSH_OFF_KEX_HASH < SSH_OFF_KEXINIT);
    TEST_ASSERT_TRUE(SSH_OFF_KEXINIT < SSH_OFF_CPUB);
    TEST_ASSERT_TRUE(SSH_OFF_CPUB < SSH_OFF_DH_Y);
    TEST_ASSERT_TRUE(SSH_OFF_DH_Y < SSH_OFF_DH_F);
    TEST_ASSERT_TRUE(SSH_OFF_DH_F < SSH_OFF_ECDH_SK);
    TEST_ASSERT_TRUE(SSH_OFF_ECDH_SK < SSH_OFF_ECDH_PK);
    TEST_ASSERT_TRUE(SSH_OFF_ECDH_PK < SSH_OFF_CRYPTO_WORK);
    // packet, then the messages that wait, then rx.
    TEST_ASSERT_TRUE(SSH_OFF_CRYPTO_WORK < SSH_OFF_MAC_WORK);
    TEST_ASSERT_TRUE(SSH_OFF_MAC_WORK < PROTOCORE_SSH_OFF_HELD);
    TEST_ASSERT_TRUE(PROTOCORE_SSH_OFF_HELD < SSH_OFF_RX_READ);
    TEST_ASSERT_TRUE(SSH_OFF_RX_READ < SSH_OFF_RX_ASM);
}

// The six regions partition the slot: each begins where the last ended, and together they are the
// whole span. A region that grew without its neighbours moving would break one of these.
void test_regions_partition_the_slot(void)
{
    TEST_ASSERT_EQUAL_UINT32((embed_u32)SSH_OFF_V_C, (embed_u32)(SSH_OFF_WIRE + SSH_WIRE_CAP));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)SSH_OFF_IDENT, (embed_u32)SSH_SESSION_END);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)SSH_OFF_MAC_WORK, (embed_u32)SSH_EXCHANGE_END);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)PROTOCORE_SSH_OFF_HELD, (embed_u32)SSH_PACKET_END);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)SSH_OFF_RX_READ, (embed_u32)(PROTOCORE_SSH_OFF_HELD + PROTOCORE_SSH_HELD_CAP));

    const embed_word sum = (embed_word)SSH_WIRE_CAP + SSH_SESSION_SIZE + SSH_EXCHANGE_SIZE + SSH_PACKET_SIZE +
                           PROTOCORE_SSH_HELD_CAP + SSH_RX_SIZE;
    TEST_ASSERT_EQUAL_UINT32((embed_u32)SSH_SLOT_BORROW, (embed_u32)sum);
}

// The regions that only live for one exchange or one message sit together. Thus what a per-worker
// copy would cost is one span and not a scatter.
void test_the_transient_regions_are_contiguous(void)
{
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(SSH_EXCHANGE_SIZE + SSH_PACKET_SIZE),
                             (embed_u32)(SSH_PACKET_END - SSH_OFF_IDENT));
}

// The wire is the first region. An overrun of the buffer bytes arrive in therefore runs forward
// through the rest of the wire, not backwards into the key epochs.
void test_the_wire_is_first_and_key_material_is_behind_it(void)
{
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)SSH_OFF_WIRE);
    TEST_ASSERT_TRUE(SSH_OFF_WIRE + SSH_WIRE_CAP <= SSH_OFF_EPOCH_0);
    TEST_ASSERT_TRUE(SSH_OFF_WIRE + SSH_WIRE_CAP <= SSH_OFF_ECDH_SK);
}

// The two key epochs are the same size and adjacent. Thus selecting one is an index times a stride
// and not a table.
void test_the_two_key_epochs_are_one_stride_apart(void)
{
    TEST_ASSERT_EQUAL_UINT32((embed_u32)SSH_EPOCH_STRIDE, (embed_u32)(SSH_OFF_EPOCH_1 - SSH_OFF_EPOCH_0));
    TEST_ASSERT_TRUE(SSH_OFF_EPOCH_1 + SSH_EPOCH_STRIDE <= SSH_SLOT_BORROW);
}

// The region holds each packet of this end. The connection accepts the packet of 35000 octets of RFC 4253 sec 6.1, and
// one that is larger than the region passes in parts.
void test_reassembly_region_holds_the_largest_accepted_packet(void)
{
    TEST_ASSERT_TRUE(PROTOCORE_SSH_PACKET_LIMIT >= 35000u);
    TEST_ASSERT_TRUE(PROTOCORE_SSH_LONG_PACKETS || SSH_RX_ASM_CAP >= 35000u);
    TEST_ASSERT_TRUE(SSH_RX_ASM_CAP >= SSH_PKT_WIRE_MAX);
    TEST_ASSERT_TRUE(SSH_OFF_RX_ASM + SSH_RX_ASM_CAP <= SSH_SLOT_BORROW);
}

// The wire holds two whole packets. Thus a reply framed while one is still draining has somewhere to
// go. It is a multiple of 16. Thus the session region after it stays aligned.
void test_the_wire_holds_two_packets_and_keeps_the_alignment(void)
{
    TEST_ASSERT_TRUE(SSH_WIRE_CAP >= 2u * SSH_PKT_WIRE_MAX);
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)(SSH_WIRE_CAP % 16u));
}

// RFC 4251 sec 5, mpint: the examples of the section for zero and for the two positive values. A zero octet at the
// front of the input is not in the output.
void test_rfc4251_s5_the_examples_of_an_mpint(void)
{
    static const embed_u8 VALUES[4][9] = {{0},
                                          {0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7},
                                          {0x80},
                                          {0x00, 0x00, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32}};
    static const embed_word LENGTHS[4] = {1u, 8u, 1u, 9u};
    static const embed_u8 WIRE[4][12] = {{0, 0, 0, 0},
                                         {0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7},
                                         {0, 0, 0, 2, 0x00, 0x80},
                                         {0, 0, 0, 7, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32}};
    static const embed_word WIRE_LENGTHS[4] = {4u, 12u, 6u, 11u};
    embed_u8 out[16];
    for (unsigned at = 0u; at < 4u; at++)
    {
        mmgr_span w = {.buf = out, .cap = EMBED_SIZEOF(out)};
        protocore_ssh_wr_mpint(&w, VALUES[at], LENGTHS[at]);
        TEST_ASSERT_EQUAL_UINT(WIRE_LENGTHS[at], w.pos);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(WIRE[at], out, WIRE_LENGTHS[at]);
    }
}

// A read past the payload gives zero, and the reader records it.
void test_a_read_past_the_payload(void)
{
    static const embed_u8 ONE[1] = {7u};
    Rd r = {.buf = ONE, .len = 1u, .off = 0u, .ok = EMBED_TRUE};
    TEST_ASSERT_EQUAL_UINT8(7u, protocore_ssh_rd_u8(&r));
    TEST_ASSERT_TRUE(r.ok);
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_ssh_rd_u8(&r));
    TEST_ASSERT_FALSE(r.ok);
    TEST_ASSERT_EQUAL_UINT(1u, r.off);
}
