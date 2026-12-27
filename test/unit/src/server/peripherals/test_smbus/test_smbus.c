// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SMBus 3.1 Packet Error Code (server/peripherals/smbus.h).
//
// SMBus 3.1 sec 6.4.1.3 defines the PEC as a CRC-8 over EVERY octet of the transaction, with the slave address octets
// and their R/W bits. The generator is x^8 + x^2 + x + 1, and the initial register is zero.
//
// The main case is test_pec_is_crc8_of_the_address_octet. Its expected octet comes from the eight shift-and-XOR steps
// of that polynomial, worked out by hand in the comment above it. Thus a wrong polynomial, a nonzero seed, or a wrong
// address octet cannot give the same octet. The other cases pin the LAYOUT of the transaction: which octets, in which
// order. They checksum the same sequence through the shared CRC engine. Its CRC-8/SMBUS preset carries the catalog
// check value 0xF4, which test_crc asserts.

// The bus cases at the bottom drive a conformant SMBus slave (test/core_setup/hal/host/devices/ smbus_device.h). It
// computes the PEC again, on its own, over the whole message. A checksum over only the payload still gives an octet. An
// expectation computed by hand can agree with a driver that computed the same wrong value. The slave cannot, because it
// folds in the address octets itself. It refuses the message when they do not match.

#include "server/peripherals/smbus/smbus.h"
#include "shared/crc/crc.h"

#include "devices/smbus_device.h"

#include <unity.h>

static embed_u8 crc_work[16]; // the borrow an entry takes; Crc never reads it

// The command codes this slave answers, as a real one's datasheet would fix them. The wire-shape
// cases above use 0x40 for a byte and 0x50 for a process call. Thus the block sits clear of both.
#define TEST_SMBUS_ADDR 0x2Au
#define TEST_SMBUS_BLOCK_CMD 0x60u
#define TEST_SMBUS_PROCESS_CMD 0x50u

static protocore_smbus_dev s_part;

void setUp(void)
{
    protocore_bus_host_reset();
    protocore_bus_host_detach_all();
    protocore_smbus_dev_place(&s_part, TEST_SMBUS_ADDR);
    s_part.block_cmd = TEST_SMBUS_BLOCK_CMD;
    s_part.process_cmd = TEST_SMBUS_PROCESS_CMD;
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
}
void tearDown(void)
{
    protocore_bus_host_detach_all();
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
}

// Turn the PEC on for both ends at the same time. In 6.4.1, the slave is ready in both cases. A suite that changes only
// one of them tests a mismatch, and not the checksum.
static void use_pec(embed_bool on)
{
    Smbus.set_pec(protocore_smbus_span(), on);
    s_part.pec = on ? 1u : 0u;
}

// CRC-8/SMBUS over one contiguous span, through the shared engine.
static embed_u8 crc8_smbus(const embed_u8 *data, embed_word len)
{
    CrcV.args.params = &PROTOCORE_CRC8_SMBUS;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.compute(crc_work);
    return (embed_u8)CrcV.value;
}

// SMBus 3.1 sec 5.5.1: the transaction opens with the 7-bit slave address in bits 7:1 and the
// direction in bit 0, 0 = write, 1 = read.
void test_addr_octet_carries_the_direction_bit(void)
{
    embed_u8 smbus_value = Smbus.addr_byte(protocore_smbus_span(), 0x28, PROTOCORE_SMBUS_WRITE);
    TEST_ASSERT_EQUAL_HEX8(0x50, smbus_value);
    smbus_value = Smbus.addr_byte(protocore_smbus_span(), 0x28, PROTOCORE_SMBUS_READ);
    TEST_ASSERT_EQUAL_HEX8(0x51, smbus_value);
    smbus_value = Smbus.addr_byte(protocore_smbus_span(), 0x00, PROTOCORE_SMBUS_WRITE);
    TEST_ASSERT_EQUAL_HEX8(0x00, smbus_value);
    smbus_value = Smbus.addr_byte(protocore_smbus_span(), 0x7F, PROTOCORE_SMBUS_READ);
    TEST_ASSERT_EQUAL_HEX8(0xFF, smbus_value);
    // The address is 7 bits. Thus the driver drops bit 7 of the argument, and does not shift it into bit 8.
    smbus_value = Smbus.addr_byte(protocore_smbus_span(), 0xA8, PROTOCORE_SMBUS_WRITE);
    TEST_ASSERT_EQUAL_HEX8(0x50, smbus_value);
}

// SMBus 3.1 sec 6.4.1.3: PEC = CRC-8, generator x^8 + x^2 + x + 1 (0x07), register seeded to 0,
// no input or output reflection, no final XOR.
//
// A write to slave 0x2A with no data octets checksums exactly one octet, the write address octet
// 0x2A << 1 = 0x54. Seed the register with it, and run the eight shift steps by hand. Shift left,
// and XOR 0x07 each time the bit shifted out is 1:
//
// ```
//   0x54 -> 0xA8            (msb 0)
//   0xA8 -> 0x50 ^ 07 = 57  (msb 1)
//   0x57 -> 0xAE            (msb 0)
//   0xAE -> 0x5C ^ 07 = 5B  (msb 1)
//   0x5B -> 0xB6            (msb 0)
//   0xB6 -> 0x6C ^ 07 = 6B  (msb 1)
//   0x6B -> 0xD6            (msb 0)
//   0xD6 -> 0xAC ^ 07 = AB  (msb 1)
// ```
//
// Thus the PEC is 0xAB.
void test_pec_is_crc8_of_the_address_octet(void)
{
    embed_u8 smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, EMBED_NULL, 0);
    TEST_ASSERT_EQUAL_HEX8(0xAB, smbus_value);
}

// A write transaction's covered octets are the write address octet then the command and data, in
// the order they leave the master.
void test_pec_write_covers_address_then_payload(void)
{
    static const embed_u8 payload[3] = {0x04, 0x12, 0x34};
    const embed_u8 seq[4] = {0x54, 0x04, 0x12, 0x34}; // 0x2A << 1 | 0
    embed_u8 smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_HEX8(crc8_smbus(seq, EMBED_SIZEOF(seq)), smbus_value);
}

// SMBus 3.1 sec 6.4.1.3: the PEC of a read covers both halves of the transaction. First the write address octet, and
// the command that selected the register. Then the repeated-start read address octet, and the octets that the slave
// returned.
void test_pec_read_spans_both_halves_and_the_repeated_start(void)
{
    static const embed_u8 sent[1] = {0x08};
    static const embed_u8 got[2] = {0xAB, 0xCD};
    const embed_u8 seq[5] = {0x54, 0x08, 0x55, 0xAB, 0xCD}; // write addr, cmd, read addr, data
    embed_u8 smbus_value =
        Smbus.pec_read(protocore_smbus_span(), 0x2A, sent, EMBED_SIZEOF(sent), got, EMBED_SIZEOF(got));
    TEST_ASSERT_EQUAL_HEX8(crc8_smbus(seq, EMBED_SIZEOF(seq)), smbus_value);
}

// Receive Byte (sec 6.5.4, Figure 24) sends no command, and puts no write address octet on the wire. Thus the covered
// octets are the read address octet and the one octet returned.
void test_pec_read_without_a_command(void)
{
    static const embed_u8 got[1] = {0x5A};
    const embed_u8 seq[2] = {0x55, 0x5A};
    embed_u8 smbus_value = Smbus.pec_read(protocore_smbus_span(), 0x2A, EMBED_NULL, 0, got, EMBED_SIZEOF(got));
    TEST_ASSERT_EQUAL_HEX8(crc8_smbus(seq, EMBED_SIZEOF(seq)), smbus_value);
}

// A write half of zero octets is no write half. Thus a pointer with a zero count gives the PEC of a null pointer. A
// read half of zero octets adds nothing after the read address octet.
void test_pec_read_empty_halves(void)
{
    static const embed_u8 sent[1] = {0x08};
    static const embed_u8 got[1] = {0x5A};
    const embed_u8 no_write[2] = {0x55, 0x5A};
    const embed_u8 no_read[3] = {0x54, 0x08, 0x55};
    embed_u8 smbus_value = Smbus.pec_read(protocore_smbus_span(), 0x2A, sent, 0, got, EMBED_SIZEOF(got));
    TEST_ASSERT_EQUAL_HEX8(crc8_smbus(no_write, EMBED_SIZEOF(no_write)), smbus_value);
    smbus_value = Smbus.pec_read(protocore_smbus_span(), 0x2A, sent, EMBED_SIZEOF(sent), EMBED_NULL, 0);
    TEST_ASSERT_EQUAL_HEX8(crc8_smbus(no_read, EMBED_SIZEOF(no_read)), smbus_value);
    smbus_value = Smbus.pec_read(protocore_smbus_span(), 0x2A, sent, EMBED_SIZEOF(sent), got, 0);
    TEST_ASSERT_EQUAL_HEX8(crc8_smbus(no_read, EMBED_SIZEOF(no_read)), smbus_value);
}

// The address octets are inside the checksum. Thus the same payload addressed to a different slave
// gets a different PEC. A driver that checksums the payload alone passes every other case here.
void test_pec_binds_to_the_address(void)
{
    static const embed_u8 payload[2] = {0x01, 0x02};
    // The case captures the first address before the second runs, because both report through the same namespace. Thus
    // a comparison of them in a single expression compares the second with itself.
    embed_u8 smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, payload, EMBED_SIZEOF(payload));
    const embed_u8 at_2a = smbus_value;
    smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2B, payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_NOT_EQUAL(at_2a, smbus_value);
}

// The direction bit is inside the checksum too. Thus the same octet read and written differ.
void test_pec_binds_to_the_direction(void)
{
    static const embed_u8 one[1] = {0x77};
    // The case captures the write direction before the read runs, because both report through the same namespace.
    embed_u8 smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, one, 1);
    const embed_u8 written = smbus_value;
    smbus_value = Smbus.pec_read(protocore_smbus_span(), 0x2A, EMBED_NULL, 0, one, 1);
    TEST_ASSERT_NOT_EQUAL(written, smbus_value);
}

// A zero-length payload still checksums the address octet: the same value whether the caller passes
// a null pointer or a pointer with a zero length.
void test_pec_empty_payload_still_covers_the_address(void)
{
    static const embed_u8 none[1] = {0x00};
    embed_u8 smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, none, 0);
    TEST_ASSERT_EQUAL_HEX8(0xAB, smbus_value);
    smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, EMBED_NULL, 0);
    TEST_ASSERT_EQUAL_HEX8(0xAB, smbus_value);
}

// The checksum of every transaction starts from the seed, and never from the register that the previous one left.
void test_pec_holds_nothing_between_transactions(void)
{
    static const embed_u8 payload[2] = {0xDE, 0xAD};
    embed_u8 smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, payload, EMBED_SIZEOF(payload));
    embed_u8 first = smbus_value;
    smbus_value =
        Smbus.pec_read(protocore_smbus_span(), 0x11, payload, EMBED_SIZEOF(payload), payload, EMBED_SIZEOF(payload));
    (void)smbus_value;
    smbus_value = Smbus.pec_write(protocore_smbus_span(), 0x2A, payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_HEX8(first, smbus_value);
}

// The flag starts off, and reads back whichever way it was last set.
void test_pec_flag_round_trips(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
    embed_bool smbus_ok = Smbus.pec_enabled(protocore_smbus_span());
    TEST_ASSERT_FALSE(smbus_ok);
    Smbus.set_pec(protocore_smbus_span(), EMBED_TRUE);
    smbus_ok = Smbus.pec_enabled(protocore_smbus_span());
    TEST_ASSERT_TRUE(smbus_ok);
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
    smbus_ok = Smbus.pec_enabled(protocore_smbus_span());
    TEST_ASSERT_FALSE(smbus_ok);
}

// SMBus 3.1 sec 6.5.4/6.5.5/6.5.7: Send Byte puts one octet on the wire. Write Byte puts a command and one octet. Write
// Word puts a command and two, with the low octet first.
void test_write_shapes_put_their_own_octets_on_the_wire(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);

    protocore_bus_host_reset();
    embed_bool smbus_ok = Smbus.send_byte(protocore_smbus_span(), 0x2A, 0x5A);
    TEST_ASSERT_TRUE(smbus_ok);
    embed_u32 n = 0;
    const embed_u8 *tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(1u, n);
    TEST_ASSERT_EQUAL_HEX8(0x5A, tx[0]);

    protocore_bus_host_reset();
    smbus_ok = Smbus.write_byte(protocore_smbus_span(), 0x2A, 0x10, 0x5A);
    TEST_ASSERT_TRUE(smbus_ok);
    tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(2u, n);
    TEST_ASSERT_EQUAL_HEX8(0x10, tx[0]);
    TEST_ASSERT_EQUAL_HEX8(0x5A, tx[1]);

    protocore_bus_host_reset();
    smbus_ok = Smbus.write_word(protocore_smbus_span(), 0x2A, 0x20, 0xBEEF);
    TEST_ASSERT_TRUE(smbus_ok);
    tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(3u, n);
    TEST_ASSERT_EQUAL_HEX8(0x20, tx[0]);
    TEST_ASSERT_EQUAL_HEX8(0xEF, tx[1]); // sec 6.5.7: low octet first
    TEST_ASSERT_EQUAL_HEX8(0xBE, tx[2]);
}

// With PEC on, the driver appends the checksum octet to the composed shape. It is the CRC-8 over the address octet plus
// those octets.
void test_pec_octet_is_appended_to_a_write(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_TRUE);
    protocore_bus_host_reset();
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), 0x2A, 0x10, 0x5A);
    TEST_ASSERT_TRUE(smbus_ok);

    embed_u32 n = 0;
    const embed_u8 *tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(3u, n);
    const embed_u8 seq[3] = {0x54, 0x10, 0x5A};
    TEST_ASSERT_EQUAL_HEX8(crc8_smbus(seq, EMBED_SIZEOF(seq)), tx[2]);
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
}

// SMBus 3.1 sec 6.5.9: Block Write puts a byte count between the command and the payload.
void test_block_write_counts_the_payload(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
    protocore_bus_host_reset();
    static const embed_u8 payload[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    embed_bool smbus_ok = Smbus.write_block(protocore_smbus_span(), 0x2A, 0x30, payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_TRUE(smbus_ok);

    embed_u32 n = 0;
    const embed_u8 *tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(2u + EMBED_SIZEOF(payload), n);
    TEST_ASSERT_EQUAL_HEX8(0x30, tx[0]);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)EMBED_SIZEOF(payload), tx[1]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, &tx[2], EMBED_SIZEOF(payload));
}

// Sec 6.5.9 caps a block at 32 octets. Thus the driver refuses a longer one before data gets to the bus.
void test_block_write_refuses_over_the_protocol_cap(void)
{
    TEST_ASSERT_EQUAL_UINT(32u, (unsigned)PROTOCORE_SMBUS_BLOCK_MAX);

    protocore_bus_host_reset();
    embed_u8 big[PROTOCORE_SMBUS_BLOCK_MAX + 1] = {0};
    embed_bool smbus_ok = Smbus.write_block(protocore_smbus_span(), 0x2A, 0x30, big, EMBED_SIZEOF(big));
    TEST_ASSERT_FALSE(smbus_ok);
    embed_u32 n = 1;
    (void)protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(0u, n);

    // The driver refuses a zero-length block and a null payload the same way.
    smbus_ok = Smbus.write_block(protocore_smbus_span(), 0x2A, 0x30, big, 0);
    TEST_ASSERT_FALSE(smbus_ok);
    smbus_ok = Smbus.write_block(protocore_smbus_span(), 0x2A, 0x30, EMBED_NULL, 4);
    TEST_ASSERT_FALSE(smbus_ok);
    (void)protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(0u, n);
}

// sec 6.5.6/6.5.8: a read answers with the octets the slave returned, word reads low octet first.
void test_read_shapes_take_their_octets_back(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);

    s_part.reg[0x40] = 0x7E;
    embed_u8 b = 0;
    embed_bool smbus_ok = Smbus.read_byte(protocore_smbus_span(), 0x2A, 0x40, &b);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0x7E, b);

    s_part.reg[0x41] = 0xBEEF;
    embed_u16 w = 0;
    smbus_ok = Smbus.read_word(protocore_smbus_span(), 0x2A, 0x41, &w);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX16(0xBEEF, w); // low octet arrived first
}

// The driver refuses a null destination, and does not write through it.
void test_reads_refuse_a_null_destination(void)
{
    embed_bool smbus_ok = Smbus.receive_byte(protocore_smbus_span(), 0x2A, EMBED_NULL);
    TEST_ASSERT_FALSE(smbus_ok);
    smbus_ok = Smbus.read_byte(protocore_smbus_span(), 0x2A, 0x40, EMBED_NULL);
    TEST_ASSERT_FALSE(smbus_ok);
    smbus_ok = Smbus.read_word(protocore_smbus_span(), 0x2A, 0x41, EMBED_NULL);
    TEST_ASSERT_FALSE(smbus_ok);
    smbus_ok = Smbus.process_call(protocore_smbus_span(), 0x2A, 0x42, 0, EMBED_NULL);
    TEST_ASSERT_FALSE(smbus_ok);

    embed_word len = 1;
    embed_u8 buf[4];
    smbus_ok = Smbus.read_block(protocore_smbus_span(), 0x2A, 0x43, EMBED_NULL, EMBED_SIZEOF(buf), &len);
    TEST_ASSERT_FALSE(smbus_ok);
    smbus_ok = Smbus.read_block(protocore_smbus_span(), 0x2A, 0x43, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_FALSE(smbus_ok);
}

// A count the slave reports over the caller's capacity yields no payload, and not a copy past
// the end of the buffer.
void test_block_read_refuses_a_count_over_the_capacity(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
    protocore_bus_host_reset();
    // A model at the address answers in place of the queue. Thus the case takes it off the bus.
    protocore_bus_host_detach_all();
    static const embed_u8 reply[6] = {5, 1, 2, 3, 4, 5}; // count 5, then its five octets
    protocore_bus_host_preload(reply, EMBED_SIZEOF(reply));

    embed_u8 out[4];
    embed_word len = 99;
    embed_bool smbus_ok = Smbus.read_block(protocore_smbus_span(), 0x2A, 0x43, out, EMBED_SIZEOF(out), &len);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)len);
}

// A count of zero is not a block: sec 6.5.10 says a block carries 1..32 octets.
void test_block_read_refuses_a_zero_count(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
    protocore_bus_host_reset();
    // A model at the address answers in place of the queue. Thus the case takes it off the bus.
    protocore_bus_host_detach_all();
    static const embed_u8 reply[1] = {0};
    protocore_bus_host_preload(reply, EMBED_SIZEOF(reply));

    embed_u8 out[8];
    embed_word len = 99;
    embed_bool smbus_ok = Smbus.read_block(protocore_smbus_span(), 0x2A, 0x43, out, EMBED_SIZEOF(out), &len);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)len);
}

// sec 6.5.11: Process Call writes a word and reads a word back, both low octet first.
void test_process_call_exchanges_a_word(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
    // 6.5.6: the slave answers with a word that it computes, and not the word that it gets.
    s_part.process_reply = 0x1234;
    protocore_bus_host_reset();

    embed_u16 out = 0;
    embed_bool smbus_ok = Smbus.process_call(protocore_smbus_span(), 0x2A, TEST_SMBUS_PROCESS_CMD, 0xBEEF, &out);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX16(0x1234, out);
    TEST_ASSERT_EQUAL_HEX16(0xBEEF, s_part.reg[TEST_SMBUS_PROCESS_CMD]); // It got the data that the driver sent.

    embed_u32 n = 0;
    const embed_u8 *tx = protocore_bus_host_written(&n);
    TEST_ASSERT_EQUAL_UINT32(3u, n);
    TEST_ASSERT_EQUAL_HEX8(0x50, tx[0]);
    TEST_ASSERT_EQUAL_HEX8(0xEF, tx[1]);
    TEST_ASSERT_EQUAL_HEX8(0xBE, tx[2]);
}

// A slave that does not acknowledge fails the shape and not reporting a value it never sent.
void test_a_slave_that_does_not_acknowledge_fails_the_shape(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
    protocore_bus_host_reset();
    protocore_bus_host_fail_next(1);
    embed_bool smbus_ok = Smbus.send_byte(protocore_smbus_span(), 0x2A, 0x5A);
    TEST_ASSERT_FALSE(smbus_ok);

    protocore_bus_host_reset();
    protocore_bus_host_fail_next(1);
    embed_u8 b = 0xEE;
    smbus_ok = Smbus.read_byte(protocore_smbus_span(), 0x2A, 0x40, &b);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0xEE, b); // untouched
}

// With PEC on, the driver rejects a reply whose checksum octet does not match the computed one. The octet exists to
// cause the refusal of a corrupted reply, and not its delivery.
void test_a_wrong_pec_on_a_read_is_rejected(void)
{
    Smbus.set_pec(protocore_smbus_span(), EMBED_TRUE);
    protocore_bus_host_reset();

    // The slave supplies a corrupted checksum, as line noise does, and 6.4 exists to catch it.
    s_part.pec = 1u;
    s_part.reg[0x40] = 0x7E;
    s_part.corrupt_pec = 1u;
    embed_u8 b = 0;
    embed_bool smbus_ok = Smbus.read_byte(protocore_smbus_span(), 0x2A, 0x40, &b);
    TEST_ASSERT_FALSE(smbus_ok);

    // The driver accepts the same reply with the correct checksum octet.
    s_part.corrupt_pec = 0u;
    smbus_ok = Smbus.read_byte(protocore_smbus_span(), 0x2A, 0x40, &b);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0x7E, b);
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE);
}

// ---------------------------------------------------------------------------
// Over the bus, against a conformant slave
// ---------------------------------------------------------------------------

// A byte written to a command code is the byte read back from it. Without a PEC this is the plain
// 6.5.4 / 6.5.5 pair.
void test_a_byte_round_trips_through_a_command_code(void)
{
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x10u, 0xA5u);
    TEST_ASSERT_TRUE(smbus_ok);

    embed_u8 got = 0;
    smbus_ok = Smbus.read_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x10u, &got);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0xA5u, got);
}

// 6.5.5: a word goes out low octet first. Thus a round trip that swapped them would come back with
// the halves exchanged and not equal.
void test_a_word_round_trips_low_octet_first(void)
{
    embed_bool smbus_ok = Smbus.write_word(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x11u, 0x1234u);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, s_part.reg[0x11u]);

    embed_u16 got = 0;
    smbus_ok = Smbus.read_word(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x11u, &got);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, got);
}

// 6.5.7: a block write is a command, a count and that many octets, and the count does not include
// the PEC. A block read gets the count back before the payload.
void test_a_block_round_trips_with_its_count(void)
{
    static const embed_u8 payload[5] = {0xDE, 0xAD, 0xBE, 0xEF, 0x42};
    embed_bool smbus_ok = Smbus.write_block(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, payload,
                                            EMBED_SIZEOF(payload));
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_UINT8(5u, s_part.block_len);

    embed_u8 got[PROTOCORE_SMBUS_BLOCK_MAX] = {0};
    embed_word len = 0;
    smbus_ok =
        Smbus.read_block(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, got, EMBED_SIZEOF(got), &len);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(payload), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, got, EMBED_SIZEOF(payload));
}

// 6.4: the PEC is a CRC-8 error check byte over all the message bytes, with the addresses and read/write bits. The
// slave folds the address octets in itself. Thus the slave refuses a driver that checksummed only the payload. Section
// 6.4.1 says that the slave does not process a message with a wrong PEC. The rejection count records that.
void test_smbus31_the_pec_spans_the_address_octets(void)
{
    use_pec(EMBED_TRUE);
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x20u, 0x5Au);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_UINT8(0u, s_part.rejected); // the slave agreed with the driver's checksum
    TEST_ASSERT_EQUAL_HEX16(0x5Au, s_part.reg[0x20u]);
}

// And the same in the other direction: the slave supplies a PEC over the whole message and the
// driver verifies it. Thus a reading only comes back when both computed the same span.
void test_smbus31_a_read_verifies_the_pec_the_slave_supplied(void)
{
    use_pec(EMBED_TRUE);
    s_part.reg[0x21u] = 0x77u;
    embed_u8 got = 0;
    embed_bool smbus_ok = Smbus.read_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x21u, &got);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0x77u, got);
}

// 6.4.1: if a PEC is present, verify it, and process the message only if the PEC is correct. With the checksum on at
// only one end, the octet counts still agree, but the value does not. Thus the slave stores nothing.
void test_smbus31_a_wrong_pec_is_not_processed(void)
{
    s_part.pec = 1u;                                    // the slave expects a PEC
    Smbus.set_pec(protocore_smbus_span(), EMBED_FALSE); // the driver does not send one
    Smbus.write_word(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x22u, 0xBEEFu);
    TEST_ASSERT_EQUAL_UINT8(1u, s_part.rejected);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, s_part.reg[0x22u]); // refused. Thus nothing landed
}

// A word and a block both round trip with the checksum on. Thus the PEC spans hold for a transaction
// longer than one octet as well.
void test_smbus31_a_word_and_a_block_round_trip_with_the_pec_on(void)
{
    use_pec(EMBED_TRUE);
    embed_bool smbus_ok = Smbus.write_word(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x23u, 0xCAFEu);
    TEST_ASSERT_TRUE(smbus_ok);
    embed_u16 word = 0;
    smbus_ok = Smbus.read_word(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x23u, &word);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX16(0xCAFEu, word);

    static const embed_u8 payload[3] = {0x01, 0x02, 0x03};
    smbus_ok = Smbus.write_block(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, payload,
                                 EMBED_SIZEOF(payload));
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_UINT8(0u, s_part.rejected);

    embed_u8 got[PROTOCORE_SMBUS_BLOCK_MAX] = {0};
    embed_word len = 0;
    smbus_ok =
        Smbus.read_block(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, got, EMBED_SIZEOF(got), &len);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(payload), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, got, EMBED_SIZEOF(payload));
}

// 6.4: the checksum covers the address. Thus the same command and value sent to a different address
// is a different message. Two slaves on one bus keep their own command codes.
void test_smbus31_two_slaves_keep_their_own_command_codes(void)
{
    static protocore_smbus_dev other;
    protocore_smbus_dev_place(&other, 0x2Bu);

    Smbus.write_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x30u, 0x11u);
    Smbus.write_byte(protocore_smbus_span(), 0x2Bu, 0x30u, 0x22u);

    embed_u8 got = 0;
    embed_bool smbus_ok = Smbus.read_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x30u, &got);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0x11u, got);
    smbus_ok = Smbus.read_byte(protocore_smbus_span(), 0x2Bu, 0x30u, &got);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0x22u, got);
}

// The driver reports a refused transfer, and does not show it as a completed transaction.
void test_a_refused_transfer_fails_the_write(void)
{
    protocore_bus_host_fail = 1u;
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x31u, 0x99u);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, s_part.reg[0x31u]);
}

// 6.5.1 Quick Command: the direction bit is the whole message. A read is a read of no octets, and a write is an
// address cycle that only a part on the bus acknowledges.
void test_quick_command_is_an_address_cycle(void)
{
    embed_bool smbus_ok = Smbus.quick(protocore_smbus_span(), TEST_SMBUS_ADDR, PROTOCORE_SMBUS_READ);
    TEST_ASSERT_TRUE(smbus_ok);
    smbus_ok = Smbus.quick(protocore_smbus_span(), TEST_SMBUS_ADDR, PROTOCORE_SMBUS_WRITE);
    TEST_ASSERT_TRUE(smbus_ok);
    smbus_ok = Smbus.quick(protocore_smbus_span(), 0x2Cu, PROTOCORE_SMBUS_WRITE);
    TEST_ASSERT_FALSE(smbus_ok);
}

// 6.5.4 Receive Byte: one octet from the command code that the part last took, with no command sent.
void test_receive_byte_reads_the_last_command_code(void)
{
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x12u, 0x5Cu);
    TEST_ASSERT_TRUE(smbus_ok);
    embed_u8 got = 0;
    smbus_ok = Smbus.receive_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, &got);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0x5Cu, got);
}

// 6.5.4 Figure 24: with the PEC on, the slave covers the read address octet and the data, and no write address octet.
// The slave computes the PEC on its own. Thus the read passes only when the driver covers the same octets.
void test_smbus31_receive_byte_verifies_the_pec(void)
{
    use_pec(EMBED_TRUE);
    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x13u, 0x6Du);
    TEST_ASSERT_TRUE(smbus_ok);
    embed_u8 got = 0;
    smbus_ok = Smbus.receive_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, &got);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0x6Du, got);

    s_part.corrupt_pec = 1u;
    got = 0xEEu;
    smbus_ok = Smbus.receive_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, &got);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, got);
}

// A receive byte that the bus refuses leaves the destination as it was.
void test_receive_byte_fails_with_the_bus(void)
{
    protocore_bus_host_fail_next(1u);
    embed_u8 got = 0xEEu;
    embed_bool smbus_ok = Smbus.receive_byte(protocore_smbus_span(), TEST_SMBUS_ADDR, &got);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, got);
}

// 6.5.7 Block Read: the count read fails, the count passes the protocol cap, or the payload read fails. Each gives no
// payload and a length of zero.
void test_block_read_refuses_each_failed_step(void)
{
    embed_u8 out[64];
    embed_word len = 99u;
    protocore_bus_host_fail_next(1u);
    embed_bool smbus_ok =
        Smbus.read_block(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, out, EMBED_SIZEOF(out), &len);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(0u, len);

    s_part.reg[0x44u] = PROTOCORE_SMBUS_BLOCK_MAX + 1u;
    len = 99u;
    smbus_ok = Smbus.read_block(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x44u, out, EMBED_SIZEOF(out), &len);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(0u, len);

    static const embed_u8 payload[2] = {0x0Au, 0x0Bu};
    smbus_ok = Smbus.write_block(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, payload,
                                 EMBED_SIZEOF(payload));
    TEST_ASSERT_TRUE(smbus_ok);
    protocore_bus_host_fail_after(1u, 1u);
    len = 99u;
    smbus_ok =
        Smbus.read_block(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, out, EMBED_SIZEOF(out), &len);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(0u, len);
}

// A process call that the bus refuses leaves the destination as it was.
void test_process_call_fails_with_the_bus(void)
{
    protocore_bus_host_fail_next(1u);
    embed_u16 got = 0xEEEEu;
    embed_bool smbus_ok = Smbus.process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_PROCESS_CMD, 1u, &got);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_HEX16(0xEEEEu, got);
}

// 6.5.8 Block Write-Block Read Process Call: a block goes out, and a block with its own count comes back. This slave
// answers the block command with the block that it took. Thus the reply is the block that went out.
void test_block_process_call_returns_a_block(void)
{
    static const embed_u8 payload[3] = {0x21u, 0x22u, 0x23u};
    embed_u8 got[PROTOCORE_SMBUS_BLOCK_MAX] = {0};
    embed_word len = 0u;
    embed_bool smbus_ok = Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD,
                                                   payload, EMBED_SIZEOF(payload), got, EMBED_SIZEOF(got), &len);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(payload), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, got, EMBED_SIZEOF(payload));

    // 6.4: with the PEC on, the reply PEC covers the write half, the read address octet and the reply.
    use_pec(EMBED_TRUE);
    len = 0u;
    smbus_ok = Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, payload,
                                        EMBED_SIZEOF(payload), got, EMBED_SIZEOF(got), &len);
    TEST_ASSERT_TRUE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(payload), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, got, EMBED_SIZEOF(payload));
}

// A block process call with a null pointer, an empty block or a block over the protocol cap puts nothing on the bus.
void test_block_process_call_refuses_bad_arguments(void)
{
    static const embed_u8 payload[PROTOCORE_SMBUS_BLOCK_MAX + 1u] = {0};
    embed_u8 got[PROTOCORE_SMBUS_BLOCK_MAX] = {0};
    embed_word len = 0u;
    TEST_ASSERT_FALSE(Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x45u, EMBED_NULL, 2u, got,
                                               EMBED_SIZEOF(got), &len));
    TEST_ASSERT_FALSE(Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x45u, payload, 2u, EMBED_NULL,
                                               EMBED_SIZEOF(got), &len));
    TEST_ASSERT_FALSE(Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x45u, payload, 2u, got,
                                               EMBED_SIZEOF(got), EMBED_NULL));
    TEST_ASSERT_FALSE(Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x45u, payload, 0u, got,
                                               EMBED_SIZEOF(got), &len));
    TEST_ASSERT_FALSE(Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x45u, payload,
                                               EMBED_SIZEOF(payload), got, EMBED_SIZEOF(got), &len));
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_bus_host_count());
}

// The reply count is zero, passes the protocol cap, passes the capacity of the caller, or does not fit the frame
// after the sent block. Each gives no payload and a length of zero. The slave answers command 0x45 with the low octet
// of its register as the count.
void test_block_process_call_refuses_each_bad_count(void)
{
    static const embed_u8 payload[PROTOCORE_SMBUS_BLOCK_MAX] = {0};
    embed_u8 got[64] = {0};
    static const struct
    {
        embed_u16 reply_count;
        embed_word sent_len;
        embed_word capacity;
    } cases[4] = {
        {0u, 2u, 64u},
        {PROTOCORE_SMBUS_BLOCK_MAX + 1u, 2u, 64u},
        {5u, 2u, 4u},
        {2u, PROTOCORE_SMBUS_BLOCK_MAX, 64u},
    };
    for (embed_word case_index = 0u; case_index < 4u; case_index++)
    {
        s_part.reg[0x45u] = cases[case_index].reply_count;
        embed_word len = 99u;
        embed_bool smbus_ok =
            Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, 0x45u, payload,
                                     cases[case_index].sent_len, got, cases[case_index].capacity, &len);
        TEST_ASSERT_FALSE(smbus_ok);
        TEST_ASSERT_EQUAL_size_t(0u, len);
    }
}

// The count read or the payload read of a block process call fails on the bus. Each gives no payload.
void test_block_process_call_fails_with_the_bus(void)
{
    static const embed_u8 payload[2] = {0x31u, 0x32u};
    embed_u8 got[PROTOCORE_SMBUS_BLOCK_MAX] = {0};
    embed_word len = 99u;
    protocore_bus_host_fail_next(1u);
    embed_bool smbus_ok = Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD,
                                                   payload, EMBED_SIZEOF(payload), got, EMBED_SIZEOF(got), &len);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(0u, len);

    protocore_bus_host_fail_after(1u, 1u);
    len = 99u;
    smbus_ok = Smbus.block_process_call(protocore_smbus_span(), TEST_SMBUS_ADDR, TEST_SMBUS_BLOCK_CMD, payload,
                                        EMBED_SIZEOF(payload), got, EMBED_SIZEOF(got), &len);
    TEST_ASSERT_FALSE(smbus_ok);
    TEST_ASSERT_EQUAL_size_t(0u, len);
}
