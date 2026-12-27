// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host device model: an SMBus slave.
//
// Not a part but a protocol. Thus this models a conformant device and not a particular chip. It
// answers the transaction shapes, and keeps a word per command code and one block. It checks the
// Packet Error Code as a slave that implements it must.
//
// The rules come from the SMBus specification version 3.1 (19 March 2018), cached at
// docs/learn/datasheets/smbus31.pdf. Every rule below carries the section it came from:
//
// ```
//   6.4    "The PEC is a CRC-8 error-checking byte, calculated on all the message bytes
//          (including addresses and read/write bits)."
//   6.4.1  "A device that acts as a slave and supports the PEC must always be prepared to perform
//          the slave transfer with or without a PEC, verify the correctness of the PEC if present,
//          and only process the message if the PEC is correct."
//   6.4.2  the PEC is a CRC-8 over C(x) = x^8 + x^2 + x^1 + 1, "calculated in the order of the bits
//          as received" - so polynomial 0x07, no reflection, and the library's
//          PROTOCORE_CRC8_SMBUS is exactly that
//   6.5.7  Block Write is [addr+Wr][command][count = N][data 1..N], the count NOT including the
//          PEC; Block Read repeats START and the count comes back from the slave
// ```
//
// This model exists for the address bytes in the PEC. A PEC over the payload alone still gives a
// byte. A suite that asserts a value computed by hand can agree with a driver that computes the same
// wrong value. Here the slave computes the PEC again, on its own, over the whole message. Thus the
// slave refuses a checksum that skips the address byte.
//
// test/ style: plain host C, like the rest of the host HAL.

#ifndef PROTOCORE_HOST_DEVICE_SMBUS_H
#define PROTOCORE_HOST_DEVICE_SMBUS_H

#include "protocore_net_host.h" // protocore_bus_host_attach

#include "embed_types.h"

#define PROTOCORE_SMBUS_DEV_BLOCK_MAX 32u

typedef struct
{
    embed_u16 reg[256];                            /**< a word per command code; a byte access uses the low half */
    embed_u8 block[PROTOCORE_SMBUS_DEV_BLOCK_MAX]; /**< the block last written, and what a block read returns */
    embed_u8 block_len;
    embed_u8 addr;      /**< the address it answers to, which the PEC covers */
    embed_u8 pec;       /**< the master and this slave agreed to use a Packet Error Code */
    embed_u8 rejected;  /**< messages refused for a wrong PEC, per 6.4.1 */
    embed_u8 last_cmd;  /**< the command code of the last transaction */
    embed_u8 block_cmd; /**< the command code of a block. Each other command code is a byte or a word. */
    // 6.5.6 Process Call: the master sends a word, and the slave answers with a word that it computes.
    // The answer differs from the word that the master sends. A slave knows that command code from
    // its own datasheet. Thus the suite states it here.
    embed_u8 process_cmd;
    embed_u16 process_reply;
    // Corrupt the PEC that this slave supplies, as line noise does. 6.4 exists to catch that noise. A
    // real slave never does this. It is how a suite reaches the verify path of the master.
    embed_u8 corrupt_pec;
} protocore_smbus_dev;

/** @brief 6.4.2: CRC-8 with polynomial 0x07, MSB first, no reflection, seeded from @p crc. */
static inline embed_u8 protocore_smbus_dev_crc(embed_u8 crc, const embed_u8 *b, embed_u32 len)
{
    for (embed_u32 i = 0; i < len; i++)
    {
        crc = (embed_u8)(crc ^ b[i]);
        for (embed_u32 k = 0; k < 8u; k++)
        {
            crc = (embed_u8)((crc & 0x80u) ? ((crc << 1) ^ 0x07u) : (crc << 1));
        }
    }
    return crc;
}

/** @brief Power-up state: every command code zero, no block, no PEC agreed. */
static inline void protocore_smbus_dev_init(protocore_smbus_dev *d, embed_u8 addr)
{
    for (embed_u32 i = 0; i < 256u; i++)
    {
        d->reg[i] = 0;
    }
    for (embed_u32 i = 0; i < PROTOCORE_SMBUS_DEV_BLOCK_MAX; i++)
    {
        d->block[i] = 0;
    }
    d->block_len = 0;
    d->addr = addr;
    d->pec = 0;
    d->rejected = 0;
    d->last_cmd = 0;
    d->block_cmd = 0xFFu;
    d->process_cmd = 0xFEu;
    d->process_reply = 0;
    d->corrupt_pec = 0;
}

// One transfer. The seam hands over a whole transaction: what the master wrote, and how many bytes
// it then wants back. 6.4 puts the address bytes inside the checksum. Thus the model folds the write
// half in behind the write address, and the read half behind the read address.
static inline embed_u32 protocore_smbus_dev_txn(void *ctx, const embed_u8 *w, embed_u32 wlen, embed_u8 *r,
                                                embed_u32 rlen)
{
    protocore_smbus_dev *d = (protocore_smbus_dev *)ctx;
    const embed_u8 wr_addr = (embed_u8)((d->addr << 1) | 0u);
    const embed_u8 rd_addr = (embed_u8)((d->addr << 1) | 1u);

    if (w && wlen)
    {
        embed_u32 body = wlen;
        if (d->pec && rlen == 0u)
        {
            // 6.4.1: the slave processes a write with a PEC only when the PEC is correct.
            body = wlen - 1u;
            embed_u8 crc = protocore_smbus_dev_crc(0u, &wr_addr, 1u);
            crc = protocore_smbus_dev_crc(crc, w, body);
            if (crc != w[wlen - 1u])
            {
                d->rejected++;
                return 0u;
            }
        }
        d->last_cmd = w[0];
        if (w[0] == d->block_cmd && body >= 2u && w[1] == body - 2u && w[1] <= PROTOCORE_SMBUS_DEV_BLOCK_MAX)
        {
            // 6.5.7 Block Write: the count is the data length and excludes the PEC.
            d->block_len = w[1];
            for (embed_u32 i = 0; i < d->block_len; i++)
            {
                d->block[i] = w[2u + i];
            }
        }
        else if (body == 2u)
        {
            d->reg[w[0]] = w[1]; // write byte
        }
        else if (body == 3u)
        {
            d->reg[w[0]] = (embed_u16)(w[1] | ((embed_u16)w[2] << 8)); // write word, low byte first
        }
    }
    if (rlen == 0u)
    {
        return 0u;
    }

    // The read half. 6.5.7 puts the count in front of a block, and the master reads the count on its
    // own first to learn the length. Thus the command code tells the shape, as the datasheet tells a
    // real slave. The count of bytes that the master asks for does not tell it.
    embed_u8 out[PROTOCORE_SMBUS_DEV_BLOCK_MAX + 2u];
    embed_u32 n = 0;
    const embed_u32 want = d->pec ? rlen - 1u : rlen;
    if (d->last_cmd == d->block_cmd)
    {
        out[n++] = d->block_len;
        for (embed_u32 i = 0; i < d->block_len && n < EMBED_SIZEOF(out) && n < want; i++)
        {
            out[n++] = d->block[i];
        }
    }
    else
    {
        // 6.5.6: a process call answers with the word that the slave computes, and not the word that it gets.
        const embed_u16 v = (d->last_cmd == d->process_cmd) ? d->process_reply : d->reg[d->last_cmd];
        out[n++] = (embed_u8)(v & 0xFFu);
        if (want > 1u)
        {
            out[n++] = (embed_u8)(v >> 8);
        }
    }
    if (d->pec)
    {
        // 6.4: the checksum spans the whole message. That is the write address and the bytes that the master writes,
        // then the read address and what comes back. 6.5.4 Receive Byte has no write half. Thus it has no write address
        // byte.
        embed_u8 crc = 0u;
        if (w && wlen)
        {
            crc = protocore_smbus_dev_crc(crc, &wr_addr, 1u);
            crc = protocore_smbus_dev_crc(crc, w, wlen);
        }
        crc = protocore_smbus_dev_crc(crc, &rd_addr, 1u);
        crc = protocore_smbus_dev_crc(crc, out, n);
        if (n < EMBED_SIZEOF(out))
        {
            out[n++] = (embed_u8)(d->corrupt_pec ? (crc ^ 0xFFu) : crc);
        }
    }
    embed_u32 got = 0;
    while (got < rlen && got < n)
    {
        r[got] = out[got];
        got++;
    }
    return got;
}

/** @brief Reset the model and put it on the I2C bus at one address. 0 when the table is full. */
static inline int protocore_smbus_dev_place(protocore_smbus_dev *d, embed_u16 addr)
{
    protocore_smbus_dev_init(d, (embed_u8)addr);
    return protocore_bus_host_attach(PROTOCORE_BUS_HOST_I2C, addr, d, protocore_smbus_dev_txn);
}

#endif // PROTOCORE_HOST_DEVICE_SMBUS_H
