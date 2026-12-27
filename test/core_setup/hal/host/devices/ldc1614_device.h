// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host device model: TI LDC1612 / LDC1614 inductance-to-digital converter.
//
// The source document is SNOSCY9A (LDC1612/LDC1614, rev March 2018), cached at docs/learn/datasheets/ldc1614.pdf.
// Every constant below carries the section it came from:
//
// ```
//   7.5.1   I2C: an 8 bit pointer byte names the register, and each register is 16 bits, MSB first.
//           ADDR low is address 0x2A, ADDR high is 0x2B.
//   Fig 14  the register list: DATA0_MSB 00h, DATA0_LSB 01h, RCOUNT0 08h, SETTLECOUNT0 10h,
//           CLOCK_DIVIDERS0 14h, STATUS 18h, ERROR_CONFIG 19h, CONFIG 1Ah (reset 2801h),
//           MUX_CONFIG 1Bh (reset 020Fh), RESET_DEV 1Ch, DRIVE_CURRENT0 1Eh,
//           MANUFACTURER_ID 7Eh = 5449h, DEVICE_ID 7Fh = 3055h
//   7.6.2   DATA0_MSB: ERR_UR0 15, ERR_OR0 14, ERR_WD0 13, ERR_AE0 12, each "Cleared by reading the
//           register"; DATA0[27:16] in bits 11:0
//   7.6.3   DATA0_LSB holds DATA0[15:0] and "must be read after DATA0_MSB to ensure data coherency"
//   7.4.2   "Entering Sleep Mode will clear all conversion results"; the part converts only with
//           CONFIG.SLEEP_MODE_EN (bit 13) at 0
// ```
//
// A read of the high half latches the low half and clears the four flags. Thus a driver
// that reads the pair in the other order, or that reads the high half twice, sees what the part gives.
//
// test/ style: plain host C, like the rest of the host HAL.

#ifndef PROTOCORE_HOST_DEVICE_LDC1614_H
#define PROTOCORE_HOST_DEVICE_LDC1614_H

#include "protocore_net_host.h" // protocore_bus_host_attach

#include "embed_types.h"

// Figure 14: the addresses this model acts on.
#define PROTOCORE_LDC1614_DEV_DATA0_MSB 0x00u
#define PROTOCORE_LDC1614_DEV_DATA0_LSB 0x01u
#define PROTOCORE_LDC1614_DEV_RCOUNT0 0x08u
#define PROTOCORE_LDC1614_DEV_CONFIG 0x1Au
#define PROTOCORE_LDC1614_DEV_MUX_CONFIG 0x1Bu
#define PROTOCORE_LDC1614_DEV_MANUFACTURER_ID 0x7Eu
#define PROTOCORE_LDC1614_DEV_DEVICE_ID 0x7Fu

// Figure 14 reset values.
#define PROTOCORE_LDC1614_DEV_RCOUNT_RESET 0x0080u
#define PROTOCORE_LDC1614_DEV_CONFIG_RESET 0x2801u
#define PROTOCORE_LDC1614_DEV_MUX_RESET 0x020Fu
#define PROTOCORE_LDC1614_DEV_MANUFACTURER 0x5449u
#define PROTOCORE_LDC1614_DEV_ID 0x3055u

// 7.4.2 / Table 27: the CONFIG bit that holds the part out of conversion.
#define PROTOCORE_LDC1614_DEV_SLEEP 0x2000u

typedef struct
{
    embed_u32 ch0;      /**< the 28-bit conversion result on channel 0 */
    embed_u8 err;       /**< ERR_UR0, ERR_OR0, ERR_WD0 and ERR_AE0, in bits 3:0, raised with the next high read */
    embed_u16 reg[128]; /**< the register file, addressed as the part addresses it */
    embed_u8 ptr;       /**< the register the last transfer named */
} protocore_ldc1614_dev;

/** @brief Power-up state: 7.4.1 puts the part in Sleep Mode with the Figure 14 reset values. */
static inline void protocore_ldc1614_dev_init(protocore_ldc1614_dev *d)
{
    d->ch0 = 0;
    d->err = 0;
    for (embed_u32 i = 0; i < 128u; i++)
    {
        d->reg[i] = 0;
    }
    for (embed_u32 i = 0; i < 4u; i++)
    {
        d->reg[PROTOCORE_LDC1614_DEV_RCOUNT0 + i] = PROTOCORE_LDC1614_DEV_RCOUNT_RESET;
    }
    d->reg[PROTOCORE_LDC1614_DEV_CONFIG] = PROTOCORE_LDC1614_DEV_CONFIG_RESET;
    d->reg[PROTOCORE_LDC1614_DEV_MUX_CONFIG] = PROTOCORE_LDC1614_DEV_MUX_RESET;
    d->reg[PROTOCORE_LDC1614_DEV_MANUFACTURER_ID] = PROTOCORE_LDC1614_DEV_MANUFACTURER;
    d->reg[PROTOCORE_LDC1614_DEV_DEVICE_ID] = PROTOCORE_LDC1614_DEV_ID;
    d->ptr = 0;
}

/** @brief 7.4.2: the part converts only once SLEEP_MODE_EN is clear. */
static inline int protocore_ldc1614_dev_awake(const protocore_ldc1614_dev *d)
{
    return (d->reg[PROTOCORE_LDC1614_DEV_CONFIG] & PROTOCORE_LDC1614_DEV_SLEEP) == 0;
}

// One transfer. A write is the pointer byte, then a 16-bit value, MSB first. A read gives the register that the pointer
// names, MSB first. A read of DATA0_MSB latches DATA0_LSB and clears the four flags (7.6.2, 7.6.3).
static inline embed_u32 protocore_ldc1614_dev_txn(void *ctx, const embed_u8 *w, embed_u32 wlen, embed_u8 *r,
                                                  embed_u32 rlen)
{
    protocore_ldc1614_dev *d = (protocore_ldc1614_dev *)ctx;
    if (w && wlen)
    {
        d->ptr = (embed_u8)(w[0] & 0x7Fu);
        if (wlen >= 3u)
        {
            const embed_u16 v = (embed_u16)(((embed_u16)w[1] << 8) | w[2]);
            // 7.6.2 / 7.6.3 / Figure 14: a host cannot write the data and the identity registers.
            if (d->ptr > 0x07u && d->ptr < PROTOCORE_LDC1614_DEV_MANUFACTURER_ID)
            {
                d->reg[d->ptr] = v;
            }
        }
    }
    if (rlen == 0u)
    {
        return 0u;
    }
    if (d->ptr == PROTOCORE_LDC1614_DEV_DATA0_MSB)
    {
        const embed_u32 live = protocore_ldc1614_dev_awake(d) ? d->ch0 : 0u;
        d->reg[PROTOCORE_LDC1614_DEV_DATA0_MSB] =
            (embed_u16)(((live >> 16) & 0x0FFFu) | ((embed_u16)(d->err & 0x0Fu) << 12));
        d->reg[PROTOCORE_LDC1614_DEV_DATA0_LSB] = (embed_u16)(live & 0xFFFFu); // latched by this read
        d->err = 0;                                                            // cleared by this read
    }
    const embed_u16 v = d->reg[d->ptr];
    embed_u32 n = 0;
    while (n < rlen)
    {
        r[n] = (n & 1u) ? (embed_u8)(v & 0xFFu) : (embed_u8)(v >> 8);
        n++;
    }
    return n;
}

/** @brief Reset the model and put it on the I2C bus at one address. 0 when the table is full. */
static inline int protocore_ldc1614_dev_place(protocore_ldc1614_dev *d, embed_u16 addr)
{
    protocore_ldc1614_dev_init(d);
    return protocore_bus_host_attach(PROTOCORE_BUS_HOST_I2C, addr, d, protocore_ldc1614_dev_txn);
}

#endif // PROTOCORE_HOST_DEVICE_LDC1614_H
