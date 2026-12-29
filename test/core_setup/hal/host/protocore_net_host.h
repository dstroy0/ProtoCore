// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host pcb driver: the target's scheduler + TCP/UDP surface, implemented for the test build.
//
// src/protocore_platform.h aliases that surface onto the calls of the vendor on the hot path. On the test build there
// is no vendor. Thus this file supplies the same names, the same shapes, and the same member layout that the core
// reads. Thus the build can compile a transport TU and drive it on the host, and not only on silicon.
//
// Pcbs come from a fixed table. The file captures sends, and keeps callbacks for a test to fire. Nothing here talks to
// a socket. A test that wants behavior drives it through the protocore_net_host_* entry points at the bottom.
//
// Every mutable global below carries external linkage through a shared definition, and not `static`. A `static` in a
// header is one object PER TRANSLATION UNIT. With it, the core writes its own copy of the send capture, and the test
// reads a different, empty one. The state is a seam only if both sides get to the same bytes. PROTOCORE_HOST_SHARED
// lets every TU write the same definition, and the linker keeps exactly one.
//
// test/ is exempt from the src/ style rules. Thus this reads as plain host C.

#ifndef PROTOCORE_PROTOCORE_NET_HOST_H
#define PROTOCORE_PROTOCORE_NET_HOST_H

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "ports/host/host_os.h" // the monotonic clock of the host
#include <Arduino.h>            // the virtual clock the host time base reads: millis() / set_millis()

// ---------------------------------------------------------------------------
// Buses
// ---------------------------------------------------------------------------
//
// Loopback, and not silence. The file captures what the core writes, and a test can read it back. A test can also
// preload the bytes that a read returns. Thus the frame and transaction logic of the bridge run on the host, and not
// only on a wired rig.

#define PROTOCORE_UART_UNITS 3

#ifndef PROTOCORE_BUS_HOST_CAP
#define PROTOCORE_BUS_HOST_CAP 1024
#endif

// One definition per name across every TU that includes this, kept by the linker: selectany on
// PE/COFF, weak on ELF.
#ifndef PROTOCORE_HOST_SHARED
#if defined(_WIN32)
#define PROTOCORE_HOST_SHARED __declspec(selectany)
#else
#define PROTOCORE_HOST_SHARED __attribute__((weak))
#endif
#endif

PROTOCORE_HOST_SHARED embed_u8 protocore_bus_host_tx[PROTOCORE_BUS_HOST_CAP];
PROTOCORE_HOST_SHARED embed_u32 protocore_bus_host_tx_len;
PROTOCORE_HOST_SHARED embed_u8 protocore_bus_host_rx[PROTOCORE_BUS_HOST_CAP];
PROTOCORE_HOST_SHARED embed_u32 protocore_bus_host_rx_len;
PROTOCORE_HOST_SHARED embed_u32 protocore_bus_host_rx_pos;

static inline void protocore_bus_host_capture(const void *buf, embed_u32 len)
{
    const embed_u8 *b = (const embed_u8 *)buf;
    while (len-- && protocore_bus_host_tx_len < PROTOCORE_BUS_HOST_CAP)
    {
        protocore_bus_host_tx[protocore_bus_host_tx_len++] = *b++;
    }
}
static inline embed_u32 protocore_bus_host_drain(embed_u8 *buf, embed_u32 len)
{
    embed_u32 n = 0;
    while (n < len && protocore_bus_host_rx_pos < protocore_bus_host_rx_len)
    {
        buf[n++] = protocore_bus_host_rx[protocore_bus_host_rx_pos++];
    }
    return n;
}

// Per-transaction log. The concatenated write stream says what went out. This says where one
// transfer ended and the next began, which bus ran it, and which device it addressed. A driver
// that splits a frame across two transfers, or addresses the wrong part, is only visible here.

#define PROTOCORE_BUS_HOST_I2C 0
#define PROTOCORE_BUS_HOST_SPI 1
#define PROTOCORE_BUS_HOST_UART 2

#ifndef PROTOCORE_BUS_HOST_MAX_TXN
#define PROTOCORE_BUS_HOST_MAX_TXN 192
#endif

typedef struct
{
    embed_u8 kind;    /**< PROTOCORE_BUS_HOST_I2C / _SPI / _UART */
    embed_u16 target; /**< I2C address, SPI host, or UART unit */
    embed_u32 woff;   /**< where this transfer's bytes start in the write stream */
    embed_u32 wlen;
    embed_u32 rlen;
    embed_u32 t_us; /**< when it ran. Thus the gap to the next one is assertable */
} protocore_bus_host_rec;

PROTOCORE_HOST_SHARED protocore_bus_host_rec protocore_bus_host_log[PROTOCORE_BUS_HOST_MAX_TXN];
PROTOCORE_HOST_SHARED embed_u32 protocore_bus_host_log_len;
PROTOCORE_HOST_SHARED embed_u32 protocore_bus_host_fail;
PROTOCORE_HOST_SHARED embed_u32 protocore_bus_host_fail_skip; /**< the transfers that pass before the failures */
PROTOCORE_HOST_SHARED int protocore_bus_host_begin_fail;      /**< the next begin of a controller fails */

/* Defined with the time base further down; the log stamps every transfer with it. */
static inline embed_u32 protocore_platform_micros(void);

/** @brief Record one transfer and capture its write span. 0 when a test asked it to fail. */
static inline int protocore_bus_host_record(embed_u8 kind, embed_u16 target, const void *w, embed_u32 wlen,
                                            embed_u32 rlen)
{
    if (protocore_bus_host_fail > 0 && protocore_bus_host_fail_skip > 0)
    {
        protocore_bus_host_fail_skip--;
    }
    else if (protocore_bus_host_fail > 0)
    {
        protocore_bus_host_fail--;
        return 0;
    }
    if (protocore_bus_host_log_len < PROTOCORE_BUS_HOST_MAX_TXN)
    {
        protocore_bus_host_rec *t = &protocore_bus_host_log[protocore_bus_host_log_len++];
        t->kind = kind;
        t->target = target;
        t->woff = protocore_bus_host_tx_len; /* before the capture below moves it */
        t->wlen = wlen;
        t->rlen = rlen;
        t->t_us = protocore_platform_micros();
    }
    if (w && wlen)
    {
        protocore_bus_host_capture(w, wlen);
    }
    return 1;
}

/** @brief Microseconds between transfer @p a and transfer @p b, for a settle-time assertion. */
static inline embed_u32 protocore_bus_host_gap_us(embed_u32 a, embed_u32 b)
{
    if (a >= protocore_bus_host_log_len || b >= protocore_bus_host_log_len)
    {
        return 0;
    }
    return protocore_bus_host_log[b].t_us - protocore_bus_host_log[a].t_us;
}

/** @brief How many transfers ran since the last reset. */
static inline embed_u32 protocore_bus_host_count(void)
{
    return protocore_bus_host_log_len;
}

/** @brief Transfer @p i, or EMBED_NULL past the end. */
static inline const protocore_bus_host_rec *protocore_bus_host_txn_at(embed_u32 i)
{
    return (i < protocore_bus_host_log_len) ? &protocore_bus_host_log[i] : (const protocore_bus_host_rec *)0;
}

/** @brief The bytes transfer @p i wrote, or EMBED_NULL past the end. */
static inline const embed_u8 *protocore_bus_host_txn_bytes(embed_u32 i, embed_u32 *len)
{
    if (i >= protocore_bus_host_log_len)
    {
        return (const embed_u8 *)0;
    }
    if (len)
    {
        *len = protocore_bus_host_log[i].wlen;
    }
    return &protocore_bus_host_tx[protocore_bus_host_log[i].woff];
}

/** @brief Make the next @p n transfers fail, as a device that does not acknowledge would. */
static inline void protocore_bus_host_fail_next(embed_u32 n)
{
    protocore_bus_host_fail_skip = 0;
    protocore_bus_host_fail = n;
}

/** @brief Let @p skip transfers pass, then make the @p n transfers after them fail. */
static inline void protocore_bus_host_fail_after(embed_u32 skip, embed_u32 n)
{
    protocore_bus_host_fail_skip = skip;
    protocore_bus_host_fail = n;
}

/** @brief Make the next begin of an SPI or I2C controller fail, as a controller that does not come up. */
static inline void protocore_bus_host_fail_begin(void)
{
    protocore_bus_host_begin_fail = 1;
}

/** @brief 1 when a test asked the next begin to fail. The call clears the request. */
static inline int protocore_bus_host_begin_refused(void)
{
    const int refused = protocore_bus_host_begin_fail;
    protocore_bus_host_begin_fail = 0;
    return refused;
}

// Tells the bus owners that a seam exists. Thus their host arm drives it. The capture below then sees the bytes that a
// driver composed, and not a refusal of the owner before the driver.
#define PROTOCORE_PLATFORM_HAS_BUS 1

// The vendor seams that test/core_setup/hal/host/host_platform.c supplies. Declared here, because protocore_platform.h
// includes this header on the host arm. Thus the gates that it computes below can read them. The implementations, and
// the setters that a test uses to state a fact, are in host_platform.c/.h. Each one turns on the real hardware path of
// the owner. Thus a host suite runs the same code as the device, and not the arm that refuses.
#define PROTOCORE_PLATFORM_HAS_VENDOR_MAC 1
#define PROTOCORE_PLATFORM_HAS_VENDOR_HEAP_INFO 1
#define PROTOCORE_PLATFORM_HAS_VENDOR_PM 1
#define PROTOCORE_PLATFORM_HAS_VENDOR_BT 1
#define PROTOCORE_PLATFORM_HAS_VENDOR_OTA 1
#define PROTOCORE_PLATFORM_HAS_VENDOR_COREDUMP 1
#define PROTOCORE_PLATFORM_HAS_VENDOR_CAN 1

static inline int protocore_platform_uart_begin(embed_u8 unit, embed_u32 baud, int rx, int tx)
{
    (void)baud;
    (void)rx;
    (void)tx;
    return (unit < PROTOCORE_UART_UNITS) ? 1 : 0;
}
static inline int protocore_platform_uart_write(embed_u8 unit, const void *buf, embed_u32 len)
{
    return protocore_bus_host_record(PROTOCORE_BUS_HOST_UART, unit, buf, len, 0) ? (int)len : 0;
}
static inline int protocore_platform_uart_read(embed_u8 unit, void *buf, embed_u32 len, embed_u32 ms)
{
    (void)ms;
    if (!protocore_bus_host_record(PROTOCORE_BUS_HOST_UART, unit, 0, 0, len))
    {
        return 0;
    }
    return (int)protocore_bus_host_drain((embed_u8 *)buf, len);
}
static inline embed_u32 protocore_platform_uart_available(embed_u8 unit)
{
    (void)unit;
    return protocore_bus_host_rx_len - protocore_bus_host_rx_pos;
}

#define PROTOCORE_SPI_MSBFIRST 0
#define PROTOCORE_SPI_LSBFIRST 1

#define PROTOCORE_SPI_LANES_1 1
#define PROTOCORE_SPI_LANES_2 2
#define PROTOCORE_SPI_LANES_4 4

PROTOCORE_HOST_SHARED int protocore_spi_host_up;

/* Defined with the device models further down; a transfer on SPI asks them first. */
static inline int protocore_bus_host_spi_dev_at(embed_u8 host);
static inline void protocore_bus_host_answer(embed_u8 kind, embed_u16 addr, const embed_u8 *w, embed_u32 wlen,
                                             embed_u8 *r, embed_u32 rlen);

static inline int protocore_platform_spi_begin(embed_u8 host, int mosi, int miso, int sclk, int quadwp, int quadhd)
{
    (void)host;
    (void)mosi;
    (void)miso;
    (void)sclk;
    (void)quadwp;
    (void)quadhd;
    if (protocore_bus_host_begin_refused())
    {
        return 0;
    }
    protocore_spi_host_up = 1;
    return 1;
}
static inline int protocore_platform_spi_txn(embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode,
                                             const embed_u8 *tx, embed_u8 *rx, embed_u32 len)
{
    (void)host;
    (void)hz;
    (void)bit_order;
    (void)mode;
    if (!protocore_spi_host_up)
    {
        return 0;
    }
    if (!protocore_bus_host_record(PROTOCORE_BUS_HOST_SPI, host, tx, tx ? len : 0u, rx ? len : 0u))
    {
        return 0;
    }
    // A model on this controller answers the transfer. SPI is full duplex: the model gets the bytes that went out and
    // gives the bytes that came back in the same clocks. With no model, a read takes the preloaded queue.
    if (protocore_bus_host_spi_dev_at(host))
    {
        protocore_bus_host_answer(PROTOCORE_BUS_HOST_SPI, host, tx, tx ? len : 0u, rx, rx ? len : 0u);
        return 1;
    }
    if (rx)
    {
        embed_u32 got = protocore_bus_host_drain(rx, len);
        while (got < len)
        {
            rx[got++] = 0;
        }
    }
    return 1;
}
static inline int protocore_platform_spi_txn_ext(embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode,
                                                 embed_u16 cmd, embed_u8 cmd_bits, embed_u32 addr, embed_u8 addr_bits,
                                                 embed_u8 dummy_bits, embed_u8 lanes, const embed_u8 *tx, embed_u8 *rx,
                                                 embed_u32 len)
{
    (void)cmd;
    (void)cmd_bits;
    (void)addr;
    (void)addr_bits;
    (void)dummy_bits;
    (void)lanes;
    return protocore_platform_spi_txn(host, hz, bit_order, mode, tx, rx, len);
}

// ---------------------------------------------------------------------------
// Device models
// ---------------------------------------------------------------------------
//
// A part attached to an address answers its own transfers. The capture above says what the core
// drove out; a model says what comes back, computed from the bytes this transfer carried. Thus a
// read is the part's response to what the driver just wrote and not a queue filled in
// transfer order. Each model lives in its own header under devices/ and holds its register file
// in a context the suite owns.

#ifndef PROTOCORE_BUS_HOST_MAX_DEV
#define PROTOCORE_BUS_HOST_MAX_DEV 8
#endif

// One transfer as the part sees it: wlen bytes arrived, and the caller wants rlen back. Returns the count that it
// supplied. The seam zero-fills the rest.
typedef embed_u32 (*protocore_bus_host_dev_fn)(void *ctx, const embed_u8 *w, embed_u32 wlen, embed_u8 *r,
                                               embed_u32 rlen);

typedef struct
{
    protocore_bus_host_dev_fn txn; /**< null in a free entry */
    void *ctx;                     /**< the model's register file, owned by whoever attached it */
    embed_u16 addr;
    embed_u8 kind; /**< PROTOCORE_BUS_HOST_I2C / _SPI / _UART */
} protocore_bus_host_dev;

PROTOCORE_HOST_SHARED protocore_bus_host_dev protocore_bus_host_dev_tbl[PROTOCORE_BUS_HOST_MAX_DEV];

/** @brief The model at one address on one bus, or null. */
static inline protocore_bus_host_dev *protocore_bus_host_dev_at(embed_u8 kind, embed_u16 addr)
{
    for (embed_u32 i = 0; i < PROTOCORE_BUS_HOST_MAX_DEV; i++)
    {
        protocore_bus_host_dev *d = &protocore_bus_host_dev_tbl[i];
        if (d->txn && d->kind == kind && d->addr == addr)
        {
            return d;
        }
    }
    return 0;
}

/** @brief Put a model at one address, in place of a model already there. 0 when the table is full. */
static inline int protocore_bus_host_attach(embed_u8 kind, embed_u16 addr, void *ctx, protocore_bus_host_dev_fn txn)
{
    protocore_bus_host_dev *d = protocore_bus_host_dev_at(kind, addr);
    for (embed_u32 i = 0; i < PROTOCORE_BUS_HOST_MAX_DEV && d == 0; i++)
    {
        if (protocore_bus_host_dev_tbl[i].txn == 0)
        {
            d = &protocore_bus_host_dev_tbl[i];
        }
    }
    if (d == 0)
    {
        return 0;
    }
    d->kind = kind;
    d->addr = addr;
    d->ctx = ctx;
    d->txn = txn;
    return 1;
}

/** @brief 1 when a model answers the transfers of SPI controller @p host. */
static inline int protocore_bus_host_spi_dev_at(embed_u8 host)
{
    return protocore_bus_host_dev_at(PROTOCORE_BUS_HOST_SPI, host) != 0;
}

/** @brief Take every model off every bus. */
static inline void protocore_bus_host_detach_all(void)
{
    for (embed_u32 i = 0; i < PROTOCORE_BUS_HOST_MAX_DEV; i++)
    {
        protocore_bus_host_dev_tbl[i].txn = 0;
    }
}

// What a transfer reads back: the model at that address, if there is one. If not, the preloaded queue. In both cases,
// the seam zero-fills to the length that the caller asked for. A write is the same call with rlen 0. Thus a model sees
// the bytes that the core wrote to it.
static inline void protocore_bus_host_answer(embed_u8 kind, embed_u16 addr, const embed_u8 *w, embed_u32 wlen,
                                             embed_u8 *r, embed_u32 rlen)
{
    protocore_bus_host_dev *d = protocore_bus_host_dev_at(kind, addr);
    embed_u32 got = d ? d->txn(d->ctx, w, wlen, r, rlen) : protocore_bus_host_drain(r, rlen);
    while (got < rlen)
    {
        r[got++] = 0;
    }
}

// I2C. The seam records the address of a transfer before its payload. Thus a suite can tell the traffic of one device
// from that of another on a shared bus.
#define PROTOCORE_I2C_ADDR_10BIT 0x8000u
#define PROTOCORE_I2C_ADDR_MASK 0x03FFu
#define PROTOCORE_I2C_GENERAL_CALL 0x00u

PROTOCORE_HOST_SHARED int protocore_i2c_host_up;
PROTOCORE_HOST_SHARED embed_u16 protocore_bus_host_last_addr;

static inline int protocore_platform_i2c_begin(embed_u8 bus, int sda, int scl, embed_u32 hz)
{
    (void)bus;
    (void)sda;
    (void)scl;
    (void)hz;
    if (protocore_bus_host_begin_refused())
    {
        return 0;
    }
    protocore_i2c_host_up = 1;
    return 1;
}
static inline int protocore_platform_i2c_write(embed_u8 bus, embed_u16 addr, const embed_u8 *buf, embed_u32 len,
                                               embed_u32 ms)
{
    (void)bus;
    (void)ms;
    protocore_bus_host_last_addr = addr;
    if (!protocore_bus_host_record(PROTOCORE_BUS_HOST_I2C, addr, buf, len, 0))
    {
        return 0;
    }
    protocore_bus_host_answer(PROTOCORE_BUS_HOST_I2C, addr, buf, len, 0, 0);
    return 1;
}
static inline int protocore_platform_i2c_read(embed_u8 bus, embed_u16 addr, embed_u8 *buf, embed_u32 len, embed_u32 ms)
{
    (void)bus;
    (void)ms;
    protocore_bus_host_last_addr = addr;
    if (!protocore_bus_host_record(PROTOCORE_BUS_HOST_I2C, addr, 0, 0, len))
    {
        return 0;
    }
    protocore_bus_host_answer(PROTOCORE_BUS_HOST_I2C, addr, 0, 0, buf, len);
    return 1;
}
static inline int protocore_platform_i2c_write_read(embed_u8 bus, embed_u16 addr, const embed_u8 *w, embed_u32 wlen,
                                                    embed_u8 *r, embed_u32 rlen, embed_u32 ms)
{
    (void)bus;
    (void)ms;
    protocore_bus_host_last_addr = addr;
    if (!protocore_bus_host_record(PROTOCORE_BUS_HOST_I2C, addr, w, wlen, rlen))
    {
        return 0;
    }
    protocore_bus_host_answer(PROTOCORE_BUS_HOST_I2C, addr, w, wlen, r, rlen);
    return 1;
}
static inline int protocore_platform_i2c_set_clock(embed_u8 bus, embed_u32 hz)
{
    (void)bus;
    (void)hz;
    return 1;
}
// A probe is an address cycle with no payload. An attached model answers it; a bare address does
// not. Thus a scan finds exactly the parts a suite put on the bus.
static inline int protocore_platform_i2c_probe(embed_u8 bus, embed_u16 addr, embed_u32 ms)
{
    (void)bus;
    (void)ms;
    protocore_bus_host_last_addr = addr;
    if (!protocore_bus_host_record(PROTOCORE_BUS_HOST_I2C, addr, 0, 0, 0))
    {
        return 0;
    }
    return protocore_bus_host_dev_at(PROTOCORE_BUS_HOST_I2C, addr) != 0;
}
static inline int protocore_platform_i2c_recover(embed_u8 bus, int sda, int scl)
{
    (void)bus;
    (void)sda;
    (void)scl;
    return 1;
}

/** @brief Bytes that the core drove onto each bus since the last reset. */
static inline const embed_u8 *protocore_bus_host_written(embed_u32 *len)
{
    if (len)
    {
        *len = protocore_bus_host_tx_len;
    }
    return protocore_bus_host_tx;
}
/** @brief Preload what the next bus reads return. */
static inline void protocore_bus_host_preload(const embed_u8 *data, embed_u32 len)
{
    protocore_bus_host_rx_len = (len > PROTOCORE_BUS_HOST_CAP) ? PROTOCORE_BUS_HOST_CAP : len;
    protocore_bus_host_rx_pos = 0;
    for (embed_u32 i = 0; i < protocore_bus_host_rx_len; i++)
    {
        protocore_bus_host_rx[i] = data[i];
    }
}
/** @brief Drop both directions so each test starts clean. */
static inline void protocore_bus_host_reset(void)
{
    protocore_bus_host_tx_len = 0;
    protocore_bus_host_rx_len = 0;
    protocore_bus_host_rx_pos = 0;
    protocore_bus_host_log_len = 0;
    protocore_bus_host_fail = 0;
    protocore_bus_host_fail_skip = 0;
    protocore_bus_host_begin_fail = 0;
}

// ---------------------------------------------------------------------------
// Entropy
// ---------------------------------------------------------------------------
//
// NOT a CSPRNG, and not a stand-in for one. On the target, this call gets to a true hardware source (thermal / RF
// noise). Here it is a deterministic xorshift. Thus a crypto test that fails reproduces exactly. Nothing from this host
// build is secret, and no key from here must ever leave a test.
//
// protocore_rand_host_seed() makes a run repeatable from a chosen point.

PROTOCORE_HOST_SHARED embed_u32 protocore_rand_host_state = 0x2545F491u;

static inline embed_u32 protocore_platform_rand_u32(void)
{
    embed_u32 x = protocore_rand_host_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    protocore_rand_host_state = x;
    return x;
}
static inline void protocore_platform_rand_fill(void *buf, embed_word len)
{
    embed_u8 *b = (embed_u8 *)buf;
    while (len >= 4)
    {
        embed_u32 v = protocore_platform_rand_u32();
        b[0] = (embed_u8)v;
        b[1] = (embed_u8)(v >> 8);
        b[2] = (embed_u8)(v >> 16);
        b[3] = (embed_u8)(v >> 24);
        b += 4;
        len -= 4;
    }
    embed_u32 v = protocore_platform_rand_u32();
    while (len--)
    {
        *b++ = (embed_u8)v;
        v >>= 8;
    }
}

/** @brief Start the host generator again from @p seed. Thus a run reproduces. */
static inline void protocore_rand_host_seed(embed_u32 seed)
{
    protocore_rand_host_state = seed ? seed : 0x2545F491u;
}

// ---------------------------------------------------------------------------
// GPIO
// ---------------------------------------------------------------------------
//
// A pin table, and not a no-op. A test sets an input level with protocore_gpio_host_set(), and reads back what the core
// drove with protocore_gpio_host_level(). Thus pin logic runs on the host.

// Tells the pin drivers a seam exists, the same way PROTOCORE_PLATFORM_HAS_BUS does for the bus owners.
#define PROTOCORE_PLATFORM_HAS_GPIO 1

#define PROTOCORE_GPIO_IN 0
#define PROTOCORE_GPIO_OUT 1
#define PROTOCORE_GPIO_IN_PULLUP 2
#define PROTOCORE_GPIO_IN_PULLDOWN 3
#define PROTOCORE_GPIO_LOW 0
#define PROTOCORE_GPIO_HIGH 1

#ifndef PROTOCORE_GPIO_HOST_PINS
#define PROTOCORE_GPIO_HOST_PINS 64
#endif
PROTOCORE_HOST_SHARED embed_u8 protocore_gpio_host_mode_tbl[PROTOCORE_GPIO_HOST_PINS];
PROTOCORE_HOST_SHARED embed_u8 protocore_gpio_host_level_tbl[PROTOCORE_GPIO_HOST_PINS];

static inline void protocore_platform_gpio_mode(embed_u8 pin, embed_u8 mode)
{
    if (pin < PROTOCORE_GPIO_HOST_PINS)
    {
        protocore_gpio_host_mode_tbl[pin] = mode;
        if (mode == PROTOCORE_GPIO_IN_PULLUP)
        {
            protocore_gpio_host_level_tbl[pin] = 1;
        }
        else if (mode == PROTOCORE_GPIO_IN_PULLDOWN)
        {
            protocore_gpio_host_level_tbl[pin] = 0;
        }
    }
}
static inline void protocore_platform_gpio_write(embed_u8 pin, embed_u8 level)
{
    if (pin < PROTOCORE_GPIO_HOST_PINS)
    {
        protocore_gpio_host_level_tbl[pin] = level ? 1 : 0;
    }
}
static inline embed_u8 protocore_platform_gpio_read(embed_u8 pin)
{
    return (pin < PROTOCORE_GPIO_HOST_PINS) ? protocore_gpio_host_level_tbl[pin] : 0;
}

/** @brief Drive an input pin from a test. */
static inline void protocore_gpio_host_set(embed_u8 pin, embed_u8 level)
{
    protocore_platform_gpio_write(pin, level);
}
/** @brief What the core last drove (or a test last set) on @p pin. */
static inline embed_u8 protocore_gpio_host_level(embed_u8 pin)
{
    return protocore_platform_gpio_read(pin);
}
/** @brief The direction the core configured for @p pin. */
static inline embed_u8 protocore_gpio_host_mode(embed_u8 pin)
{
    return (pin < PROTOCORE_GPIO_HOST_PINS) ? protocore_gpio_host_mode_tbl[pin] : 0;
}

// ---------------------------------------------------------------------------
// Time base
// ---------------------------------------------------------------------------
//
// The host has no tick timer. Thus the platform default is the virtual clock in the Arduino mock, and only set_millis()
// moves it. Thus the default path is deterministic. A timeout test drives that path when it removes an override with
// protocore_set_clock(EMBED_NULL, 0).

static inline embed_u32 protocore_platform_millis(void)
{
    return millis();
}

// Microseconds increase by one on each read, on top of the millisecond base. The host has no timer below a millisecond.
// Thus a sub-millisecond spin (the settle time of a part, protocore_delay_us) never sees the counter move, and does not
// stop. A step on each read makes such a wait finish in bounded time. It also makes the elapsed value deterministic,
// and a jitter assertion needs that.
PROTOCORE_HOST_SHARED embed_u32 protocore_host_us_tick;

static inline embed_u32 protocore_platform_micros(void)
{
    protocore_host_us_tick++;
    return millis() * 1000u + protocore_host_us_tick;
}
// The cycle counter is the only time seam that must follow real elapsed time. The microbenchmarks measure with it, and
// millis() above is a virtual clock that only set_millis() moves. The count comes from the host CPU, at the rate of the
// host CPU. protocore_platform_cycle_mhz() below reports that rate. Thus a caller converts with the clock of the count.
// It wraps at 2^32, as the hardware counter does. Thus only short deltas are meaningful.
//
// On x86 the source is the timestamp counter, which ticks once per cycle. Elsewhere it is
// the monotonic clock in nanoseconds. Thus the rate is 1000 MHz and a "cycle" is a nanosecond.
#if defined(__x86_64__) || defined(__i386__) || defined(_M_X64) || defined(_M_IX86)
#define PROTOCORE_HOST_CYCLE_TSC 1
#else
#define PROTOCORE_HOST_CYCLE_TSC 0
#endif

static inline embed_u64 protocore_host_ns_now(void);

// When not pinned, the count is the own timestamp counter of the CPU, and the code measures the rate below. Thus the
// host runs at full speed. When pinned with -DPROTOCORE_HOST_CYCLE_MHZ, the count is the elapsed time in cycles AT that
// rate. Thus the derived times stay real. Only the cycle column then tells the cost on a part with that clock.
static inline embed_u64 protocore_host_cycle_raw(void)
{
#if defined(PROTOCORE_HOST_CYCLE_MHZ) || !PROTOCORE_HOST_CYCLE_TSC
#ifdef PROTOCORE_HOST_CYCLE_MHZ
    return (protocore_host_ns_now() * (embed_u64)PROTOCORE_HOST_CYCLE_MHZ) / 1000ull;
#else
    return protocore_host_ns_now(); // one tick is one nanosecond: the rate below reports 1000 MHz
#endif
#else
    return (embed_u64)__builtin_ia32_rdtsc();
#endif
}

static inline embed_u64 protocore_host_ns_now(void)
{
    // Explicit cast drops the fraction of a nanosecond
    return (embed_u64)protocore_platform_monotonic_ns();
}

/**
 * @brief The rate protocore_platform_cycles() ticks at, in MHz.
 *
 * Measured one time against the monotonic clock, with a busy wait over a short window. The host clock is not a
 * compile-time fact, as a pinned rig clock is. Use -DPROTOCORE_HOST_CYCLE_MHZ=<n> to report against a fixed rate.
 */
static inline embed_u32 protocore_platform_cycle_mhz(void)
{
#ifdef PROTOCORE_HOST_CYCLE_MHZ
    return (embed_u32)PROTOCORE_HOST_CYCLE_MHZ;
#else
#if !PROTOCORE_HOST_CYCLE_TSC
    return 1000u; // one tick is one nanosecond
#else
    static embed_u32 mhz = 0u;
    if (mhz != 0u)
    {
        return mhz;
    }
    embed_u64 ns0 = protocore_host_ns_now();
    embed_u64 c0 = protocore_host_cycle_raw();
    embed_u64 ns1 = ns0;
    while (ns1 - ns0 < 20000000ull) // 20 ms is long enough for a stable ratio, short enough to pay once
    {
        ns1 = protocore_host_ns_now();
    }
    embed_u64 c1 = protocore_host_cycle_raw();
    embed_u64 dns = ns1 - ns0;
    mhz = (dns != 0ull) ? (embed_u32)(((c1 - c0) * 1000ull) / dns) : 1000u;
    if (mhz == 0u)
    {
        mhz = 1000u;
    }
    return mhz;
#endif
#endif
}

static inline embed_u32 protocore_platform_cycles(void)
{
    return (embed_u32)protocore_host_cycle_raw();
}

// ---------------------------------------------------------------------------
// Reboot
// ---------------------------------------------------------------------------
//
// On silicon, this does not return, because the vendor arm is esp_restart(). A host process cannot restart itself, and
// must not exit. If it exits, the suite that asked for it stops before an assert. Thus the call records the request,
// and the caller continues. A test wants to know that the core asked, and the count of the requests.

PROTOCORE_HOST_SHARED embed_u32 protocore_host_restarts;

static inline void protocore_platform_restart(void)
{
    protocore_host_restarts++;
}

/** @brief How many times the core asked for a reboot since the last reset. */
static inline embed_u32 protocore_host_restart_count(void)
{
    return protocore_host_restarts;
}
static inline void protocore_host_restart_reset(void)
{
    protocore_host_restarts = 0;
}

// ---------------------------------------------------------------------------
// Scheduler surface
// ---------------------------------------------------------------------------

// Tells the worker layer that a scheduler exists, as PROTOCORE_PLATFORM_HAS_BUS does for the bus owners. The queues and
// tasks below are the seam. Thus the worker path of the pipeline runs here, and not the inline arm.
#define PROTOCORE_PLATFORM_HAS_SCHEDULER 1

typedef void *protocore_platform_queue;
typedef struct
{
    embed_u8 opaque[8];
} protocore_platform_queue_ctrl;
typedef void *protocore_platform_task;
typedef void (*protocore_platform_task_fn)(void *);
typedef int protocore_platform_status;
typedef embed_u32 protocore_platform_ticks;

#define PROTOCORE_PLATFORM_OK 1
#define PROTOCORE_PLATFORM_PASS 1
#define PROTOCORE_PLATFORM_FALSE 0
#define PROTOCORE_PLATFORM_WAIT_FOREVER 0xFFFFFFFFu
#define PROTOCORE_PLATFORM_CORES 1

// The point that a task entry unwinds to. A task entry does not return. It loops until the kernel deletes it while it
// waits. A delete of a task abandons its frame. Thus the host does the same with __builtin_longjmp of the compiler. The
// entry runs until it must wait, and control continues in protocore_platform_host_task_run.
//
// The depth is 0 outside a run. Thus a call that waits, from ordinary code, cannot unwind.
PROTOCORE_HOST_SHARED void *protocore_task_host_jmp[5]; // the five words that __builtin_setjmp keeps
PROTOCORE_HOST_SHARED int protocore_task_host_depth;
PROTOCORE_HOST_SHARED int protocore_task_host_budget;

// How many timed waits one run allows before it unwinds. A task that waits on a timeout and not
// forever would spin, since nothing else runs here to make its condition true.
#ifndef PROTOCORE_TASK_HOST_WAITS
#define PROTOCORE_TASK_HOST_WAITS 1
#endif

static inline void protocore_task_host_yield(void)
{
    if (protocore_task_host_depth > 0)
    {
        __builtin_longjmp(protocore_task_host_jmp, 1);
    }
}

// Keyed by the handle create hands back. Thus an enqueue is observable at its consumer and
// per-worker routing is checkable here and not only on hardware.
#define PROTOCORE_QUEUE_MAX 24
#define PROTOCORE_QUEUE_DEPTH 32
#define PROTOCORE_QUEUE_ITEM 64

typedef struct
{
    void *handle[PROTOCORE_QUEUE_MAX];
    embed_word item[PROTOCORE_QUEUE_MAX];
    embed_word depth[PROTOCORE_QUEUE_MAX]; // what create asked for. Thus a full queue fills where the core says
    embed_word head[PROTOCORE_QUEUE_MAX];
    embed_word tail[PROTOCORE_QUEUE_MAX];
    embed_u8 buf[PROTOCORE_QUEUE_MAX][PROTOCORE_QUEUE_DEPTH * PROTOCORE_QUEUE_ITEM];
} PcQueueTable;
PROTOCORE_HOST_SHARED PcQueueTable g_protocore_queues;

static inline int protocore_queue_slot(protocore_platform_queue q)
{
    for (int i = 0; i < PROTOCORE_QUEUE_MAX; i++)
    {
        if (g_protocore_queues.handle[i] == q)
        {
            return i;
        }
    }
    return -1;
}

// One-shot create failure: the next queue create reports no room, as a kernel with no queue objects does. Thus the
// caller must unwind the listener that it started.
PROTOCORE_HOST_SHARED int protocore_platform_queue_create_fail_once;

static inline void mock_queue_create_fail_once(void)
{
    protocore_platform_queue_create_fail_once = 1;
}

static inline protocore_platform_queue protocore_platform_queue_create(embed_word depth, embed_word item, void *storage,
                                                                       void *ctrl)
{
    (void)depth;
    (void)ctrl;
    if (protocore_platform_queue_create_fail_once)
    {
        protocore_platform_queue_create_fail_once = 0;
        return EMBED_NULL;
    }
    protocore_platform_queue h = storage;
    if (h == EMBED_NULL)
    {
        h = (void *)1;
    }
    embed_word sz = item;
    if (sz > PROTOCORE_QUEUE_ITEM)
    {
        sz = PROTOCORE_QUEUE_ITEM;
    }
    embed_word d = depth;
    if (d == 0 || d > PROTOCORE_QUEUE_DEPTH)
    {
        d = PROTOCORE_QUEUE_DEPTH;
    }
    int slot = protocore_queue_slot(h);
    if (slot < 0)
    {
        slot = protocore_queue_slot(EMBED_NULL);
    }
    if (slot >= 0)
    {
        g_protocore_queues.handle[slot] = h;
        g_protocore_queues.item[slot] = sz;
        g_protocore_queues.depth[slot] = d;
        g_protocore_queues.head[slot] = 0;
        g_protocore_queues.tail[slot] = 0;
    }
    return h;
}
// One-shot send failure: the next protocore_platform_queue_send() reports a full queue and clears the
// latch. Lets a test drive the enqueue path's rejection branch.
PROTOCORE_HOST_SHARED int protocore_platform_queue_send_fail_once = 0;

static inline void mock_queue_send_fail_once(void)
{
    protocore_platform_queue_send_fail_once = 1;
}

// The two send entry points differ only in which end they write. Thus the bounds and the copy live here.
static inline int protocore_queue_push(protocore_platform_queue q, const void *item, embed_word at)
{
    int slot = protocore_queue_slot(q);
    if (slot < 0 || item == EMBED_NULL)
    {
        return PROTOCORE_PLATFORM_FALSE;
    }
    if ((g_protocore_queues.head[slot] - g_protocore_queues.tail[slot]) >= g_protocore_queues.depth[slot])
    {
        return PROTOCORE_PLATFORM_FALSE; // full at the depth create asked for, the way a kernel queue refuses
    }
    EMBED_CALL(memor.cpy, MemoriaCfg,
               .dst = (&g_protocore_queues.buf[slot][(at % PROTOCORE_QUEUE_DEPTH) * PROTOCORE_QUEUE_ITEM]),
               .src = (item), .bytes = (g_protocore_queues.item[slot]));
    return PROTOCORE_PLATFORM_OK;
}

static inline int protocore_platform_queue_send(protocore_platform_queue q, const void *item, embed_u32 ticks)
{
    (void)ticks;
    if (protocore_platform_queue_send_fail_once)
    {
        protocore_platform_queue_send_fail_once = 0;
        return PROTOCORE_PLATFORM_FALSE;
    }
    int slot = protocore_queue_slot(q);
    if (slot < 0)
    {
        return PROTOCORE_PLATFORM_FALSE;
    }
    int ok = protocore_queue_push(q, item, g_protocore_queues.head[slot]);
    if (ok == PROTOCORE_PLATFORM_OK)
    {
        g_protocore_queues.head[slot]++;
    }
    return ok;
}

static inline int protocore_platform_queue_send_front(protocore_platform_queue q, const void *item, embed_u32 ticks)
{
    (void)ticks;
    int slot = protocore_queue_slot(q);
    if (slot < 0)
    {
        return PROTOCORE_PLATFORM_FALSE;
    }
    int ok = protocore_queue_push(q, item, g_protocore_queues.tail[slot] - 1);
    if (ok == PROTOCORE_PLATFORM_OK)
    {
        g_protocore_queues.tail[slot]--;
    }
    return ok;
}

static inline int protocore_platform_queue_send_isr(protocore_platform_queue q, const void *item, int *woke)
{
    if (woke)
    {
        *woke = 0;
    }
    return protocore_platform_queue_send(q, item, 0);
}

// Called from setUp so one case cannot inherit another's backlog.
static inline void queue_stage_reset(void)
{
    for (int i = 0; i < PROTOCORE_QUEUE_MAX; i++)
    {
        g_protocore_queues.head[i] = 0;
        g_protocore_queues.tail[i] = 0;
    }
}

static inline int protocore_platform_queue_recv(protocore_platform_queue q, void *item, embed_u32 ticks)
{
    int slot = protocore_queue_slot(q);
    if (slot < 0 || item == EMBED_NULL || g_protocore_queues.head[slot] == g_protocore_queues.tail[slot])
    {
        // A task parks on a wait-forever on an empty queue. No other code runs here to fill it. Thus the entry unwinds.
        // A timed receive, or a poll, only reports empty.
        if (ticks == PROTOCORE_PLATFORM_WAIT_FOREVER)
        {
            protocore_task_host_yield();
        }
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (item),
               .src = (&g_protocore_queues
                            .buf[slot][(g_protocore_queues.tail[slot] % PROTOCORE_QUEUE_DEPTH) * PROTOCORE_QUEUE_ITEM]),
               .bytes = (g_protocore_queues.item[slot]));
    g_protocore_queues.tail[slot]++;
    return PROTOCORE_PLATFORM_OK;
}
static inline embed_word protocore_platform_queue_waiting(protocore_platform_queue q)
{
    int slot = protocore_queue_slot(q);
    if (slot < 0)
    {
        return 0;
    }
    return g_protocore_queues.head[slot] - g_protocore_queues.tail[slot];
}
static inline embed_word protocore_platform_queue_waiting_isr(protocore_platform_queue q)
{
    return protocore_platform_queue_waiting(q);
}
static inline void protocore_platform_queue_delete(protocore_platform_queue q)
{
    int slot = protocore_queue_slot(q);
    if (slot >= 0)
    {
        g_protocore_queues.handle[slot] = EMBED_NULL;
    }
}

// The started tasks, keyed by the handle create hands back, the same way the queue table above is.
// Nothing here runs on its own: the entry function is kept, and a test runs it when it chooses.
#define PROTOCORE_TASK_MAX 16

typedef struct
{
    protocore_platform_task_fn fn[PROTOCORE_TASK_MAX];
    void *arg[PROTOCORE_TASK_MAX];
    void *handle[PROTOCORE_TASK_MAX];
    const char *name[PROTOCORE_TASK_MAX]; // the name that start got. Thus a test can run one task by itself
    int started[PROTOCORE_TASK_MAX];
} PcTaskTable;
PROTOCORE_HOST_SHARED PcTaskTable g_protocore_tasks;

static inline int protocore_task_slot(protocore_platform_task t)
{
    for (int i = 0; i < PROTOCORE_TASK_MAX; i++)
    {
        if (g_protocore_tasks.started[i] && g_protocore_tasks.handle[i] == t)
        {
            return i;
        }
    }
    return -1;
}

// One-shot start failure: the next protocore_platform_task_start reports no room, as a kernel with no task control
// blocks does. Thus the caller must unwind what it started.
PROTOCORE_HOST_SHARED int protocore_platform_task_start_fail_once;

static inline void mock_task_start_fail_once(void)
{
    protocore_platform_task_start_fail_once = 1;
}

// With PROTOCORE_HOST_THREADS, the suite has the four functions below, and each task is a thread.
#ifndef PROTOCORE_HOST_THREADS
#define PROTOCORE_HOST_THREADS 0
#endif
#if PROTOCORE_HOST_THREADS
int protocore_platform_task_start(protocore_platform_task_fn fn, const char *name, embed_u32 stack, void *arg, int prio,
                                  protocore_platform_task *out, int core);
void protocore_platform_task_notify(protocore_platform_task t);
embed_u32 protocore_platform_task_wait(int clear, embed_u32 ticks);
protocore_platform_task protocore_platform_task_self(void);
#else
static inline int protocore_platform_task_start(protocore_platform_task_fn fn, const char *name, embed_u32 stack,
                                                void *arg, int prio, protocore_platform_task *out, int core)
{
    (void)name;
    (void)stack;
    (void)prio;
    (void)core;
    if (protocore_platform_task_start_fail_once)
    {
        protocore_platform_task_start_fail_once = 0;
        return PROTOCORE_PLATFORM_FALSE;
    }
    for (int i = 0; i < PROTOCORE_TASK_MAX; i++)
    {
        if (!g_protocore_tasks.started[i])
        {
            g_protocore_tasks.fn[i] = fn;
            g_protocore_tasks.arg[i] = arg;
            g_protocore_tasks.name[i] = name;
            // The handle is the table entry plus an offset, and it is never EMBED_NULL. The core tests a task handle
            // against EMBED_NULL to decide if there is one.
            g_protocore_tasks.handle[i] = (void *)(embed_address)(i + 1);
            g_protocore_tasks.started[i] = 1;
            if (out)
            {
                *out = g_protocore_tasks.handle[i];
            }
            return PROTOCORE_PLATFORM_PASS;
        }
    }
    return PROTOCORE_PLATFORM_FALSE;
}
#endif // PROTOCORE_HOST_THREADS
static inline void protocore_platform_task_stop(protocore_platform_task t)
{
    int slot = protocore_task_slot(t);
    if (slot >= 0)
    {
        g_protocore_tasks.started[slot] = 0;
    }
}

/**
 * @brief Run a started task's entry function on this thread until it would block.
 *
 * The entry runs until it waits on an empty queue forever, spends its timed-wait budget, or returns. Returns 0 when no
 * such task started.
 */
static inline int protocore_platform_host_task_run(protocore_platform_task t)
{
    int slot = protocore_task_slot(t);
    if (slot < 0 || !g_protocore_tasks.fn[slot])
    {
        return 0;
    }
    protocore_task_host_budget = PROTOCORE_TASK_HOST_WAITS;
    protocore_task_host_depth++;
    if (__builtin_setjmp(protocore_task_host_jmp) == 0)
    {
        g_protocore_tasks.fn[slot](g_protocore_tasks.arg[slot]);
    }
    protocore_task_host_depth--;
    return 1;
}

/** @brief Run the started task whose start call had @p name. 0 when there is none. */
static inline int protocore_platform_host_task_run_named(const char *name)
{
    if (name == EMBED_NULL)
    {
        return 0;
    }
    for (int i = 0; i < PROTOCORE_TASK_MAX; i++)
    {
        if (g_protocore_tasks.started[i] && g_protocore_tasks.name[i] &&
            (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (g_protocore_tasks.name[i]), .cap = MMGR_CARCER_MAX,
                         .other = (name), .ci = EMBED_FALSE)) == 0)
        {
            return protocore_platform_host_task_run(g_protocore_tasks.handle[i]);
        }
    }
    return 0;
}

/** @brief Run the entry function of every started task one time, lowest entry first. */
static inline int protocore_platform_host_tasks_run_all(void)
{
    int ran = 0;
    for (int i = 0; i < PROTOCORE_TASK_MAX; i++)
    {
        if (g_protocore_tasks.started[i] && g_protocore_tasks.fn[i])
        {
            ran += protocore_platform_host_task_run(g_protocore_tasks.handle[i]);
        }
    }
    return ran;
}

/** @brief Forget every started task. Thus one case does not inherit another's. */
static inline void protocore_platform_host_tasks_reset(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_protocore_tasks), .bytes = (EMBED_SIZEOF(g_protocore_tasks)),
               .val = (embed_u8)(0));
    protocore_platform_task_start_fail_once = 0;
}
#if !PROTOCORE_HOST_THREADS
static inline void protocore_platform_task_notify(protocore_platform_task t)
{
    (void)t;
}
static inline embed_u32 protocore_platform_task_wait(int clear, embed_u32 ticks)
{
    (void)clear;
    (void)ticks;
    // A timed wait returns on the target at the end of its timeout. Thus it reports here too. No other code runs to
    // notify it. Thus a task that loops on one spends its budget, and unwinds.
    protocore_task_host_budget--;
    if (protocore_task_host_budget < 0)
    {
        protocore_task_host_yield();
    }
    return 0;
}
#endif // !PROTOCORE_HOST_THREADS
// protocore_platform_task_delay() moves the virtual clock forward by the tick count. The host has
// no tick timer. Thus a wait that passes through here moves time forward. With no step, the pcdelay
// of a driver spins on a millisecond count that never changes. A test that drives the clock with
// set_millis sees no change, because only code under test that waits calls this.
//
// The hook below is what runs while the code under test waits. The pcb table is below this point.
// Thus the peer that answers a send goes through a pointer, and has no name here. Null unless a test
// armed a reply.
typedef void (*protocore_net_host_wait_fn)(void);
PROTOCORE_HOST_SHARED protocore_net_host_wait_fn protocore_net_host_on_wait;

static inline void protocore_platform_task_delay(embed_u32 ticks)
{
    if (ticks)
    {
        set_millis(millis() + ticks);
    }
    if (protocore_net_host_on_wait)
    {
        protocore_net_host_on_wait();
    }
}
static inline void protocore_platform_task_yield_from_isr(int woke)
{
    (void)woke;
}
#if !PROTOCORE_HOST_THREADS
static inline protocore_platform_task protocore_platform_task_self(void)
{
    return (void *)1;
}
#endif

#include "ports/idemip/idemip_answers.h" // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - the protocore_net_* calls over idemIP
#include "test/core_setup/hal/host/host_peer.h" // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - the peer the suites drive

#endif // PROTOCORE_PROTOCORE_NET_HOST_H
