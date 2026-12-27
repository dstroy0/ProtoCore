// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_bus.c
 * @brief SPI and I2C backends for the platform bus seam (platform.h), on the IDF drivers.
 *
 * UART is a set of direct aliases in the header, because its IDF calls take no handle. SPI and I2C do take one: the
 * code installs a bus once, and transfers run against it. Thus the state lives here, and not in a header that gives
 * each translation unit its own copy.
 *
 * The pins arrive from the caller. Which pins a bus runs on is a board fact. Thus the library does not carry a default
 * for it, and a bridge target names its own. A wrong guess here would be a silent short, and not a compile error.
 *
 * I2C runs on the legacy driver/i2c.h master API, and not driver/i2c_master.h. The Wire library of arduino-esp32 uses
 * that API, and IDF refuses a build that installs both on one port. Thus this code shares the bus with a sketch, and
 * does not collide with it. Each transfer is a command link, and not a call to the one-call helpers. The helpers take a
 * 7-bit address, and only the link can put a 10-bit address on the wire.
 */

#include "protocore_config.h"

#if PROTOCORE_VENDOR_ESP

#include "driver/i2c.h"
#include "driver/spi_master.h"
#include "esp_rom_sys.h"  // esp_rom_delay_us: the bit-banged recovery clock
#include "soc/soc_caps.h" // SOC_HP_I2C_NUM: the I2C units of the die

#ifndef SOC_HP_I2C_NUM
#error "soc_caps.h names no SOC_HP_I2C_NUM: the I2C units of the die are unknown, and i2c_port_id cannot map a bus"
#endif

#ifndef PROTOCORE_SPI_MAX_TXN
#define PROTOCORE_SPI_MAX_TXN 4096 // the bytes per transfer that the DMA descriptor holds
#endif

/** @brief SPI controllers this seam carries. */
#define PROTOCORE_SPI_HOSTS 2

/** @brief I2C controllers this seam carries. */
#define PROTOCORE_I2C_BUSES 2

// The commands that one link holds. They are start, address (two bytes at 10 bits), a write span, a repeated start, and
// the second address. Then come a read span, a final NACKed byte, and stop. Twelve covers the longest shape.
#define PROTOCORE_I2C_LINK_CMDS 12

// The SPI bus + device handles, which one instance owns (internal linkage). They record whether the host is up, its
// pins, and the device that the transactions run against. One named owner.
typedef struct
{
    embed_bool up;
    int mosi;
    int miso;
    int sclk;
    spi_device_handle_t dev;
    embed_u32 hz; ///< clock of the attached device; re-attach when it changes
    embed_u8 mode;
    embed_u8 bit_order;
    embed_bool half_duplex; ///< dual and quad lane widths need the device in half duplex
} EspSpiHost;

// Whether each port is up, the pins it came up on, its clock, and the buffer that holds its command links. One named
// owner, internal linkage.
typedef struct
{
    embed_bool up;
    int sda;
    int scl;
    embed_u32 hz;
    embed_u8 link[I2C_LINK_RECOMMENDED_SIZE(PROTOCORE_I2C_LINK_CMDS)];
} EspI2cBus;

typedef struct
{
    EspSpiHost spi[PROTOCORE_SPI_HOSTS];
    EspI2cBus i2c[PROTOCORE_I2C_BUSES];
} EspBusCtx;
static EspBusCtx s_bus;

// ---------------------------------------------------------------------------
// SPI
// ---------------------------------------------------------------------------

// host index -> the IDF controller id. SPI3_HOST is absent on the C-series parts, which have one
// general-purpose host. Thus index 1 folds onto index 0 there.
static spi_host_device_t spi_host_id(embed_u8 host)
{
#ifdef SPI3_HOST
    return host ? SPI3_HOST : SPI2_HOST;
#else
    (void)host;
    return SPI2_HOST;
#endif
}

int protocore_platform_spi_begin(embed_u8 host, int mosi, int miso, int sclk, int quadwp, int quadhd)
{
    if (host >= PROTOCORE_SPI_HOSTS)
    {
        return 0;
    }
    EspSpiHost *h = &s_bus.spi[host];
    if (h->up)
    {
        // Already up on different pins: the caller describes a second bus, which one host does
        // not carry. Fail and not silently drive the first one.
        return (h->mosi == mosi && h->miso == miso && h->sclk == sclk) ? 1 : 0;
    }
    spi_bus_config_t b = {0};
    b.mosi_io_num = mosi;
    b.miso_io_num = miso;
    b.sclk_io_num = sclk;
    b.quadwp_io_num = quadwp;
    b.quadhd_io_num = quadhd;
    b.max_transfer_sz = PROTOCORE_SPI_MAX_TXN;
    if (spi_bus_initialize(spi_host_id(host), &b, SPI_DMA_CH_AUTO) != ESP_OK)
    {
        return 0;
    }
    h->up = EMBED_TRUE;
    h->mosi = mosi;
    h->miso = miso;
    h->sclk = sclk;
    return 1;
}

// Attach (or re-attach) the shared device at the requested clock, mode, bit order and duplex. The caller drives CS
// through the GPIO seam. Thus the device registers with no CS pin of its own.
static embed_bool spi_device_for(EspSpiHost *h, embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode,
                                 embed_bool half_duplex)
{
    if (h->dev != EMBED_NULL && h->hz == hz && h->mode == mode && h->bit_order == bit_order &&
        h->half_duplex == half_duplex)
    {
        return EMBED_TRUE;
    }
    if (h->dev != EMBED_NULL)
    {
        spi_bus_remove_device(h->dev);
        h->dev = EMBED_NULL;
    }
    spi_device_interface_config_t d = {0};
    d.clock_speed_hz = (int)hz;
    d.mode = mode & 0x3u;
    d.spics_io_num = -1;
    d.queue_size = 1;
    d.flags = (bit_order == PROTOCORE_SPI_LSBFIRST) ? (SPI_DEVICE_BIT_LSBFIRST | SPI_DEVICE_TXBIT_LSBFIRST) : 0;
    if (half_duplex)
    {
        d.flags |= SPI_DEVICE_HALFDUPLEX;
    }
    if (spi_bus_add_device(spi_host_id(host), &d, &h->dev) != ESP_OK)
    {
        h->dev = EMBED_NULL;
        return EMBED_FALSE;
    }
    h->hz = hz;
    h->mode = mode;
    h->bit_order = bit_order;
    h->half_duplex = half_duplex;
    return EMBED_TRUE;
}

int protocore_platform_spi_txn(embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode, const embed_u8 *tx,
                               embed_u8 *rx, embed_u32 len)
{
    if (host >= PROTOCORE_SPI_HOSTS)
    {
        return 0;
    }
    EspSpiHost *h = &s_bus.spi[host];
    if (!h->up || len == 0 || !spi_device_for(h, host, hz, bit_order, mode, EMBED_FALSE))
    {
        return 0;
    }
    spi_transaction_t t = {0};
    t.length = (embed_word)len * 8u;
    t.tx_buffer = tx;
    t.rx_buffer = rx;
    return spi_device_polling_transmit(h->dev, &t) == ESP_OK ? 1 : 0;
}

int protocore_platform_spi_txn_ext(embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode, embed_u16 cmd,
                                   embed_u8 cmd_bits, embed_u32 addr, embed_u8 addr_bits, embed_u8 dummy_bits,
                                   embed_u8 lanes, const embed_u8 *tx, embed_u8 *rx, embed_u32 len)
{
    if (host >= PROTOCORE_SPI_HOSTS)
    {
        return 0;
    }
    EspSpiHost *h = &s_bus.spi[host];
    // Two and four lanes share one set of pins between the directions. Thus the device runs half duplex. A dummy phase
    // also means nothing to a full-duplex device, which clocks both ways at once. Thus it selects half duplex as well.
    embed_bool half = (lanes > PROTOCORE_SPI_LANES_1 || dummy_bits > 0) ? EMBED_TRUE : EMBED_FALSE;
    if (!h->up || !spi_device_for(h, host, hz, bit_order, mode, half))
    {
        return 0;
    }
    spi_transaction_ext_t t = {0};
    t.base.flags = SPI_TRANS_VARIABLE_CMD | SPI_TRANS_VARIABLE_ADDR | SPI_TRANS_VARIABLE_DUMMY;
    if (lanes == PROTOCORE_SPI_LANES_2)
    {
        t.base.flags |= SPI_TRANS_MODE_DIO;
    }
    else if (lanes == PROTOCORE_SPI_LANES_4)
    {
        t.base.flags |= SPI_TRANS_MODE_QIO;
    }
    t.base.cmd = cmd;
    t.base.addr = addr;
    t.base.tx_buffer = tx;
    t.base.rx_buffer = rx;
    // Half duplex splits the data phase in two: length is what goes out, rxlength what comes back.
    // Full duplex clocks one span both ways. Thus rxlength stays 0 and follows length.
    if (half)
    {
        t.base.length = (tx != EMBED_NULL) ? (embed_word)len * 8u : 0u;
        t.base.rxlength = (rx != EMBED_NULL) ? (embed_word)len * 8u : 0u;
    }
    else
    {
        t.base.length = (embed_word)len * 8u;
    }
    t.command_bits = cmd_bits;
    t.address_bits = addr_bits;
    t.dummy_bits = dummy_bits;
    return spi_device_polling_transmit(h->dev, (spi_transaction_t *)&t) == ESP_OK ? 1 : 0;
}

// ---------------------------------------------------------------------------
// I2C
// ---------------------------------------------------------------------------

// The bus index -> the IDF port. Wire uses port 0. Thus a sketch and the core share it. A die with one HP I2C unit
// (SOC_HP_I2C_NUM) has no second port. Its second bus is I2C_NUM_MAX, which each IDF I2C call refuses with
// ESP_ERR_INVALID_ARG.
static i2c_port_t i2c_port_id(embed_u8 bus)
{
#if SOC_HP_I2C_NUM > 1
    return bus ? I2C_NUM_1 : I2C_NUM_0;
#else
    return bus ? I2C_NUM_MAX : I2C_NUM_0;
#endif
}

// Put the address on the bus in the write direction. A 7-bit address is one byte. A 10-bit address is the 11110xx
// prefix byte with bits 9:8, then the low eight bits.
static esp_err_t i2c_addr_w(i2c_cmd_handle_t cmd, embed_u16 addr)
{
    if ((addr & PROTOCORE_I2C_ADDR_10BIT) != 0)
    {
        embed_u16 a = (embed_u16)(addr & PROTOCORE_I2C_ADDR_MASK);
        esp_err_t e = i2c_master_write_byte(cmd, (embed_u8)(0xF0u | ((a >> 7) & 0x06u)), EMBED_TRUE);
        if (e != ESP_OK)
        {
            return e;
        }
        return i2c_master_write_byte(cmd, (embed_u8)(a & 0xFFu), EMBED_TRUE);
    }
    return i2c_master_write_byte(cmd, (embed_u8)(((addr & 0x7Fu) << 1) | 0u), EMBED_TRUE);
}

// Put the address on the bus in the read direction. A 10-bit read repeats only the prefix byte. The write phase before
// it already sent the low eight bits.
static esp_err_t i2c_addr_r(i2c_cmd_handle_t cmd, embed_u16 addr)
{
    if ((addr & PROTOCORE_I2C_ADDR_10BIT) != 0)
    {
        embed_u16 a = (embed_u16)(addr & PROTOCORE_I2C_ADDR_MASK);
        return i2c_master_write_byte(cmd, (embed_u8)(0xF0u | ((a >> 7) & 0x06u) | 1u), EMBED_TRUE);
    }
    return i2c_master_write_byte(cmd, (embed_u8)(((addr & 0x7Fu) << 1) | 1u), EMBED_TRUE);
}

int protocore_platform_i2c_begin(embed_u8 bus, int sda, int scl, embed_u32 hz)
{
    if (bus >= PROTOCORE_I2C_BUSES)
    {
        return 0;
    }
    EspI2cBus *b = &s_bus.i2c[bus];
    if (b->up)
    {
        // Already up on different pins: a second bus, which one port does not carry. Fail, and do not silently drive
        // the first one.
        return (b->sda == sda && b->scl == scl) ? 1 : 0;
    }
    i2c_config_t c = {0};
    c.mode = I2C_MODE_MASTER;
    c.sda_io_num = sda;
    c.scl_io_num = scl;
    c.sda_pullup_en = GPIO_PULLUP_ENABLE;
    c.scl_pullup_en = GPIO_PULLUP_ENABLE;
    c.master.clk_speed = hz;
    if (i2c_param_config(i2c_port_id(bus), &c) != ESP_OK)
    {
        return 0;
    }
    // A sketch that already called Wire.begin() installed this port. Treat that as ours, and do not fail. Both drive
    // the same controller through the same driver.
    esp_err_t e = i2c_driver_install(i2c_port_id(bus), I2C_MODE_MASTER, 0, 0, 0);
    if (e != ESP_OK && e != ESP_ERR_INVALID_STATE)
    {
        return 0;
    }
    b->up = EMBED_TRUE;
    b->sda = sda;
    b->scl = scl;
    b->hz = hz;
    return 1;
}

int protocore_platform_i2c_set_clock(embed_u8 bus, embed_u32 hz)
{
    if (bus >= PROTOCORE_I2C_BUSES || hz == 0)
    {
        return 0;
    }
    EspI2cBus *b = &s_bus.i2c[bus];
    if (!b->up)
    {
        return 0;
    }
    if (b->hz == hz)
    {
        return 1;
    }
    i2c_config_t c = {0};
    c.mode = I2C_MODE_MASTER;
    c.sda_io_num = b->sda;
    c.scl_io_num = b->scl;
    c.sda_pullup_en = GPIO_PULLUP_ENABLE;
    c.scl_pullup_en = GPIO_PULLUP_ENABLE;
    c.master.clk_speed = hz;
    if (i2c_param_config(i2c_port_id(bus), &c) != ESP_OK)
    {
        return 0;
    }
    b->hz = hz;
    return 1;
}

int protocore_platform_i2c_write(embed_u8 bus, embed_u16 addr, const embed_u8 *buf, embed_u32 len, embed_u32 ms)
{
    if (bus >= PROTOCORE_I2C_BUSES || buf == EMBED_NULL || len == 0)
    {
        return 0;
    }
    EspI2cBus *b = &s_bus.i2c[bus];
    if (!b->up)
    {
        return 0;
    }
    i2c_cmd_handle_t cmd = i2c_cmd_link_create_static(b->link, EMBED_SIZEOF(b->link));
    if (cmd == EMBED_NULL)
    {
        return 0;
    }
    esp_err_t e = i2c_master_start(cmd);
    if (e == ESP_OK)
    {
        e = i2c_addr_w(cmd, addr);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_write(cmd, buf, len, EMBED_TRUE);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_stop(cmd);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_cmd_begin(i2c_port_id(bus), cmd, pdMS_TO_TICKS(ms));
    }
    i2c_cmd_link_delete_static(cmd);
    return e == ESP_OK ? 1 : 0;
}

int protocore_platform_i2c_read(embed_u8 bus, embed_u16 addr, embed_u8 *buf, embed_u32 len, embed_u32 ms)
{
    if (bus >= PROTOCORE_I2C_BUSES || buf == EMBED_NULL || len == 0)
    {
        return 0;
    }
    EspI2cBus *b = &s_bus.i2c[bus];
    if (!b->up)
    {
        return 0;
    }
    i2c_cmd_handle_t cmd = i2c_cmd_link_create_static(b->link, EMBED_SIZEOF(b->link));
    if (cmd == EMBED_NULL)
    {
        return 0;
    }
    esp_err_t e = i2c_master_start(cmd);
    // A 10-bit read names the full address in the write direction first. Then it turns the bus around, and repeats the
    // prefix byte with the read bit set.
    if (e == ESP_OK && (addr & PROTOCORE_I2C_ADDR_10BIT) != 0)
    {
        e = i2c_addr_w(cmd, addr);
        if (e == ESP_OK)
        {
            e = i2c_master_start(cmd);
        }
    }
    if (e == ESP_OK)
    {
        e = i2c_addr_r(cmd, addr);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_read(cmd, buf, len, I2C_MASTER_LAST_NACK);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_stop(cmd);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_cmd_begin(i2c_port_id(bus), cmd, pdMS_TO_TICKS(ms));
    }
    i2c_cmd_link_delete_static(cmd);
    return e == ESP_OK ? 1 : 0;
}

int protocore_platform_i2c_write_read(embed_u8 bus, embed_u16 addr, const embed_u8 *w, embed_u32 wlen, embed_u8 *r,
                                      embed_u32 rlen, embed_u32 ms)
{
    if (bus >= PROTOCORE_I2C_BUSES || w == EMBED_NULL || wlen == 0 || r == EMBED_NULL || rlen == 0)
    {
        return 0;
    }
    EspI2cBus *b = &s_bus.i2c[bus];
    if (!b->up)
    {
        return 0;
    }
    // One transaction with a repeated start between the write and the read. A register read has this shape: address the
    // register, then turn the bus around and keep it.
    i2c_cmd_handle_t cmd = i2c_cmd_link_create_static(b->link, EMBED_SIZEOF(b->link));
    if (cmd == EMBED_NULL)
    {
        return 0;
    }
    esp_err_t e = i2c_master_start(cmd);
    if (e == ESP_OK)
    {
        e = i2c_addr_w(cmd, addr);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_write(cmd, w, wlen, EMBED_TRUE);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_start(cmd);
    }
    if (e == ESP_OK)
    {
        e = i2c_addr_r(cmd, addr);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_read(cmd, r, rlen, I2C_MASTER_LAST_NACK);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_stop(cmd);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_cmd_begin(i2c_port_id(bus), cmd, pdMS_TO_TICKS(ms));
    }
    i2c_cmd_link_delete_static(cmd);
    return e == ESP_OK ? 1 : 0;
}

int protocore_platform_i2c_probe(embed_u8 bus, embed_u16 addr, embed_u32 ms)
{
    if (bus >= PROTOCORE_I2C_BUSES)
    {
        return 0;
    }
    EspI2cBus *b = &s_bus.i2c[bus];
    if (!b->up)
    {
        return 0;
    }
    i2c_cmd_handle_t cmd = i2c_cmd_link_create_static(b->link, EMBED_SIZEOF(b->link));
    if (cmd == EMBED_NULL)
    {
        return 0;
    }
    esp_err_t e = i2c_master_start(cmd);
    if (e == ESP_OK)
    {
        e = i2c_addr_w(cmd, addr);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_stop(cmd);
    }
    if (e == ESP_OK)
    {
        e = i2c_master_cmd_begin(i2c_port_id(bus), cmd, pdMS_TO_TICKS(ms));
    }
    i2c_cmd_link_delete_static(cmd);
    return e == ESP_OK ? 1 : 0;
}

// Half a bit period at 100 kHz, the clock rate of the recovery sequence.
#define PROTOCORE_I2C_RECOVER_HALF_US 5u

// The clock pulses on the bus before the code declares the device stuck. A device mid-byte releases SDA within one byte
// plus its ACK.
#define PROTOCORE_I2C_RECOVER_CLOCKS 9u

int protocore_platform_i2c_recover(embed_u8 bus, int sda, int scl)
{
    if (bus >= PROTOCORE_I2C_BUSES || sda < 0 || scl < 0)
    {
        return 0;
    }
    EspI2cBus *b = &s_bus.i2c[bus];
    embed_u32 hz = b->up ? b->hz : 100000u;
    if (b->up)
    {
        i2c_driver_delete(i2c_port_id(bus));
        b->up = EMBED_FALSE;
    }
    // Drive SCL and let SDA float. Only a device that holds the line low pulls it down. Thus it reads high when that
    // device lets go.
    protocore_platform_gpio_mode((embed_u8)scl, PROTOCORE_GPIO_OUT);
    protocore_platform_gpio_mode((embed_u8)sda, PROTOCORE_GPIO_IN_PULLUP);
    protocore_platform_gpio_write((embed_u8)scl, PROTOCORE_GPIO_HIGH);
    esp_rom_delay_us(PROTOCORE_I2C_RECOVER_HALF_US);
    for (embed_u32 i = 0; i < PROTOCORE_I2C_RECOVER_CLOCKS && protocore_platform_gpio_read((embed_u8)sda) == 0; i++)
    {
        protocore_platform_gpio_write((embed_u8)scl, PROTOCORE_GPIO_LOW);
        esp_rom_delay_us(PROTOCORE_I2C_RECOVER_HALF_US);
        protocore_platform_gpio_write((embed_u8)scl, PROTOCORE_GPIO_HIGH);
        esp_rom_delay_us(PROTOCORE_I2C_RECOVER_HALF_US);
    }
    // A stop is a rise of SDA while SCL is high, which returns every device to its idle state.
    protocore_platform_gpio_mode((embed_u8)sda, PROTOCORE_GPIO_OUT);
    protocore_platform_gpio_write((embed_u8)sda, PROTOCORE_GPIO_LOW);
    esp_rom_delay_us(PROTOCORE_I2C_RECOVER_HALF_US);
    protocore_platform_gpio_write((embed_u8)scl, PROTOCORE_GPIO_HIGH);
    esp_rom_delay_us(PROTOCORE_I2C_RECOVER_HALF_US);
    protocore_platform_gpio_mode((embed_u8)sda, PROTOCORE_GPIO_IN_PULLUP);
    esp_rom_delay_us(PROTOCORE_I2C_RECOVER_HALF_US);
    embed_bool freed = protocore_platform_gpio_read((embed_u8)sda) != 0;
    return (protocore_platform_i2c_begin(bus, sda, scl, hz) != 0 && freed) ? 1 : 0;
}

#endif // PROTOCORE_VENDOR_ESP
