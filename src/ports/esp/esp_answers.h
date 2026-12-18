// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_answers.h
 * @brief Espressif's answers to the platform contract.
 *
 * Included by src/ports/port_detect.h once the vendor axis resolved, and by nothing else. Every
 * capability protocore_platform.h asks about is answered here; one it does not answer is refused
 * there by name and not defaulted.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_VENDOR_ESP_ANSWERS_H
#define PROTOCORE_VENDOR_ESP_ANSWERS_H

#include "sdkconfig.h" // CONFIG_IDF_TARGET_*: the die, which the two answers below read

// Every die whose RSA/MPI block src/ports/esp/esp_crypto_hal.h drives by register. The newer block has a single-shot
// MODMULT and a MODEXP. HW-verified on-device (main_cryptobench RFC KATs): S3, P4, C6. Register-map-complete and
// compile-verified until an on-device KAT on their rigs: S2, C3, C5, H2. The classic ESP32 block has a Montgomery
// multiply, and the group-14 modexp runs a ladder over it. The builds outside Arduino leave both undefined.
#if defined(ARDUINO) && ((defined(CONFIG_IDF_TARGET_ESP32S3) && CONFIG_IDF_TARGET_ESP32S3) ||                          \
                         (defined(CONFIG_IDF_TARGET_ESP32S2) && CONFIG_IDF_TARGET_ESP32S2) ||                          \
                         (defined(CONFIG_IDF_TARGET_ESP32C3) && CONFIG_IDF_TARGET_ESP32C3) ||                          \
                         (defined(CONFIG_IDF_TARGET_ESP32C5) && CONFIG_IDF_TARGET_ESP32C5) ||                          \
                         (defined(CONFIG_IDF_TARGET_ESP32C6) && CONFIG_IDF_TARGET_ESP32C6) ||                          \
                         (defined(CONFIG_IDF_TARGET_ESP32H2) && CONFIG_IDF_TARGET_ESP32H2) ||                          \
                         (defined(CONFIG_IDF_TARGET_ESP32P4) && CONFIG_IDF_TARGET_ESP32P4))
#ifndef PROTOCORE_RSA_HW
#define PROTOCORE_RSA_HW 1
#endif
// The field layers (fe25519, ecdsa, rsa) take the single-shot MODMULT of the newer block.
#ifndef PROTOCORE_RSA_MODMUL_HW
#define PROTOCORE_RSA_MODMUL_HW 1
#endif
#elif defined(ARDUINO) && defined(CONFIG_IDF_TARGET_ESP32) && CONFIG_IDF_TARGET_ESP32
#ifndef PROTOCORE_RSA_HW
#define PROTOCORE_RSA_HW 1
#endif
#define PROTOCORE_RSA_CLASSIC 1
#endif

// The accelerated bignum backend, src/ports/esp/esp_bignum.c, runs on that block. Thus a die carries it exactly where
// the HAL drives the block. Every other build takes the constant-time software backend,
// src/ports/portable/portable_bignum.c.
#ifndef PROTOCORE_HAS_HW_BIGNUM
#ifdef PROTOCORE_RSA_HW
#define PROTOCORE_HAS_HW_BIGNUM 1
#else
#define PROTOCORE_HAS_HW_BIGNUM 0
#endif
#endif

// PROTOCORE_HAS_HW_SHA, PROTOCORE_HAS_HW_AES and PROTOCORE_HAS_HW_AESGCM (whose arm drives the same
// AES block) are not answered here: whether the die carries the block those HALs drive is stated by
// its board profile, which src/ports/board_profiles/board_profile.h turns into the answer once the die
// is selected.

#ifndef PROTOCORE_HAS_HW_ECC
#define PROTOCORE_HAS_HW_ECC 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_MDNS
#define PROTOCORE_HAS_VENDOR_MDNS 0
#endif

#ifndef PROTOCORE_HAS_VENDOR_DNS_RESOLVER
#define PROTOCORE_HAS_VENDOR_DNS_RESOLVER 0
#endif

#ifndef PROTOCORE_HAS_VENDOR_WIFI
#define PROTOCORE_HAS_VENDOR_WIFI 1
#endif

#ifndef PROTOCORE_HAS_NET_STACK
#define PROTOCORE_HAS_NET_STACK 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_NVS
#define PROTOCORE_HAS_VENDOR_NVS 1
#endif

#ifndef PROTOCORE_HAS_BOUNDED_DRAM
#define PROTOCORE_HAS_BOUNDED_DRAM 1
#endif

#ifndef PROTOCORE_HAS_PSRAM
#define PROTOCORE_HAS_PSRAM 1
#endif

#include "driver/gpio.h"     // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "driver/uart.h"     // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "esp_cpu.h"         // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "esp_idf_version.h" // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - names the IDF the driver headers came from
#include "esp_random.h"      // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "esp_rom_uart.h"    // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - the console output of the ROM
#include "esp_system.h"      // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "esp_timer.h"       // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "freertos/FreeRTOS.h" // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - only exists once the vendor above resolved to ESP
#include "freertos/queue.h"    // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "freertos/semphr.h"             // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "freertos/task.h"               // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - see above
#include "ports/idemip/idemip_answers.h" // PROTOCORE_ALLOW_LATE_INCLUDE: ordered - the protocore_net_* calls over idemIP

typedef QueueHandle_t protocore_platform_queue;
typedef StaticQueue_t protocore_platform_queue_ctrl; ///< a caller-owned queue control block
typedef TaskHandle_t protocore_platform_task;
typedef TaskFunction_t protocore_platform_task_fn;
typedef BaseType_t protocore_platform_status;
typedef TickType_t protocore_platform_ticks;

#define PROTOCORE_PLATFORM_OK pdTRUE
#define PROTOCORE_PLATFORM_PASS pdPASS
#define PROTOCORE_PLATFORM_FALSE pdFALSE
#define PROTOCORE_PLATFORM_WAIT_FOREVER portMAX_DELAY
#define PROTOCORE_PLATFORM_CORES portNUM_PROCESSORS

#define protocore_platform_queue_create xQueueCreateStatic
#define protocore_platform_queue_send xQueueSendToBack
#define protocore_platform_queue_send_front xQueueSendToFront
#define protocore_platform_queue_send_isr xQueueSendToBackFromISR
#define protocore_platform_queue_recv xQueueReceive
#define protocore_platform_queue_waiting uxQueueMessagesWaiting
#define protocore_platform_queue_waiting_isr uxQueueMessagesWaitingFromISR
#define protocore_platform_queue_delete vQueueDelete

#define protocore_platform_task_start xTaskCreatePinnedToCore
#define protocore_platform_task_stop vTaskDelete
#define protocore_platform_task_notify xTaskNotifyGive
#define protocore_platform_task_wait ulTaskNotifyTake
#define protocore_platform_task_delay vTaskDelay
#define protocore_platform_task_yield_from_isr portYIELD_FROM_ISR
#define protocore_platform_task_self xTaskGetCurrentTaskHandle

// Buses. The bridge and the peripheral drivers drive UART / SPI / I2C; these are the IDF C
// drivers that Arduino's HardwareSerial, SPI and Wire objects are built over. Thus the core reaches
// a bus without naming a framework. A unit the SoC does not have fails closed and not trapping.
#ifndef PROTOCORE_UART_RX_BUF
#define PROTOCORE_UART_RX_BUF 512 // driver RX ring per unit; a bridge transaction is far smaller
#endif
#define PROTOCORE_UART_UNITS SOC_UART_NUM

// 8N1, no flow control, on @p rx and @p tx; -1 on either leaves that pin at the unit's default.
EMBED_INLINE int protocore_platform_uart_begin(uint8_t unit, uint32_t baud, int rx, int tx)
{
    if (unit >= PROTOCORE_UART_UNITS)
    {
        return 0;
    }
#ifdef __cplusplus
    uart_config_t c = {}; // every member zero, with no member named
#else
    uart_config_t c = {0};
#endif
    c.baud_rate = (int)baud;
    c.data_bits = UART_DATA_8_BITS;
    c.parity = UART_PARITY_DISABLE;
    c.stop_bits = UART_STOP_BITS_1;
    c.flow_ctrl = UART_HW_FLOWCTRL_DISABLE;
    // IDF 5 names the default source clock UART_SCLK_DEFAULT; IDF 4 names the same one UART_SCLK_APB.
#if ESP_IDF_VERSION_MAJOR >= 5
    c.source_clk = UART_SCLK_DEFAULT;
#else
    c.source_clk = UART_SCLK_APB;
#endif
    if (uart_param_config((uart_port_t)unit, &c) != ESP_OK)
    {
        return 0;
    }
    // The pins are routed through the GPIO matrix before the driver installs its ring.
    if (uart_set_pin((uart_port_t)unit, tx < 0 ? UART_PIN_NO_CHANGE : tx, rx < 0 ? UART_PIN_NO_CHANGE : rx,
                     UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE) != ESP_OK)
    {
        return 0;
    }
    if (!uart_is_driver_installed((uart_port_t)unit))
    {
        return uart_driver_install((uart_port_t)unit, PROTOCORE_UART_RX_BUF, 0, 0, NULL, 0) == ESP_OK ? 1 : 0;
    }
    return 1;
}
#define protocore_platform_uart_write(unit, buf, len) uart_write_bytes((uart_port_t)(unit), (const char *)(buf), (len))
#define protocore_platform_uart_read(unit, buf, len, ms)                                                               \
    uart_read_bytes((uart_port_t)(unit), (buf), (len), pdMS_TO_TICKS(ms))
EMBED_INLINE uint32_t protocore_platform_uart_available(uint8_t unit)
{
    size_t n = 0;
    return (uart_get_buffered_data_len((uart_port_t)unit, &n) == ESP_OK) ? (uint32_t)n : 0u;
}

/** @brief The console streams: the output of the program, and its errors. The part has one console for both. */
#define PROTOCORE_CONSOLE_OUT 1u
#define PROTOCORE_CONSOLE_ERR 2u

/**
 * @brief Write @p len octets of @p buf to the console of the ROM, which needs no driver. Returns the octets written.
 *
 * The ROM sends one octet in each call. Thus the loop steps over each octet. ESP-IDF 5.3 names the call
 * esp_rom_output_tx_one_char, and marks the older name deprecated.
 */
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 3, 0)
#define PROTOCORE_ROM_TX_ONE_CHAR esp_rom_output_tx_one_char
#else
#define PROTOCORE_ROM_TX_ONE_CHAR esp_rom_uart_tx_one_char
#endif
EMBED_INLINE int protocore_platform_console_write(uint8_t stream, const void *buf, uint32_t len)
{
    (void)stream;
    const uint8_t *const octet = (const uint8_t *)buf;
    for (uint32_t i = 0u; i < len; i++)
    {
        (void)PROTOCORE_ROM_TX_ONE_CHAR(octet[i]);
    }
    return (int)len;
}

#define PROTOCORE_SPI_MSBFIRST 0
#define PROTOCORE_SPI_LSBFIRST 1

// Bits clocked per SCLK in the data phase.
#define PROTOCORE_SPI_LANES_1 1
#define PROTOCORE_SPI_LANES_2 2
#define PROTOCORE_SPI_LANES_4 4

// SPI. The pins come from the caller because they are a board fact, not a library one - a bridge
// target names its own bus. Bring a host up once with the pins, then run transactions on it.
// @p host selects the controller: 0 is the general-purpose one, 1 the second where the die has it.
// @p quadwp and @p quadhd are the third and fourth data lines, -1 when the bus is single or dual.
int protocore_platform_spi_begin(uint8_t host, int mosi, int miso, int sclk, int quadwp, int quadhd);
int protocore_platform_spi_txn(uint8_t host, uint32_t hz, uint8_t bit_order, uint8_t mode, const uint8_t *tx,
                               uint8_t *rx, uint32_t len);

// A framed transfer: a @p cmd_bits command, an @p addr_bits address, @p dummy_bits idle clocks,
// then the data phase at @p lanes bits per clock. The controller drives each phase. Thus the data
// buffer holds data alone. A zero bit count omits that phase; @p tx or @p rx may be NULL for a
// one-way data phase, and @p len 0 sends the phases with no data phase at all.
int protocore_platform_spi_txn_ext(uint8_t host, uint32_t hz, uint8_t bit_order, uint8_t mode, uint16_t cmd,
                                   uint8_t cmd_bits, uint32_t addr, uint8_t addr_bits, uint8_t dummy_bits,
                                   uint8_t lanes, const uint8_t *tx, uint8_t *rx, uint32_t len);

// I2C, on the same terms: install the port once on the caller's pins, then address a device on it.
// @p bus selects the controller. Each call carries its own timeout in milliseconds. Thus a wedged
// device stops one transfer and not the loop (SRC_LAW rule 5). write_read is one transaction
// with a repeated start, which is what a register read is: name the register, then turn the bus
// around without releasing it.
//
// An address is 7-bit unless it carries PROTOCORE_I2C_ADDR_10BIT, which selects the two-byte form: a
// 11110xx byte holding the two high bits, then the low eight. The flag rides in bit 15. Thus both
// address widths are the same argument type.
#define PROTOCORE_I2C_ADDR_10BIT 0x8000u
#define PROTOCORE_I2C_ADDR_MASK 0x03FFu
#define PROTOCORE_I2C_GENERAL_CALL 0x00u ///< the address every device on the bus answers

int protocore_platform_i2c_begin(uint8_t bus, int sda, int scl, uint32_t hz);
int protocore_platform_i2c_write(uint8_t bus, uint16_t addr, const uint8_t *buf, uint32_t len, uint32_t ms);
int protocore_platform_i2c_read(uint8_t bus, uint16_t addr, uint8_t *buf, uint32_t len, uint32_t ms);
int protocore_platform_i2c_write_read(uint8_t bus, uint16_t addr, const uint8_t *w, uint32_t wlen, uint8_t *r,
                                      uint32_t rlen, uint32_t ms);

// Set @p bus to @p hz. Standard mode is 100 kHz, fast 400 kHz, fast-plus 1 MHz.
int protocore_platform_i2c_set_clock(uint8_t bus, uint32_t hz);

// Address @p addr and stop, reporting whether anything drove ACK. This is the address-only cycle
// the transfer calls refuse, and what a bus scan is built from.
int protocore_platform_i2c_probe(uint8_t bus, uint16_t addr, uint32_t ms);

// Clock SCL until the device holding SDA low releases it, then drive a stop. The port is
// uninstalled for the duration and reinstalled on the same pins afterwards.
int protocore_platform_i2c_recover(uint8_t bus, int sda, int scl);

// Entropy. The ESP32 RNG is a true hardware source: it samples thermal / RF analog noise rather
// than running a deterministic generator. Thus this is the one the key material is drawn from.
// esp_random() is the IDF entry point Arduino random() is built over.
#define protocore_platform_rand_u32() ((uint32_t)esp_random())
#define protocore_platform_rand_fill(buf, len) esp_fill_random((buf), (len))

// GPIO. The IDF driver is C and is what Arduino digitalWrite()/pinMode() sit on. Thus the core
// reaches the pins through these and not through a framework it is not allowed to name.
#define PROTOCORE_GPIO_IN 0
#define PROTOCORE_GPIO_OUT 1
#define PROTOCORE_GPIO_IN_PULLUP 2
#define PROTOCORE_GPIO_IN_PULLDOWN 3
#define PROTOCORE_GPIO_LOW 0
#define PROTOCORE_GPIO_HIGH 1

EMBED_INLINE void protocore_platform_gpio_mode(uint8_t pin, uint8_t mode)
{
    gpio_num_t g = (gpio_num_t)pin;
    gpio_set_direction(g, (mode == PROTOCORE_GPIO_OUT) ? GPIO_MODE_OUTPUT : GPIO_MODE_INPUT);
    gpio_set_pull_mode(g, (mode == PROTOCORE_GPIO_IN_PULLUP)     ? GPIO_PULLUP_ONLY
                          : (mode == PROTOCORE_GPIO_IN_PULLDOWN) ? GPIO_PULLDOWN_ONLY
                                                                 : GPIO_FLOATING);
}
#define protocore_platform_gpio_write(pin, level) gpio_set_level((gpio_num_t)(pin), (level) ? 1 : 0)
#define protocore_platform_gpio_read(pin) ((uint8_t)gpio_get_level((gpio_num_t)(pin)))

// Time base. esp_timer/esp_cpu are the IDF primitives underneath Arduino millis()/micros(). Thus
// these are the same counters by a name the core can call from C.
// Reboot. esp_restart() is the IDF entry point Arduino's ESP.restart() calls. Thus the core asks for
// a restart without naming a framework object. It does not return.
#define protocore_platform_restart() esp_restart()

#define protocore_platform_micros() ((uint32_t)esp_timer_get_time())
#define protocore_platform_millis() ((uint32_t)(esp_timer_get_time() / 1000))
// IDF 5 names the cycle counter esp_cpu_get_cycle_count; IDF 4 names the same one esp_cpu_get_ccount.
#if ESP_IDF_VERSION_MAJOR >= 5
#define protocore_platform_cycles() ((uint32_t)esp_cpu_get_cycle_count())
#else
#define protocore_platform_cycles() ((uint32_t)esp_cpu_get_ccount())
#endif

// A device serves HTTP through on_http(), and the route table is what on_http() fills.
#ifndef PROTOCORE_ENABLE_HTTP_ROUTE
#define PROTOCORE_ENABLE_HTTP_ROUTE 1
#endif

#ifndef PROTOCORE_HAS_BUS
#define PROTOCORE_HAS_BUS 1
#endif

#ifndef PROTOCORE_HAS_GPIO
#define PROTOCORE_HAS_GPIO 1
#endif

#ifndef PROTOCORE_HAS_SCHEDULER
#define PROTOCORE_HAS_SCHEDULER 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_MAC
#define PROTOCORE_HAS_VENDOR_MAC 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_HEAP_INFO
#define PROTOCORE_HAS_VENDOR_HEAP_INFO 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_PM
#define PROTOCORE_HAS_VENDOR_PM 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_BT
#define PROTOCORE_HAS_VENDOR_BT 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_OTA
#define PROTOCORE_HAS_VENDOR_OTA 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_COREDUMP
#define PROTOCORE_HAS_VENDOR_COREDUMP 1
#endif

#ifndef PROTOCORE_HAS_VENDOR_CAN
#define PROTOCORE_HAS_VENDOR_CAN 1
#endif

// No ESP die carries a module that holds an XMSS key and its state. A board with an external one states 1 and
// supplies the seam.
#ifndef PROTOCORE_HAS_VENDOR_XMSS_SIGN
#define PROTOCORE_HAS_VENDOR_XMSS_SIGN 0
#endif

// The RNG of an ESP die has no SP 800-90B validation, and the IDF does not give its raw samples. Thus the port states
// no noise source, and the approved generator refuses. A board with a 90B assessment of the RNG states 1 and
// PROTOCORE_NOISE_SOURCE_MIN_ENTROPY. Then esp_platform.c gives the seam over esp_fill_random.
#ifndef PROTOCORE_HAS_VENDOR_NOISE_SOURCE
#define PROTOCORE_HAS_VENDOR_NOISE_SOURCE 0
#endif

#endif // PROTOCORE_VENDOR_ESP_ANSWERS_H
