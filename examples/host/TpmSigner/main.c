// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief A signature service with an ML-DSA-65 key in a TPM 2.0, as a program of the host on a TAP device.
 *
 * This program is the twin of examples/L7-Application/TpmSigner, and it compiles the tpm_signer.c of that sketch. The
 * routes are those of tpm_signer.h, on TCP port 80.
 *
 * The host has no TPM on a bus. Thus the program puts the TPM model of test/core_setup/hal/host/devices/tpm_device.h
 * on the bus calls of the host platform. By default the model is on SPI controller 1 behind chip select 5. When the
 * second argument is "i2c", the model is on I2C at 0x2E. The driver then speaks the FIFO protocol of the PTP to the
 * model, as it speaks to a part.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24.
 *
 *     curl -s http://10.77.0.2/tpm/pk -o tpm.pk
 *     curl -s --data-binary @message.bin http://10.77.0.2/tpm/sign -o message.sig
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include <time.h> // The monotonic clock and the sleep of POSIX: clock_gettime and nanosleep.
#endif

#include <Arduino.h> // The clock of the stack on the host: set_millis.

#include "cellularum_laboro/cellularum_laboro.h" // The length of a line of the console, and the compare of an argument.
#include "devices/tpm_device.h"                  // The TPM model on the bus calls of the host.
#include "ports/host/host_os.h"                  // The console of the program.
#include "ports/idemip/idemip_net.h"             // The address and the pass of the stack.
#include "protocore.h"                           // The server: begin_http and handle.

#include "tpm_signer.h" // The signature service: tpm_signer_begin.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define TPM_SIGNER_ADDRESS 0x0A4D0002u
#define TPM_SIGNER_MASK 0xFFFFFF00u

/** @brief The place of the TPM on SPI: the controller and the chip select. */
#define TPM_SIGNER_SPI_HOST 1u
#define TPM_SIGNER_CS_PIN 5u

/** @brief The TPM model. It holds its keys and its sequences for the life of the program. */
static protocore_tpm_dev s_tpm;

// Writes @p text to the output of the program.
static void tpm_signer_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t tpm_signer_now_ms(void)
{
#if defined(_WIN32)
    // Explicit cast keeps the low 32 bits of the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)GetTickCount64();
#else
    struct timespec now = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    // Explicit casts keep the low 32 bits. Unsigned arithmetic is modulo 2^32, and so the sum has the low 32 bits of
    // the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)now.tv_sec * 1000u + (uint32_t)(now.tv_nsec / 1000000L);
#endif
}

// Waits about one millisecond, the gap between two loops.
static void tpm_signer_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// Puts the TPM model on the bus that @p bus names. The result is the link of the driver to the model. "i2c" names
// I2C, and anything else names SPI.
static TpmLink tpm_signer_place(const char *bus)
{
    TpmLink link = {.bus = PROTOCORE_TPM_BUS_SPI, .spi_host = TPM_SIGNER_SPI_HOST, .cs_pin = TPM_SIGNER_CS_PIN};
    const embed_bool on_i2c = EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = bus, .other = "i2c", .cap = 4u);
    if (on_i2c)
    {
        link.bus = PROTOCORE_TPM_BUS_I2C;
        link.i2c_addr = (uint8_t)PROTOCORE_TPM_I2C_ADDR;
        (void)protocore_tpm_dev_place_i2c(&s_tpm, PROTOCORE_TPM_I2C_ADDR);
        tpm_signer_say("tpm-signer: the TPM model is on I2C at 0x2E\n");
    }
    else
    {
        (void)protocore_tpm_dev_place_spi(&s_tpm, TPM_SIGNER_SPI_HOST, TPM_SIGNER_CS_PIN);
        tpm_signer_say("tpm-signer: the TPM model is on SPI controller 1, chip select 5\n");
    }
    return link;
}

int main(int argc, char **argv)
{
    const char *name = "pctap0";
    if (argc > 1)
    {
        name = argv[1];
    }
    const char *bus = "spi";
    if (argc > 2)
    {
        bus = argv[2];
    }
    set_millis(tpm_signer_now_ms());
    if (!protocore_tap_link_open(name))
    {
        tpm_signer_say("tpm-signer: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(TPM_SIGNER_ADDRESS, TPM_SIGNER_MASK, 0u);

    const TpmLink link = tpm_signer_place(bus);
    if (!tpm_signer_begin(&link))
    {
        tpm_signer_say("tpm-signer: the TPM did not start, or did not make the key\n");
        return 1;
    }
    if (begin_http(80, NULL) < 0)
    {
        tpm_signer_say("tpm-signer: the server did not start\n");
        return 1;
    }
    tpm_signer_say("tpm-signer: ML-DSA-65 in the TPM ready on 10.77.0.2:80\n");

    for (;;)
    {
        set_millis(tpm_signer_now_ms());
        protocore_net_pass();
        handle();
        tpm_signer_gap();
    }
}

#endif // __linux__ || _WIN32
