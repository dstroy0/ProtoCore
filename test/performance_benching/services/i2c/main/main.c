// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for services/i2c - EXCEPT there is nothing pure to benchmark here,
// so this sketch deliberately benches nothing and exists only to keep services/i2c under the same
// performance_benching/device/<service>/ umbrella and to prove the header still compiles and links.
//
// Why nothing is benched: server/peripherals/i2c.h is a single header whose entire public surface is one inline
// function, protocore_i2c_begin(), which is a direct pass-through to Wire.begin(PROTOCORE_I2C_SDA_PIN,
// PROTOCORE_I2C_SCL_PIN) - it brings up the shared I2C bus for the peripheral drivers (RTC, SHT3x, MPR121,
// ADS1115, INA219, PCA9685). There is no CPU-side codec, no encode/decode/parse/checksum/CRC, no
// config-word build, no conversion math - nothing separable from the real hardware bus. Calling
// protocore_i2c_begin() would perform an actual I2C bring-up on GPIO 21/22, which is exactly the kind of real
// hardware I/O this rig (no peripherals attached) must never do. Unlike performance_benching/device/ads1115 - where the
// I2C transaction is stubbed but a deterministic config-word/conversion codec remains to bench - i2c.h
// has no such codec to isolate. Thus the honest result is an empty benchmark. We still #include the header
// and take (never call) the address of protocore_i2c_begin() so the compiler/linker prove the real production
// symbol is valid in this context.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/i2c -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "server/peripherals/i2c/i2c.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void dbench_run(void)
{
    // Reference the real production symbol so it is compiled/linked, but NEVER call it: invoking
    // protocore_i2c_begin() would drive a live I2C bus bring-up (Wire.begin()), which this rig has no
    // peripherals for and which is out of scope for a pure microbench.
    void (*volatile fn)() = &protocore_i2c_begin;
    (void)fn;

    for (;;)
    {
        DBENCH_BANNER("i2c");
        // NOTE-4 service: server/peripherals/i2c.h is 100% a hardware bus bring-up (Wire.begin()) with no pure
        // CPU-side operation to time. Nothing is benched here on purpose - see the file header.
        protocore_console_put(
            PROTOCORE_CONSOLE_OUT,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (uint16_t)(sizeof(
                                "DB (no pure op to bench: server/peripherals/i2c.h is hardware bus bring-up only)\n") -
                            1u),
                 "DB (no pure op to bench: server/peripherals/i2c.h is hardware bus bring-up only)\n"},
                MMGR_END},
            NULL, 0u);
        DBENCH_DONE();
    }
}

DBENCH_MAIN("i2c")
