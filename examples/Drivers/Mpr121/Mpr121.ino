// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Mpr121.ino
 * @brief Read touch buttons with an MPR121 capacitive-touch chip (PROTOCORE_ENABLE_MPR121).
 *
 * The MPR121 turns twelve wires (or copper pads, or pieces of foil / fruit) into touch buttons.
 * This sketch brings it up over I2C and prints which electrode you touch or release, lighting
 * the onboard LED while any pad is held. A great first soldering / wiring project - and the
 * decode + bring-up sequence are unit-tested on a PC. Thus only the I2C wiring is yours to get
 * right.
 *
 * Wiring (I2C): module SDA -> GPIO 21, SCL -> GPIO 22, VCC -> 3V3, GND -> GND, ADDR -> GND
 * (address 0x5A). Connect a wire from any ELE0..ELE11 pad to something touchable.
 *
 * Build flag (PlatformIO): `-DPROTOCORE_ENABLE_MPR121=1`
 */

#define PROTOCORE_ENABLE_MPR121 1

#include "protocore.h" // declares the library dependency (Arduino build)
#include "server/peripherals/mpr121/mpr121.h"

static const int LED_PIN = 2; // onboard LED on most ESP32 dev boards

void setup()
{
    Serial.begin(115200);
    pinMode(LED_PIN, OUTPUT);

    Mpr121V.begin_args.addr = 0x5A;
    Mpr121.begin(protocore_mpr121_span());
    if (Mpr121V.ok)
    {
        Serial.println("MPR121 ready - touch a pad (ELE0..ELE11)");
    }
    else
    {
        Serial.println("MPR121 not found - check wiring and the ADDR pin (address 0x5A)");
    }
}

void loop()
{
    static embed_u16 last = 0;
    Mpr121.read_touched(protocore_mpr121_span());
    embed_u16 now = Mpr121V.value;

    if (now != last)
    {
        // Report each electrode that just changed (press or release).
        for (embed_u8 e = 0; e < MPR121_ELECTRODES; e++)
        {
            Mpr121V.is_touched_args.electrode_bits = last;
            Mpr121V.is_touched_args.e = e;
            Mpr121.is_touched(protocore_mpr121_span());
            bool was = Mpr121V.ok;
            Mpr121V.is_touched_args.electrode_bits = now;
            Mpr121V.is_touched_args.e = e;
            Mpr121.is_touched(protocore_mpr121_span());
            bool is = Mpr121V.ok;
            if (is && !was)
            {
                Serial.printf("electrode %u touched\n", e);
            }
            else if (was && !is)
            {
                Serial.printf("electrode %u released\n", e);
            }
        }
        digitalWrite(LED_PIN, now ? HIGH : LOW);
        last = now;
    }
    delay(20); // ~50 Hz poll is plenty for touch
}
