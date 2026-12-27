// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.cpp
 * @brief A real, physically-probeable target: the same leaky operation
 *        hardening_demo.py's "Story 2" models synthetically, running on actual silicon so a
 *        real probe (NF/EM probe -> amp -> AD9226/AD9238/scope, or the internal-audio front
 *        end listening for a relay/buzzer tied to TRIGGER_PIN) sees a real signal, not a
 *        simulation of one.
 *
 * The leaky operation is deliberately the smallest possible one: a single AES SubBytes step,
 * `AES_SBOX[plaintext ^ KEY_BYTE] ^ plaintext` - the exact Hamming-distance intermediate
 * this whole reverse_engineering suite's CPA/TVLA/SPA code already targets. TRIGGER_PIN goes
 * high right before it runs and low right after. Thus an external capture front end has a clean
 * edge to arm on.
 *
 * Two build environments, one source file:
 *
 *   vulnerable - the op runs at a FIXED time after the trigger edge, every iteration. A CPA
 *                at that fixed sample offset recovers KEY_BYTE cleanly (see the pipeline's
 *                own dpa_cpa_engine.py / template_attack_engine.py / spa_engine.py).
 *   hardened   - the SAME op, but preceded by a random delay (TARGET_HARDENED's desync
 *                countermeasure) drawn fresh every iteration. The op's timing relative to the
 *                trigger edge now varies trace to trace - the exact "hiding" countermeasure
 *                hardening_demo.py's Story 2 demonstrates defeating a naive fixed-position
 *                CPA, and which a realignment pass (dpa_cpa_engine.align_trace_jitter) can
 *                undo if the desync window is not deep enough.
 *
 * This firmware does not talk to the analysis pipeline itself - it is the physical artifact
 * you point a REAL probe/scope/DAQ node at. hardening_demo.py's synthetic version is what is
 * automatically, numerically verified (`python hardening_demo.py`); this is what makes the
 * same story tangible on a bench with real hardware.
 *
 *     pio run -e vulnerable -t upload --upload-port COM7
 *     pio run -e hardened   -t upload --upload-port COM7
 */

#include <Arduino.h>
#include <esp_random.h>

#ifndef TARGET_HARDENED
#define TARGET_HARDENED 0
#endif
#ifndef TRIGGER_PIN
#define TRIGGER_PIN 4 // wire this to the capture front end's external trigger input
#endif
#ifndef KEY_BYTE
#define KEY_BYTE 0xD3 // the "secret" this target teaches recovering - change it, it still works
#endif
#ifndef DESYNC_WINDOW_US
#define DESYNC_WINDOW_US 200 // hardened only: the random pre-op delay's upper bound
#endif
#ifndef LOOP_PERIOD_MS
#define LOOP_PERIOD_MS 2 // paces iterations so trigger edges stay individually resolvable
#endif

static embed_u32 g_iteration = 0;

// SubBytes as a table (FIPS 197 sec 5.1.1). The address of each read depends on the key, and that is the leak.
static const embed_u8 AES_SBOX[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9,
    0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F,
    0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15, 0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07,
    0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3,
    0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58,
    0xCF, 0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3,
    0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC, 0x5F,
    0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73, 0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88,
    0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC,
    0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A,
    0xAE, 0x08, 0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A, 0x70,
    0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
    0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF, 0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42,
    0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
};

void setup()
{
    Serial.begin(115200);
    delay(300);
    pinMode(TRIGGER_PIN, OUTPUT);
    digitalWrite(TRIGGER_PIN, LOW);
#if TARGET_HARDENED
    Serial.println("[*] hardened target: leaky op at a RANDOMIZED time after the trigger edge");
    Serial.printf("    desync window: 0-%d us\n", DESYNC_WINDOW_US);
#else
    Serial.println("[*] vulnerable target: leaky op at a FIXED time after the trigger edge");
#endif
    Serial.printf("    KEY_BYTE = 0x%02X, TRIGGER_PIN = %d\n", KEY_BYTE, TRIGGER_PIN);
}

void loop()
{
    embed_u8 plaintext = (embed_u8)(g_iteration & 0xFF);

    digitalWrite(TRIGGER_PIN, HIGH); // the fixed reference edge an external capture arms on
#if TARGET_HARDENED
    embed_u32 desync_us = esp_random() % DESYNC_WINDOW_US;
    if (desync_us)
    {
        delayMicroseconds(desync_us); // the hiding countermeasure: move the leak, not remove it
    }
#endif
    // The leaky operation itself: a single SubBytes Hamming-distance step. `volatile` and the
    // (void) below only stop the compiler from optimizing the "dead" result away - on real
    // silicon this line's own CMOS switching current is the actual side channel, physics the
    // firmware cannot fake or suppress by itself (that is what a real probe is for).
    volatile embed_u8 intermediate = AES_SBOX[plaintext ^ KEY_BYTE] ^ plaintext;
    digitalWrite(TRIGGER_PIN, LOW);
    (void)intermediate;

    Serial.printf("PT %lu %02X\n", (unsigned long)g_iteration, plaintext); // correlate a capture's
    // trace_id with this iteration's plaintext by tailing this serial port alongside the DAQ
    // node's own log - both count monotonically from the same trigger source.
    g_iteration++;

    delay(LOOP_PERIOD_MS);
}
