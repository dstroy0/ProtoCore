#pragma once
#include <stddef.h>
#include <stdint.h>

#include "memoria_operor/memoria_operor.h" // memor.cpy: the octets of each word that the fill writes

#ifndef PROGMEM
#define PROGMEM
#endif

// The virtual clock the suite drives: a test calls set_millis() and the library reads it back
// through protocore_millis(). The counter is one object for the whole program - a test writes it from
// its own translation unit and server/clock/clock.c reads it from another. Thus a per-TU copy
// would leave the library reading a counter nobody set. A weak definition in the header gives
// every TU the same symbol and lets the linker collapse them to one instance, which is what the
// C++ build got for free from ODR merging of inline-function-local statics.
// One definition per name across every TU that includes this, kept by the linker: selectany on
// PE/COFF, weak on ELF.
#ifndef PROTOCORE_HOST_SHARED
#if defined(_WIN32)
#define PROTOCORE_HOST_SHARED __declspec(selectany)
#else
#define PROTOCORE_HOST_SHARED __attribute__((weak))
#endif
#endif

PROTOCORE_HOST_SHARED uint32_t g_protocore_mock_millis = 0;

static inline uint32_t millis(void)
{
    return g_protocore_mock_millis;
}
static inline void set_millis(uint32_t v)
{
    g_protocore_mock_millis = v;
}

// ---------------------------------------------------------------------------
// Hardware RNG mock (esp_random replacement for native builds)
//
// On ESP32, esp_random() draws from the hardware RNG peripheral, which analog thermal and RF noise seed.
//
// On the host this mock is a xorshift over one state for the whole program. IT IS NOT CRYPTOGRAPHICALLY SECURE. It
// lets the SSH crypto unit tests run the protocol logic on the host, and a run that fails repeats exactly. Never use
// the native build output as a real SSH server.
// ---------------------------------------------------------------------------
PROTOCORE_HOST_SHARED uint32_t g_protocore_mock_random = 0x9E3779B9u;

static inline uint32_t esp_random(void)
{
    uint32_t x = g_protocore_mock_random;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_protocore_mock_random = x;
    return x;
}

static inline void esp_fill_random(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    for (size_t i = 0; i < len; i += 4)
    {
        uint32_t r = esp_random();
        size_t n = (i + 4 <= len) ? 4 : (len - i);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p + i, .src = &r, .bytes = n);
    }
}
