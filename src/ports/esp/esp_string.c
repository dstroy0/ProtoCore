// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_string.c
 * @brief The string names of the C library, from the string shim of MMgr, with seven of them in RAM.
 *
 * mmgr_string_shim.c of MMgr defines memcpy, strcmp and their group over memor and cellul. This unit includes that
 * file as it is. The flash driver of Espressif calls seven of the functions while the die cannot read its flash. Thus
 * each of the seven has a declaration here that puts it in RAM, with the code of MMgr that it calls in line.
 *
 * The radio driver also writes the keys of the Wi-Fi network into the registers of the radio with memcpy. Those
 * registers take a write of 32 bits, and a write of one octet damages the key. Thus memcpy here copies aligned words
 * with one write for each. The function of MMgr copies all other data.
 *
 * On a RISC-V die, the link flags of the core name an anchor for each of the seven. The flag is
 * -u esp_libc_include_<name>_impl. An anchor is an empty function in the vendor object that defines the function of
 * the same name. The definitions of the anchors here satisfy each -u, and no vendor string object comes in.
 *
 * The linker files of the core give an Xtensa die the ROM address of each of these names. There the link drops the
 * functions of this unit.
 */

#include "config/platform/platform.h"

#if PROTOCORE_VENDOR_ESP

#include "embed_types.h"
#include "esp_attr.h" // IRAM_ATTR

/** @brief Puts a function in RAM, with each function that it calls in line. */
#define ESP_STRING_IN_RAM IRAM_ATTR __attribute__((flatten, used, externally_visible))

void *memcpy(void *dest, const void *source, embed_size bytes) ESP_STRING_IN_RAM;
void *memmove(void *dest, const void *source, embed_size bytes) ESP_STRING_IN_RAM;
int memcmp(const void *left, const void *right, embed_size bytes) ESP_STRING_IN_RAM;
char *strcpy(char *dest, const char *source) ESP_STRING_IN_RAM;
char *strncpy(char *dest, const char *source, embed_size limit) ESP_STRING_IN_RAM;
int strcmp(const char *left, const char *right) ESP_STRING_IN_RAM;
int strncmp(const char *left, const char *right, embed_size limit) ESP_STRING_IN_RAM;

/** @brief The memcpy of MMgr, under a name of this unit. */
void *protocore_esp_octets_copy(void *dest, const void *source, embed_size bytes) __attribute__((always_inline));

// The shim defines memcpy. The macro gives that definition the name above.
#define memcpy protocore_esp_octets_copy
// MMgr is a submodule under deps/, or a library beside this one.
#if __has_include("../../../deps/MMgr/src/config/mmgr_string_shim.c")
#include "../../../deps/MMgr/src/config/mmgr_string_shim.c"
#else
#include "../../../../MMgr/src/config/mmgr_string_shim.c"
#endif
#undef memcpy

/** @brief A word that can be a part of any object. */
typedef embed_u32 EMBED_ALIAS EspStringWord;

void *memcpy(void *dest, const void *source, embed_size bytes)
{
    // Explicit casts give the low bits of each address and of the count: a multiple of 4 has none
    if ((((embed_address)dest | (embed_address)source | (embed_address)bytes) & (EMBED_SIZEOF(EspStringWord) - 1u)) !=
        0u)
    {
        return protocore_esp_octets_copy(dest, source, bytes);
    }
    // The volatile word keeps one write of 32 bits for each, and the compiler makes no call to memcpy from the loop
    volatile EspStringWord *const words = (volatile EspStringWord *)dest;
    const EspStringWord *const from = (const EspStringWord *)source;
    const embed_word count = bytes / EMBED_SIZEOF(EspStringWord);
    for (embed_word at = 0u; at < count; at++)
    {
        words[at] = from[at];
    }
    return dest;
}

/** @brief Defines one anchor: an empty function with the name that the link flags force. */
#define ESP_STRING_ANCHOR(name_)                                                                                       \
    void esp_libc_include_##name_##_impl(void);                                                                        \
    void esp_libc_include_##name_##_impl(void)                                                                         \
    {                                                                                                                  \
    }

ESP_STRING_ANCHOR(memcmp)
ESP_STRING_ANCHOR(memcpy)
ESP_STRING_ANCHOR(memmove)
ESP_STRING_ANCHOR(strcmp)
ESP_STRING_ANCHOR(strcpy)
ESP_STRING_ANCHOR(strncmp)
ESP_STRING_ANCHOR(strncpy)

#endif // PROTOCORE_VENDOR_ESP
