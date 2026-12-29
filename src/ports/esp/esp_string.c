// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_string.c
 * @brief The string names of the C library, from the string shim of MMgr, with eight of them in RAM.
 *
 * mmgr_string_shim.c of MMgr defines memcpy, strcmp and their group over memor and cellul. This unit includes that
 * file as it is. The flash driver of Espressif calls seven of the functions while the die cannot read its flash, and
 * the start of a die calls memset. Thus each of the eight has a declaration here that puts it in RAM, with the code of
 * MMgr that it calls in line.
 *
 * The radio driver also writes the keys of the Wi-Fi network into the registers of the radio with memcpy. Those
 * registers take a write of 32 bits, and a write of one octet damages the key. Thus memcpy here copies aligned words
 * with one write for each. The function of MMgr copies all other data.
 *
 * On a RISC-V die, the link flags of the core name an anchor for each of the seven. The flag is
 * -u esp_libc_include_<name>_impl. An anchor is an empty function in the vendor object that defines the function of
 * the same name. The definitions of the anchors here satisfy each -u, and no vendor string object comes in.
 *
 * The linker files of the core give many of these names an address in the ROM of the die. An assignment there comes
 * before a definition in an object. Thus each function has a name of this library, and src/<die>/protocore_names.ld
 * assigns the name of the C library to it. The link reads that file after the files of the core.
 */

#include "config/platform/platform.h"

#if PROTOCORE_VENDOR_ESP

#include "embed_types.h"
#include "esp_attr.h"                  // IRAM_ATTR
#include "ports/esp/esp_vendor_name.h" // PROTOCORE_ESP_C_NAME

/** @brief Puts a function in RAM, with each function that it calls in line. */
#define ESP_STRING_IN_RAM IRAM_ATTR __attribute__((flatten, used, externally_visible))

void *protocore_esp_memcpy(void *dest, const void *source, embed_size bytes) ESP_STRING_IN_RAM;
void *protocore_esp_memset(void *dest, int value, embed_size bytes) ESP_STRING_IN_RAM;
void *protocore_esp_memmove(void *dest, const void *source, embed_size bytes) ESP_STRING_IN_RAM;
int protocore_esp_memcmp(const void *left, const void *right, embed_size bytes) ESP_STRING_IN_RAM;
char *protocore_esp_strcpy(char *dest, const char *source) ESP_STRING_IN_RAM;
char *protocore_esp_strncpy(char *dest, const char *source, embed_size limit) ESP_STRING_IN_RAM;
int protocore_esp_strcmp(const char *left, const char *right) ESP_STRING_IN_RAM;
int protocore_esp_strncmp(const char *left, const char *right, embed_size limit) ESP_STRING_IN_RAM;

/** @brief The memcpy of MMgr, under a name of this unit. */
void *protocore_esp_octets_copy(void *dest, const void *source, embed_size bytes) __attribute__((always_inline));

// The shim defines the names of the C library. Each macro gives such a definition a name of this library.
#define memset protocore_esp_memset
#define memcpy protocore_esp_octets_copy
#define memmove protocore_esp_memmove
#define memcmp protocore_esp_memcmp
#define strlen protocore_esp_strlen
#define strnlen protocore_esp_strnlen
#define strcmp protocore_esp_strcmp
#define strncmp protocore_esp_strncmp
#define strchr protocore_esp_strchr
#define strncpy protocore_esp_strncpy
#define strlcpy protocore_esp_strlcpy
#define strcat protocore_esp_strcat
#define strcpy protocore_esp_strcpy
#define strrchr protocore_esp_strrchr
#define strstr protocore_esp_strstr
#define bzero protocore_esp_bzero
#define memchr protocore_esp_memchr
#define strspn protocore_esp_strspn
#define strcspn protocore_esp_strcspn
#define strlcat protocore_esp_strlcat
#define strcasestr protocore_esp_strcasestr
#define strcasecmp protocore_esp_strcasecmp
#define strncasecmp protocore_esp_strncasecmp
// MMgr is a submodule under deps/, or a library beside this one.
#if __has_include("../../../deps/MMgr/src/config/mmgr_string_shim.c")
#include "../../../deps/MMgr/src/config/mmgr_string_shim.c"
#else
#include "../../../../MMgr/src/config/mmgr_string_shim.c"
#endif
#undef memset
#undef memcpy
#undef memmove
#undef memcmp
#undef strlen
#undef strnlen
#undef strcmp
#undef strncmp
#undef strchr
#undef strncpy
#undef strlcpy
#undef strcat
#undef strcpy
#undef strrchr
#undef strstr
#undef bzero
#undef memchr
#undef strspn
#undef strcspn
#undef strlcat
#undef strcasestr
#undef strcasecmp
#undef strncasecmp

/** @brief A word that can be a part of any object. */
typedef embed_u32 EMBED_ALIAS EspStringWord;

/** @brief The words that one turn of the copy moves. */
#define ESP_STRING_TURN 4u

/**
 * @brief Copies @p count aligned words, with one write of 32 bits for each.
 *
 * A volatile word costs a memory barrier for each write on an Xtensa die. Thus the words are not volatile. The
 * attribute stops the compiler where it makes a call to memcpy from the loop.
 */
static void string_words_copy(EspStringWord *to, const EspStringWord *from, embed_word count) IRAM_ATTR
    __attribute__((noinline, optimize("no-tree-loop-distribute-patterns")));
static void string_words_copy(EspStringWord *to, const EspStringWord *from, embed_word count)
{
    embed_word at = 0u;

    for (; count - at >= ESP_STRING_TURN; at += ESP_STRING_TURN)
    {
        const EspStringWord first = from[at];
        const EspStringWord second = from[at + 1u];
        const EspStringWord third = from[at + 2u];
        const EspStringWord fourth = from[at + 3u];
        to[at] = first;
        to[at + 1u] = second;
        to[at + 2u] = third;
        to[at + 3u] = fourth;
    }
    for (; at < count; at++)
    {
        to[at] = from[at];
    }
}

void *protocore_esp_memcpy(void *dest, const void *source, embed_size bytes)
{
    // Explicit casts give the low bits of each address and of the count: a multiple of 4 has none
    if ((((embed_address)dest | (embed_address)source | (embed_address)bytes) & (EMBED_SIZEOF(EspStringWord) - 1u)) !=
        0u)
    {
        return protocore_esp_octets_copy(dest, source, bytes);
    }
    string_words_copy((EspStringWord *)dest, (const EspStringWord *)source, bytes / EMBED_SIZEOF(EspStringWord));
    return dest;
}

/** @brief Keeps protocore_esp_<name_> for the linker file, and gives it the name of the C library in this object also.
 */
#define ESP_STRING_NAME(name_)                                                                                         \
    extern __typeof__(protocore_esp_##name_) protocore_esp_##name_ __attribute__((used, externally_visible));          \
    PROTOCORE_ESP_C_NAME(protocore_esp_##name_, #name_)

ESP_STRING_NAME(memset);
ESP_STRING_NAME(memcpy);
ESP_STRING_NAME(memmove);
ESP_STRING_NAME(memcmp);
ESP_STRING_NAME(strlen);
ESP_STRING_NAME(strnlen);
ESP_STRING_NAME(strcmp);
ESP_STRING_NAME(strncmp);
ESP_STRING_NAME(strchr);
ESP_STRING_NAME(strncpy);
ESP_STRING_NAME(strlcpy);
ESP_STRING_NAME(strcat);
ESP_STRING_NAME(strcpy);
ESP_STRING_NAME(strrchr);
ESP_STRING_NAME(strstr);
ESP_STRING_NAME(bzero);
ESP_STRING_NAME(memchr);
ESP_STRING_NAME(strspn);
ESP_STRING_NAME(strcspn);
ESP_STRING_NAME(strlcat);
ESP_STRING_NAME(strcasestr);
ESP_STRING_NAME(strcasecmp);
ESP_STRING_NAME(strncasecmp);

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
