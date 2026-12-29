// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_string.c
 * @brief The string names of the C library, from the string shim of MMgr, with a part of them in RAM.
 *
 * mmgr_string_shim.c of MMgr defines memcpy, strcmp and their group over memor and cellul. This unit includes that file
 * as it is, and it has no copy, fill or compare of its own. The linker file src/<die>/protocore_names.ld assigns each
 * name of the C library to a function here. The link reads that file after the files of the core.
 *
 * memcpy calls memor.move_up of MMgr and not the copy of the shim. The radio driver writes the keys of the Wi-Fi
 * network into registers with memcpy, and those registers take a write of 32 bits alone. The move writes aligned data
 * in whole words. On a die with no vector unit, memor.cpy writes one byte at a time.
 *
 * The flash driver of Espressif works while the die cannot read its flash. Thus a function that it calls has a
 * declaration here that puts it in RAM, with the code of MMgr in line. The functions memcpy, memset, memcmp, strlen and
 * strcmp are in RAM on each die. So are strcat and bzero, because abort and calloc of the SDK call them from RAM. The
 * others are in RAM where the sections.ld of the SDK puts the function of the C library in RAM. The build stops where
 * code in RAM calls a string function in the flash.
 *
 * On a RISC-V die, the link flags of the core name an anchor for each of seven functions. The flag is
 * -u esp_libc_include_<name>_impl. An anchor is an empty function in the vendor object that defines the function of
 * the same name. The definitions of the anchors here satisfy each -u, and no vendor string object comes in.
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
int protocore_esp_memcmp(const void *left, const void *right, embed_size bytes) ESP_STRING_IN_RAM;
embed_size protocore_esp_strlen(const char *text) ESP_STRING_IN_RAM;
int protocore_esp_strcmp(const char *left, const char *right) ESP_STRING_IN_RAM;
char *protocore_esp_strcat(char *dest, const char *source) ESP_STRING_IN_RAM;
void protocore_esp_bzero(void *dest, embed_size bytes) ESP_STRING_IN_RAM;

// The SDK takes the string functions of the ESP32-S2 and the ESP32-S3 from the ROM, and it has none of them in RAM.
#if !defined(CONFIG_IDF_TARGET_ESP32S2) && !defined(CONFIG_IDF_TARGET_ESP32S3)
void *protocore_esp_memmove(void *dest, const void *source, embed_size bytes) ESP_STRING_IN_RAM;
char *protocore_esp_strcpy(char *dest, const char *source) ESP_STRING_IN_RAM;
char *protocore_esp_strncpy(char *dest, const char *source, embed_size limit) ESP_STRING_IN_RAM;
int protocore_esp_strncmp(const char *left, const char *right, embed_size limit) ESP_STRING_IN_RAM;
#endif

// The SDK has the C library of the classic ESP32 in RAM, because the ROM of an early one damages data in external RAM.
#if defined(CONFIG_IDF_TARGET_ESP32)
embed_size protocore_esp_strnlen(const char *text, embed_size limit) ESP_STRING_IN_RAM;
char *protocore_esp_strchr(const char *text, int value) ESP_STRING_IN_RAM;
embed_size protocore_esp_strlcpy(char *dest, const char *source, embed_size limit) ESP_STRING_IN_RAM;
char *protocore_esp_strrchr(const char *text, int value) ESP_STRING_IN_RAM;
char *protocore_esp_strstr(const char *haystack, const char *needle) ESP_STRING_IN_RAM;
void *protocore_esp_memchr(const void *region, int value, embed_size bytes) ESP_STRING_IN_RAM;
embed_size protocore_esp_strspn(const char *text, const char *set) ESP_STRING_IN_RAM;
embed_size protocore_esp_strcspn(const char *text, const char *set) ESP_STRING_IN_RAM;
embed_size protocore_esp_strlcat(char *dest, const char *source, embed_size limit) ESP_STRING_IN_RAM;
char *protocore_esp_strcasestr(const char *haystack, const char *needle) ESP_STRING_IN_RAM;
int protocore_esp_strcasecmp(const char *left, const char *right) ESP_STRING_IN_RAM;
int protocore_esp_strncasecmp(const char *left, const char *right, embed_size limit) ESP_STRING_IN_RAM;
#endif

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

void *protocore_esp_memcpy(void *dest, const void *source, embed_size bytes)
{
    // The link puts a function of MMgr in line here where it knows the callee. Thus the call names it, and not its
    // table
    mmgr_memor_move_up(&(MemoriaCfg){.dst = dest, .src = source, .bytes = bytes});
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
