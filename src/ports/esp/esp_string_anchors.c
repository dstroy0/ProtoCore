// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_string_anchors.c
 * @brief The anchors that keep the string members of the vendor C library port out of the link.
 *
 * On a RISC-V die, the link flags of the core name an anchor for each string function of the vendor C library port.
 * The flag is -u esp_libc_include_<name>_impl. Each anchor is an empty function in the object that defines the function
 * of the same name. The linker takes the first archive that defines a name, and the archives of this library come
 * before the vendor libraries. These definitions thus satisfy each -u, and the vendor string objects never come in.
 * Then mmgr_string_shim.c gives each string name, as it does on each die.
 *
 * Only a -u brings this unit in. A die whose link flags name no anchor never takes it.
 */

#include "config/platform/platform.h"

#if PROTOCORE_VENDOR_ESP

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
