// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_vendor_name.h
 * @brief The macro that gives a definition the name which the prebuilt vendor objects call.
 *
 * The linker takes a member of an archive only for a name that no object defines. The objects of this library define
 * each name of the C, C++ and WPA libraries that the vendor objects call. Thus the linker takes no member of those
 * three.
 */

#ifndef PROTOCORE_PORTS_ESP_VENDOR_NAME_H
#define PROTOCORE_PORTS_ESP_VENDOR_NAME_H

/**
 * @brief Gives a function the assembler name name_.
 *
 * The optimization at the link sees no caller in a prebuilt object. With noipa, the parameters stay as the declaration
 * has them. With used, the function stays in the image.
 */
#define PROTOCORE_ESP_VENDOR_NAME(name_) __asm__(name_) __attribute__((noipa, used))

/**
 * @brief Keeps a function that src/<die>/protocore_names.ld binds to a name of the C library.
 *
 * The linker files of some dies give that name an address in the ROM, and an assignment comes before a definition in an
 * object. Thus such a name needs an assignment too.
 */
#define PROTOCORE_ESP_LINKER_NAME __attribute__((noipa, used, externally_visible))

/**
 * @brief Gives function_ the name name_ of the C library as a second name in its object.
 *
 * The linker takes a member of the C library for a name that only an assignment defines. This definition stops that.
 */
#define PROTOCORE_ESP_C_NAME(function_, name_)                                                                         \
    extern __typeof__(function_) function_##_c_name __asm__(name_)                                                     \
        __attribute__((alias(#function_), used, externally_visible))

/** @brief Gives an object the assembler name name_. */
#define PROTOCORE_ESP_VENDOR_DATA(name_) __asm__(name_) __attribute__((used))

#endif // PROTOCORE_PORTS_ESP_VENDOR_NAME_H
