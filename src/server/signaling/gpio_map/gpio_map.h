// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file gpio_map.h
 * @brief Browser GPIO pin-mapper / diagnostics (PROTOCORE_ENABLE_GPIO_MAP).
 *
 * Exposes a compile-time table of GPIO pins (number, label, configured direction,
 * live level) as JSON so a browser diag panel can show the pin map and toggle
 * outputs. The live read and write go through protocore_platform_gpio_* where a pin seam
 * exists; the JSON serializer and the control-POST parser are pure and host-tested.
 * No allocation: the pin table is caller-owned and the JSON is written into a
 * caller buffer.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_GPIO_MAP_H
#define PROTOCORE_GPIO_MAP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_GPIO_MAP

EMBED_BEGIN_DECLS

/**
 * @brief Configured direction of a mapped pin (how the panel renders / drives it).
 *
 * The members carry the type's own name, `PROTOCORE_GPIO_DIR_`, and not a bare `PROTOCORE_GPIO_`. The board
 * profiles spell their pin-mode argument `PROTOCORE_GPIO_IN` / `PROTOCORE_GPIO_OUT` as `#define`s, and a macro
 * rewrites a token before the compiler sees a declaration at all (docs/SYMBOLS.md section 2). Thus a
 * member sharing one of those names is replaced by its number wherever both headers reach one
 * translation unit. The two encodings are also different numbers, which is what made the collision
 * silent: the profile numbers a direction 0/1/2/3 as IN/OUT/PULLUP/PULLDOWN, this enum in
 * declaration order.
 */
EMBED_ENUM_BYTE(protocore_gpio_dir,
                PROTOCORE_GPIO_DIR_IN = 0,      ///< read-only input.
                PROTOCORE_GPIO_DIR_IN_PULLUP,   ///< input with internal pull-up.
                PROTOCORE_GPIO_DIR_IN_PULLDOWN, ///< input with internal pull-down.
                PROTOCORE_GPIO_DIR_OUT,         ///< output (drivable from the panel).
);

/** @brief One mapped GPIO pin. */
typedef struct
{
    embed_u8 pin;           ///< GPIO number.
    const char *label;      ///< human label (null-terminated, caller-owned).
    protocore_gpio_dir dir; ///< pin direction.
    embed_u8 level;         ///< live level (0 / 1); filled by protocore_gpio_read.
} protocore_gpio_pin;

// ---------------------------------------------------------------------------
// Host-testable core
// ---------------------------------------------------------------------------

/** @brief The pin table a call walks, and the pin it names. */
typedef struct
{
    const protocore_gpio_pin *pins; ///< the table a call reads
    protocore_gpio_pin *pins_rw;    ///< the same table, where a sample writes levels back into it
    embed_u8 count;                 ///< how many pins it holds
    embed_u8 pin;                   ///< the pin a write or a lookup names
    embed_u8 level;                 ///< the level a write drives
    protocore_gpio_dir dir;         ///< the direction a name lookup names
    const char *path;               ///< the route the map is served on
} GpioArgs;

/** @brief The request body a set parses, and where its two fields land. */
typedef struct
{
    const char *body;    ///< the submitted body
    embed_word len;      ///< its length
    embed_u8 *pin_out;   ///< where the parsed pin lands
    embed_u8 *level_out; ///< where the parsed level lands
} GpioParseArgs;

/** @brief Where a report is written. */
typedef struct
{
    char *out;     ///< where the JSON lands
    embed_u32 cap; ///< how much room it has
} GpioOutArgs;

/**
 * @brief The pin map and its HTTP surface.
 *
 * A caller sets the members a call takes, invokes it through ::GpioMap, and reads the outcome off
 * the same handle. The pin table is the caller's.
 *
 * @var GpioMapVars::args
 *                               the pin table a call walks, and the pin it names
 * @var GpioMapVars::parse_args
 *                               the request body a set parses, and where its fields land
 * @var GpioMapVars::out_args
 *                               where a report is written
 * @var GpioMapVars::ok
 *                               a call's true/false outcome
 * @var GpioMapVars::text
 *                               the direction name a lookup reports
 * @var GpioMapVars::n
 *                               bytes a report wrote, or < 0 when it did not fit
 * @var GpioMapNs::dir_name
 *                             the wire name for a direction
 * @var GpioMapNs::json
 *                             serialize the pin table
 * @var GpioMapNs::parse_set
 *                             parse a set request into its pin and level
 * @var GpioMapNs::is_output
 *                             whether the named pin is configured as an output
 * @var GpioMapNs::begin_pins
 *                             drive every pin in the table to its configured direction
 * @var GpioMapNs::sample
 *                             read every input pin's level back into the table
 * @var GpioMapNs::write
 *                             drive one output pin
 * @var GpioMapNs::begin
 *                             install the map's route and arm its pins
 *
 * No storage member: the pin table is the caller's and the pins themselves live in the part.
 */
typedef struct
{
    GpioArgs args;
    GpioParseArgs parse_args;
    GpioOutArgs out_args;
    embed_bool ok;
    const char *text;
    embed_i32 n;
} GpioMapVars;

/** @brief The operands and the outcome. */
extern GpioMapVars GpioMapV;

/** @brief The entries. */
typedef struct
{
    void (*const dir_name)(const embed_u8 *work);
    void (*const json)(const embed_u8 *work);
    void (*const parse_set)(const embed_u8 *work);
    void (*const is_output)(const embed_u8 *work);
    void (*const begin_pins)(const embed_u8 *work);
    void (*const sample)(const embed_u8 *work);
    void (*const write)(const embed_u8 *work);
    void (*const begin)(const embed_u8 *work);
} GpioMapNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in GpioMapV, or a region of the borrow at a fixed offset.
void protocore_gpio_map_dir_name(const embed_u8 *work);
void protocore_gpio_map_json(const embed_u8 *work);
void protocore_gpio_map_parse_set(const embed_u8 *work);
void protocore_gpio_map_is_output(const embed_u8 *work);
void protocore_gpio_map_begin_pins(const embed_u8 *work);
void protocore_gpio_map_sample(const embed_u8 *work);
void protocore_gpio_map_write(const embed_u8 *work);
void protocore_gpio_map_begin(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `GpioMap.dir_name(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const GpioMapNs GpioMap __attribute__((unused)) = {
    .dir_name = protocore_gpio_map_dir_name,
    .json = protocore_gpio_map_json,
    .parse_set = protocore_gpio_map_parse_set,
    .is_output = protocore_gpio_map_is_output,
    .begin_pins = protocore_gpio_map_begin_pins,
    .sample = protocore_gpio_map_sample,
    .write = protocore_gpio_map_write,
    .begin = protocore_gpio_map_begin,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GPIO_MAP

#endif // PROTOCORE_GPIO_MAP_H
