// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file gpio_map.c
 * @brief GPIO pin-mapper direction names, JSON serializer, control parser, and
 *        the digital read / write helpers.
 *
 * The serializer and the `pin=&level=` parser are pure (host-tested). The digital
 * I/O goes through the board profile's protocore_platform_gpio_* where a pin seam exists
 * and is a no-op where there is none. No server dependency lives here.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_GPIO_MAP

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/clock/clock.h" // protocore_millis()
#include "server/signaling/gpio_map/gpio_map.h"

#include "numeros_scribo/numeros_scribo.h"

EMBED_BEGIN_DECLS

// The wire name for a direction. Thus the serializer names one, and does not call back through its own
// handle.
static const char *dir_name_of(protocore_gpio_dir dir)
{
    switch (dir)
    {
    case PROTOCORE_GPIO_DIR_IN:
        return "in";
    case PROTOCORE_GPIO_DIR_IN_PULLUP:
        return "in_pullup";
    case PROTOCORE_GPIO_DIR_IN_PULLDOWN:
        return "in_pulldown";
    case PROTOCORE_GPIO_DIR_OUT:
        return "out";
    default:
        return "in";
    }
}

void protocore_gpio_map_dir_name(const embed_u8 *work)
{
    (void)work;
    GpioMapV.text = dir_name_of(GpioMapV.args.dir);
}

// The document is three frames: the object that opens the array, one object per pin, and the
// close. The comma between pins is the first field of the pin frame. Thus each pin is one append.
// The item index selects it, and !!i is 0 or 1. Thus the separator is a table read with no test.
static const char *const PROTOCORE_JSON_SEP[2] = {"", ","};

static const mmgr_field GPIO_OPEN[] = {{MMGR_FK_LIT, 0, 9, "{\"pins\":["}, MMGR_END};
static const mmgr_field GPIO_PIN[] = {
    MMGR_STR,                           // "," from the second pin on
    {MMGR_FK_LIT, 0, 7, "{\"pin\":"},   //
    MMGR_U32,                           // pin number
    {MMGR_FK_LIT, 0, 9, ",\"label\":"}, //
    MMGR_JSON,                          // label, quoted and escaped
    {MMGR_FK_LIT, 0, 7, ",\"dir\":"},   //
    MMGR_JSON,                          // direction name
    {MMGR_FK_LIT, 0, 9, ",\"level\":"}, //
    MMGR_U32,                           // 0 or 1
    {MMGR_FK_LIT, 0, 1, "}"},           //
    MMGR_END,
};
static const mmgr_field GPIO_CLOSE[] = {{MMGR_FK_LIT, 0, 2, "]}"}, MMGR_END};

void protocore_gpio_map_json(const embed_u8 *work)
{
    (void)work;
    const protocore_gpio_pin *pins = GpioMapV.args.pins;
    const embed_u8 count = GpioMapV.args.count;
    char *out = GpioMapV.out_args.out;
    const embed_u32 cap = GpioMapV.out_args.cap;

    if (!out || cap == 0)
    {
        GpioMapV.n = -1;
        return;
    }
    out[0] = '\0';
    if (!pins)
    {
        GpioMapV.n = -1;
        return;
    }
    if (EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap, .spec = GPIO_OPEN, .vals = EMBED_NULL,
                   .nvals = 0) == 0)
    {
        GpioMapV.n = -1;
        return;
    }
    for (embed_u8 i = 0; i < count; i++)
    {
        const protocore_gpio_pin *p = &pins[i];
        if (EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap, .spec = GPIO_PIN,
                       .vals = (const mmgr_fval[]){MMGR_VSTR(PROTOCORE_JSON_SEP[!!i]), MMGR_VU32((embed_u32)p->pin),
                                                   MMGR_VJSON(p->label), MMGR_VJSON(dir_name_of(p->dir)),
                                                   MMGR_VU32((embed_u32)(!!p->level))},
                       .nvals = 5) == 0)
        {
            GpioMapV.n = -1;
            return;
        }
    }
    // A document always carries its two braces. Thus a write of 0 means that the close does not fit.
    const embed_i32 written = (embed_i32)EMBED_CALL(numer.append, NumerosCfg, .out = out, .cap = cap,
                                                    .spec = GPIO_CLOSE, .vals = EMBED_NULL, .nvals = 0);
    GpioMapV.n = (written == 0) ? -1 : written;
}

// Read the decimal integer that follows "name=" in a form-encoded body. Returns
// false if the field is absent or has no digits.
static embed_bool form_field_uint(const char *body, embed_word len, const char *name, unsigned *out)
{
    const embed_word nlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = len + 1);
    embed_word from = 0;
    while (from + nlen < len)
    {
        const char *const hit = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = body + from, .cap = len - from,
                                           .other = name, .other_cap = nlen, .other_len = nlen);
        if (!hit)
        {
            return EMBED_FALSE;
        }
        const embed_word i =
            (embed_word)(hit - body); // Explicit cast: hit is inside body, thus the difference is not negative
        from = i + 1u;
        if (i + nlen >= len || (i != 0 && body[i - 1] != '&') || body[i + nlen] != '=')
        {
            continue;
        }
        const embed_word j = i + nlen + 1;
        const embed_word run =
            EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = body + j, .cap = len - j, .other = "0123456789");
        if (run == 0u)
        {
            return EMBED_FALSE;
        }
        unsigned v = 0;
        // Each digit is a step of the decimal value. Thus this loop reads one byte per step.
        for (embed_word k = j; k < j + run; k++)
        {
            const unsigned d = (unsigned)(body[k] - '0');
            // The test of the bound comes before the multiply. Thus the accumulator never wraps.
            const unsigned uint_max = (unsigned)-1;
            if (v > (uint_max - d) / 10u)
            {
                return EMBED_FALSE;
            }
            v = v * 10u + d;
        }
        *out = v;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

void protocore_gpio_map_parse_set(const embed_u8 *work)
{
    (void)work;
    const char *body = GpioMapV.parse_args.body;
    const embed_word len = GpioMapV.parse_args.len;
    embed_u8 *pin = GpioMapV.parse_args.pin_out;
    embed_u8 *level = GpioMapV.parse_args.level_out;

    if (!body || !pin || !level)
    {
        GpioMapV.ok = EMBED_FALSE;
        return;
    }
    unsigned p;
    unsigned l;
    if (!form_field_uint(body, len, "pin", &p) || !form_field_uint(body, len, "level", &l))
    {
        GpioMapV.ok = EMBED_FALSE;
        return;
    }
    // The field is a embed_u8. Thus a larger value has no pin to name. Narrowing it would deliver a
    // different pin, one the table may well declare an output.
    if (p > 0xFFu)
    {
        GpioMapV.ok = EMBED_FALSE;
        return;
    }
    *pin = (embed_u8)p;
    *level = l ? 1 : 0;
    GpioMapV.ok = EMBED_TRUE;
}

void protocore_gpio_map_is_output(const embed_u8 *work)
{
    (void)work;
    const protocore_gpio_pin *pins = GpioMapV.args.pins;
    const embed_u8 count = GpioMapV.args.count;
    const embed_u8 pin = GpioMapV.args.pin;

    if (!pins)
    {
        GpioMapV.ok = EMBED_FALSE;
        return;
    }
    for (embed_u8 i = 0; i < count; i++)
    {
        if (pins[i].pin == pin && pins[i].dir == PROTOCORE_GPIO_DIR_OUT)
        {
            GpioMapV.ok = EMBED_TRUE;
            return;
        }
    }
    GpioMapV.ok = EMBED_FALSE;
}

#if PROTOCORE_HAS_GPIO

void protocore_gpio_map_begin_pins(const embed_u8 *work)
{
    (void)work;
    const protocore_gpio_pin *pins = GpioMapV.args.pins;
    const embed_u8 count = GpioMapV.args.count;

    if (!pins)
    {
        return;
    }
    for (embed_u8 i = 0; i < count; i++)
    {
        // The case label is this enum; the argument is the board profile's own pin-mode number.
        switch (pins[i].dir)
        {
        case PROTOCORE_GPIO_DIR_OUT:
            protocore_platform_gpio_mode((pins[i].pin), PROTOCORE_GPIO_OUT);
            break;
        case PROTOCORE_GPIO_DIR_IN_PULLUP:
            protocore_platform_gpio_mode((pins[i].pin), PROTOCORE_GPIO_IN_PULLUP);
            break;
        case PROTOCORE_GPIO_DIR_IN_PULLDOWN:
            protocore_platform_gpio_mode((pins[i].pin), PROTOCORE_GPIO_IN_PULLDOWN);
            break;
        default:
            protocore_platform_gpio_mode((pins[i].pin), PROTOCORE_GPIO_IN);
            break;
        }
    }
}

void protocore_gpio_map_sample(const embed_u8 *work)
{
    (void)work;
    protocore_gpio_pin *pins = GpioMapV.args.pins_rw;
    const embed_u8 count = GpioMapV.args.count;

    if (!pins)
    {
        return;
    }
    for (embed_u8 i = 0; i < count; i++)
    {
        pins[i].level = (embed_u8)(protocore_platform_gpio_read(pins[i].pin) ? 1 : 0);
    }
}

// level indexes this, and !!level is 0 or 1. Thus the selection is a table read with no test.
static const embed_u8 PROTOCORE_GPIO_LEVEL[2] = {PROTOCORE_GPIO_LOW, PROTOCORE_GPIO_HIGH};

void protocore_gpio_map_write(const embed_u8 *work)
{
    (void)work;
    const embed_u8 pin = GpioMapV.args.pin;
    const embed_u8 level = GpioMapV.args.level;

    protocore_platform_gpio_write(pin, PROTOCORE_GPIO_LEVEL[!!level]);
}

#else // no pin seam

void protocore_gpio_map_begin_pins(const embed_u8 *work)
{
    (void)work;
    const protocore_gpio_pin *pins = GpioMapV.args.pins;
    const embed_u8 count = GpioMapV.args.count;

    (void)pins;
    (void)count;
}

void protocore_gpio_map_sample(const embed_u8 *work)
{
    (void)work;
    protocore_gpio_pin *pins = GpioMapV.args.pins_rw;
    const embed_u8 count = GpioMapV.args.count;

    (void)pins;
    (void)count;
}

void protocore_gpio_map_write(const embed_u8 *work)
{
    (void)work;
    const embed_u8 pin = GpioMapV.args.pin;
    const embed_u8 level = GpioMapV.args.level;

    (void)pin;
    (void)level;
}

#endif // PROTOCORE_HAS_GPIO

// The route installer is gpio_map_routes.c, in the gpio_map_routes directory beside this one. It is the arm with
// an HTTP surface. The table binds it here. Thus the whole surface is one initializer and not a runtime install.
//
// This stub is weak. Thus the pin core links on its own, and the host tests cover the serializer and the parser
// without the server. The route file overrides this stub in each build that has it.
__attribute__((weak)) void protocore_gpio_map_begin(const embed_u8 *work)
{
    (void)work;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
GpioMapVars GpioMapV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_GPIO_MAP
