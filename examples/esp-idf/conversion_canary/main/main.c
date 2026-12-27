// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief Compile and link the library on the target, from C.
 *
 * Touches a converted module through its namespace struct. Thus the struct is instantiated, the entry
 * points are reached, and the linker has to resolve them. Then prints what it read back.
 *
 * Add a line per module as the conversion reaches it.
 */

#include "protocore.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#if PROTOCORE_ENABLE_RADIO_POWER
#include "network_drivers/physical/radio_power/radio_power.h"
#endif

void app_main(void);
void app_main(void)
{
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("pc: conversion canary\n") - 1u),
                                                "pc: conversion canary\n"},
                                               MMGR_END},
                          EMBED_NULL, 0u);

#if PROTOCORE_ENABLE_RADIO_POWER
    // Radio is the module's whole footprint in the symbol space. Reaching it through the struct is
    // what makes the linker resolve the entry points behind it.
    Radio.power();
    Radio.busy_hold();
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("pc: radio modem-sleep ") - 1u),
                                                "pc: radio modem-sleep "},
                                               MMGR_STR,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VSTR((const char *)(Radio.ps_name(Radio.ps_mode())))}, 1u);
    Radio.busy_release();
#endif
}
