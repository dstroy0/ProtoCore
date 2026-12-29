// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The lock of the vendor for the clock and reset registers, as test_crypto_reset.c models it.

#ifndef TEST_ESP_PERIPH_CTRL_H
#define TEST_ESP_PERIPH_CTRL_H

void counted_periph_rcc_enter(void);
void counted_periph_rcc_exit(void);
#define periph_rcc_enter() counted_periph_rcc_enter()
#define periph_rcc_exit() counted_periph_rcc_exit()

#endif // TEST_ESP_PERIPH_CTRL_H
