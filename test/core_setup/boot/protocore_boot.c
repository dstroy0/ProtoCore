// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocore_boot.c
 * @brief The reset handler's loops. See protocore_boot.h.
 */

#include "test/core_setup/boot/protocore_boot.h"

void protocore_boot_init_memory(const protocore_boot_regions *r)
{
    if (!r)
    {
        return;
    }
    if (r->data_load && r->data_run)
    {
        for (embed_u32 i = 0; i < r->data_words; ++i)
        {
            r->data_run[i] = r->data_load[i];
        }
    }
    if (r->bss)
    {
        for (embed_u32 i = 0; i < r->bss_words; ++i)
        {
            r->bss[i] = 0u;
        }
    }
}

embed_u32 protocore_boot_paint_stack(embed_u32 *stack_low, embed_u32 stack_words)
{
    embed_u32 frame;
    const embed_address ceiling = (embed_address)&frame;

    if (!stack_low)
    {
        return 0u;
    }
    embed_u32 n = 0;
    while (n < stack_words && (embed_address)&stack_low[n] < ceiling)
    {
        stack_low[n] = PROTOCORE_BOOT_STACK_PAINT;
        ++n;
    }
    return n;
}

embed_u32 protocore_boot_stack_unused(const embed_u32 *stack_low, embed_u32 stack_words)
{
    if (!stack_low)
    {
        return 0u;
    }
    embed_u32 n = 0;
    while (n < stack_words && stack_low[n] == PROTOCORE_BOOT_STACK_PAINT)
    {
        ++n;
    }
    return n << 2;
}
