// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A consumer of the converted swar module, in its own TU. This is the shape that matters for the
// access layer: the lane tests inside a caller's word loop, which is what base64's classifier does.
// Linked against src/shared/swar.c and disassembled, it shows whether the members inline
// into the loop under LTO or cost an indirect call per lane test.

#include "verbum_scrutor/verbum_scrutor.h"

static char buf[64] __attribute__((aligned(8)));
volatile unsigned long swar_sink = 0;

void app_main(void);
void app_main(void)
{
    unsigned long n = 0;
    for (embed_word i = 0; i + MMGR_SWAR_BYTES <= EMBED_SIZEOF(buf); i += MMGR_SWAR_BYTES)
    {
        embed_word w = swar.load_al(buf + i);
        embed_word m = swar.ge(w, 'a') & swar.le(w, 'z');
        if (m != 0)
        {
            n += swar.zero_lane(m);
        }
    }
    swar_sink = n;
}
