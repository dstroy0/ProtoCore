// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A consumer of the converted protostr module, in its own TU. Linked against
// src/cellularum_laboro/cellularum_laboro.h.c and disassembled, it shows whether cellul.eq() is a direct call under LTO
// and an indirect one without it, and whether the ci literal folds back through the struct.

#include "cellularum_laboro/cellularum_laboro.h"

volatile unsigned char str_sink = 0;

void app_main(void);
void app_main(void)
{
    str_sink = (unsigned char)EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = "Content-Length", .other = "content-length",
                                         .cap = 15u, .ci = EMBED_TRUE);
}
