// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// Reports the size of a listener row, and of the listener pool, at one worker count.
//
// The event queue of a listener row exists only when PROTOCORE_WORKER_COUNT == 1. At N > 1 an event
// goes to the queue of the worker that owns its connection.
//
// The script run.sh builds this once for each worker count, and gives -DPROTOCORE_WORKER_COUNT.

#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#include "network_drivers/transport/tcp/common/common.h" // Listener, listener_pool
#include "network_drivers/transport/tcp/server/server.h"
#include "protocore_config.h"

int main(void)
{
    // What the queue would cost, from the header constants.
    const unsigned long would_cost = (unsigned long)EVT_QUEUE_DEPTH * sizeof(TcpEvt) * (unsigned long)MAX_LISTENERS;
    const unsigned long workers =
        (unsigned long)EVT_QUEUE_DEPTH * sizeof(TcpEvt) * (unsigned long)PROTOCORE_WORKER_COUNT;

    // What it actually costs, measured off the struct the guard edits.
    const unsigned long row = (unsigned long)sizeof(Listener);
    const unsigned long pool = (unsigned long)sizeof(listener_pool);

    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("PROTOCORE_WORKER_COUNT   ") - 1u),
                                                "PROTOCORE_WORKER_COUNT   "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((embed_i64)((int)PROTOCORE_WORKER_COUNT))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("MAX_LISTENERS            ") - 1u),
                                                "MAX_LISTENERS            "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((embed_i64)((int)MAX_LISTENERS))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("EVT_QUEUE_DEPTH          ") - 1u),
                                                "EVT_QUEUE_DEPTH          "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((embed_i64)((int)EVT_QUEUE_DEPTH))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("sizeof(TcpEvt)           ") - 1u),
                                                "sizeof(TcpEvt)           "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((embed_i64)((int)sizeof(TcpEvt)))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("sizeof(EvtType)          ") - 1u),
                                                "sizeof(EvtType)          "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((embed_i64)((int)sizeof(EvtType)))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("sizeof(ConnState)        ") - 1u),
                                                "sizeof(ConnState)        "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((embed_i64)((int)sizeof(ConnState)))}, 1u);
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("sizeof(Listener)         ") - 1u), "sizeof(Listener)         "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" bytes   <- measured\n") - 1u), " bytes   <- measured\n"},
            MMGR_END},
        (const mmgr_fval[]){MMGR_VU64((embed_u64)(row))}, 1u);
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("sizeof(listener_pool)    ") - 1u), "sizeof(listener_pool)    "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" bytes   <- measured\n") - 1u), " bytes   <- measured\n"},
            MMGR_END},
        (const mmgr_fval[]){MMGR_VU64((embed_u64)(pool))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("queue would cost         ") - 1u),
                                                "queue would cost         "},
                                               MMGR_U64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" bytes\n") - 1u), " bytes\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VU64((embed_u64)(would_cost))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("per-worker queues        ") - 1u),
                                                "per-worker queues        "},
                                               MMGR_U64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" bytes\n") - 1u), " bytes\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VU64((embed_u64)(workers))}, 1u);
#if PROTOCORE_WORKER_COUNT > 1
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u,
             (embed_u16)(sizeof("verdict                  listener queues GUARDED OUT: pool is ") - 1u),
             "verdict                  listener queues GUARDED OUT: pool is "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(", not ") - 1u), ", not "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
            MMGR_END},
        (const mmgr_fval[]){MMGR_VU64((embed_u64)(pool)), MMGR_VU64((embed_u64)(pool + would_cost))}, 2u);
#else
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u,
             (embed_u16)(sizeof("verdict                  listener queues PRESENT: the only path an event takes\n") -
                         1u),
             "verdict                  listener queues PRESENT: the only path an event takes\n"},
            MMGR_END},
        EMBED_NULL, 0u);
#endif
    return 0;
}
