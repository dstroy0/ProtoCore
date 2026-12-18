// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("PROTOCORE_WORKER_COUNT   ") - 1u),
                                                "PROTOCORE_WORKER_COUNT   "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((int64_t)((int)PROTOCORE_WORKER_COUNT))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("MAX_LISTENERS            ") - 1u),
                                                "MAX_LISTENERS            "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((int64_t)((int)MAX_LISTENERS))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("EVT_QUEUE_DEPTH          ") - 1u),
                                                "EVT_QUEUE_DEPTH          "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((int64_t)((int)EVT_QUEUE_DEPTH))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("sizeof(TcpEvt)           ") - 1u),
                                                "sizeof(TcpEvt)           "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((int64_t)((int)sizeof(TcpEvt)))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("sizeof(EvtType)          ") - 1u),
                                                "sizeof(EvtType)          "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((int64_t)((int)sizeof(EvtType)))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("sizeof(ConnState)        ") - 1u),
                                                "sizeof(ConnState)        "},
                                               MMGR_I64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VI64((int64_t)((int)sizeof(ConnState)))}, 1u);
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("sizeof(Listener)         ") - 1u), "sizeof(Listener)         "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" bytes   <- measured\n") - 1u), " bytes   <- measured\n"},
            MMGR_END},
        (const mmgr_fval[]){MMGR_VU64((uint64_t)(row))}, 1u);
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("sizeof(listener_pool)    ") - 1u), "sizeof(listener_pool)    "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" bytes   <- measured\n") - 1u), " bytes   <- measured\n"},
            MMGR_END},
        (const mmgr_fval[]){MMGR_VU64((uint64_t)(pool))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("queue would cost         ") - 1u),
                                                "queue would cost         "},
                                               MMGR_U64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" bytes\n") - 1u), " bytes\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VU64((uint64_t)(would_cost))}, 1u);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("per-worker queues        ") - 1u),
                                                "per-worker queues        "},
                                               MMGR_U64,
                                               {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" bytes\n") - 1u), " bytes\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VU64((uint64_t)(workers))}, 1u);
#if PROTOCORE_WORKER_COUNT > 1
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                              (uint16_t)(sizeof("verdict                  listener queues GUARDED OUT: pool is ") - 1u),
                              "verdict                  listener queues GUARDED OUT: pool is "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(", not ") - 1u), ", not "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                             MMGR_END},
        (const mmgr_fval[]){MMGR_VU64((uint64_t)(pool)), MMGR_VU64((uint64_t)(pool + would_cost))}, 2u);
#else
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u,
             (uint16_t)(sizeof("verdict                  listener queues PRESENT: the only path an event takes\n") -
                        1u),
             "verdict                  listener queues PRESENT: the only path an event takes\n"},
            MMGR_END},
        NULL, 0u);
#endif
    return 0;
}
