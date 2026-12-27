// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// FreeRTOS queue mock for native host builds

#pragma once
#include "FreeRTOS.h"
#include "memoria_operor/memoria_operor.h"

inline QueueHandle_t xQueueCreate(embed_u32, embed_word)
{
    return (void *)1;
}

// Test hook: force the next xQueueCreateStatic() call to report failure. Models the real
// FreeRTOS case a caller (listener_add/listener_add_dynamic) guards against, even though a
// statically-allocated queue cannot actually fail to construct. Auto-clears after one use.
inline embed_bool &mock_queue_create_fail_once()
{
    static embed_bool v = EMBED_FALSE;
    return v;
}
inline QueueHandle_t xQueueCreateStatic(embed_u32, embed_word, embed_u8 *, StaticQueue_t *)
{
    if (mock_queue_create_fail_once())
    {
        mock_queue_create_fail_once() = EMBED_FALSE;
        return EMBED_NULL;
    }
    return (void *)1;
}
// Test hook: force the next xQueueSend() call to report a full queue. Models the real
// FreeRTOS "queue full" case (the application isn't draining Session.tick() fast enough)
// so a caller's fallback path (defer-drop, etc.) is host-testable. Auto-clears after one use.
inline embed_bool &mock_queue_send_fail_once()
{
    static embed_bool v = EMBED_FALSE;
    return v;
}
inline int xQueueSend(QueueHandle_t, const void *, embed_u32)
{
    if (mock_queue_send_fail_once())
    {
        mock_queue_send_fail_once() = EMBED_FALSE;
        return pdFALSE;
    }
    return pdTRUE;
}

// ---------------------------------------------------------------------------
// Programmable staged-event buffer - for testing the event-dispatch path.
//
// Call queue_stage_raw(item, size) before Session.tick().  xQueueReceive
// drains staged items FIFO, then returns pdFALSE when empty, matching
// real FreeRTOS behavior.
//
// Uses the inline function-local-static trick (C++11 §3.2) so all
// translation units in one test binary share a single buffer instance.
// Call queue_stage_reset() in setUp() to guarantee a clean state.
// ---------------------------------------------------------------------------

struct _QueueStageBuf
{
    embed_u8 items[16][32]; // up to 16 events, each ≤ 32 bytes
    int item_sz[16];
    int count;
    int idx;
};

inline _QueueStageBuf &_queue_stage_buf()
{
    static _QueueStageBuf b; // zero-initialized (static storage duration)
    return b;
}

inline void queue_stage_raw(const void *item, int sz)
{
    _QueueStageBuf &b = _queue_stage_buf();
    if (sz > 0 && sz <= 32 && b.count < 16)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b.items[b.count]), .src = (item), .bytes = ((embed_word)sz));
        b.item_sz[b.count] = sz;
        b.count++;
    }
}

inline void queue_stage_reset()
{
    _QueueStageBuf &b = _queue_stage_buf();
    b.count = 0;
    b.idx = 0;
}

inline int xQueueReceive(QueueHandle_t, void *buf, embed_u32)
{
    _QueueStageBuf &b = _queue_stage_buf();
    if (b.idx < b.count)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (b.items[b.idx]),
                   .bytes = ((embed_word)b.item_sz[b.idx]));
        b.idx++;
        return pdTRUE;
    }
    return pdFALSE;
}

inline void vQueueDelete(QueueHandle_t)
{
}
