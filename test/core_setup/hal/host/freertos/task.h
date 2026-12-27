#pragma once

#include "ports/host/host_os.h" // the wait of the host
// Host mock for freertos/task.h, paired with the FreeRTOS.h / queue.h mocks. The transport's
// tcpip-thread self-detection (TaskHandle_t / xTaskGetCurrentTaskHandle, used by protocore_tcp_marshal)
// is compiled only inside ARDUINO-guarded code. Thus on the host this header just has to resolve the
// #include; the type + stub are provided for completeness so any future host reference still links.
#include "freertos/FreeRTOS.h"

typedef void *TaskHandle_t;

static inline TaskHandle_t xTaskGetCurrentTaskHandle(void)
{
    return (TaskHandle_t)0;
}

// The task and tick surface the performance_benching device sketches name. Thus their sources compile
// on the host. A tick is a millisecond, matching CONFIG_FREERTOS_HZ=1000 on the rig.
typedef embed_u32 TickType_t;
typedef int BaseType_t;
typedef void (*TaskFunction_t)(void *);

#define portTICK_PERIOD_MS 1u

/// Sleep the ticks asked for. A caller that paces itself is pacing here too. Thus a test measuring an
/// interval measures the one the device would take and not zero.
static inline void vTaskDelay(TickType_t ticks)
{
    protocore_platform_wait_ms(ticks);
}

/// Record nothing and run nothing; the task body is entered only on silicon.
static inline BaseType_t xTaskCreatePinnedToCore(TaskFunction_t fn, const char *name, embed_u32 stack_depth, void *arg,
                                                 unsigned priority, TaskHandle_t *created, BaseType_t core_id)
{
    (void)fn;
    (void)name;
    (void)stack_depth;
    (void)arg;
    (void)priority;
    (void)core_id;
    if (created)
    {
        *created = (TaskHandle_t)0;
    }
    return pdTRUE;
}
