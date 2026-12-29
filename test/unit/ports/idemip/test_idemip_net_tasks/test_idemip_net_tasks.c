// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The calls of other tasks into the stack task of the idemIP adapter. Here each task is a thread of its own. The stack
// task runs its own loop, and each caller posts its calls and waits, as on a target with a scheduler.
#include "memoria_operor/memoria_operor.h"
#include "ports/idemip/idemip_net.h" // protocore_net_start
#include "protocore_net_host.h"

#include <pthread.h>
#include <unity.h>

#define CALLERS 4u
#define TURNS 400u
#define TASKS (CALLERS + 2u) // the callers, the stack task and the thread of the cases

// One task: its thread, and its count of notifications with the lock of that count.
typedef struct
{
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t told;
    embed_u32 count;
    protocore_platform_task_fn fn;
    void *arg;
} Task;

static Task g_tasks[TASKS];
static embed_u32 g_used = 1u; // the first entry is the thread of the cases
static __thread Task *t_self;
static __thread embed_bool t_polls; // a wait with no limit ends early in this thread
static embed_atomic_u32 g_unknown;  // a notification went to a handle that names no task

static Task *self(void)
{
    if (t_self == EMBED_NULL)
    {
        t_self = &g_tasks[0];
    }
    return t_self;
}

static void *task_main(void *arg)
{
    t_self = (Task *)arg;
    t_self->fn(t_self->arg);
    return EMBED_NULL;
}

static void tasks_ready(void)
{
    static embed_bool ready;
    for (unsigned at = 0u; at < TASKS && !ready; at++)
    {
        TEST_ASSERT_EQUAL_INT(0, pthread_mutex_init(&g_tasks[at].lock, EMBED_NULL));
        TEST_ASSERT_EQUAL_INT(0, pthread_cond_init(&g_tasks[at].told, EMBED_NULL));
    }
    ready = EMBED_TRUE;
}

int protocore_platform_task_start(protocore_platform_task_fn fn, const char *name, embed_u32 stack, void *arg, int prio,
                                  protocore_platform_task *out, int core)
{
    (void)name;
    (void)stack;
    (void)prio;
    (void)core;
    TEST_ASSERT_TRUE(g_used < TASKS);
    Task *const task = &g_tasks[g_used];
    g_used++;
    task->fn = fn;
    task->arg = arg;
    task->count = 0u;
    if (out != EMBED_NULL)
    {
        *out = task;
    }
    return pthread_create(&task->thread, EMBED_NULL, task_main, task) == 0 ? PROTOCORE_PLATFORM_PASS
                                                                           : PROTOCORE_PLATFORM_FALSE;
}

void protocore_platform_task_notify(protocore_platform_task to)
{
    for (unsigned at = 0u; at < TASKS; at++)
    {
        if (to == &g_tasks[at])
        {
            pthread_mutex_lock(&g_tasks[at].lock);
            g_tasks[at].count++;
            pthread_cond_signal(&g_tasks[at].told);
            pthread_mutex_unlock(&g_tasks[at].lock);
            return;
        }
    }
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &g_unknown, .value = 1u);
}

// The count of the task, as ulTaskNotifyTake gives it: the wait ends at a notification or after @p ticks milliseconds.
// A wait with no limit can end early on a kernel. In a thread that polls it always does. Thus such a caller
// looks at its call at each moment, also between the end of the call and the notification for it.
embed_u32 protocore_platform_task_wait(int clear, embed_u32 ticks)
{
    Task *const task = self();
    struct timespec until;
    (void)clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += (time_t)(ticks / 1000u); // with no limit, 49 days
    until.tv_nsec += (long)(ticks % 1000u) * 1000000L;
    if (until.tv_nsec >= 1000000000L)
    {
        until.tv_sec += 1;
        until.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&task->lock);
    int ended = (t_polls && ticks == PROTOCORE_PLATFORM_WAIT_FOREVER) ? 1 : 0;
    while (task->count == 0u && ended == 0)
    {
        ended = pthread_cond_timedwait(&task->told, &task->lock, &until);
    }
    const embed_u32 count = task->count;
    task->count = (clear != 0 || count == 0u) ? 0u : count - 1u;
    pthread_mutex_unlock(&task->lock);
    return count;
}

protocore_platform_task protocore_platform_task_self(void)
{
    return self();
}

void setUp(void)
{
    tasks_ready();
    TEST_ASSERT_TRUE(protocore_net_start());
    TEST_ASSERT_FALSE(protocore_net_in_stack_context()); // the stack task runs, and this thread is not it
}

void tearDown(void)
{
    TEST_ASSERT_EQUAL_UINT32(0u, EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &g_unknown));
}

// One call: the first member is the record of the marshal, as in each caller of the library.
typedef struct
{
    protocore_net_call base;
    embed_u32 value;
    embed_u32 events; ///< the notifications of another source, which come while the caller waits
    embed_bool in_stack;
} Work;

// No lock: only the stack task runs a call, one after the other. Thus it alone reads and writes these.
static embed_u32 g_sum;
static embed_u32 g_calls;

static protocore_net_err work_run(protocore_net_call *base)
{
    Work *const work = (Work *)base;
    work->in_stack = (embed_bool)(protocore_net_in_stack_context() != 0);
    g_sum += work->value;
    g_calls++;
    for (embed_u32 at = 0u; at < work->events; at++)
    {
        protocore_platform_task_notify(base->caller);
    }
    return (protocore_net_err)(work->value % 7u);
}

typedef struct
{
    embed_u32 first;
    embed_u32 good;
} Caller;

// Each call is a local, and its octets change as soon as the marshal returns. Thus the stack task must not read the
// call behind that point.
static void *caller_main(void *arg)
{
    Caller *const caller = (Caller *)arg;
    t_self = &g_tasks[2u + caller->first];
    t_polls = EMBED_TRUE;
    for (embed_u32 turn = 0u; turn < TURNS; turn++)
    {
        Work work = {.value = caller->first + turn};
        const protocore_net_err result = protocore_net_call_marshal(work_run, &work.base);
        caller->good += (result == (protocore_net_err)(work.value % 7u) && work.in_stack) ? 1u : 0u;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &work, .val = 0xA5u, .bytes = EMBED_SIZEOF(work));
    }
    return EMBED_NULL;
}

// More callers than the ring has entries. Each call runs one time in the stack task, no two run at one time, and each
// caller gets the result of its own call.
void test_the_calls_of_more_tasks(void)
{
    pthread_t threads[CALLERS];
    Caller callers[CALLERS] = {0};
    embed_u32 sum = 0u;
    Work before = {.value = 0u};
    (void)protocore_net_call_marshal(work_run, &before.base);
    g_sum = 0u; // the stack task is behind the call above, and no other call runs
    g_calls = 0u;
    for (embed_u32 at = 0u; at < CALLERS; at++)
    {
        callers[at].first = at;
        TEST_ASSERT_EQUAL_INT(0, pthread_create(&threads[at], EMBED_NULL, caller_main, &callers[at]));
        sum += TURNS * at + TURNS * (TURNS - 1u) / 2u;
    }
    for (embed_u32 at = 0u; at < CALLERS; at++)
    {
        TEST_ASSERT_EQUAL_INT(0, pthread_join(threads[at], EMBED_NULL));
        TEST_ASSERT_EQUAL_UINT32(TURNS, callers[at].good);
    }
    TEST_ASSERT_EQUAL_UINT32(CALLERS * TURNS, g_calls);
    TEST_ASSERT_EQUAL_UINT32(sum, g_sum);
}

// A notification of another source comes while the caller waits for its call. The caller still finds it later.
void test_a_wait_for_a_call_loses_no_event(void)
{
    for (embed_u32 events = 0u; events < 3u; events++)
    {
        while (protocore_platform_task_wait(1, 20u) != 0u) // the notification of an earlier call
        {
        }
        Work work = {.value = events, .events = events};
        TEST_ASSERT_EQUAL_INT((int)events, (int)protocore_net_call_marshal(work_run, &work.base));
        const embed_u32 left = protocore_platform_task_wait(1, 20u);
        TEST_ASSERT_TRUE_MESSAGE(events == 0u || left > 0u, "the event is lost");
    }
}

// The notification of the link driver starts a pass. A call with no function or no record gets an error.
void test_the_edges_of_the_marshal(void)
{
    Work work = {.value = 3u};
    protocore_net_link_notify();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_call_marshal(EMBED_NULL, &work.base));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_call_marshal(work_run, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(3, (int)protocore_net_call_marshal(work_run, &work.base));
    TEST_ASSERT_TRUE(protocore_net_start()); // a second start changes nothing
}
