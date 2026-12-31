// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file worker.c
 * @brief Server worker identity - implementation.
 *
 * The id lives in thread-local storage so each worker task resolves its own
 * per-worker state with no lock and no shared lookup. The block is part of task
 * creation (no heap after begin()); an unbound context reads the zero default.
 */

#include "server/core/worker/worker.h"

#include "config/platform/platform.h" // the target's queues and tasks, under our names

// ---------------------------------------------------------------------------
// Worker identity
// ---------------------------------------------------------------------------
//
// Per-task worker id, for a genuine multi-worker build. Default 0: the user loop(), the stack
// task, and unit tests all read worker 0.
//
// The binding is a table keyed on the platform's own answer to "which execution context is running
// me", not a `_Thread_local`. Both reach the same place on an RTOS - the task's own storage - but a
// thread-local makes the compiler emit __emutls_get_address, and libgcc's emulated-TLS allocates
// each block with malloc and calls abort when it cannot. A build that owns no heap after boot
// cannot link that. Thus the identity is held here instead.
//
// One entry for each worker, and one for the ghost. The index is the worker, and the value is its context. Thus no two
// tasks claim one entry when they start together, and a worker that starts again takes the entry that it had. The value
// 0 is no context.
#define PROTOCORE_WORKER_BINDINGS (PROTOCORE_WORKER_COUNT + 1)

#if PROTOCORE_WORKER_COUNT != 1
static embed_atomic_uptr s_ctx[PROTOCORE_WORKER_BINDINGS];

static embed_address context_of(int id)
{
    return (embed_address)EMBED_CALL(embed_atomic_uptr_table.load, EmbedAtomicUptrLoadCfg, .word = &s_ctx[id]);
}
#endif

int protocore_worker_count(void)
{
    return PROTOCORE_WORKER_COUNT;
}

#if PROTOCORE_WORKER_COUNT != 1
int protocore_worker_self(void)
{
    const embed_address me = protocore_platform_context_id();
    for (int i = 0; i < PROTOCORE_WORKER_BINDINGS; i++)
    {
        if (context_of(i) == me)
        {
            return i;
        }
    }
    return 0;
}
#endif

void protocore_worker_set_self(int id)
{
#if PROTOCORE_WORKER_COUNT != 1
    const embed_address me = protocore_platform_context_id();
    for (int i = 0; i < PROTOCORE_WORKER_BINDINGS; i++)
    {
        if (context_of(i) == me)
        {
            EMBED_CALL(embed_atomic_uptr_table.store, EmbedAtomicUptrStoreCfg, .word = &s_ctx[i], .value = 0u);
        }
    }
    if (id >= 0 && id < PROTOCORE_WORKER_BINDINGS)
    {
        EMBED_CALL(embed_atomic_uptr_table.store, EmbedAtomicUptrStoreCfg, .word = &s_ctx[id], .value = me);
    }
#else
    (void)id; // one worker: each context is that worker
#endif
}

// ---------------------------------------------------------------------------
// Cellblocks
// ---------------------------------------------------------------------------

// The pools of the ghost: the library's own. Each context that no worker covers borrows from them. Each holds the sum
// that the enabled modules declare, or the size that a pin gives, in whole MMGR_ALIGN_BYTES. The temporary tier starts
// at the top of a cellblock and goes down. Thus a size that is not a whole number of words misaligns each temporary
// cell. A die with strict alignment then faults at the atomic store to the owner word of the cell.
#define PROTOCORE_ARENA_BYTES(sum_)                                                                                    \
    ((((embed_word)(sum_) + MMGR_ALIGN_BYTES) - 1u) / MMGR_ALIGN_BYTES * MMGR_ALIGN_BYTES)
EMBED_STATIC_ASSERT(PROTOCORE_PLAINTEXT_ARENA_SIZE >= PROTOCORE_WORKER_COUNT * PROTOCORE_PLAINTEXT_SCRATCH,
                    "PROTOCORE_PLAINTEXT_ARENA_SIZE must hold PROTOCORE_PLAINTEXT_SCRATCH for each worker");
PROTOCORE_POOL_STORAGE(ghost_plain, PROTOCORE_ARENA_BYTES(PROTOCORE_PLAINTEXT_ARENA_SIZE));
PROTOCORE_POOL_STORAGE(ghost_secure, PROTOCORE_ARENA_BYTES(PROTOCORE_SECURE_ARENA_SIZE));
LocusCarcerum(ghost_site, MMGR_MINIMUM_SECURITY(ghost_plain), MMGR_MAXIMUM_SECURITY(ghost_secure));

// What each worker slot borrows through. EMBED_NULL is the ghost's.
static const MinimumSecurityGuard *s_plain[PROTOCORE_WORKER_COUNT];
static const MaxSecurityGuard *s_secure[PROTOCORE_WORKER_COUNT];

void protocore_cellblocks_bind(int worker, const MinimumSecurityGuard *plain, const MaxSecurityGuard *secure)
{
    if (worker < 0 || worker >= PROTOCORE_WORKER_COUNT)
    {
        return;
    }
    s_plain[worker] = plain;
    s_secure[worker] = secure;
}

const MinimumSecurityGuard *protocore_plain_guard(void)
{
    const int w = protocore_worker_self();
    if (w < PROTOCORE_WORKER_COUNT && s_plain[w] != EMBED_NULL)
    {
        return s_plain[w];
    }
    return &ghost_site.ghost_plain;
}

const MaxSecurityGuard *protocore_secure_guard(void)
{
    const int w = protocore_worker_self();
    if (w < PROTOCORE_WORKER_COUNT && s_secure[w] != EMBED_NULL)
    {
        return s_secure[w];
    }
    return &ghost_site.ghost_secure;
}

// The owner table of the program, one owner for each tier of secrecy. No owner registers at run
// time, because the linker resolves each identity.
MMGR_OWNERS(PROTOCORE_OWNERS)

const CellOwner *protocore_plain_owner(void)
{
    return protocore_owner_plain;
}

const CellOwner *protocore_secure_owner(void)
{
    return protocore_owner_secure;
}

void *protocore_plain_persist_from(const MinimumSecurityGuard *cellblock, embed_word n)
{
    void *const p = cellblock->persistent_buf_alloc(n, protocore_plain_owner());
    if (p != EMBED_NULL)
    {
        mmgr_buf_zero(p, n);
    }
    return p;
}

void *protocore_plain_body_alloc(embed_word n)
{
    const MinimumSecurityGuard *const guard = protocore_plain_guard();
    const embed_word workers = guard == &ghost_site.ghost_plain ? PROTOCORE_WORKER_COUNT : 1u;
    const embed_word reserve = (workers * PROTOCORE_PLAINTEXT_SCRATCH) + PROTOCORE_CELL_COST;
    const embed_word free_octets = guard->buf_available();
    if (free_octets < reserve || n > free_octets - reserve)
    {
        return EMBED_NULL;
    }
    return guard->persistent_buf_alloc(n, protocore_plain_owner());
}

void *protocore_secure_persist_from(const MaxSecurityGuard *cellblock, embed_word n)
{
    void *const p = cellblock->persistent_buf_alloc(n, protocore_secure_owner());
    if (p != EMBED_NULL)
    {
        mmgr_buf_zero(p, n);
    }
    return p;
}

// ---------------------------------------------------------------------------
// Worker tasks
// ---------------------------------------------------------------------------

// Called by defer above its definition.
void protocore_workers_wake(const embed_u8 *work);

// Per-worker deferred-callback queues: app code on any task hands a {fn, arg} to
// the owning worker, which runs it in its own context (race-free push path).
typedef struct
{
    protocore_deferred_fn fn;
    void *arg;
} DeferCmd;

/**
 * @brief The workers' compile-time storage: the task handles and the deferred-callback queues.
 *
 * All of it BSS. Thus a worker costs no heap and nothing lands on a task stack.
 */
struct WorkerStorage
{
    protocore_platform_task tasks[PROTOCORE_WORKER_COUNT];           ///< one task handle per worker
    protocore_platform_queue dq[PROTOCORE_WORKER_COUNT];             ///< the deferred-callback queue handles
    protocore_platform_queue_ctrl dq_struct[PROTOCORE_WORKER_COUNT]; ///< their descriptors
    embed_u8 dq_storage[PROTOCORE_WORKER_COUNT]
                       [PROTOCORE_DEFER_QUEUE_DEPTH * EMBED_SIZEOF(DeferCmd)]; ///< their backing store
    protocore_worker_pump_fn pump; ///< what each worker runs every iteration
    embed_atomic_u32 run;          ///< cleared from another task to stop the loops
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define WORKER_OFF_CTX 0u
EMBED_STATIC_ASSERT(WORKER_OFF_CTX + EMBED_SIZEOF(struct WorkerStorage) <= PROTOCORE_WORKER_BORROW,
                    "PROTOCORE_WORKER_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define WORKER_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct WorkerStorage *)(const void *)((w) + WORKER_OFF_CTX),                          \
        default: (struct WorkerStorage *)(void *)((w) + WORKER_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_WORKER_BORROW persistent bytes
} WorkersOwnCtx;
static WorkersOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(worker_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_WORKER_BORROW));
LocusCarcerum(worker_span_site, MMGR_MINIMUM_SECURITY(worker_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_worker_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&worker_span_site.worker_span_cells, PROTOCORE_WORKER_BORROW);
    }
    return s_own.borrow;
}

// Each worker binds its id, then pumps until asked to stop. Between iterations it
// blocks on its task notification instead of free-running the poll: a producer
// (Tcp.listener->enqueue, protocore_defer) nudges it the moment work arrives. Thus events are
// serviced immediately and not on the next tick. The block still times out
// after PROTOCORE_WORKER_POLL_TICKS so the idle timeout sweep (check_timeouts) keeps
// reaping stale connections with no events in flight. Raising that knob now lowers
// idle wakeups without costing event latency. A nudge that races the pump is
// latched in the notify count. Thus the wait returns at once - no lost wake.
static void worker_task(void *arg)
{
    int id = (int)(embed_address)arg;
    protocore_worker_set_self(id);
    while (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg,
                      .word = &WORKER_CTX(protocore_worker_span())->run))
    {
        if (WORKER_CTX(protocore_worker_span())->pump)
        {
            WORKER_CTX(protocore_worker_span())->pump(id);
        }
        protocore_platform_task_wait(PROTOCORE_PLATFORM_OK,
                                     PROTOCORE_WORKER_POLL_TICKS); // wake on event, else idle-sweep timeout
    }
    protocore_worker_set_self(PROTOCORE_WORKER_NONE); // the kernel can give the handle of this task to another one
    WORKER_CTX(protocore_worker_span())->tasks[id] = EMBED_NULL;
    protocore_platform_task_stop(EMBED_NULL);
}

void protocore_workers_start(embed_u8 *work)
{
    if (EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &WORKER_CTX(work)->run))
    {
        return; // already running
    }
    WORKER_CTX(work)->pump = WorkersV.pump;
    for (int i = 0; i < PROTOCORE_WORKER_COUNT; i++)
    {
        if (!WORKER_CTX(work)->dq[i])
        {
            WORKER_CTX(work)->dq[i] =
                protocore_platform_queue_create(PROTOCORE_DEFER_QUEUE_DEPTH, EMBED_SIZEOF(DeferCmd),
                                                WORKER_CTX(work)->dq_storage[i], &WORKER_CTX(work)->dq_struct[i]);
        }
    }
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &WORKER_CTX(work)->run,
               .value = EMBED_TRUE);
    embed_bool started = EMBED_TRUE;
    int i = 0;
    while (i < PROTOCORE_WORKER_COUNT && started)
    {
        int core = (PROTOCORE_WORKER_CORE + i) % PROTOCORE_PLATFORM_CORES;
        started =
            (embed_bool)(protocore_platform_task_start(worker_task, "protocore_worker", PROTOCORE_WORKER_TASK_STACK,
                                                       (void *)(embed_address)i, PROTOCORE_WORKER_TASK_PRIORITY,
                                                       &WORKER_CTX(work)->tasks[i], core) == PROTOCORE_PLATFORM_PASS);
        i++;
    }
    // A task that did not start leaves the workers stopped. The tasks that started see the flag go down and end.
    // Thus handle() runs the pipeline in the loop of the caller, and the server does not wait on a worker that is not
    // there.
    if (!started)
    {
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &WORKER_CTX(work)->run,
                   .value = EMBED_FALSE);
    }
    WorkersV.ok = started;
}

void protocore_workers_defer(embed_u8 *work)
{
    WorkersV.ok = EMBED_FALSE;
    if (!WorkersV.defer_args.fn)
    {
        return;
    }
    if (WorkersV.worker_id < 0 || WorkersV.worker_id >= PROTOCORE_WORKER_COUNT ||
        !WORKER_CTX(work)->dq[WorkersV.worker_id])
    {
        return;
    }
    DeferCmd cmd = {WorkersV.defer_args.fn, WorkersV.defer_args.arg};
    if (protocore_platform_queue_send(WORKER_CTX(work)->dq[WorkersV.worker_id], &cmd, 0) != PROTOCORE_PLATFORM_OK)
    {
        return;
    }
    protocore_workers_wake(work); // run the callback now, not on the next idle sweep
    WorkersV.ok = EMBED_TRUE;
}

void protocore_workers_wake_id(int worker_id)
{
    if (worker_id < 0 || worker_id >= PROTOCORE_WORKER_COUNT)
    {
        return;
    }
    protocore_platform_task t = WORKER_CTX(protocore_worker_span())->tasks[worker_id];
    if (t)
    {
        protocore_platform_task_notify(t);
    }
}

void protocore_workers_wake(const embed_u8 *work)
{
    (void)work;
    protocore_workers_wake_id(WorkersV.worker_id);
}

void protocore_workers_run_deferred(embed_u8 *work)
{
    if (WorkersV.worker_id < 0 || WorkersV.worker_id >= PROTOCORE_WORKER_COUNT ||
        !WORKER_CTX(work)->dq[WorkersV.worker_id])
    {
        return;
    }
    DeferCmd cmd;
    while (protocore_platform_queue_recv(WORKER_CTX(work)->dq[WorkersV.worker_id], &cmd, 0) == PROTOCORE_PLATFORM_OK)
    {
        cmd.fn(cmd.arg); // never null: the queue takes no command without a function
    }
}

void protocore_workers_stop(embed_u8 *work)
{
    if (!EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &WORKER_CTX(work)->run))
    {
        return;
    }
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &WORKER_CTX(work)->run,
               .value = EMBED_FALSE);
    // Tasks self-delete on their next iteration; give them a few ticks to exit
    // before the caller tears down the slots they were servicing.
    protocore_platform_task_delay(3);
}

void protocore_workers_running(embed_u8 *work)
{
    WorkersV.ok = EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &WORKER_CTX(work)->run);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
WorkersVars WorkersV = {
#if PROTOCORE_ENABLE_PREEMPT_QUEUE
    .queue = &PreemptQueue,
#endif
};
