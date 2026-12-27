// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file worker.h
 * @brief Core server - server worker identity.
 *
 * The server pipeline runs in one or more dedicated worker tasks (see PROTOCORE_WORKER_COUNT). Each worker owns a
 * disjoint partition of connections (connection i -> worker i % count), and its own scratch arena. Thus the worker id
 * of the caller selects the state of each worker (the arena, work buffers). This header is the single source of that
 * id.
 *
 * The id is per-task/per-thread. A worker binds itself once at task entry through protocore_worker_set_self(). A
 * context with no bound id reads 0: the loop() of the user, a unit test, the own thread of the network stack. 0 is also
 * the only valid id in the default single-worker build. Thus PROTOCORE_WORKER_COUNT == 1 is one pipeline, byte for
 * byte.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_WORKER_H
#define PROTOCORE_WORKER_H

#include "protocore_config.h"

#include "locus_carcerum/locus_carcerum.h" // the cellblock guards each worker slot borrows through

#if PROTOCORE_ENABLE_PREEMPT_QUEUE
#include "server/core/preempt_queue/preempt_queue.h" // carried below as Session.workers->queue
#endif
#include "src/idemip_owners.h" // IDEMIP_OWNERS: the owner of each unit of the stack

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Worker identity
// ---------------------------------------------------------------------------

/** @brief Number of server worker tasks (PROTOCORE_WORKER_COUNT). */
int protocore_worker_count(void);

/**
 * @brief Worker id [0, count) of the task that calls; 0 by default / single-worker.
 *
 * With PROTOCORE_WORKER_COUNT == 1 (the default), there is exactly one worker. Thus the answer is 0 by construction,
 * and this is an inline constant, with no lookup and no call. Every borrow asks. Thus only a build with more than one
 * worker pays for the multi-worker lookup.
 */
#if PROTOCORE_WORKER_COUNT == 1
EMBED_INLINE int protocore_worker_self(void)
{
    return 0;
}
#else
int protocore_worker_self(void);
#endif

/** @brief Bind the task/thread that calls to worker id @p id (worker entry / tests). */
void protocore_worker_set_self(int id);

/** @brief True when the task that calls bound itself to @p id. A context with no binding gives false for each id. */
embed_bool protocore_worker_is_bound(int id);

// ---------------------------------------------------------------------------
// Cellblocks - the memory that each worker borrows
// ---------------------------------------------------------------------------
//
// Each worker borrows through two MMgr cellblock guards. A minimum-security guard for plaintext keeps its bytes as they
// are on release. A maximum-security guard for key material sets its bytes to zero on release. A worker entry has
// exactly one accessor, the worker that owns it. Thus a borrow is a plain bump with no lock.
//
// The worker entries belong to the application. It declares the pools and the LocusCarcerum over them in its own
// translation unit. It gives the guards through protocore_cellblocks_bind(). The ghost worker
// (PROTOCORE_GHOST_WORKER_SLOT) belongs to the library, and worker.c declares it. A worker entry with no bound guard
// borrows from the ghost. Each context outside [0, PROTOCORE_WORKER_COUNT) also borrows from the ghost.

/**
 * @brief Give worker @p worker the guards that it borrows through.
 *
 * @param worker a worker id in [0, PROTOCORE_WORKER_COUNT); the call ignores each other value.
 * @param plain  the minimum-security guard for plaintext, or EMBED_NULL to leave the slot on the ghost's.
 * @param secure the maximum-security guard for key material, or EMBED_NULL to leave it on the ghost's.
 */
void protocore_cellblocks_bind(int worker, const MinimumSecurityGuard *plain, const MaxSecurityGuard *secure);

/** @brief The plaintext guard that the worker that calls borrows through. Never EMBED_NULL. */
const MinimumSecurityGuard *protocore_plain_guard(void);

/** @brief The key-material guard that the worker that calls borrows through. Never EMBED_NULL. */
const MaxSecurityGuard *protocore_secure_guard(void);

/**
 * @brief The owners of the library, as the list that MMGR_OWNERS takes.
 *
 * worker.c expands MMGR_OWNERS over this list one time for the program. Each entry is an identity
 * and the name that a reader prints.
 */
#define PROTOCORE_OWNERS(owner_)                                                                                       \
    owner_(protocore_owner_plain, "protocore_plain") owner_(protocore_owner_secure, "protocore_secure")                \
        IDEMIP_OWNERS(owner_)

PROTOCORE_OWNERS(MMGR_OWNER_EXTERN)

/** @brief The owner that every plaintext take in the library names. Never EMBED_NULL. */
const CellOwner *protocore_plain_owner(void);

/** @brief The owner that every key-material take in the library names. Never EMBED_NULL. */
const CellOwner *protocore_secure_owner(void);

/**
 * @brief @p n persistent plaintext bytes from the cellblock of a module, zeroed, or EMBED_NULL if that cellblock is
 * full.
 *
 * State that lasts across dispatches starts from zero, and a cellblock gives its cells back as they were. Thus this is
 * the persistent borrow, and then a zero fill. A module span has a cellblock of its own, apart from the plaintext
 * arena.
 */
void *protocore_plain_persist_from(const MinimumSecurityGuard *cellblock, embed_word n);

/**
 * @brief A cell of @p n octets for a body that stays after the call, or EMBED_NULL when the arena has no room for it.
 *
 * The cell is on the persistent end of the plaintext arena of the caller. The call leaves PROTOCORE_PLAINTEXT_SCRATCH
 * free for each worker that borrows from that arena. Thus a body never takes the octets of a temporary borrow. The
 * caller releases the cell through the plaintext guard.
 */
void *protocore_plain_body_alloc(embed_word n);

/** @brief @p n persistent key-material bytes from the cellblock of a module, zeroed, or EMBED_NULL if it is full. */
void *protocore_secure_persist_from(const MaxSecurityGuard *cellblock, embed_word n);

// This header also does the schedule: it starts, wakes and stops those workers, and defers work onto them.

// ---------------------------------------------------------------------------
// Worker tasks
// ---------------------------------------------------------------------------
//
// Where the platform has a scheduler, the server runs in dedicated worker tasks, and not in the loop() of the user. The
// call protocore_workers_start() starts PROTOCORE_WORKER_COUNT tasks, each pinned to a core. Each task binds its worker
// id, and calls the pump of the app again and again. Thus this layer has no app dependency. On host builds there are no
// tasks, and handle() / tests drive the pipeline inline. Thus these calls do nothing, and protocore_workers_running()
// is false.

/** @brief Pump callback run by each worker task with its worker id. */
typedef void (*protocore_worker_pump_fn)(int worker_id);

// ---------------------------------------------------------------------------
// Deferred work (thread-safe app -> worker submission)
// ---------------------------------------------------------------------------
//
// Give a callback to a worker, so that it runs in the single-thread context of that worker. Application code on loop()
// (or on another task) uses this to push to a connection safely. Examples are an SSE broadcast on a timer, or ws_send
// from a sensor task. A direct call of the send API races the worker that owns the connection. Thus wrap the send in a
// small function, and give it to the worker that owns the connection. The worker drains and runs deferred callbacks on
// each service iteration.
//
// The app calls `defer(slot, fn, arg)`, a wrapper that finds the owner of the connection. Thus this layer has no
// transport/conn_pool dependency.
//
// @p arg must remain valid until the callback runs (point it at static/global
// state, or data you keep alive). On host builds (no worker task) the callback
// runs inline immediately. Thus tests and loop()-driven code behave identically.

/** @brief Deferred callback signature. */
typedef void (*protocore_deferred_fn)(void *arg);

/** @brief One deferred call: what runs, and its argument. */
typedef struct
{
    protocore_deferred_fn fn; ///< what the worker runs
    void *arg;                ///< the opaque context of the call
} WorkerDeferArgs;

/**
 * @brief The Workers module.
 *
 * A caller sets the members a call takes, invokes it through ::Workers, and reads the outcome off
 * the same handle.
 *
 * @var WorkersVars::worker_id
 *                              whose queue or task a call names
 * @var WorkersVars::pump
 *                              what each worker task runs each iteration
 * @var WorkersVars::defer_args
 *                             the call a defer hands to a worker; the arg must outlive it
 * @var WorkersVars::ok
 *                              a call's true/false outcome
 * @var WorkerNs::run_deferred
 *                              run every callback queued for worker_id, in its own context
 * @var WorkerNs::running
 *                              whether the worker tasks are up
 * @var WorkerNs::start
 *                              spawn the tasks and bind the pump
 * @var WorkerNs::stop
 *                              ask them to exit
 * @var WorkerNs::wake
 *                              nudge one so it services now and not on the idle timeout
 * @var WorkerNs::defer
 *                              hand fn+arg to worker_id's queue and wake it
 */
typedef struct
{
    int worker_id;                 ///< the worker every call names
    protocore_worker_pump_fn pump; ///< what a started worker runs each time it wakes
    WorkerDeferArgs defer_args;    ///< the call handed to a worker to run in its own context
    embed_bool ok;
#if PROTOCORE_ENABLE_PREEMPT_QUEUE
    // The lane the workers jump. They run without it; it only changes what runs first.
    const PreemptQueueNs *queue;
#endif
} WorkersVars;

/** @brief The operands and the outcome. */
extern WorkersVars WorkersV;

/** @brief The entries. */
typedef struct
{
    void (*const run_deferred)(embed_u8 *work);
    void (*const running)(embed_u8 *work);
    void (*const start)(embed_u8 *work);
    void (*const stop)(embed_u8 *work);
    void (*const wake)(const embed_u8 *work);
    void (*const defer)(embed_u8 *work);
} WorkerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs is an
// operand in WorkersV, or a region of the borrow at a fixed offset.
void protocore_workers_run_deferred(embed_u8 *work);
void protocore_workers_running(embed_u8 *work);
void protocore_workers_start(embed_u8 *work);
void protocore_workers_stop(embed_u8 *work);
void protocore_workers_wake(const embed_u8 *work);

/**
 * @brief Wake worker @p worker_id, from any task. The stack task wakes the owner of a connection from its callbacks
 *        while the workers write WorkersV. Thus the call takes the worker as a parameter.
 */
void protocore_workers_wake_id(int worker_id);
void protocore_workers_defer(embed_u8 *work);
#if PROTOCORE_ENABLE_PREEMPT_QUEUE
#endif

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Workers.run_deferred(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const WorkerNs Workers __attribute__((unused)) = {
    .run_deferred = protocore_workers_run_deferred,
    .running = protocore_workers_running,
    .start = protocore_workers_start,
    .stop = protocore_workers_stop,
    .wake = protocore_workers_wake,
    .defer = protocore_workers_defer,
#if PROTOCORE_ENABLE_PREEMPT_QUEUE
#endif
};

/**
 * @brief The PROTOCORE_WORKER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_worker_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_WORKER_H
