// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh.c
 * @brief Every byte that the connections use, one span for each connection.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SSH

#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/ssh.h"
#include "ports/board_profiles/dram2_layout.h" // PROTOCORE_DRAM2_SSH_CONN_AT: the cellblock of each connection
#include "server/core/worker/worker.h"         // The persistent end that holds the key material of this module.

// The base of the span of each connection, owned by one instance (internal linkage). Reached only through
// ssh_conn_slot(). Each span is at the offsets common.h names, in a cellblock of its own.
typedef struct
{
    uint8_t *slot[MAX_SSH_CONNS];
} SshMemCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_OFF_CTX 0u
EMBED_STATIC_ASSERT(SSH_OFF_CTX + sizeof(SshMemCtx) <= PROTOCORE_SSH_BORROW,
                    "PROTOCORE_SSH_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(SSH_OFF_CTX % _Alignof(SshMemCtx) == 0,
                    "SSH_OFF_CTX is not a multiple of alignof(SshMemCtx) - SSH_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSH_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const SshMemCtx *)(const void *)((w) + SSH_OFF_CTX),                                         \
        default: (SshMemCtx *)(void *)((w) + SSH_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_SSH_BORROW persistent bytes
} SshOwnCtx;
static SshOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_BORROW));
LocusCarcerum(ssh_span_site, MMGR_MAXIMUM_SECURITY(ssh_span_cells));

// The cellblock of each connection, apart from the secure arena and from each other. On a 32-bit word, a cellblock
// holds MMGR_CARCER_BYTES_MAX bytes at most, and two connections together are larger.
EMBED_STATIC_ASSERT(MAX_SSH_CONNS >= 1 && MAX_SSH_CONNS <= 8,
                    "MAX_SSH_CONNS takes one cellblock for each connection, and the table below names 8 at most");
// On the classic ESP32 each cellblock sits at a fixed address in the second segment of DRAM (dram2_layout.h).
#if PROTOCORE_DRAM2_TOP_POOLS
#define SSH_CONN_POOL(index_)                                                                                          \
    PROTOCORE_POOL_PLACED(ssh_conn_##index_##_cells, PROTOCORE_DRAM2_SSH_CONN_BYTES,                                   \
                          PROTOCORE_DRAM2_SSH_CONN_AT(index_), PROTOCORE_DRAM2_END)
#else
#define SSH_CONN_POOL(index_)                                                                                          \
    PROTOCORE_POOL_STORAGE(ssh_conn_##index_##_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_SLOT_BYTES))
#endif
#define SSH_CONN_CELLBLOCK(index_)                                                                                     \
    SSH_CONN_POOL(index_);                                                                                             \
    LocusCarcerum(ssh_conn_##index_##_site, MMGR_MAXIMUM_SECURITY(ssh_conn_##index_##_cells))
SSH_CONN_CELLBLOCK(0);
#if MAX_SSH_CONNS > 1
SSH_CONN_CELLBLOCK(1);
#endif
#if MAX_SSH_CONNS > 2
SSH_CONN_CELLBLOCK(2);
#endif
#if MAX_SSH_CONNS > 3
SSH_CONN_CELLBLOCK(3);
#endif
#if MAX_SSH_CONNS > 4
SSH_CONN_CELLBLOCK(4);
#endif
#if MAX_SSH_CONNS > 5
SSH_CONN_CELLBLOCK(5);
#endif
#if MAX_SSH_CONNS > 6
SSH_CONN_CELLBLOCK(6);
#endif
#if MAX_SSH_CONNS > 7
SSH_CONN_CELLBLOCK(7);
#endif

// The cellblock of each connection, in the order of the connections.
static const MaxSecurityGuard *const s_conn_cellblock[MAX_SSH_CONNS] = {
    &ssh_conn_0_site.ssh_conn_0_cells,
#if MAX_SSH_CONNS > 1
    &ssh_conn_1_site.ssh_conn_1_cells,
#endif
#if MAX_SSH_CONNS > 2
    &ssh_conn_2_site.ssh_conn_2_cells,
#endif
#if MAX_SSH_CONNS > 3
    &ssh_conn_3_site.ssh_conn_3_cells,
#endif
#if MAX_SSH_CONNS > 4
    &ssh_conn_4_site.ssh_conn_4_cells,
#endif
#if MAX_SSH_CONNS > 5
    &ssh_conn_5_site.ssh_conn_5_cells,
#endif
#if MAX_SSH_CONNS > 6
    &ssh_conn_6_site.ssh_conn_6_cells,
#endif
#if MAX_SSH_CONNS > 7
    &ssh_conn_7_site.ssh_conn_7_cells,
#endif
};

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_ssh_span(void)
{
    if (s_own.span == NULL)
    {
#if PROTOCORE_DRAM2_TOP_POOLS
        // The cellblocks of the connections hold the bytes that the boot left in the segment. No take from them
        // comes before the first take of the span. A first take that fails comes back here, and the cellblocks still
        // have no cell out.
        // Explicit cast takes the fixed address of the lowest cellblock (dram2_layout.h) as the start of their bytes
        mmgr_buf_zero((void *)(uintptr_t)PROTOCORE_DRAM2_TOP,
                      PROTOCORE_DRAM2_SSH_CONNS * PROTOCORE_DRAM2_SSH_CONN_BYTES);
#endif
        s_own.span = (uint8_t *)protocore_secure_persist_from(&ssh_span_site.ssh_span_cells, PROTOCORE_SSH_BORROW);
    }
    if (s_own.span == NULL)
    {
        return NULL;
    }
    // A connection that has no span takes it. Each cellblock holds one span. Thus a refused take refuses each later
    // call too.
    embed_bool taken = EMBED_TRUE;
    for (uint8_t i = 0u; i < MAX_SSH_CONNS; i++)
    {
        if (SSH_CTX(s_own.span)->slot[i] == NULL)
        {
            SSH_CTX(s_own.span)->slot[i] =
                (uint8_t *)protocore_secure_persist_from(s_conn_cellblock[i], PROTOCORE_SSH_SLOT_BYTES);
        }
        taken = taken && SSH_CTX(s_own.span)->slot[i] != NULL;
    }
    return taken ? s_own.span : NULL;
}

uint8_t *protocore_ssh_conn_slot(uint8_t *work, uint8_t i)
{
    // protocore_ssh_span() gives no span when a connection has no storage.
    if (work == NULL || i >= MAX_SSH_CONNS)
    {
        return NULL;
    }
    return SSH_CTX(work)->slot[i];
}

#endif // PROTOCORE_ENABLE_SSH
