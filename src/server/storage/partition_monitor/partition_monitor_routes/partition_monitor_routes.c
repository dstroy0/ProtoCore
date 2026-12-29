// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file partition_monitor_routes.c
 * @brief Partition-map monitor route (GET endpoint serving the JSON).
 *
 * Separated from the host-testable core (partition_monitor.c) so the classifier
 * + serializer unit-test without pulling in the server.
 */

#include "server/storage/partition_monitor/partition_monitor.h"

#if PROTOCORE_ENABLE_PARTITION_MONITOR

#include "protocore.h"
#include "server/core/worker/worker.h" // the plain pool: the temporary cell of the report
#include "shared/mime/mime.h"

static embed_u8 partition_monitor_work[16]; // the borrow an entry takes; PartitionMonitor never reads it

EMBED_STATIC_ASSERT(PROTOCORE_PARTITION_JSON_BUF + PROTOCORE_CELL_COST <= PROTOCORE_PLAIN_WORK_PARTITION,
                    "PROTOCORE_PLAIN_WORK_PARTITION must cover the report of the route");

EMBED_BEGIN_DECLS

// External linkage: the entry that installs this route is in partition_monitor.c, with the rest of
// the namespace. Thus the whole surface is one initializer.
void partition_route_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    protocore_partition_info parts[PROTOCORE_PARTITION_MAX];
    PartitionMonitorV.collect_args.out = parts;
    PartitionMonitorV.collect_args.max = PROTOCORE_PARTITION_MAX;
    PartitionMonitor.collect(partition_monitor_work);
    embed_u8 n = PartitionMonitorV.u8;
    char *const buf =
        (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_PARTITION_JSON_BUF, protocore_plain_owner());
    if (!buf)
    {
        send_empty(slot_id, 500);
        return;
    }
    PartitionMonitorV.json_args.parts = parts;
    PartitionMonitorV.json_args.count = n;
    PartitionMonitorV.json_args.out = buf;
    PartitionMonitorV.json_args.cap = PROTOCORE_PARTITION_JSON_BUF;
    PartitionMonitor.json(partition_monitor_work);
    // No instance test: a handler only runs because begin() registered its route. A report that does not fit is empty,
    // and the client gets an error for it.
    if (PartitionMonitorV.n > 0)
    {
        send_text(slot_id, 200, PROTOCORE_MIME_JSON, buf);
    }
    else
    {
        send_empty(slot_id, 500);
    }
    PartitionMonitorV.json_args.out = EMBED_NULL;
    protocore_plain_guard()->buf_release(buf, protocore_plain_owner());
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PARTITION_MONITOR
