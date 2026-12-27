# PreemptLanes - internal preempting lanes vs the user lane

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_PREEMPT_QUEUE`

## What this example teaches

The preempting work queue ([PreemptQueue](../PreemptQueue/README.md)) is not one
queue. It has a named **lane** for each kind of work, each with its own task at its own priority:

| Lane                        | Role                                              | Priority |
| --------------------------- | ------------------------------------------------- | -------- |
| `PROTOCORE_PQ_LANE_DMA`     | internal: DMA peripheral transfers                | highest  |
| `PROTOCORE_PQ_LANE_FORWARD` | internal: interface forwarding                    | high     |
| `PROTOCORE_PQ_LANE_DEVICE`  | internal: device access                           | high     |
| `PROTOCORE_PQ_LANE_USER`    | **exposed to your app** (no-arg `protocore_pq_*`) | lowest   |

Each internal lane runs **above** the user lane (base `PROTOCORE_PQ_INTERNAL_PRIORITY`, with DMA the
highest), and below the stack task of idemIP and the WiFi tasks. Thus the real time input of the library
itself can always preempt the "process now" work of the user. That input is a DMA transfer, a forwarded
frame or a device event. And neither of them stops the network tasks.

```cpp
protocore_pq_config dma = {};
dma.handler = on_critical;
dma.core = 1;
PreemptQueueV.queue_lane = protocore_pq_lane::PROTOCORE_PQ_LANE_DMA;
PreemptQueueV.cfg = &dma;
PreemptQueue.start(protocore_preempt_queue_span());

// User lane via the no-arg API (unchanged from PreemptQueue).
protocore_pq_config user = {};
user.handler = on_background;
user.priority = 5; // stays below the internal lanes
user.core = 1;
protocore_pq_start(&user);

PreemptQueueV.queue_lane = protocore_pq_lane::PROTOCORE_PQ_LANE_DMA;
PreemptQueueV.post_args.item = &it;
PreemptQueueV.post_args.timeout_ticks = 0;
PreemptQueue.post(protocore_preempt_queue_span()); // critical -> internal lane
protocore_pq_post(&it, 0);                                  // background -> user lane
```

`PreemptQueue.priority()` returns the default priority of a lane, and thus you can confirm the order. Each
lane is separate: a separate queue, a separate task and a separate `PreemptQueue.high_water()`. The queue
storage is static (no heap). The code makes the task stack of a lane only when you start it. Thus a lane
that you never start costs only its queue storage.

## Zero heap, fail-closed

The guarantees are the same as for one lane. Each lane has `PROTOCORE_PQ_DEPTH` x
`PROTOCORE_PQ_ITEM_SIZE` static storage. It fails closed on a full queue, and there are no locks on the hot
path.

## A note on the build flag

`PROTOCORE_ENABLE_PREEMPT_QUEUE` must get to the library build. Thus give it as a build flag:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PREEMPT_QUEUE=1 -DMAX_CONNS=2" \
  --lib="." examples/Foundation/PreemptLanes/PreemptLanes.ino
```
