# PreemptQueue - real-time ingest with a preempting task queue

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_PREEMPT_QUEUE`

## What this example teaches

Hardware events (a DMA complete interrupt, a GPIO edge, a bus byte) arrive in ISR context, where you must
do as little as possible. The **preempt work queue** is the clean transfer. The ISR puts a small item of
fixed size on the queue. The scheduler then **goes directly to a dedicated task with a high priority**, which does the
real work. Thus the heavy work runs away from the interrupt immediately, and not on the next loop tick.

It is one queue that gives items to one task, fixed to one core, with static storage (no heap):

```cpp
protocore_pq_config cfg = {};
cfg.handler  = on_reading; // runs in the high-priority task, once per item
cfg.priority = 6;          // above loop(): a post preempts into the handler
cfg.core     = 1;          // pin the task
protocore_pq_start(&cfg);
```

**Post from an ISR** - safe in an interrupt, and it asks for an immediate context switch:

```cpp
void IRAM_ATTR sample_isr() {
    Reading r{ esp_timer_get_time(), g_seq++ };
    protocore_pq_post_from_isr(&r);   // xQueueSendFromISR + portYIELD_FROM_ISR
}
```

**Post from a task** - to the back, or urgent (to the front), each with a wait timeout. When the queue is
full, each fails closed: it returns `false` and drops the item, and does not block forever:

```cpp
protocore_pq_post(&item, 0);          // to the back
protocore_pq_post_urgent(&item, 0);   // jump the queue
```

On hardware, the task with the high priority takes each item from the queue by itself. The measurement on a DevKitV1:
an ISR post gets to the handler in ~12 us. The queue never holds more than one item, because the task
completes each post before the next arrives.

**Sizing.** `PROTOCORE_PQ_DEPTH` (items), `PROTOCORE_PQ_ITEM_SIZE` (bytes per item), and
`PROTOCORE_PQ_STACK` (task stack) are compile-time because the storage is static;
`protocore_pq_high_water()` reports the peak depth so you can size `PROTOCORE_PQ_DEPTH`.

**A note on the build flag.** `PROTOCORE_ENABLE_PREEMPT_QUEUE` must get to the library build. A `#define`
in the sketch does not get to the library, which is a separate compile unit. Thus give it as a build flag:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PREEMPT_QUEUE=1 -DMAX_CONNS=2" \
  --lib="." examples/Foundation/PreemptQueue/PreemptQueue.ino
```
