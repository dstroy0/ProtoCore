# listener_queue - the event queue of each listener row

**The rule.** The event queue of a listener row exists only when `PROTOCORE_WORKER_COUNT == 1`.
These are all under `#if PROTOCORE_WORKER_COUNT == 1`:

- The queue members of `Listener` (`network_drivers/transport/tcp/common/common.h`).
- The creation of `lst->queue` in `protocore_tcp_listener_add()` and in
  `protocore_tcp_listener_add_dynamic()` (`server.c`).
- The send to `lst->queue` in `protocore_tcp_listener_enqueue()`.
- `protocore_tcp_listener_listener_queue()`, which `session.c` calls to drain each listener queue.

At `> 1`, an event goes to `lq.wq[owner]`, the queue of the worker that owns its connection.
`protocore_tcp_listener_worker_queue()` gives that queue, and it is under `#if PROTOCORE_WORKER_COUNT > 1`.
Thus the two functions never exist in the same build.

**What the probe measures.**

1. _Static_ - each create site and each send site of `lst->queue` in `server.c`, with the worker
   count branch of each. It also lists each read of `lst->queue`.
2. _Size_ - `probe.c` includes the real `common.h` and `protocore_config.h`. It reports
   `MAX_LISTENERS`, `EVT_QUEUE_DEPTH`, `sizeof(TcpEvt)`, `sizeof(Listener)` and `sizeof(listener_pool)`
   at `N = 1, 2, 4, 8`. The numbers come from the headers, and not from a copy of them.

**Run**

```
bash tools/dev_env/listener_queue/run.sh
```

Run it from the repo root. It builds `probe.c` and the MMgr sources, and does not build the library. The outputs
go to `build/listener_queue/`.

**The result to expect.** Each create site and each send site of `lst->queue` is under `N==1`. At
`N = 1`, `sizeof(Listener)` holds the queue storage. At each `N > 1`, it does not hold it, and the
probe writes `listener queues GUARDED OUT`. A create site or a send site under `N>1`, or outside each
guard, breaks the rule.

**Out of scope.** The drain stays in `session.c`, because the session layer owns the dispatch. An inverse
drain in the transport layer, as a function that takes a callback, adds one indirect call for each event.
This probe checks only the guard.
