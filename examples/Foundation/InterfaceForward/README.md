# InterfaceForward - bridge frames between interfaces, DMA-driven

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_DMA`, `MMGR_ENABLE_DMA`, `MMGR_ACCEPT_DEFAULTS`,
`PROTOCORE_ENABLE_PREEMPT_QUEUE`, `PROTOCORE_ENABLE_FORWARD`, `PROTOCORE_DMA_SIMULATE`

## What this example teaches

The whole input pipeline, from end to end. A frame that arrives on one interface goes **forward** to
another. Thus the device is a bridge or a router between its interfaces, and is not only an end point for
traffic:

```
interface A --DMA RX--> callback --post--> FORWARD lane --> protocore_forward_ingress()
                                                                  |
                                                 (rule A->B allow, rate-capped)
                                                                  |
                                                       interface B egress send
```

Three pieces snap together, each already its own feature:

- **[DMA](../../Peripherals/DmaIngest/README.md)** moves the bytes off interface A into a static
  buffer and fires a completion.
- The **[FORWARD lane](../PreemptLanes/README.md)** (an internal lane with a high
  priority, which can preempt) carries the frame off the interrupt to a task.
- The **forwarding plane** (`services/forward`) applies the rules and sends the frame
  out interface B.

## The forwarding plane

Register interfaces (each with an egress send callback), then add `src -> dst` rules:

```cpp
PhysicalV.iface.id = IF_B;
PhysicalV.iface.kind = PROTOCORE_IF_WIFI_STA;
PhysicalV.iface.send = if_b_send;
PhysicalV.iface.ctx = nullptr;
Physical.iface_add(protocore_physical_span());

ForwardV.src_if = IF_A;
ForwardV.rule.dst_if = IF_B;
ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
ForwardV.rule.rate_cap_per_sec = 0;
Forward.add_rule(protocore_forward_span());

// For each frame that arrives on interface A:
ForwardV.src_if = m->src;
ForwardV.frame.data = m->bytes;
ForwardV.frame.len = m->len;
Forward.ingress(protocore_forward_span());
```

- **Deny by default**: a `(src, dst)` pair forwards only with an ALLOW rule and no DENY (a DENY always
  wins). The plane never sends a frame back to its source interface.
- **More than one destination**: add several ALLOW rules for one source, to send a frame to each of them
  (a hub / bridge).
- **Rate cap**: the fourth argument puts a cap of N frames/second on an ALLOW rule. The plane drops each
  frame above the cap, and does not block.
- **It fails closed**: the plane drops the frame and counts it (`protocore_forward_get_stats()`) when the
  destination is full (send returns false), or when the cap is full. It never blocks.

### Ingress ACL

Before each forward rule runs, an optional **access control list** filters frames by content. Each entry
matches on the source interface (or `PROTOCORE_FWD_IF_ANY`) and a byte pattern under a mask. The plane
checks the entries in the order that you add them, and **the first match wins**. A frame that matches no
entry gets the ACL default. That default is to permit, and thus the ACL is off until you use it:

```cpp
embed_u8 bad_pat[1] = {0xFF}, bad_mask[1] = {0xFF};
ForwardV.src_if = IF_A;
ForwardV.match.offset = 0;
ForwardV.match.pattern = bad_pat;
ForwardV.match.pattern_mask = bad_mask;
ForwardV.match.patlen = 1;
ForwardV.acl.action = PROTOCORE_FWD_DENY;
Forward.acl_add(protocore_forward_span());

ForwardV.acl.action = PROTOCORE_FWD_DENY;
Forward.acl_set_default(protocore_forward_span()); // an allowlist: only the frames of an ALLOW entry pass
```

This sketch drops every 5th frame (a `0xFF` marker) at the ACL; `acl_denied` goes up in
the serial statistics, and `forwarded` counts the other frames.

Storage is static (zero heap): `PROTOCORE_FWD_MAX_RULES` rules, `PROTOCORE_FWD_MAX_ACL` ACL
entries and `PROTOCORE_FWD_MAX_ROUTES` routes. This code does not set the number of
interfaces. An interface is a physical thing, and thus L1 owns the registry, and the forward plane reads
it.

Here interface A is a DMA channel that gets its data from the simulator (it needs no wire). The egress of
interface B only counts the bytes. A real build sends B out of Wi-Fi / Ethernet / a bus, or another DMA
channel.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DMA=1 -DMMGR_ENABLE_DMA=1 -DMMGR_ACCEPT_DEFAULTS=1 -DPROTOCORE_ENABLE_PREEMPT_QUEUE=1 -DPROTOCORE_ENABLE_FORWARD=1 -DPROTOCORE_DMA_SIMULATE=1 -DMAX_CONNS=2" \
  --lib="." examples/Foundation/InterfaceForward/InterfaceForward.ino
```
