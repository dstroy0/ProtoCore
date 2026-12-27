# SpaFallback - a single-page UI that still works when the single-page UI does not

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_SPA_ROUTER`

## What this example teaches

A device UI that is only a JavaScript bundle has a failure mode that nobody plans for. The shell asset is
not there after an upload that did not complete. Or the filesystem is empty, the browser does not run
scripts, or the device starts in a degraded state.

On a machine that you can control, "the page did not load" is not an acceptable state. An operator must
still see what occurs, and must be able to stop it.

`SpaRouter.route_ex()` routes for that:

| Path         | Action           | When                                                      |
| ------------ | ---------------- | --------------------------------------------------------- |
| `/api/...`   | `PASSTHROUGH`    | always - **including in fallback mode**                   |
| `/app.js`    | `SERVE_FILE`     | always - a missing asset is a real 404, not a rewrite     |
| `/dashboard` | `SERVE_SHELL`    | the SPA can serve it                                      |
| `/dashboard` | `SERVE_FALLBACK` | shell missing, client will not script, or device degraded |

Two of those rows are the whole design:

- **The API always goes through.** The STOP button of the fallback page sends a POST to `/api/stop`. A
  fallback whose endpoints do not answer has no use.
- **The router never changes an asset.** The fallback HTML, as the answer to a request for `/style.css`,
  gives the browser a document where it asks for a stylesheet.

## Conditional UI streaming

The fallback page is a fragment table, each entry with a predicate:

```cpp
static const protocore_ui_fragment HMI_FRAGMENTS[] = {
    {"head",     "<!doctype html>...<h1>Device HMI</h1>", nullptr},      // always
    {"degraded", "<p><b>DEGRADED MODE</b>...</p>",        when_degraded},
    {"alarm",    "<p style=\"color:red\">ALARM ACTIVE</p>", when_alarm},
    {"ok",       "<p>Status: normal</p>",                 when_ok},
    {"controls", "<form method=POST action=/api/stop>...", nullptr},
};
```

`SpaRouter.ui_stream_next()` writes only the fragments whose test function is true, into a buffer of
**each** size. It continues in the middle of a fragment. Thus a page much larger than the buffer streams out
in parts.

Each test function runs when the stream gets to its fragment, and not all at the start. Thus a long render
shows the state at the time that it gets there. This example streams through a 48-byte window to prove
that, and that is the design.

## Verified on hardware

**Verified on hardware**, on an **ESP32-S3**:

```
1. healthy                GET /          -> SHELL (js bundle)
                          GET /dashboard -> SHELL (js bundle)

2. non-scripting client   GET /?nojs=1   -> FALLBACK
                          panels: Status: normal

3. shell asset missing    GET /          -> FALLBACK

4. device degraded        GET /          -> FALLBACK
                          panels: DEGRADED MODE | Status: normal

5. API still passes through in fallback mode
                          GET /api/state -> {"alarm":false,"degraded":true,"shell":true}
                          GET /api/stop  -> alarm set
                          panels now:    DEGRADED MODE | ALARM ACTIVE

6. back to normal         GET /          -> SHELL (js bundle)
```

Read step 5 carefully. A control action through the API in fallback mode sets the alarm. On the next
render, the `ALARM ACTIVE` panel **comes into view**, and `Status: normal` **goes away**. Two test functions
change in opposite directions. That is the conditional stream that does its work. You can see it only
because the API still works when the SPA does not.

## The decision for `client_scripting`

There is no reliable header for "does this client run my JavaScript". Thus the application makes the
decision. This example uses an explicit `?nojs=1`, because you can test that. A real build can also use the
`Accept` header, a stored user preference, or a probe endpoint that the shell calls on load. The router
guarantees only that it applies your decision in the same way each time.

## Routes

| HttpRoute    | What it does                                                |
| ------------ | ----------------------------------------------------------- |
| `/`          | shell, or the fallback page                                 |
| `/dashboard` | same (a client-side route)                                  |
| `/?nojs=1`   | force the fallback                                          |
| `/api/state` | passes through, in either mode                              |
| `/api/stop`  | changes the alarm - a control action from the fallback page |
| `/degrade`   | change the degraded flag                                    |
| `/shell`     | change whether the shell asset is "present"                 |

## Build footprint

| Board    | Flash           |
| -------- | --------------- |
| ESP32    | 754,565 B (57%) |
| ESP32-S3 | 908,447 B (69%) |

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SPA_ROUTER=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/SpaFallback/SpaFallback.ino
```
