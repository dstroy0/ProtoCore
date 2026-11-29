#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate the core-API request-lifecycle flowchart from the source.

The script reads the variable parts directly from the code. Thus the picture cannot drift:

- the public API functions, from include/protocore.h, put into Register / Configure / Run /
  Respond;
- the built-in application protocols, from the session registry
  src/server/protocore_builtins.c (each `register_if(PROTO_x, ...)`);
- the Layer-6 modules present on disk, from src/network_drivers/presentation/.

The script puts them into the fixed OSI request-lifecycle skeleton of docs/ARCHITECTURE.md:

```
transport L4 -> session L5 dispatch seam -> presentation L6 -> application L7 route dispatch
             -> response back out the transport
```

It writes the diagram into the README "Overview", between generated markers.

Run from the repo root:

```
    python -m tools.ci_tooling.generate.gen_api_flow            # rewrite the README block
    python -m tools.ci_tooling.generate.gen_api_flow --check    # CI: exit 1 if stale
```
"""

import os
import re
import sys

from tools.ci_tooling.lib import doc_region as dr

LINE_BREAK_TAG = "<br/>"

ROOT = dr.repo_root(__file__)
API_H = os.path.join(ROOT, "include", "protocore.h")
# One module per directory: protocore_builtins.c lives in a directory of its own name.
PROTO_CPP = os.path.join(ROOT, "src", "server", "protocore_builtins", "protocore_builtins.c")
PRESENTATION = os.path.join(ROOT, "src", "network_drivers", "presentation")
README = os.path.join(ROOT, "README.md")
ARCH = os.path.join(ROOT, "docs", "ARCHITECTURE.md")

TOOL = dr.tool_id(__file__)
REGION = dr.Region(README, "API FLOW", TOOL)
# The detailed variant lives in the architecture / API doc (every method, protocol, and L6 module).
REGION_DETAIL = dr.Region(ARCH, "API FLOW DETAIL", TOOL)
# The diagrams go in as pre-rendered files, and not as a live mermaid fence. Thus they show in
# the GitHub web UI, the GitHub mobile app, AND Doxygen. None of those render a mermaid fence.
#
# They are SVG. With htmlLabels:false, the labels are native <text>/<tspan>, and the GitHub
# sanitizer keeps them. A vector keeps the type selectable and sharp at each zoom. A label in it
# does not clip when the renderer measures in one font and draws in another. The script
# tools/ci_tooling/assets/render_diagrams.sh writes a light and a dark file of each, and a PNG
# for each place that needs a raster. A <picture> serves the one that matches the theme.
DIAGRAMS = os.path.join(ROOT, "docs", "diagrams")

# name -> API group. First matching rule wins; a startswith() prefix or an exact-name set.
GROUPS = ["Register", "Configure", "Run", "Respond"]
RULES = [
    ("Register", ("on", "serve_static", "dav", "use")),
    ("Configure", ("set_", "tls_", "enable_", "require_")),
    ("Run", ("begin", "handle", "service_once", "stop", "defer")),
    ("Respond", ("send", "redirect", "serve_file", "stats", "metrics", "sse_send", "diag")),
]
# A method declaration: `identifier( ...args... ) [const];` - args may span lines but hold no ;{}.
DECL = re.compile(r"\b([a-z]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?;", re.S)
NOT_METHODS = {"if", "for", "while", "switch", "return", "sizeof", "operator"}
# Declared in the same header, but not part of the API of the user. They are the dispatch internals,
# the auth internals, and the *_internal / pump / trampoline seams that the server calls on itself.
# They share prefixes with real entry points. Thus the bucket rules alone pull them into the picture.
INTERNAL = {
    "serve_file_internal",
    "serve_static_request",
    "serve_dav_request",
    "try_serve_dav",
    "dispatch_matched_route",
    "match_and_execute",
    "route_admits",
    "fill_route_base",
    "path_matches",
    "regex_match",
    "run_middleware",
    "authorize_request",
    "send_unauth",
    "check_basic_auth",
    "check_digest_auth",
    "make_digest_nonce",
    "verify_digest_nonce",
    "regen_digest_secret",
    "rate_limit_check",
    "keepalive_eval",
    "chunk_send_pump",
    "file_send_pump",
    "http_poll_slot",
    "http_rfc1123",
    "status_text",
    "note_response",
    "append_resp_trailer",
    "req_is_head",
    "mime_type",
    "dav_send_status",
    "dav_stream_put_begin",
    "dav_stream_put_data",
    "dav_put_abort_tramp",
    "handle_ws_route",
    "ws_do_upgrade",
    "ws_dispatch_message",
    "ws_dispatch_close",
    "ws_send_version_required",
    "protocore_sse_do_upgrade",
    "protocore_csrf_gate",
}


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)  # block comments (incl. @code braces)
    return re.sub(r"//[^\n]*", "", text)  # line comments


def class_body(text, name):
    """The brace-matched body of `class <name> { ... }` (its definition, not a forward decl)."""
    m = re.search(r"\bclass\s+" + re.escape(name) + r"\b[^;{]*\{", text, re.S)
    if not m:
        raise SystemExit(f"class {name} definition not found")
    depth, start = 0, m.end() - 1  # points at the opening brace
    for idx in range(start, len(text)):
        depth += (text[idx] == "{") - (text[idx] == "}")
        if depth == 0:
            return text[start + 1 : idx]
    raise SystemExit(f"class {name} body not closed")


def public_methods():
    """Parse the library's entry points from protocore.h, in bucket order.

    The API is free functions. Thus the whole header is the surface. The filter is the bucket
    RULES below plus INTERNAL. The header also declares internals that share a prefix with the
    entry points: serve_file_internal shares "serve_", and send_unauth shares "send". A diagram of
    the public API must not show a function that code outside the library must not call.
    """
    text = strip_comments(open(API_H, encoding="utf-8").read())
    names = []
    for mm in DECL.finditer(text):
        name = mm.group(1)
        if name in NOT_METHODS or name in INTERNAL or name in names:
            continue
        names.append(name)
    buckets = {g: [] for g in GROUPS}
    for n in names:
        for group, keys in RULES:
            if any(n == k or (k.endswith("_") and n.startswith(k)) or n.startswith(k) for k in keys):
                buckets[group].append(n)
                break
    return buckets


def protocols():
    """Parse the built-in protocols from the session registry (name, always_on)."""
    text = open(PROTO_CPP, encoding="utf-8").read()
    out = []
    for pm in re.finditer(r"register_if\(PROTO_(\w+),", text):
        name = pm.group(1)
        # "always present" ones carry that note on their register line; the rest sit behind a flag.
        line = text[text.rfind("\n", 0, pm.start()) + 1 : text.find("\n", pm.start())]
        out.append((name, "always present" in line))
    return out


def presentation_modules():
    """Layer-6 module directories that actually exist on disk."""
    if not os.path.isdir(PRESENTATION):
        return []
    return sorted(d for d in os.listdir(PRESENTATION) if os.path.isdir(os.path.join(PRESENTATION, d)))


def label(title, names, cap=2):
    """A compact multi-line node label: a title, up to `cap` method names, then a +N tail.

    Long lists make wide nodes that overlap, and short labels are the most effective control. The
    tag <br/> wraps, and thus a node grows in height (cheap) and not in width (expensive).
    ASCII separators only, because a middle-dot can stop the Mermaid parser of GitHub. `cap=None`
    lists every method (the detailed doc variant), three per line, and thus the node keeps a
    sensible width.
    """
    methods = [f"{n}()" for n in names]
    if cap is None:
        rows = [" / ".join(methods[i : i + 3]) for i in range(0, len(methods), 3)]
        return title + LINE_BREAK_TAG + (LINE_BREAK_TAG.join(rows) if rows else "-")
    body = " / ".join(methods[:cap]) if methods else "-"
    tail = f"<br/>+{len(names) - cap} more" if len(names) > cap else ""
    return f"{title}<br/>{body}{tail}"


def short(names, cap=3):
    """A ' / '-joined, capped list with a +N tail (ASCII only - a middle-dot trips GitHub's parser)."""
    body = " / ".join(names[:cap])
    return body + (f" / +{len(names) - cap}" if len(names) > cap else "")


def mermaid(detailed=False):
    """The request-lifecycle flowchart.

    `detailed=False` (README) caps method lists, and hides the module inventory, for a simple
    picture. `detailed=True` (the API doc) lists every method, every protocol, and every L6 module.
    It is the same waterfall, fully expanded.
    """
    api = public_methods()
    protos = protocols()
    pres = presentation_modules()
    cap = None if detailed else 2
    proto_short = short([p for p, _ in protos], cap=99 if detailed else 3)

    # Layout only (curved edges, large spacing). There is NO 'theme' override. Thus
    # GitHub changes its light / dark Mermaid theme automatically. The classDefs below use
    # translucent fills with no fixed text color. Thus a node reads on both backgrounds, because the
    # page color shows through the fill.
    init = (
        # At the root and also under 'flowchart', because the flowchart setting does not get to nodes
        # inside a subgraph. With only one of the two, the three SETUP boxes write foreignObject, and
        # GitHub shows that panel empty.
        "%%{init: {'htmlLabels':false,'themeVariables':{"
        # ONE font, and a generic one. A headless Chromium does not have ui-sans-serif, system-ui,
        # Segoe UI or Roboto. With a font stack that starts with them, mermaid measures the label in
        # the fallback. The rasterizer then draws it in a font of its choice, and the box is
        # narrower than its own text. All-caps labels overflow first. One font for the measure and
        # the draw prevents this, and also makes the PNGs the same on each machine that renders them.
        "'fontFamily':'sans-serif','fontSize':'13px',"
        "'lineColor':'#94a3b8'},"  # A soft slate-gray edge color for light and dark, and not black.
        # htmlLabels:false lets these go out as SVG. With it on, mermaid wraps every label in a
        # <foreignObject> with real HTML. The GitHub sanitizer removes it, and the boxes are empty.
        # With it off, a label is native SVG <text>/<tspan> that the sanitizer keeps, that stays
        # selectable, and that scales with no raster. A font that the renderer measures with, but
        # does not draw with, cannot clip it.
        "'flowchart':{'curve':'basis','nodeSpacing':42,'rankSpacing':50,'padding':10,"
        "'useMaxWidth':true,'htmlLabels':false}}}%%"
    )
    out = [init, "flowchart TB"]
    out.extend(
        [
            "  %% Auto-generated from the public API, protocore_builtins.c, and presentation/ on disk.",
            '  subgraph SETUP["First, set up your server (once, at boot)"]',
            "    direction LR",
            f'    reg["{label("1 Register routes", api["Register"], cap)}"]',
            f'    cfg["{label("2 Set options", api["Configure"], cap)}"]',
            f'    run["{label("3 Start it", api["Run"], cap)}"]',
            "  end",
            "",
            '  cin(["A client sends a request<br/>browser / app / curl"])',
            '  listen["Accept a connection<br/>listener_accept_cb"]',
            '  ring[("Hold the bytes<br/>conn_pool + rx ring")]',
            '  udprx["Receive a datagram<br/>protocore_udp"]',
            f'  seam{{{{"Which protocol?<br/>ProtoHandler seam<br/>{proto_short}"}}}}',
            '  tls["Decrypt + choose version<br/>protocore_tls + ALPN"]',
            '  parser["Read HTTP/1.1<br/>http_parser"]',
            '  h2["Decode HTTP/2<br/>h2_conn"]',
            '  h3["Decode HTTP/3<br/>quic_conn + h3_conn"]',
            '  mae{{"Find the matching route<br/>match_and_execute"}}',
            '  mw["Run your middleware"]',
            '  routes[("Route table")]',
            '  handler["YOUR HANDLER runs"]',
            f'  resp["{label("Build the response", api["Respond"], cap)}"]',
            '  sink{{"Frame the reply per protocol<br/>resp_sink seam<br/>HTTP/1.1 / h2 / h3"}}',
            '  consend["Write bytes back<br/>protocore_conn_send"]',
            '  udptx["Send a datagram<br/>protocore_udp"]',
            '  cout(["The client gets the response"])',
        ]
    )
    if detailed:
        # The full L6 module inventory on disk, six per line, hung off the presentation layer.
        rows = LINE_BREAK_TAG.join(" / ".join(pres[i : i + 6]) for i in range(0, len(pres), 6))
        out.append(f'  mods["All L6 presentation modules ({len(pres)})<br/>{rows}"]')
    out.append("")

    # Edges. Track response-path edge indices so linkStyle can tint them a distinct color.
    edges = []
    res = []

    def edge(line, is_res=False):
        if is_res:
            res.append(len(edges))
        edges.append("  " + line)

    edge("run -.->|starts| listen")  # the one setup->flow link, faint + dashed
    # Request in: a client's bytes travel down to your handler.
    edge("cin ==>|TCP| listen")
    edge("listen --> ring")
    edge("ring --> seam")
    edge("cin ==>|UDP / QUIC| udprx")
    edge("udprx --> seam")
    edge("seam --> tls")
    edge("tls -->|HTTP/1.1| parser")
    edge("tls -->|ALPN h2| h2")
    edge("seam -->|HTTP/3| h3")
    edge("parser --> mae")
    edge("h2 --> mae")
    edge("h3 --> mae")
    edge("mae --> mw")
    edge("mw --> routes")
    edge("routes --> handler")
    edge("handler --> resp")
    # Response out (green): one seam frames the reply for whatever protocol, then it reaches the client.
    edge("resp --> sink", True)
    edge("sink -->|TCP: 1.1, h2| consend", True)
    edge("sink -->|QUIC: h3| udptx", True)
    edge("consend ==> cout", True)
    edge("udptx ==> cout", True)
    if detailed:
        edge("tls -.- mods")  # the module inventory hangs off the presentation layer (association, no arrow)
    out += edges
    out.extend(
        [
            "",
            "  class cin,cout ext;",
            "  class reg,cfg,run,routes setup;",
            "  class listen,ring,udprx,udptx,consend l4;",
            "  class seam,sink seam;",
            f"  class tls,parser,h2,h3{',mods' if detailed else ''} l6;",
            "  class mae,mw l7;",
            "  class handler,resp you;",
            "  classDef ext fill:#64748b33,stroke:#475569,stroke-width:1.5px;",
            "  classDef setup fill:#94a3b81f,stroke:#94a3b8;",
            "  classDef l4 fill:#f9731626,stroke:#f97316,stroke-width:1.5px;",
            "  classDef seam fill:#10b981,stroke:#047857,color:#ffffff;",
            "  classDef l6 fill:#3b82f626,stroke:#3b82f6,stroke-width:1.5px;",
            "  classDef l7 fill:#6366f126,stroke:#6366f1,stroke-width:1.5px;",
            "  classDef you fill:#f59e0b,stroke:#b45309,color:#3b2508;",
            "  style SETUP fill:#8888880f,stroke:#94a3b8,stroke-width:1px;",
            "  linkStyle default stroke-width:2.5px;",
            f"  linkStyle {','.join(str(i) for i in res)} stroke:#10b981,stroke-width:3px;",
        ]
    )
    return "\n".join(out)


def write_mmd(name, mmd):
    """Write the mermaid source to docs/diagrams/<name>.mmd (the render input + the editable source)."""
    os.makedirs(DIAGRAMS, exist_ok=True)
    with open(os.path.join(DIAGRAMS, name + ".mmd"), "w", encoding="utf-8", newline="\n") as f:
        f.write(mmd + "\n")


def picture(name, alt, rel, width=None, zoom=False):
    """A <picture> that serves the dark SVG in dark mode, and the light one in other modes.

    The argument rel is the path prefix. The image is an SVG, because its labels are native <text>
    (htmlLabels:false in the source). Thus the GitHub sanitizer keeps them. A vector also keeps the
    type selectable and sharp at each zoom. A renderer that measures a label in one font and draws
    it in another cannot clip it.

    This is a tall top-to-bottom waterfall. Thus at full column width, it fills the page. Pass
    `width` to cap the rendered size (GitHub obeys `width` on <img>). Pass `zoom=True` to link to
    the standalone file, where it scales to the viewport, and not to a fixed raster.
    """
    block = f'<img alt="{alt}" src="{rel}/{name}.svg"' + (f' width="{width}"' if width else "") + ">"
    if zoom:
        return f'<a href="{rel}/{name}.svg" title="Open the request-lifecycle diagram full size">\n  {block}\n</a>'
    return block


def build_block():
    write_mmd("api_flow", mermaid())
    return "\n".join(
        [
            "> `tools/ci_tooling/generate/gen_api_flow.py` writes this block from the public API,"
            " `protocore_builtins.c` and `presentation/`. Do not change it by hand. The picture is an SVG with"
            " native text labels, and thus it stays sharp at each scale and you can select the text. Its Mermaid source"
            " is [`docs/diagrams/api_flow.mmd`](docs/diagrams/api_flow.mmd).",
            "",
            "**How to read it:** follow the arrows. A **request comes in** at the top from a client. It travels"
            " **down** through the four OSI layers: L4 wire bytes, L5 protocol pick, L6 decode into a request and"
            " L7 your routes. Your handler runs, and the **response goes back out** along the **green** arrows."
            " Each box shows a step in plain English, with the exact function under it. You only write the two"
            " **amber** parts: register your routes (top) and your handler (middle).",
            "",
            "The one idea to keep: the library turns each HTTP version (1.1, 2, 3) into the *same* request, and"
            " answers it through *one* response path. So your routes and your handler never see which protocol a"
            " client used.",
            "",
            "| Color | Layer |",
            "| --- | --- |",
            "| Amber outline | **L4 Transport** - raw bytes on/off the wire |",
            "| Green | **L5 Session** - the two seams that pick the protocol in and frame the reply out |",
            "| Blue | **L6 Presentation** - decrypt + turn bytes into a request |",
            "| Indigo | **L7 Application** - route matching + your handlers |",
            "| Solid amber fill | the parts **you** write |",
            "",
            picture(
                "api_flow",
                "Request lifecycle: a request travels down the OSI layers to your handler; the response returns",
                "docs/diagrams",
                width=460,
                zoom=True,
            ),
        ]
    )


def build_detail_block():
    write_mmd("api_flow_detail", mermaid(detailed=True))
    return "\n".join(
        [
            "> `tools/ci_tooling/generate/gen_api_flow.py` writes this block from the public API,"
            " `protocore_builtins.c` and `presentation/`. Do not change it by hand. This is the full form of the"
            " simple request chart in the [README](../README.md). It has the same waterfall from top to bottom,"
            " and it shows each public method, each registered protocol and each Layer-6 module on disk."
            " The color is the OSI layer, and the green path is the response. Mermaid source:"
            " [`diagrams/api_flow_detail.mmd`](diagrams/api_flow_detail.mmd).",
            "",
            picture("api_flow_detail", "Full request lifecycle with every method, protocol, and module", "diagrams"),
        ]
    )


if __name__ == "__main__":
    chk = "--check" in sys.argv[1:]
    rc = dr.apply(README, {REGION: build_block()}, check=chk)
    rc |= dr.apply(ARCH, {REGION_DETAIL: build_detail_block()}, check=chk)
    raise SystemExit(rc)
