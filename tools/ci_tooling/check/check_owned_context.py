#!/usr/bin/env python3
# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Owner-context guard: fail if a library .c carries a loose file-scope mutable.

The security model of the library is least privilege / object-capability. The mutable state of
every subsystem is in ONE owned, feature-gated context struct with internal linkage:
`static <name>_ctx s_x;`, or the same inside an anonymous namespace. The call graph passes it
explicitly. The only ambient symbols that the guard permits at file scope are:

```
  * the single rooted owner instance(s)  -> a variable whose TYPE ends in `_ctx`
  * immutable data                       -> `const` / `constexpr`
  * functions, structs/enums, typedefs, using, templates, externs
  * the documented cross-TU shared substrate (the protocol-homogeneous pools), allow-listed
```

All other text at file scope is an outlier, and fails this check. Examples are a loose
`static int s_foo;`, or a scattered `Foo g_bar[N];`. The purpose is uniformity, because it shows
the outliers.

A heuristic, and not a full C++ parser. In this codebase, file-scope definitions are at column 0,
for `static` and inside an anonymous `namespace {`. Struct members and function bodies have an
indent. Thus a column-0 anchor separates them cleanly.
"""

import os
import re
import sys
from pathlib import Path

from tools import findroot
from tools.ci_tooling import ports
from tools.ci_tooling.lib import baseline as bl

# findroot walks to the real root at each depth. A count of `.parent` levels from this file stops
# at tools/, and then SRC names no directory, and the guard scans nothing.
ROOT = Path(findroot.root())
SRC = ROOT / "src"

# The linkage half of the rule has a ratchet, and is not absolute. The tree carries contexts with
# the right name and the wrong linkage. The baseline records them, and thus the count can only
# decrease. That is the same contract as the ban 19 / 20 sweeps. The struct half stays absolute,
# and fails on sight.
BASELINE = bl.path_for(__file__, "owned_context_baseline")

# Cross-TU shared substrate: intentionally external-linkage, indexed by every ProtoHandler
# through the L5 seam (see docs/ARCHITECTURE.md). These are the documented "one seam", not
# scattered outliers. Thus they are exempt. Keyed by the exact variable name.
SHARED_SUBSTRATE = {
    "conn_pool",  # transport/tcp/protocol/protocol.c - the TCP connection pool (extern in tcp/common.h)
    "protocore_conn_slots",  # transport/tcp/protocol/protocol.c - the slot ring (extern in tcp/common.h)
    "s_conn_slots_bytes",  # transport/tcp/protocol/protocol.c - the storage the slot ring is laid over
    # server/core/worker/worker.c - what names a worker and an owner, both read before any context exists.
    "s_ctx",
    "s_ctx_worker",
    "s_bound",
    "s_plain_owner",
    "s_secure_owner",
    "http_pool",  # presentation/http/http_parser/http_parser.c - the parsed-request pool (extern in http_parser.h)
    "ws_pool",  # presentation/http/websocket/websocket.c - the WebSocket connection pool (extern in websocket.h)
    "protocore_sse_pool",  # presentation/http/sse/sse.c - the SSE connection pool (extern in sse.h)
    "listener_pool",  # transport/tcp/server/server.c - the listener pool (extern in tcp/common.h)
    "http_req_count",  # presentation/presentation.c - per-slot request counter (extern in presentation.h)
    # SSH per-connection substrate: one row per SSH connection, indexed cross-TU by the SSH layers.
    "ssh_chan",  # ssh/connection/connection.c - the SSH channel table
    "ssh_keys",  # ssh/transport/transport.c - per-conn key material
    "ssh_dh",  # ssh/transport/transport.c - per-conn DH state
    "ssh_pkt",  # ssh/transport/transport.c - per-conn packet state
    "ssh_sess",  # ssh/transport/transport.c - per-conn session state
    "ssh_host_pubkey",  # ssh/transport/ssh_rsa.c - the loaded RSA host public key
    "crypto_work",  # a SshPacketState member (ssh/transport/transport.h); no file-scope definition in src/
    "protocore_ap_ip",  # transport/tcp/protocol/protocol.c - the softAP IP (extern in tcp/common.h)
    # ssh/transport/transport.c - KEX timing counters. It is the only one here that a production
    # build does not have, because the whole definition is under `#ifdef PROTOCORE_SSH_KEX_BENCH`.
    # It is extern, because its purpose is the read: the firmware of the pentest rig prints it from
    # another TU. A bench run has one active connection. Thus a plain instance is enough.
    "protocore_ssh_kex_bench",
}

# A file-scope definition line (column 0). Optional ALL_CAPS attribute macros
# (EXT_RAM_BSS_ATTR, PROTOCORE_*_ATTR, ...) may bracket `static`.
ATTR = r"(?:[A-Z_][A-Z0-9_]*\s+)*"
DEF_RE = re.compile(
    r"^(?P<pre>" + ATTR + r"static\s+" + ATTR + r"|" + ATTR + r")"
    r"(?P<decl>[A-Za-z_][\w:<>,*&\s]*?)"  # type + declarator
    r"(?P<name>[A-Za-z_]\w*)"  # the variable name
    r"\s*(?:\[[^\]]*\])*\s*"  # optional array extents
    r"(?:=|;|\{)"  # initializer / end / brace-init
)

SKIP_FIRST = (
    "return",
    "if",
    "else",
    "for",
    "while",
    "do",
    "switch",
    "case",
    "goto",
    "namespace",
    "using",
    "typedef",
    "template",
    "extern",
    "friend",
    "public",
    "private",
    "protected",
    "struct",
    "class",
    "enum",
    "union",
    "typename",
)


def is_definition_line(line: str):
    """Return (name, type_str) for a column-0 mutable variable definition, else None."""
    if not line or line[0].isspace():
        return None
    s = line.rstrip("\n")
    stripped = s.strip()
    if not stripped or stripped.startswith(("//", "/*", "*", "#", "}", ")", "@")):
        return None
    first = re.match(r"[A-Za-z_]\w*", stripped)
    if first and first.group(0) in SKIP_FIRST:
        return None
    # A `(` before the terminator means a function decl/def (or direct-init, which this
    # codebase does not use for file-scope mutables) - not a plain variable.
    head = re.split(r"[;={]", stripped, maxsplit=1)[0]
    if "(" in head:
        return None
    # A placement macro can stand behind the name: `static FooCtx s_foo PROTOCORE_POOL_PLACEMENT;`.
    m = DEF_RE.match(re.sub(r"\sPROTOCORE_[A-Z0-9_]{0,40}PLACEMENT\b", "", s))
    if not m:
        return None
    decl = (m.group("pre") + m.group("decl")).strip()
    return m.group("name"), decl


def _last_type_token(type_str: str) -> str:
    """The declared type's final token, with pointer punctuation stripped."""
    toks = [t.rstrip("*&") for t in type_str.replace("static", "").split()]
    toks = [t for t in toks if t]  # a bare `*` / `&` token is punctuation, not the type
    return toks[-1] if toks else ""


def is_ctx_type(type_str: str) -> bool:
    """True if the declared type is an owned-context type, or a pointer to one.

    A context whose storage is an mmgr borrow is the single owner of the module, as
    `static <Name>Ctx *`. Thus the code strips the pointer tokens before it reads the last type
    token.

    `Storage` and `Internal` are the pimpl form of the same thing. A converted module keeps its
    state in `static struct <Name>Storage s_store;`, and gets to it through
    `static struct <Name>Internal s_x = {.store = &s_store, .ns = &X};`. That is one owner per
    module, with internal linkage, the same as a `*Ctx`. The suffix is different, and the rule is
    the same."""
    return _last_type_token(type_str).endswith(("_ctx", "Ctx", "Storage", "Internal"))


def is_ns_type(type_str: str) -> bool:
    """True if the declared type is a module's namespace table (`<Name>Ns`).

    This is the ONLY definition that a pimpl module exports. It carries external linkage, because
    that is its purpose. A caller sets its argument members, calls a member through it, and reads
    the outcome from it. A rule of internal linkage here forbids that call convention. The guard
    still makes the state behind it, Storage and Internal, stay static."""
    return _last_type_token(type_str).endswith("Ns")


def is_vars_type(type_str: str) -> bool:
    """True if the declared type is a module's operands object (`<Name>Vars`).

    The sibling of `<Name>Ns`, and external for the same reason. The ENTRIES are in `<Name>Ns`, a
    `static const` that the header initializes. The OPERANDS are in `<Name>Vars <Name>V;`, the one
    object that the .c defines and the header externs. The call convention makes it external:

    ```
        Sha256V.args.data = p;          // the caller writes the operands
        Sha256.hash(work);              // and invokes the entry
        n = Sha256V.n;                  // and reads the outcome off the same handle
    ```

    A rule of internal linkage here forbids that, as it forbids it for the table. The guard keeps
    the state BEHIND it static: Storage, Internal, and the OwnCtx that holds the span of the module.

    With no such test, the guard fails sha256, the reference shape of every converted module. A
    check that fails the reference implementation measures the wrong thing, and its count gives
    no action."""
    return _last_type_token(type_str).endswith("Vars")


def classify(name: str, type_str: str, in_anon_ns: bool) -> bool:
    """True if the guard permits this file-scope definition (owner / const / substrate / seam)."""
    if name in SHARED_SUBSTRATE:
        return True
    if name.startswith("_test"):  # external test-vector seam (accessed from test/)
        return True
    if "::" in type_str:  # an out-of-line CLASS static-member definition - the class owns it
        return True
    # Immutable or per-thread, and not ambient. _Thread_local is the C11 form of thread_local, and
    # the tree uses it. A match of only the C++ form reads per-task storage as a loose global.
    if re.search(r"\b(const|constexpr|thread_local|_Thread_local)\b", type_str):
        return True
    # The single rooted owner: its type ends in `_ctx` (protocore_coap_ctx, protocore_client_ctx, ...).
    # The guard also accepts `Ctx`. Thus a stray PascalCase holdout passes, and does not read as a
    # loose global. docs/SYMBOLS.md makes `protocore_snake_case` the law.
    #
    # The name `*Ctx` does NOT make state owned. INTERNAL LINKAGE does. Each TU can get to a
    # context with external linkage through `extern`, and the owner rule exists to prevent that.
    # Such a context also reads as compliant, because its type name looks right.
    if is_ctx_type(type_str):
        return bool(re.search(r"\bstatic\b", type_str)) or in_anon_ns
    # The exported namespace table, and the operands object beside it. Both need external linkage,
    # because the call convention writes one and reads the other.
    if is_ns_type(type_str) or is_vars_type(type_str):
        return True
    return False


# `extern <Something>Ctx name;` in a header - the declaration that makes a context reachable from
# another TU. The definition-side check cannot see this on its own. It is the half that does the
# damage: it is what turns an owned context into shared state.
EXTERN_CTX_RE = re.compile(r"^\s*extern\s+(?P<type>[A-Za-z_]\w*)\s+(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?;")


def scan_extern_ctx():
    """Headers must not publish a context type through `extern`, because that makes it shared state."""
    out = []
    for hdr in sorted(SRC.rglob("*.h")):
        if ports.is_port(str(hdr.relative_to(ROOT))):
            continue
        for i, line in enumerate(hdr.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = EXTERN_CTX_RE.match(line)
            if not m or m.group("name") in SHARED_SUBSTRATE:
                continue
            if is_ctx_type(m.group("type")):
                out.append((hdr.relative_to(ROOT), i, m.group("name"), line.strip()))
    return out


def main(argv) -> int:
    loose = []  # not a context at all - absolute, fails on sight
    linkage = []  # a context, but external linkage - ratcheted
    for cpp in sorted(
        p for p in SRC.rglob("*") if p.suffix in (".c", ".cpp") and not ports.is_port(str(p.relative_to(ROOT)))
    ):
        anon_depth = -1  # brace depth at which an anonymous namespace opened, or -1
        depth = 0
        for i, line in enumerate(cpp.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if anon_depth < 0 and re.match(r"^namespace\s*\{", line):
                anon_depth = depth
            d = is_definition_line(line)
            if d:
                name, type_str = d
                if not classify(name, type_str, anon_depth >= 0):
                    rel = str(cpp.relative_to(ROOT)).replace(os.sep, "/")
                    # A context with the right name and the wrong linkage is in the ratcheted half.
                    # Each definition that is not a context stays absolute.
                    (linkage if is_ctx_type(type_str) else loose).append((rel, i, name, line.strip()))
            depth += line.count("{") - line.count("}")
            if anon_depth >= 0 and depth <= anon_depth:
                anon_depth = -1

    externs = [(str(p).replace(os.sep, "/"), i, n, t) for p, i, n, t in scan_extern_ctx()]
    # Loose globals are also on the ratchet while the pimpl conversion runs. The ones that stay are
    # state that the conversion did not get to yet, in modules whose callers still read them by
    # name. The record keeps the gate on the job that it can still do: it refuses a NEW ambient
    # global. A gate that fails on every run is a gate that readers ignore. Each conversion drops
    # the count, and the baseline stays prefix-closed under removal. Thus it never increases.
    ratcheted = linkage + externs + loose

    # Key by file + name + OCCURRENCE ORDINAL. With no ordinal, the two `s_cfg` definitions of
    # config_store.cpp become one key. A third one that comes back then passes with no report.
    # check_src_banned records the same trap from the three `t[8]` of ecdsa.cpp. Ordinals keep the
    # recorded set prefix-closed under removal. Thus the count decreases, and never increases.
    seen = {}
    keys = {}
    for v in ratcheted:
        base = f"{v[0]}|{v[2]}"
        seen[base] = seen.get(base, 0) + 1
        keys[v] = f"{base}#{seen[base]}"

    if "--baseline" in argv:
        n = bl.save(BASELINE, (keys[v] for v in ratcheted))
        print(f"check_owned_context: recorded {n} known linkage site(s) as the floor")
        return 0

    new_ratcheted, known, fixed = bl.filter_new(ratcheted, lambda v: keys[v], BASELINE)
    loose_set, linkage_set = set(loose), set(linkage)
    violations = [v for v in new_ratcheted if v in linkage_set or v in loose_set]
    externs = [v for v in new_ratcheted if v in externs]

    if violations or externs:
        if violations:
            print("Owner-context guard: file-scope mutable(s) that no TU owns:\n")
            for path, ln, name, text in violations:
                print(f"  {path}:{ln}: `{name}`  ->  {text}")
            print(
                f"\n{len(violations)} violation(s). Move each into its subsystem's owned <name>_ctx "
                "(see src/services/iot/coap/coap.c), give the context internal linkage (`static`, "
                "or an anonymous namespace), or, if it is genuinely the shared cross-TU substrate, "
                "add it to SHARED_SUBSTRATE in tools/ci_tooling/check/check_owned_context.py."
            )
        if externs:
            print("\nOwner-context guard: context type(s) published by `extern` in a header:\n")
            for path, ln, name, text in externs:
                print(f"  {path}:{ln}: `{name}`  ->  {text}")
            print(
                f"\n{len(externs)} violation(s). A context reachable by `extern` is shared state, "
                "not owned state - naming the type `*Ctx` does not make it owned, internal linkage "
                "does. Keep the definition private to its TU and expose what callers need as "
                "functions (see protocore_resp_holds_slot / protocore_file_holds_slot)."
            )
        return 1
    tail = f" ({known} known linkage site(s) remain{f', {fixed} fixed' if fixed else ''})" if known else ""
    print(f"Owner-context guard: OK - every file-scope mutable lives in an owned _ctx{tail}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
