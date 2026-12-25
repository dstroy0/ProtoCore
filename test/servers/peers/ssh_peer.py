# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""SSH interop: open a full SSH-2 session on the server of the device with OpenSSH, the reference implementation.

Role: the device is the server (ProtoConn::PROTO_SSH on :22). The peer drives the OpenSSH client. The client must use
the modern suite of the device: the curve25519-sha256 KEX, the ssh-ed25519 host key, and the
chacha20-poly1305@openssh.com cipher. Then it does the password method of RFC 4252, and opens an RFC 4254 shell channel.
Thus the check covers the emit path of the binary packets from end to end, and not only the crypto primitives.

The host unit tests give their own emit callback. Only a real client finds a server that completes KEX and then sends no
reply.

With --matrix, the peer reads the algorithms that the server offers from the -vv trace of OpenSSH. Then it
makes the client use each one in turn: each KEX, host key, cipher and MAC that the device offers. Thus a fault in one
algorithm of a list shows, and not only a fault of the default tuple. An example is a host-key name-list that drops
rsa-sha2-256 when the device holds all three host keys.

The matrix tests only what the server offers. Thus it
follows the keys of the device: ed25519 only, or all three host keys. It does not fail on an algorithm that the device
does not offer.

The peer uses OpenSSH and not a pip client, because OpenSSH is the reference implementation. It works with each cipher
and MAC that the device offers. mlkem768x25519-sha256 (the PQC hybrid) needs OpenSSH >= 9.9. An older client does not
list it as an offered KEX, and the matrix skips it.

With --kex, the core session and the matrix use that KEX in place of curve25519-sha256. A server of PQ/T hybrids only
needs that. With --refused-kex, the offer of the server must not hold a method of the list. A client that offers only
that method must get no session.

The peer needs ssh on PATH. It gives the password through sshpass where that is on PATH, and else through SSH_ASKPASS
(OpenSSH >= 8.4).

The host key of the rig is a demo key that has no value, and a host example draws a new key at each start. Thus the
peer does not check the key against known_hosts. The check is the SSH-2 protocol, the authentication and the channel.
It is not the trust of the host.
"""

from __future__ import annotations

import http.server
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

from ._common import Probe

# Force the device's preferred modern suite so the core check is deterministic (not "whatever OpenSSH
# and the device happen to agree on this release"). The device advertises exactly these first.
_KEX = "curve25519-sha256"
_HOSTKEY = "ssh-ed25519"
_CIPHER = "chacha20-poly1305@openssh.com"
_MARKER = "pc-interop-echo-42"


def add_args(p) -> None:
    p.add_argument("--host", required=True, help="device IP / hostname (the SSH server)")
    p.add_argument("--port", type=int, default=22, help="device SSH port (default 22)")
    p.add_argument("--user", default="admin", help="username (default admin)")
    p.add_argument("--password", default="s3cret", help="password (default s3cret)")
    p.add_argument("--timeout", type=float, default=15.0, help="timeout seconds")
    p.add_argument(
        "--matrix",
        action="store_true",
        help="force every KEX/host-key/cipher/MAC the server advertises, one at a time (full interop matrix)",
    )
    p.add_argument(
        "--ssh",
        default="ssh",
        help="path to the ssh client (e.g. a locally built OpenSSH >= 9.9 for mlkem)",
    )
    p.add_argument(
        "--kex",
        default=_KEX,
        help=f"the KEX of the core session and of each matrix session that forces another algorithm (default {_KEX})",
    )
    p.add_argument(
        "--refused-kex",
        default=None,
        help="comma-separated KEX methods that the device must not offer and must refuse: a session that offers only "
        "one of them must end with no matching key exchange method (RFC 4253 sec 7.1)",
    )
    p.add_argument(
        "--forward-at",
        default=None,
        help="an address of this host that the device can reach: the peer serves a page there, and reads it through "
        "a local forward (ssh -L) and a remote forward (ssh -R) of the device. The forward policy of the device must "
        "allow this address and deny 127.0.0.1",
    )
    p.add_argument(
        "--rforward-port",
        type=int,
        default=8023,
        help="the port that the remote forward (ssh -R) asks the device to listen on (default 8023)",
    )
    p.add_argument(
        "--keys",
        default=None,
        help="a directory of client keys that the device accepts (id_ed25519, id_ecdsa, id_rsa) and one it refuses "
        "(id_refused): the peer then signs in with each key by the publickey method",
    )


NAME = "ssh"
HELP = "complete a full SSH-2 session via OpenSSH (device-as-server); --matrix forces every advertised algorithm"


# The askpass helper prints the password from the environment. Thus the file holds no secret. It sits in the build
# directory of the repository, which git ignores.
_ASKPASS = Path(__file__).resolve().parents[3] / "build" / "interop" / "ssh_askpass.sh"
_ASKPASS_ENV = "PC_INTEROP_SSH_PASSWORD"
# The client trace of the last session. It sits in the build directory of the repository, which git ignores.
_TRACE = Path(__file__).resolve().parents[3] / "build" / "interop" / "ssh_trace.txt"


def _password_route(args):
    """The command prefix and the environment that give OpenSSH the password: sshpass, else SSH_ASKPASS."""
    sshpass = shutil.which("sshpass")
    if sshpass:
        return [sshpass, "-p", args.password], None
    _ASKPASS.parent.mkdir(parents=True, exist_ok=True)
    _ASKPASS.write_bytes(("#!/bin/sh\nprintf '%s\\n' \"$" + _ASKPASS_ENV + '"\n').encode("ascii"))
    _ASKPASS.chmod(0o755)
    env = dict(os.environ, SSH_ASKPASS=str(_ASKPASS), SSH_ASKPASS_REQUIRE="force", DISPLAY=":0")
    env[_ASKPASS_ENV] = args.password
    return [], env


def _session(ssh, route, args, *, kex=None, hostkey=None, cipher=None, mac=None, identity=None, verbose="-v"):
    """Run one OpenSSH session forcing the given algorithms; return (trace, stdout, timed_out).

    The client asks for a shell with no terminal (-T). RFC 4254 sec 6.2 lets a server refuse a pty-req, and OpenSSH
    ends a forced terminal session (-tt) on that refusal. The echo of the device keeps its shell open until the client
    ends it. Thus the peer writes the marker, reads until the marker comes back, and then ends the client itself.

    With @p identity, a pair of the key file and the signature algorithm, the client signs in by the publickey method
    with that key alone. Else it signs in by the password method.
    """
    prefix, env = route
    if identity:
        key, algorithm = identity
        prefix, env = [], None
        method = ["-o", "PasswordAuthentication=no", "-o", "PreferredAuthentications=publickey",
                  "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-i", str(key),
                  "-o", f"PubkeyAcceptedAlgorithms={algorithm}"]  # fmt: skip
    else:
        method = ["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password"]
    cmd = prefix + [ssh, verbose, "-T", "-p", str(args.port),
           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", *method,
           "-o", f"ConnectTimeout={int(args.timeout)}"]  # fmt: skip
    if kex:
        cmd += ["-o", f"KexAlgorithms={kex}"]
    if hostkey:
        cmd += ["-o", f"HostKeyAlgorithms={hostkey}"]
    if cipher:
        cmd += ["-o", f"Ciphers={cipher}"]
    if mac:
        cmd += ["-o", f"MACs={mac}"]
    cmd.append(f"{args.user}@{args.host}")
    # The trace goes to a file. A pipe that nobody reads can fill, and then the client stops.
    _TRACE.parent.mkdir(parents=True, exist_ok=True)
    marker = _MARKER.encode()
    received = bytearray()
    done = threading.Event()
    with open(_TRACE, "wb") as trace_file:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=trace_file, env=env)

        def pump():
            # The event fires when the marker comes back, or when the client closes its output.
            for chunk in iter(lambda: proc.stdout.read1(256), b""):
                received.extend(chunk)
                if marker in received:
                    break
            done.set()

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        try:
            proc.stdin.write(marker + b"\n")
            proc.stdin.flush()
        except OSError:
            pass  # the client already ended; the trace tells why
        finished = done.wait(args.timeout)
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        reader.join(timeout=5)
    trace = _TRACE.read_bytes().decode("latin1")
    return trace, received.decode("latin1"), not finished


def run(args) -> bool:
    pr = Probe(f"ssh device={args.host}:{args.port}")
    ssh = shutil.which(args.ssh) or shutil.which("ssh")
    if not ssh:
        sys.stderr.write(
            "error: missing native dependency for the ssh peer (ssh).\n"
            "       install: apt install openssh-client  (or brew install openssh)\n"
        )
        sys.exit(2)
    route = _password_route(args)

    # --- core check: the default modern tuple completes a full session ------------------------------
    trace, out, timed_out = _session(ssh, route, args, kex=args.kex, hostkey=_HOSTKEY, cipher=_CIPHER, verbose="-vv")
    if timed_out:
        pr.check(
            "SSH session completes within the timeout",
            False,
            f"timed out after {args.timeout}s",
        )
        return pr.summary()

    def traced(needle: str) -> bool:
        return needle in trace

    pr.check(
        f"KEX negotiated {args.kex}",
        traced(f"kex: algorithm: {args.kex}"),
        _grep1(trace, "kex: algorithm:"),
    )
    pr.check(f"host key is {_HOSTKEY}", traced(f"kex: host key algorithm: {_HOSTKEY}"),
             _grep1(trace, "kex: host key algorithm:"))  # fmt: skip
    pr.check(f"server->client cipher is {_CIPHER}", traced(f"server->client cipher: {_CIPHER}"),
             _grep1(trace, "server->client cipher:"))  # fmt: skip
    pr.check(
        "NEWKEYS: encryption activated both directions",
        traced("SSH2_MSG_NEWKEYS received"),
        "",
    )
    pr.check("password auth accepted (RFC 4252)",
             "Authenticated to " in trace and 'using "password"' in trace, _grep1(trace, "Authenticated to"))  # fmt: skip
    pr.check("channel data echoes back over the encrypted session (RFC 4254 CHANNEL_DATA)",
             _MARKER in out, out.replace("\n", " ")[:48].strip())  # fmt: skip

    # --- optional full matrix: force every algorithm the server advertises --------------------------
    if args.matrix:
        offer = _server_offer(trace)
        pr.info("server advertises: kex=[{kex}] hostkey=[{hostkey}] cipher=[{cipher}] mac=[{mac}]".format(**offer))
        client_kex = set(_client_supported(ssh))
        for kex in offer["kex"].split(","):
            if kex in ("ext-info-s", "kex-strict-s-v00@openssh.com") or not kex:
                continue
            if kex not in client_kex:
                pr.info(f"skip kex {kex} (this OpenSSH client does not implement it)")
                continue
            _matrix_check(pr, ssh, route, args, f"KEX {kex}", "kex: algorithm: " + kex, kex=kex, hostkey=_HOSTKEY,
                          cipher=_CIPHER)  # fmt: skip
        for hk in offer["hostkey"].split(","):
            if hk:
                _matrix_check(pr, ssh, route, args, f"host key {hk}", "kex: host key algorithm: " + hk,
                              kex=args.kex, hostkey=hk, cipher="aes256-ctr")  # fmt: skip
        for c in offer["cipher"].split(","):
            if c:
                _matrix_check(pr, ssh, route, args, f"cipher {c}", "server->client cipher: " + c,
                              kex=args.kex, hostkey=_HOSTKEY, cipher=c)  # fmt: skip
        for m in offer["mac"].split(","):
            if m:  # MACs only apply to the non-AEAD cipher
                # Read the MAC back as the loops above do. If not, the entry passes on echo+auth alone. "compression:"
                # is in the needle, because hmac-sha2-256 is the start of hmac-sha2-256-etm@openssh.com.
                _matrix_check(pr, ssh, route, args, f"mac {m}", f"MAC: {m} compression:", kex=args.kex,
                              hostkey=_HOSTKEY, cipher="aes256-ctr", mac=m)  # fmt: skip

    if args.refused_kex:
        _refused_kex_checks(pr, ssh, route, args, _server_offer(trace))
    if args.keys:
        _publickey_checks(pr, ssh, route, args, Path(args.keys))
    if args.forward_at:
        _forward_checks(pr, ssh, route, args)

    return pr.summary()


# The page of the forward checks, and the log of the OpenSSH session that holds the forwards. The log sits in the build
# directory of the repository, which git ignores.
_FORWARD_PAGE = b"a page of the peer, through a forward of the device\n"
_FORWARD_LOG = Path(__file__).resolve().parents[3] / "build" / "interop" / "ssh_forward.txt"


class _PageHandler(http.server.BaseHTTPRequestHandler):
    """Gives _FORWARD_PAGE for each GET."""

    def do_GET(self):  # noqa: N802 (the name is the API of http.server)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(_FORWARD_PAGE)))
        self.end_headers()
        self.wfile.write(_FORWARD_PAGE)

    def log_message(self, *_):
        pass


def _free_port() -> int:
    """A TCP port of 127.0.0.1 that no socket holds."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _get(url: str, seconds: float):
    """The body of GET @p url, or None when no body comes in @p seconds."""
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with direct.open(url, timeout=5) as reply:
                return reply.read()
        except OSError:
            time.sleep(0.5)
    return None


def _end(process) -> None:
    """End @p process, and wait for it."""
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _forward_checks(pr, ssh, route, args) -> None:
    """The port forward of RFC 4254 sec 7, through one OpenSSH session that holds three forwards.

    The peer serves _FORWARD_PAGE on --forward-at. The session asks for a local forward (ssh -L) from a port of this
    host to the page. It asks for a local forward to 127.0.0.1:9 of the device, which the device refuses. It also asks
    for a remote forward (ssh -R) from --rforward-port of each address of the device to the page. With no address, ssh
    asks for localhost, and only the device can then reach the port (RFC 4254 sec 7.1).

    The peer reads the page through each forward, tries the refused forward, and reads the page again. Then it ends the
    session. The listener of the remote forward must close with the session.
    """
    server = http.server.ThreadingHTTPServer((args.forward_at, 0), _PageHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target = f"{args.forward_at}:{server.server_address[1]}"
    local, refused = _free_port(), _free_port()
    _FORWARD_LOG.parent.mkdir(parents=True, exist_ok=True)
    prefix, env = route
    cmd = prefix + [ssh, "-v", "-N", "-p", str(args.port),
           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
           "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password", "-o", "ExitOnForwardFailure=yes",
           "-L", f"127.0.0.1:{local}:{target}", "-L", f"127.0.0.1:{refused}:127.0.0.1:9",
           "-R", f"*:{args.rforward_port}:{target}", f"{args.user}@{args.host}"]  # fmt: skip
    # The log of the session goes to a file, as the trace of a session does. A pipe that nobody reads can fill.
    with open(_FORWARD_LOG, "wb") as log:
        session = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log,
                                   env=env)  # fmt: skip
    remote = f"http://{args.host}:{args.rforward_port}/"
    try:
        pr.check(
            "GET through a local forward (ssh -L) gives the page (RFC 4254 sec 7.2 direct-tcpip)",
            _get(f"http://127.0.0.1:{local}/", args.timeout) == _FORWARD_PAGE,
        )
        pr.check(
            "GET on the listener of a remote forward (ssh -R) gives the page (RFC 4254 sec 7.1 tcpip-forward)",
            _get(remote, args.timeout) == _FORWARD_PAGE,
        )
        none = _get(f"http://127.0.0.1:{refused}/", 3.0) is None
        prohibited = "open failed: administratively prohibited" in _FORWARD_LOG.read_text(errors="replace")
        pr.check(
            "a local forward to a target that the policy denies fails as administratively prohibited "
            "(RFC 4254 sec 5.1, sec 7.2)",
            none and prohibited,
        )
        pr.check(
            "after the refused open, the session holds and the local forward gives the page again",
            session.poll() is None and _get(f"http://127.0.0.1:{local}/", args.timeout) == _FORWARD_PAGE,
        )
    finally:
        _end(session)
        server.shutdown()
        server.server_close()
    pr.check(
        "when the session ends, the listener of its remote forward closes (RFC 4254 sec 7.1)",
        _get(remote, 3.0) is None,
    )


# Each key that the device accepts, with the signature algorithm that the client uses for it and its standard. One RSA
# key signs with each hash of RFC 8332, and the device reads the hash from the name of the algorithm.
_KEYS = (
    ("id_ed25519", "ssh-ed25519", "RFC 8709 sec 6"),
    ("id_ecdsa", "ecdsa-sha2-nistp256", "RFC 5656 sec 3.1.2"),
    ("id_rsa", "rsa-sha2-256", "RFC 8332 sec 3"),
    ("id_rsa", "rsa-sha2-512", "RFC 8332 sec 3"),
)


def _publickey_checks(pr, ssh, route, args, keys) -> None:
    """Sign in with each key of _KEYS by the publickey method (RFC 4252 sec 7), and then with a key that the device
    does not accept. The device must accept each key of _KEYS, and must refuse the last key."""
    for name, algorithm, standard in _KEYS:
        trace, out, timed_out = _session(ssh, route, args, kex=args.kex, hostkey=_HOSTKEY, cipher=_CIPHER,
                                         identity=(keys / name, algorithm))  # fmt: skip
        ok = (not timed_out) and 'using "publickey"' in trace and "Authenticated to " in trace and _MARKER in out
        detail = _grep1(trace, "Authenticated to") or _grep1(trace, "Permission denied") or "no echo"
        pr.check(f"publickey sign-in with an {algorithm} key ({standard}, RFC 4252 sec 7)", ok, detail)
    trace, out, timed_out = _session(ssh, route, args, kex=args.kex, hostkey=_HOSTKEY, cipher=_CIPHER,
                                     identity=(keys / "id_refused", "ssh-ed25519"))  # fmt: skip
    refused = (not timed_out) and "Authenticated to " not in trace and _MARKER not in out
    pr.check("the device refuses a key that it does not accept (RFC 4252 sec 7)", refused,
             _grep1(trace, "Permission denied") or _grep1(trace, "Authenticated to"))  # fmt: skip


def _refused_kex_checks(pr, ssh, route, args, offer) -> None:
    """Each method of --refused-kex is absent from the KEX list of the server. A client that offers only that method
    gets no session (RFC 4253 sec 7.1). OpenSSH reports no matching key exchange method when the KEXINIT of the server
    arrives first. Else the server sends SSH_MSG_DISCONNECT with SSH_DISCONNECT_KEY_EXCHANGE_FAILED, reason 3 of RFC
    4250 sec 4.2.2, and OpenSSH reports the code after the port."""
    offered = set(offer["kex"].split(","))
    for kex in args.refused_kex.split(","):
        pr.check(f"the device does not offer KEX {kex}", kex not in offered, offer["kex"])
        trace, out, timed_out = _session(ssh, route, args, kex=kex, hostkey=_HOSTKEY, cipher=_CIPHER)
        failed = "no matching key exchange method" in trace or f"port {args.port}:3: " in trace
        refused = (not timed_out) and failed and "Authenticated to " not in trace and _MARKER not in out
        pr.check(f"the device refuses a client that offers only KEX {kex} (RFC 4253 sec 7.1)", refused,
                 _grep1(trace, "Unable to negotiate") or _grep1(trace, "Received disconnect")
                 or _grep1(trace, "Connection closed"))  # fmt: skip


def _matrix_check(pr, ssh, route, args, label, neg_needle, **algos) -> None:
    """Force one algorithm, require the session to complete (KEX+auth+echo) and, if given, that the
    requested algorithm was the one actually negotiated."""
    trace, out, timed_out = _session(ssh, route, args, **algos)
    if timed_out:
        pr.check(label, False, "timed out")
        return
    ok = (_MARKER in out) and ("Authenticated to " in trace)
    if neg_needle:
        ok = ok and (neg_needle in trace)
    detail = "echo+auth" if ok else _grep1(trace, "Unable to negotiate") or "no echo"
    pr.check(label, ok, detail)


def _server_offer(trace: str) -> dict:
    """Extract the server's advertised algorithm lists from an OpenSSH -vv trace. After the line
    'peer server KEXINIT proposal' OpenSSH prints the server's KEX/host-key/cipher/MAC lists."""
    out = {"kex": "", "hostkey": "", "cipher": "", "mac": ""}
    lines = trace.splitlines()
    for i, line in enumerate(lines):
        if "peer server KEXINIT proposal" not in line:
            continue
        for nxt in lines[i + 1 : i + 12]:
            body = nxt.split("debug2: ")[-1]
            if body.startswith("KEX algorithms:"):
                out["kex"] = body.split(":", 1)[1].strip()
            elif body.startswith("host key algorithms:"):
                out["hostkey"] = body.split(":", 1)[1].strip()
            elif body.startswith("ciphers stoc:") and not out["cipher"]:
                out["cipher"] = body.split(":", 1)[1].strip()
            elif body.startswith("MACs stoc:") and not out["mac"]:
                out["mac"] = body.split(":", 1)[1].strip()
        break
    return out


def _client_supported(ssh: str) -> list:
    """KEX algorithms this OpenSSH client implements (so the matrix skips e.g. mlkem on ssh < 9.9)."""
    try:
        r = subprocess.run(
            [ssh, "-Q", "kex"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        return r.stdout.decode("latin1").split()
    except (subprocess.SubprocessError, FileNotFoundError):
        return []


def _grep1(trace: str, needle: str) -> str:
    for line in trace.splitlines():
        if needle in line:
            return line.split("debug1: ")[-1].split("debug2: ")[-1].strip()
    return ""
