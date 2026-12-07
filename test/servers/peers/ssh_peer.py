# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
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
list it as an offered KEX, and the matrix skips it. The peer needs ssh on PATH. It gives the password through
sshpass where that is on PATH, and else through SSH_ASKPASS (OpenSSH >= 8.4).

The host key of the rig is a demo key that has no value, and a host example draws a new key at each start. Thus the
peer does not check the key against known_hosts. The check is the SSH-2 protocol, the authentication and the channel.
It is not the trust of the host.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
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
    trace, out, timed_out = _session(ssh, route, args, kex=_KEX, hostkey=_HOSTKEY, cipher=_CIPHER, verbose="-vv")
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
        f"KEX negotiated {_KEX}",
        traced(f"kex: algorithm: {_KEX}"),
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
                              kex=_KEX, hostkey=hk, cipher="aes256-ctr")  # fmt: skip
        for c in offer["cipher"].split(","):
            if c:
                _matrix_check(pr, ssh, route, args, f"cipher {c}", "server->client cipher: " + c,
                              kex=_KEX, hostkey=_HOSTKEY, cipher=c)  # fmt: skip
        for m in offer["mac"].split(","):
            if m:  # MACs only apply to the non-AEAD cipher
                # Read the MAC back as the loops above do. If not, the entry passes on echo+auth alone. "compression:"
                # is in the needle, because hmac-sha2-256 is the start of hmac-sha2-256-etm@openssh.com.
                _matrix_check(pr, ssh, route, args, f"mac {m}", f"MAC: {m} compression:", kex=_KEX,
                              hostkey=_HOSTKEY, cipher="aes256-ctr", mac=m)  # fmt: skip

    if args.keys:
        _publickey_checks(pr, ssh, route, args, Path(args.keys))

    return pr.summary()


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
        trace, out, timed_out = _session(ssh, route, args, kex=_KEX, hostkey=_HOSTKEY, cipher=_CIPHER,
                                         identity=(keys / name, algorithm))  # fmt: skip
        ok = (not timed_out) and 'using "publickey"' in trace and "Authenticated to " in trace and _MARKER in out
        detail = _grep1(trace, "Authenticated to") or _grep1(trace, "Permission denied") or "no echo"
        pr.check(f"publickey sign-in with an {algorithm} key ({standard}, RFC 4252 sec 7)", ok, detail)
    trace, out, timed_out = _session(ssh, route, args, kex=_KEX, hostkey=_HOSTKEY, cipher=_CIPHER,
                                     identity=(keys / "id_refused", "ssh-ed25519"))  # fmt: skip
    refused = (not timed_out) and "Authenticated to " not in trace and _MARKER not in out
    pr.check("the device refuses a key that it does not accept (RFC 4252 sec 7)", refused,
             _grep1(trace, "Permission denied") or _grep1(trace, "Authenticated to"))  # fmt: skip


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
