# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SFTP and SCP interop: move files to and from the SSH server of the device with the OpenSSH clients.

Role: the device is the server (PROTO_SSH on :22, with the SFTP subsystem and the SCP exec channel). The peer drives the
OpenSSH `sftp` client in batch mode, and the OpenSSH `scp` client with -O, which selects the legacy rcp protocol and not
SFTP. Each file that goes up comes back down, and the peer compares the bytes. Thus each check is a full round trip
through the server and its store, against an implementation that this project did not write.

The checks follow SFTP version 3 (draft-ietf-secsh-filexfer-02). They cover REALPATH (sec 6.9), and OPEN, WRITE, READ
and CLOSE (sec 6.3, 6.4). They cover OPENDIR and READDIR (sec 6.7), and MKDIR, RMDIR, REMOVE and RENAME (sec 6.5,
6.6). They also cover the status of a read of a file that is not there (sec 7, SSH_FX_NO_SUCH_FILE). The SFTP subsystem opens
as RFC 4254 sec 6.5 tells.

The peer needs `sftp` and `scp` on PATH. It gives the password through `sshpass` where that is on PATH, and else
through SSH_ASKPASS, as the ssh peer does. The host key changes at each start of the host example. Thus the peer does
not check it against known_hosts.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from ._common import Probe
from .ssh_peer import _password_route

NAME = "sftp"
HELP = "move files with OpenSSH sftp and scp -O (device-as-server): SFTP v3 and the rcp sink"

# The files of the run go in the build directory of the repository, which git ignores.
_WORK = Path(__file__).resolve().parents[3] / "build" / "interop" / "sftp"
_SMALL = b"protocore sftp interop\n"
# Larger than one SFTP read (PROTOCORE_SFTP_MAX_READ) and than one request packet. Thus the upload streams its WRITE
# data across CHANNEL_DATA messages, and the download takes more than one READ.
_BLOB_BYTES = 8192


def add_args(p) -> None:
    p.add_argument("--host", required=True, help="device IP / hostname (the SSH server)")
    p.add_argument("--port", type=int, default=22, help="device SSH port (default 22)")
    p.add_argument("--user", default="admin", help="username (default admin)")
    p.add_argument("--password", default="s3cret", help="password (default s3cret)")
    p.add_argument("--timeout", type=float, default=30.0, help="timeout seconds for each client run")


def _options(args) -> list:
    return [
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
        "-o", f"ConnectTimeout={int(args.timeout)}",
    ]  # fmt: skip


def _run(cmd, route, args):
    """Run one client; give (exit code, stdout, stderr). A timeout gives exit code None."""
    prefix, env = route
    try:
        proc = subprocess.run(
            prefix + cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=args.timeout, env=env, cwd=_WORK
        )
    except subprocess.TimeoutExpired:
        return None, "", "timed out"
    return proc.returncode, proc.stdout.decode("latin1"), proc.stderr.decode("latin1")


def _sftp(sftp, route, args, lines):
    """Run one batch of sftp commands. A line that starts with '-' may fail, and the batch goes on."""
    batch = _WORK / "batch.txt"
    batch.write_bytes(("\n".join(lines) + "\n").encode("ascii"))
    # sftp -b gives ssh BatchMode=yes, which turns off the password method. ssh keeps the first value of an option.
    # Thus BatchMode=no comes before -b.
    cmd = [sftp, "-P", str(args.port), "-o", "BatchMode=no", "-b", str(batch)] + _options(args)
    cmd.append(f"{args.user}@{args.host}")
    return _run(cmd, route, args)


def _last(text: str) -> str:
    """The last line of a client's error output, or an empty text."""
    lines = text.strip().splitlines()
    return lines[-1] if lines else ""


def _same(name: str, want: bytes) -> bool:
    path = _WORK / name
    return path.is_file() and path.read_bytes() == want


def run(args) -> bool:
    pr = Probe(f"sftp device={args.host}:{args.port}")
    sftp = shutil.which("sftp")
    scp = shutil.which("scp")
    if not sftp or not scp:
        sys.stderr.write(
            "error: missing native dependency for the sftp peer (sftp, scp).\n"
            "       install: apt install openssh-client  (or brew install openssh)\n"
        )
        sys.exit(2)
    route = _password_route(args)
    if _WORK.exists():
        shutil.rmtree(_WORK)
    _WORK.mkdir(parents=True)
    blob = os.urandom(_BLOB_BYTES)
    (_WORK / "small.txt").write_bytes(_SMALL)
    (_WORK / "blob.bin").write_bytes(blob)

    # One session puts the files, lists them, moves one, and takes them back.
    code, out, err = _sftp(
        sftp,
        route,
        args,
        [
            "pwd",
            "mkdir /d",
            "put small.txt /d/small.txt",
            "put blob.bin /blob.bin",
            "ls -l /d",
            "rename /blob.bin /d/blob2.bin",
            "get /d/small.txt got_small.txt",
            "get /d/blob2.bin got_blob.bin",
        ],
    )
    if code is None:
        pr.check("the sftp session completes within the timeout", False, err)
        return pr.summary()
    pr.check("the SFTP subsystem opens, and the batch runs to its end (RFC 4254 sec 6.5)", code == 0,
             _last(err) if code else "")  # fmt: skip
    pr.check("REALPATH of the start directory is / (sec 6.9)", "Remote working directory: /" in out,
             next((line for line in out.splitlines() if "working directory" in line), ""))  # fmt: skip
    pr.check("READDIR lists the uploaded file (sec 6.7)", "small.txt" in out, "")
    pr.check("a small file comes back with each byte the same (OPEN, WRITE, READ, CLOSE: sec 6.3, 6.4)",
             _same("got_small.txt", _SMALL), "")  # fmt: skip
    pr.check(f"a file of {_BLOB_BYTES} bytes comes back with each byte the same, after RENAME (sec 6.5)",
             _same("got_blob.bin", blob), "")  # fmt: skip

    # A read of a file that is not there.
    code, out, err = _sftp(sftp, route, args, ["-get /none got_none.bin"])
    pr.check("a read of a missing file is refused, and makes no local file (sec 7, SSH_FX_NO_SUCH_FILE)",
             code is not None and "not found" in err and not (_WORK / "got_none.bin").exists(),
             _last(err))  # fmt: skip

    # The rcp protocol: scp -O puts each file through the sink (scp -t), and takes it back through the source
    # (scp -f). SCP binds a root of its own, apart from the root of SFTP. Thus SCP reads back what SCP wrote.
    remote = f"{args.user}@{args.host}"
    for local, data in (("small.txt", _SMALL), ("blob.bin", blob)):
        code, out, err = _run([scp, "-O", "-P", str(args.port)] + _options(args) + [local, f"{remote}:/{local}"],
                              route, args)  # fmt: skip
        pr.check(f"scp -O puts {local} through the rcp sink", code == 0, _last(err) if code else "")
        code, out, err = _run([scp, "-O", "-P", str(args.port)] + _options(args) + [f"{remote}:/{local}",
                              "scp_" + local], route, args)  # fmt: skip
        pr.check(f"scp -O takes {local} back through the rcp source with each byte the same",
                 code == 0 and _same("scp_" + local, data), _last(err) if code else "")  # fmt: skip

    # Take it all away again.
    code, out, err = _sftp(sftp, route, args, ["rm /d/small.txt", "rm /d/blob2.bin", "rmdir /d", "ls -1 /"])
    pr.check("REMOVE and RMDIR empty the store (sec 6.5, 6.6)", code == 0 and "/d" not in out.split("ls -1 /", 1)[-1],
             _last(err) if code else "")  # fmt: skip
    return pr.summary()
