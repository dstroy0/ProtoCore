# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""SFTP and SCP interop: move files to and from the SSH server of the device with the OpenSSH clients.

Role: the device is the server (PROTO_SSH on :22, with the SFTP subsystem and the SCP exec channel). The peer drives the
OpenSSH `sftp` client in batch mode, and the OpenSSH `scp` client with -O, which selects the legacy rcp protocol and not
SFTP. Each file that goes up comes back down, and the peer compares the bytes. Thus each check is a full round trip
through the server and its store, against an implementation that this project did not write.

The checks follow SFTP version 3 (draft-ietf-secsh-filexfer-02). They cover REALPATH (sec 6.9), and OPEN, WRITE, READ
and CLOSE (sec 6.3, 6.4). They cover OPENDIR and READDIR (sec 6.7), and MKDIR, RMDIR, REMOVE and RENAME (sec 6.5,
6.6). They also cover the status of a read of a file that is not there (sec 7, SSH_FX_NO_SUCH_FILE). The SFTP subsystem opens
as RFC 4254 sec 6.5 tells.

A raw client then sends its own SFTP packets through `ssh -s`, which the OpenSSH sftp client never sends. Some use a
closed handle, end inside a string, or have an unknown type. Some name a path with `..` or a path past the bound. Others
open more handles than the server holds, or list a directory that needs two NAME answers. The checks compare each
status with sec 7.

The peer needs `sftp` and `scp` on PATH. It gives the password through `sshpass` where that is on PATH, and else
through SSH_ASKPASS, as the ssh peer does. The host key changes at each start of the host example. Thus the peer does
not check it against known_hosts.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import threading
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


# SFTP version 3 numbers (draft-ietf-secsh-filexfer-02 sec 3, sec 6.3 and sec 7).
_INIT, _VERSION, _OPEN, _CLOSE, _FSTAT, _SETSTAT, _FSETSTAT = 1, 2, 3, 4, 8, 9, 10
_OPENDIR, _READDIR, _REMOVE, _MKDIR, _RMDIR, _REALPATH = 11, 12, 13, 14, 15, 16
_EXTENDED, _STATUS, _HANDLE, _NAME, _ATTRS = 200, 101, 102, 104, 105
_FXF_READ, _FXF_WRITE, _FXF_CREAT, _FXF_TRUNC = 0x01, 0x02, 0x08, 0x10
_FX_OK, _FX_EOF, _FX_NO_SUCH_FILE, _FX_PERMISSION_DENIED, _FX_FAILURE = 0, 1, 2, 3, 4
_FX_BAD_MESSAGE, _FX_OP_UNSUPPORTED = 5, 8


def _string(b: bytes) -> bytes:
    """A string of RFC 4251 sec 5: a uint32 length, then the octets."""
    return struct.pack(">I", len(b)) + b


class _RawSftp:
    """A raw SFTP v3 client over the subsystem channel of the OpenSSH client (ssh -s ... sftp).

    The OpenSSH client carries the transport, the password and the channel. This class writes each SFTP packet itself
    and reads each answer. Thus it sends the requests that the OpenSSH sftp client never sends. Examples are a closed
    handle, a short packet, and a type that the draft does not define.
    """

    def __init__(self, route, args):
        prefix, env = route
        cmd = prefix + [shutil.which("ssh"), "-s", "-p", str(args.port), "-o", "BatchMode=no"] + _options(args)
        cmd += [f"{args.user}@{args.host}", "sftp"]
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env=env, cwd=_WORK)  # fmt: skip
        # A server that stops its answers blocks a read for ever. The timer ends the client, and the read then sees
        # the end of the stream.
        self.timer = threading.Timer(args.timeout * 4, self.proc.kill)
        self.timer.start()
        self.next_id = 1

    def send(self, packet_type: int, body: bytes) -> None:
        self.proc.stdin.write(struct.pack(">IB", len(body) + 1, packet_type) + body)
        self.proc.stdin.flush()

    def recv(self):
        """The next packet as (type, body after the type), or None at the end of the stream."""
        head = self.proc.stdout.read(4)
        if len(head) < 4:
            return None
        size = struct.unpack(">I", head)[0]
        data = self.proc.stdout.read(size)
        if size == 0 or len(data) < size:
            return None
        return data[0], data[1:]

    def request(self, packet_type: int, body: bytes):
        """Send one request with a new id, and give (type, body after the id) of its answer, or None."""
        request_id = self.next_id
        self.next_id += 1
        self.send(packet_type, struct.pack(">I", request_id) + body)
        answer = self.recv()
        if answer is None or len(answer[1]) < 4 or struct.unpack(">I", answer[1][:4])[0] != request_id:
            return None
        return answer[0], answer[1][4:]

    def status(self, packet_type: int, body: bytes):
        """The status code of the answer to one request, or None where the answer is not a STATUS."""
        answer = self.request(packet_type, body)
        if answer is None or answer[0] != _STATUS:
            return None
        return struct.unpack(">I", answer[1][:4])[0]

    def handle(self, packet_type: int, body: bytes):
        """The handle of the answer to an OPEN or an OPENDIR, or None where the answer is not a HANDLE."""
        answer = self.request(packet_type, body)
        if answer is None or answer[0] != _HANDLE:
            return None
        size = struct.unpack(">I", answer[1][:4])[0]
        return answer[1][4 : 4 + size]

    def close(self) -> int:
        """End the input, and give the exit code of the client."""
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            code = self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = self.proc.wait()
        self.timer.cancel()
        return code


def _open_body(path: bytes, pflags: int) -> bytes:
    """The body of an OPEN after its id (sec 6.3): the path, the pflags and an ATTRS with no fields."""
    return _string(path) + struct.pack(">II", pflags, 0)


def _names(body: bytes) -> list:
    """The file names of a NAME answer (sec 7): a count, then filename, longname and ATTRS for each."""
    count = struct.unpack(">I", body[:4])[0]
    at = 4
    out = []
    for _ in range(count):
        size = struct.unpack(">I", body[at : at + 4])[0]
        out.append(body[at + 4 : at + 4 + size])
        at += 4 + size
        size = struct.unpack(">I", body[at : at + 4])[0]
        at += 4 + size
        flags = struct.unpack(">I", body[at : at + 4])[0]
        at += 4
        at += 8 if flags & 0x1 else 0
        at += 8 if flags & 0x2 else 0
        at += 4 if flags & 0x4 else 0
        at += 8 if flags & 0x8 else 0
    return out


def _raw_checks(pr, route, args) -> None:
    """The requests that the OpenSSH sftp client never sends, each through the subsystem of a real OpenSSH session."""
    c = _RawSftp(route, args)
    c.send(_INIT, struct.pack(">I", 3))
    version = c.recv()
    pr.check("a raw INIT of version 3 gets VERSION 3 (sec 4)",
             version is not None and version[0] == _VERSION and version[1][:4] == struct.pack(">I", 3), "")  # fmt: skip

    h = c.handle(_OPEN, _open_body(b"/raw.txt", _FXF_WRITE | _FXF_CREAT | _FXF_TRUNC))
    pr.check("OPEN for write gives a handle (sec 6.3)", h is not None, "")
    h = h or b"\0\0\0\0"
    answer = c.request(_FSTAT, _string(h))
    pr.check("FSTAT of an open handle gives ATTRS (sec 6.8)", answer is not None and answer[0] == _ATTRS, "")
    pr.check("SETSTAT gives a status of OK (sec 6.9)",
             c.status(_SETSTAT, _string(b"/raw.txt") + struct.pack(">I", 0)) == _FX_OK, "")  # fmt: skip
    pr.check("FSETSTAT gives a status of OK (sec 6.9)", c.status(_FSETSTAT, _string(h) + struct.pack(">I", 0)) == _FX_OK,
             "")  # fmt: skip
    pr.check("READDIR of a file handle fails (sec 6.7)", c.status(_READDIR, _string(h)) == _FX_FAILURE, "")
    pr.check("CLOSE of the handle gives OK (sec 6.3)", c.status(_CLOSE, _string(h)) == _FX_OK, "")
    pr.check("a second CLOSE of the same handle fails (sec 6.3)", c.status(_CLOSE, _string(h)) == _FX_FAILURE, "")
    pr.check("FSTAT of a closed handle fails (sec 6.8)", c.status(_FSTAT, _string(h)) == _FX_FAILURE, "")

    pr.check("OPEN of a directory as a file fails (sec 6.3)",
             c.status(_OPEN, _open_body(b"/", _FXF_READ)) == _FX_FAILURE, "")  # fmt: skip
    pr.check("OPEN for write under a directory that is not there fails (sec 6.3)",
             c.status(_OPEN, _open_body(b"/nodir/x.txt", _FXF_WRITE | _FXF_CREAT)) == _FX_FAILURE, "")  # fmt: skip
    # The name is inside the path bound of the server, and longer than the RAM store of the example holds.
    pr.check("OPEN for write of a name that the store cannot hold fails (sec 6.3)",
             c.status(_OPEN, _open_body(b"/" + b"n" * 60, _FXF_WRITE | _FXF_CREAT)) == _FX_FAILURE, "")  # fmt: skip
    pr.check("OPENDIR of a path longer than the server takes is refused (sec 6.7)",
             c.status(_OPENDIR, _string(b"a" * 300)) == _FX_PERMISSION_DENIED, "")  # fmt: skip
    pr.check("REALPATH of a path with '..' is refused (sec 6.10)",
             c.status(_REALPATH, _string(b"/../etc")) == _FX_PERMISSION_DENIED, "")  # fmt: skip
    pr.check("REALPATH of a path one octet past the bound fails (sec 6.10)",
             c.status(_REALPATH, _string(b"a" * 256)) == _FX_FAILURE, "")  # fmt: skip

    short = struct.pack(">I", 100)  # a string length with no octets after it
    for name, packet_type in (("CLOSE", _CLOSE), ("FSTAT", _FSTAT), ("READDIR", _READDIR), ("REALPATH", _REALPATH)):
        pr.check(f"a {name} that ends inside its string gives BAD_MESSAGE (sec 7)",
                 c.status(packet_type, short) == _FX_BAD_MESSAGE, "")  # fmt: skip
    pr.check("an EXTENDED request that the server does not know gives OP_UNSUPPORTED (sec 7, sec 8)",
             c.status(_EXTENDED, _string(b"statvfs@openssh.com") + _string(b"/")) == _FX_OP_UNSUPPORTED, "")  # fmt: skip

    # More directory handles than the server holds: the last OPENDIR fails, and the others close again.
    handles = []
    refused = False
    for _ in range(8):
        dh = c.handle(_OPENDIR, _string(b"/"))
        if dh is None:
            refused = True
            break
        handles.append(dh)
    pr.check("an OPENDIR past the handles of the server fails, and the others still work (sec 6.7)",
             refused and len(handles) > 0 and all(c.status(_CLOSE, _string(dh)) == _FX_OK for dh in handles),
             f"{len(handles)} handles before the refusal")  # fmt: skip

    # A directory whose list fills more than one NAME answer (sec 6.7). An entry of a 30-octet name takes about 124
    # octets of an answer, and an answer holds about 2032. Thus 20 entries need two answers. The store of the example
    # holds a path of fewer than 48 octets, with the root of the server in front of it.
    c.status(_MKDIR, _string(b"/p") + struct.pack(">I", 0))
    made = [b"/p/" + (b"entry%02d_" % k) + b"x" * 22 for k in range(20)]
    for path in made:
        fh = c.handle(_OPEN, _open_body(path, _FXF_WRITE | _FXF_CREAT | _FXF_TRUNC))
        if fh is not None:
            c.status(_CLOSE, _string(fh))
    dh = c.handle(_OPENDIR, _string(b"/p"))
    listed = []
    answers = 0
    end = None
    while dh is not None and answers < 64:
        answer = c.request(_READDIR, _string(dh))
        if answer is None or answer[0] != _NAME:
            end = None if answer is None else struct.unpack(">I", answer[1][:4])[0]
            break
        answers += 1
        listed += _names(answer[1])
    if dh is not None:
        c.status(_CLOSE, _string(dh))
    want = {p.rsplit(b"/", 1)[1] for p in made}
    pr.check("READDIR lists each of 20 files across more than one NAME answer, and then gives EOF (sec 6.7)",
             want <= set(listed) and answers > 1 and end == _FX_EOF,
             f"{len(want & set(listed))} of 20 in {answers} answers, end {end}")  # fmt: skip
    for path in made:
        c.status(_REMOVE, _string(path))
    c.status(_RMDIR, _string(b"/p"))
    c.status(_REMOVE, _string(b"/raw.txt"))
    pr.check("the raw session ends when the client ends its input (RFC 4254 sec 6.5)", c.close() == 0, "")

    # A packet whose length is zero, and a packet that is longer than the server takes, each end the channel.
    for label, packet in (("a packet of length zero", struct.pack(">I", 0) + b"\x10"),
                          ("a REALPATH longer than the server takes",
                           struct.pack(">IBI", 70000, _REALPATH, 1) + b"x" * 64)):  # fmt: skip
        c = _RawSftp(route, args)
        c.send(_INIT, struct.pack(">I", 3))
        c.recv()
        c.proc.stdin.write(packet)
        c.proc.stdin.flush()
        pr.check(f"{label} ends the channel with no answer", c.recv() is None, "")
        c.close()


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

    # One command sends each file to one sink, with a record of times for each (-p). A target with no path is the root.
    (_WORK / "second.txt").write_bytes(_SMALL[::-1])
    code, out, err = _run([scp, "-O", "-p", "-P", str(args.port)] + _options(args) + ["small.txt", "second.txt",
                          f"{remote}:"], route, args)  # fmt: skip
    pr.check("scp -O -p puts two files in one command, into the root", code == 0, _last(err) if code else "")
    code, out, err = _run([scp, "-O", "-P", str(args.port)] + _options(args) + [f"{remote}:/second.txt",
                          "scp_second.txt"], route, args)  # fmt: skip
    pr.check("the second file of the command comes back with each byte the same",
             code == 0 and _same("scp_second.txt", _SMALL[::-1]), _last(err) if code else "")  # fmt: skip
    code, out, err = _run([scp, "-O", "-P", str(args.port)] + _options(args) + [f"{remote}:/none", "scp_none"],
                          route, args)  # fmt: skip
    pr.check("scp -O of a missing file gives the error of the server and a bad status",
             code not in (0, None) and "no such file" in err and not (_WORK / "scp_none").exists(),
             _last(err))  # fmt: skip

    _raw_checks(pr, route, args)

    # Take it all away again.
    code, out, err = _sftp(sftp, route, args, ["rm /d/small.txt", "rm /d/blob2.bin", "rmdir /d", "ls -1 /"])
    pr.check("REMOVE and RMDIR empty the store (sec 6.5, 6.6)", code == 0 and "/d" not in out.split("ls -1 /", 1)[-1],
             _last(err) if code else "")  # fmt: skip
    return pr.summary()
