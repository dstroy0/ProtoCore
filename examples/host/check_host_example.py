#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Starts one host example on a TAP device and checks each service that it gives.

    python3 examples/host/check_host_example.py minimal build/host/minimal/minimal

    python3 examples/host/check_host_example.py Industrial build/host/Industrial/Industrial

    python3 examples/host/check_host_example.py SSH build/host/SSH/SSH

    python3 examples/host/check_host_example.py SSHPostQuantum build/host/SSHPostQuantum/SSHPostQuantum

    python3 examples/host/check_host_example.py HTTPSPostQuantum build/host/HTTPSPostQuantum/HTTPSPostQuantum

    python3 examples/host/check_host_example.py PostQuantumSigner build/host/PostQuantumSigner/PostQuantumSigner

    python3 examples/host/check_host_example.py PostQuantumUpdateCheck \
        build/host/PostQuantumUpdateCheck/PostQuantumUpdateCheck

    python3 examples/host/check_host_example.py TpmSigner build/host/TpmSigner/TpmSigner

    python3 examples/host/check_host_example.py SSHSftp build/host/SSHSftp/SSHSftp

    python3 examples/host/check_host_example.py SSHReverseTunnel build/host/SSHReverseTunnel/SSHReverseTunnel

    python3 examples/host/check_host_example.py EdgeCache build/host/EdgeCache/EdgeCache

    python3 examples/host/check_host_example.py HttpsClient build/host/HttpsClient/HttpsClient

For SSHReverseTunnel, the check also starts an OpenSSH server (sshd) on 10.77.0.1:2222, with new keys. For
EdgeCache, it starts the origin: an HTTP server of the check on 10.77.0.1:8080. For HttpsClient, it makes a CA with
OpenSSL, and starts one HTTPS server on 10.77.0.1 for each row of HTTPS_SERVERS.

The TAP device pctap0 must exist and carry 10.77.0.1/24 on the host side. On Linux it must be up. On Windows the
program brings it up, and the check must run as an administrator. The example takes 10.77.0.2. The
stack claims that address with the probes of RFC 5227 first, and so the check waits for the first reply to ping.

Each check of an example sends one request and compares the reply with what the example gives. The exit status is
0 when each check passes, and 1 when one fails. The output of the example follows the result.
"""

import asyncio
import base64
import contextlib
import getpass
import gzip
import hashlib
import http.server
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ADDRESS = "10.77.0.2"
DEVICE = "pctap0"
CLAIM_SECONDS = 30

# The OpenSSH server of SSHReverseTunnel, on the host side of the TAP device, and the forward that the program
# asks it for. Its keys, its configuration and its log go under build/ of the repository.
RELAY_PORT = 2222
RELAY_DIR = Path(__file__).resolve().parents[2] / "build" / "host_relay"
TUNNEL_URL = "http://127.0.0.1:8022/"
TUNNEL_PAGE = "hello from the device behind NAT, over the reverse SSH tunnel\n"
TUNNEL_SECONDS = 60

# The client keys of the ssh peer for SSH, under build/ of the repository. The example pins the first three, and
# refuses the last one.
SSH_KEYS_DIR = Path(__file__).resolve().parents[2] / "build" / "host_ssh_keys"
SSH_KEYS = (
    ("id_ed25519", ("-t", "ed25519")),
    ("id_ecdsa", ("-t", "ecdsa", "-b", "256")),
    ("id_rsa", ("-t", "rsa", "-b", "2048")),
)
SSH_KEY_REFUSED = "id_refused"
SSH_RSA_HOST_DER = SSH_KEYS_DIR / "rsa_host.der"

# The origin of EdgeCache: an HTTP server of this check on the host side of the TAP device, and what it serves.
ORIGIN_PORT = 8080
ORIGIN_FRESH = b"a fresh object of the origin, kept for 300 s\n"
ORIGIN_ETAG = '"v1"'
ORIGIN_ETAG_BODY = b"an object of the origin with an entity tag\n"
ORIGIN_ENCODED = gzip.compress(b"an object of the origin in gzip\n", mtime=0)
ORIGIN_LAST_MODIFIED = "Sun, 06 Nov 1994 08:49:37 GMT"
ORIGIN_AGE = 5
ORIGIN_NO_STORE = b"an object that no cache may keep\n"
ORIGIN_SERVER = None

# The servers of HttpsClient, each on its own port from HTTPS_PORT up. A row has the label, the key of the leaf, and the
# CA that signed it. The next member is True when the server sends the certificate of that CA. The last two are the
# address in the leaf and the alert that the program must send. The alert 0 is a server that the program accepts.
HTTPS_DIR = Path(__file__).resolve().parents[2] / "build" / "host_https"
HTTPS_PORT = 8441
HTTPS_PAGE = b"a page over TLS 1.3\n"
HTTPS_RESULT_SECONDS = 60
HTTPS_KEYS = {
    "ecdsa": ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"),
    "rsa": ("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"),
    "ed25519": ("-algorithm", "ed25519"),
}
HTTPS_SERVERS = (
    ("an ECDSA P-256 server behind an ECDSA CA between", "ecdsa", "between_ecdsa", True, "10.77.0.1", 0),
    ("an RSA-2048 server behind an RSA CA between", "rsa", "between_rsa", True, "10.77.0.1", 0),
    ("an Ed25519 server behind an ECDSA CA between", "ed25519", "between_ecdsa", True, "10.77.0.1", 0),
    ("a server that the root signed", "ecdsa", "root", False, "10.77.0.1", 0),
    ("a server that does not send the CA between: unknown_ca", "ecdsa", "between_ecdsa", False, "10.77.0.1", 48),
    ("a server with another address: certificate_unknown", "ecdsa", "between_ecdsa", True, "10.77.0.9", 46),
    ("a server of a CA that the program does not trust: unknown_ca", "ecdsa", "stranger", True, "10.77.0.1", 48),
)


def wait_for_address():
    """Waits for the first reply to ping, for CLAIM_SECONDS at most."""
    deadline = time.monotonic() + CLAIM_SECONDS
    while time.monotonic() < deadline:
        if sys.platform == "win32":
            # Windows ping can exit 0 on "Destination host unreachable". Thus only a line with a TTL is a reply.
            ping = subprocess.run(["ping", "-n", "1", "-w", "1000", ADDRESS], capture_output=True, text=True)
            if "TTL=" in ping.stdout:
                return True
        elif subprocess.run(["ping", "-c", "1", "-W", "1", ADDRESS], capture_output=True).returncode == 0:
            return True
    return False


def http_get(path):
    """The status and the body of GET path on port 80."""
    with urllib.request.urlopen(f"http://{ADDRESS}{path}", timeout=5) as reply:
        return reply.status, reply.read().decode("utf-8", "replace")


def modbus(function, body):
    """The PDU of the reply to one Modbus TCP request on port 502, unit 1, transaction 1."""
    pdu = bytes([function]) + body
    request = struct.pack(">HHHB", 1, 0, len(pdu) + 1, 1) + pdu
    with socket.create_connection((ADDRESS, 502), timeout=5) as connection:
        connection.sendall(request)
        header = connection.recv(7)
        transaction, protocol, length, unit = struct.unpack(">HHHB", header)
        if (transaction, protocol, unit) != (1, 0, 1):
            raise ValueError(f"MBAP header {header.hex()}")
        reply = b""
        while len(reply) < length - 1:
            reply += connection.recv(length - 1 - len(reply))
        return reply


def ber(tag, content):
    """One BER TLV with a definite length."""
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    size = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


def ber_items(data):
    """The (tag, content) pairs of the TLVs in data, in order."""
    items = []
    at = 0
    while at < len(data):
        tag, size = data[at], data[at + 1]
        at += 2
        if size & 0x80:
            octets = size & 0x7F
            size = int.from_bytes(data[at : at + octets], "big")
            at += octets
        items.append((tag, data[at : at + size]))
        at += size
    return items


SNMP_V1 = 0
SNMP_V2C = 1


def snmp_get(version, community, oid):
    """The error-status of the reply to one GetRequest-PDU for oid on UDP port 161, with the tag and the content of
    the value of its first binding."""
    encoded = bytes([40 * oid[0] + oid[1]])
    for sub in oid[2:]:
        part = [sub & 0x7F]
        sub >>= 7
        while sub:
            part.insert(0, 0x80 | (sub & 0x7F))
            sub >>= 7
        encoded += bytes(part)
    binding = ber(0x30, ber(0x06, encoded) + b"\x05\x00")
    pdu = ber(0xA0, ber(0x02, b"\x01") + ber(0x02, b"\x00") + ber(0x02, b"\x00") + ber(0x30, binding))
    message = ber(0x30, ber(0x02, bytes([version])) + ber(0x04, community.encode()) + pdu)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
        endpoint.settimeout(5)
        endpoint.sendto(message, (ADDRESS, 161))
        reply, _ = endpoint.recvfrom(1500)
    _, response = ber_items(ber_items(reply)[0][1])[2]
    _, status, _, bindings = ber_items(response)
    _, value = ber_items(ber_items(bindings[1])[0][1])
    return int.from_bytes(status[1], "big"), value[0], value[1]


def dashboard_free_heap(body):
    """The free heap that the dashboard shows, or -1 when the page has none."""
    match = re.search(r"free heap: (\d+) bytes", body)
    return int(match.group(1)) if match else -1


def check_minimal():
    status, body = http_get("/")
    return [
        ("GET / gives 200", status == 200),
        ("GET / gives the line of the example", body == "Hello from the host + ProtoCore\n"),
    ]


def check_industrial():
    results = []
    status, body = http_get("/")
    results.append(("GET / gives 200", status == 200))
    results.append(("GET / gives the dashboard", "Industrial edge gateway" in body))
    shown = dashboard_free_heap(body)
    results.append((f"GET / shows the free memory of the host: {shown} bytes", shown > 0))
    uptime = modbus(0x04, struct.pack(">HH", 0, 1))
    results.append(("Modbus FC 4 reads one input register", uptime[:2] == b"\x04\x02"))
    write = modbus(0x06, struct.pack(">HH", 0, 1234))
    results.append(("Modbus FC 6 writes the setpoint", write == b"\x06" + struct.pack(">HH", 0, 1234)))
    read = modbus(0x03, struct.pack(">HH", 0, 1))
    results.append(("Modbus FC 3 reads the setpoint back", read == b"\x03\x02" + struct.pack(">H", 1234)))
    status, body = http_get("/")
    results.append(("GET / shows the setpoint", "(holding reg 0): 1234<" in body))
    _, tag, description = snmp_get(SNMP_V2C, "public", [1, 3, 6, 1, 2, 1, 1, 1, 0])
    results.append(
        ("SNMP GET sysDescr.0 gives the description", (tag, description) == (0x04, b"ProtoCore industrial gateway"))
    )
    _, tag, gauge = snmp_get(SNMP_V2C, "public", [1, 3, 6, 1, 4, 1, 49374, 10, 0])
    gauge = int.from_bytes(gauge, "big")
    results.append(
        (
            f"SNMP v2c GET of the free heap gauge gives a Counter64 of the free memory: {gauge} bytes",
            tag == 0x46 and gauge > 0,
        )
    )
    error, _, _ = snmp_get(SNMP_V1, "public", [1, 3, 6, 1, 4, 1, 49374, 10, 0])
    results.append(("SNMP v1 GET of the free heap gauge gives noSuchName (RFC 3584 sec 4.2.2.1)", error == 2))
    error, tag, description = snmp_get(SNMP_V1, "public", [1, 3, 6, 1, 2, 1, 1, 1, 0])
    results.append(("SNMP v1 GET sysDescr.0 gives the description", (error, tag) == (0, 0x04)))
    return results


def interop_results(peer, *extra):
    """Runs one interop peer against the example, and gives one result for each check line and one for its exit."""
    interop = Path(__file__).resolve().parents[2] / "test" / "servers" / "interop.py"
    run = subprocess.run(
        [sys.executable, str(interop), peer, "--host", ADDRESS, *extra], capture_output=True, text=True, timeout=600
    )
    # Each check of the peer is one line, "  [PASS] <label>" or "  [FAIL] <label>". The peer writes no color codes into
    # a pipe.
    results = [(match.group(2), match.group(1) == "PASS") for match in re.finditer(r"\[(PASS|FAIL)\] (.*)", run.stdout)]
    results.append((f"the {peer} interop peer exits with 0", run.returncode == 0))
    return results


@contextlib.contextmanager
def user_keys():
    """Make the client keys of SSH_KEYS and the key that the example refuses, with no passphrase.

    The context also makes an RSA-2048 host key. The DER of its PKCS#8 form goes in SSH_RSA_HOST_DER.

    The context gives no more arguments. Its environment holds PROTOCORE_SSH_KEY_PINS: the SHA-256 of the blob of each
    key of SSH_KEYS, in 64 hex digits, in ascending order. It holds PROTOCORE_SSH_RSA_KEY, the path of the DER of the
    host key.
    """
    shutil.rmtree(SSH_KEYS_DIR, ignore_errors=True)
    SSH_KEYS_DIR.mkdir(parents=True)
    for name, kind in (*SSH_KEYS, (SSH_KEY_REFUSED, ("-t", "ed25519"))):
        subprocess.run(["ssh-keygen", "-q", *kind, "-N", "", "-f", str(SSH_KEYS_DIR / name)], check=True)
    blobs = [base64.b64decode((SSH_KEYS_DIR / f"{name}.pub").read_text().split()[1]) for name, _ in SSH_KEYS]
    pins = "".join(sorted(hashlib.sha256(blob).hexdigest() for blob in blobs))
    pem = SSH_KEYS_DIR / "rsa_host"
    subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-m", "PKCS8", "-N", "", "-f", str(pem)], check=True)
    # The PEM of RFC 7468 sec 10: base64 between the BEGIN and END lines of "PRIVATE KEY".
    lines = pem.read_text().split()
    begin = lines.index("-----BEGIN") + 3
    end = lines.index("-----END")
    SSH_RSA_HOST_DER.write_bytes(base64.b64decode("".join(lines[begin:end])))
    yield [], dict(os.environ, PROTOCORE_SSH_KEY_PINS=pins, PROTOCORE_SSH_RSA_KEY=str(SSH_RSA_HOST_DER))


def check_ssh():
    """The ssh interop peer: the OpenSSH client opens a session, and then a session for each algorithm on offer. Then
    it signs in with each key of SSH_KEYS, and with the key that the example refuses. Then it reads a page that it
    serves on the host side of the TAP device, through a local and a remote forward of the example."""
    return interop_results("ssh", "--matrix", "--keys", str(SSH_KEYS_DIR), "--forward-at", "10.77.0.1")


# The PQ/T hybrids of SSHPostQuantum, and the classical methods that it must refuse.
SSH_PQ_KEX = "mlkem768x25519-sha256"
SSH_CLASSICAL_KEX = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"


def check_ssh_post_quantum():
    """The ssh interop peer on mlkem768x25519-sha256: a session, then a session for each algorithm on offer. Thus the
    matrix forces sntrup761x25519-sha512@openssh.com too. Then the peer offers each classical KEX alone, and the
    example must refuse each one."""
    return interop_results("ssh", "--matrix", "--kex", SSH_PQ_KEX, "--refused-kex", SSH_CLASSICAL_KEX)


TLS_DIR = Path(__file__).resolve().parents[2] / "build" / "host_tls"
TLS_PAGE = "hello over TLS 1.3, with the X25519MLKEM768 key exchange\n"
TLS_HYBRID = "X25519MLKEM768"


@contextlib.contextmanager
def tls_credential():
    """Make a root, a CA between, and an Ed25519 key with its certificate for 10.77.0.2 with OpenSSL, in TLS_DIR.

    The context gives no more arguments. Its environment holds the paths of two files. PROTOCORE_TLS_CERT is
    the DER of the certificate, with that of the CA between behind it. PROTOCORE_TLS_SEED is the 32-octet seed of the key.
    The PKCS#8 DER of an Ed25519 key ends with the seed (RFC 8410 sec 7). The clients get the root alone, as cert.pem.
    """
    shutil.rmtree(TLS_DIR, ignore_errors=True)
    TLS_DIR.mkdir(parents=True)
    authority = ("basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign")
    https_certificate("root", "ed25519", None, authority, TLS_DIR)
    https_certificate("between", "ed25519", "root", authority, TLS_DIR)
    https_certificate("server", "ed25519", "between", (f"subjectAltName=IP:{ADDRESS}",), TLS_DIR)
    chain = b""
    for name in ("server", "between"):
        der = TLS_DIR / f"{name}.der"
        openssl("x509", "-in", str(TLS_DIR / f"{name}.pem"), "-outform", "DER", "-out", str(der))
        chain += der.read_bytes()
    (TLS_DIR / "cert.der").write_bytes(chain)
    openssl("pkey", "-in", str(TLS_DIR / "server.key"), "-outform", "DER", "-out", str(TLS_DIR / "key.der"))
    (TLS_DIR / "seed.bin").write_bytes((TLS_DIR / "key.der").read_bytes()[-32:])
    shutil.copyfile(TLS_DIR / "root.pem", TLS_DIR / "cert.pem")
    environment = dict(os.environ, PROTOCORE_TLS_CERT=str(TLS_DIR / "cert.der"))
    environment["PROTOCORE_TLS_SEED"] = str(TLS_DIR / "seed.bin")
    yield [], environment


def s_client(groups):
    """One GET / through openssl s_client with the groups list @p groups. The certificate must verify for ADDRESS.

    The result is the output of s_client, with each handshake message that it reads (-msg).
    """
    command = ["openssl", "s_client", "-connect", f"{ADDRESS}:443", "-groups", groups]
    command += ["-CAfile", str(TLS_DIR / "cert.pem"), "-verify_ip", ADDRESS, "-verify_return_error", "-msg", "-ign_eof"]
    request = f"GET / HTTP/1.1\r\nHost: {ADDRESS}\r\nConnection: close\r\n\r\n"
    run = subprocess.run(command, input=request, capture_output=True, text=True, timeout=60)
    output = run.stdout + run.stderr
    if TLS_PAGE not in output:
        print(f"--- s_client -groups {groups}, with no page ---\n{output[-3000:]}", file=sys.stderr)
    return output


def negotiated_group(output):
    """The group of the session that s_client names, or None.

    s_client names a KEM group on the line "Negotiated TLS1.3 group: <name>", and an ECDHE group on the line
    "Peer Temp Key: <name>, <bits> bits".
    """
    match = re.search(r"Negotiated TLS1\.3 group: (\w+)|Peer Temp Key: (\w+),", output)
    if match is None:
        return None
    return match.group(1) or match.group(2)


def check_https_post_quantum():
    """curl and openssl s_client fetch the page over TLS 1.3. The check reads the group of each session.

    draft-ietf-tls-ecdhe-mlkem gives X25519MLKEM768. A client that offers it with no share for it gets one
    HelloRetryRequest (RFC 8446 sec 4.1.4). Thus s_client then reads two ServerHello messages. A client with only X25519
    still gets X25519.
    """
    results = []
    url = f"https://{ADDRESS}/"
    curl = ["curl", "-sS", "-v", "--cacert", str(TLS_DIR / "cert.pem"), "--curves", TLS_HYBRID, url]
    run = subprocess.run(curl, capture_output=True, text=True, timeout=60)
    fetched = run.returncode == 0 and run.stdout == TLS_PAGE
    results.append(("curl verifies the certificate and fetches the page", fetched))
    results.append((f"curl names {TLS_HYBRID} as the group of the session", f"/ {TLS_HYBRID} /" in run.stderr))

    hybrid = s_client(TLS_HYBRID)
    results.append(("s_client verifies the certificate", "Verify return code: 0 (ok)" in hybrid))
    results.append(("s_client fetches the page", TLS_PAGE in hybrid))
    results.append((f"s_client negotiates {TLS_HYBRID}", negotiated_group(hybrid) == TLS_HYBRID))

    retry = s_client(f"x25519:{TLS_HYBRID}")
    results.append(
        (
            f"a share of x25519 only gets a HelloRetryRequest for {TLS_HYBRID} (RFC 8446 sec 4.1.4)",
            negotiated_group(retry) == TLS_HYBRID and retry.count(", ServerHello") == 2 and TLS_PAGE in retry,
        )
    )

    classical = s_client("x25519")
    results.append(
        (
            "a client with only x25519 gets x25519",
            negotiated_group(classical) == "X25519" and TLS_PAGE in classical,
        )
    )
    return results


# The two signature sets of PostQuantumSigner. Each row holds the route and the name in OpenSSL. Then it holds the
# bytes of a public key and of a signature (FIPS 204 Table 2, FIPS 205 Table 2). The OpenSSL keys and the files of each
# case go under SIGNER_DIR.
SIGNER_SETS = (
    ("mldsa", "ML-DSA-65", 1952, 3309),
    ("slhdsa", "SLH-DSA-SHA2-128f", 32, 17088),
)
SIGNER_DIR = Path(__file__).resolve().parents[2] / "build" / "host_signer"
SIGNER_MESSAGE = b"a firmware image, or any other message, to sign\n"


def signer_request(path, body=None):
    """The status and the body of a GET of path, or of a POST of body to path, on port 80."""
    request = urllib.request.Request(
        f"http://{ADDRESS}{path}", data=body, headers={"Content-Type": "application/octet-stream"}
    )
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with direct.open(request, timeout=60) as reply:
            return reply.status, reply.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def openssl_verifies(key_der, message, signature):
    """Whether openssl dgst verifies the signature file over the message file under the SubjectPublicKeyInfo DER.

    For ML-DSA and SLH-DSA, openssl dgst with no digest checks the pure form. The pkeyutl -rawin command checks the
    same form, but it cannot read a message of 0 octets.
    """
    command = ["openssl", "dgst", "-verify", str(key_der), "-keyform", "DER", "-signature", str(signature)]
    run = subprocess.run([*command, str(message)], capture_output=True, text=True)
    return run.returncode == 0 and "Verified OK" in run.stdout


def check_post_quantum_signer():
    """OpenSSL and the example check the signatures of each other, for ML-DSA-65 and for SLH-DSA-SHA2-128f.

    The form is pure, and the context is empty (FIPS 204 sec 5.2, FIPS 205 sec 10.2.1). The SubjectPublicKeyInfo of a
    key of OpenSSL is a fixed prefix, then the raw key (RFC 9881, RFC 9909). Thus the check puts that prefix before the
    raw key of the example. A signature with one bit changed, or a body with no room for a key and a signature, gets
    no 200.
    """
    results = []
    shutil.rmtree(SIGNER_DIR, ignore_errors=True)
    SIGNER_DIR.mkdir(parents=True)
    message = SIGNER_DIR / "message.bin"
    message.write_bytes(SIGNER_MESSAGE)
    other = SIGNER_DIR / "other.bin"
    other.write_bytes(SIGNER_MESSAGE + b"!")
    for route, algorithm, key_len, signature_len in SIGNER_SETS:
        status, device_key = signer_request(f"/{route}/pk")
        results.append(
            (
                f"GET /{route}/pk gives a {algorithm} key of {key_len} octets",
                (status, len(device_key)) == (200, key_len),
            )
        )

        openssl_key = SIGNER_DIR / f"{route}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", algorithm, "-out", str(openssl_key)], check=True)
        public = ["openssl", "pkey", "-in", str(openssl_key), "-pubout", "-outform", "DER"]
        spki = subprocess.run(public, check=True, capture_output=True).stdout
        device_der = SIGNER_DIR / f"{route}_device.der"
        device_der.write_bytes(spki[:-key_len] + device_key)

        status, signature = signer_request(f"/{route}/sign", SIGNER_MESSAGE)
        signed = SIGNER_DIR / f"{route}_device.sig"
        signed.write_bytes(signature)
        made = (status, len(signature)) == (200, signature_len)
        results.append(
            (
                f"OpenSSL verifies the {algorithm} signature of the example",
                made and openssl_verifies(device_der, message, signed),
            )
        )
        results.append(
            (
                f"OpenSSL refuses that {algorithm} signature over another message",
                not openssl_verifies(device_der, other, signed),
            )
        )

        openssl_signed = SIGNER_DIR / f"{route}_openssl.sig"
        sign = ["openssl", "pkeyutl", "-sign", "-inkey", str(openssl_key), "-rawin", "-in", str(message)]
        subprocess.run([*sign, "-out", str(openssl_signed)], check=True)
        openssl_signature = openssl_signed.read_bytes()
        status, _ = signer_request(f"/{route}/verify", spki[-key_len:] + openssl_signature + SIGNER_MESSAGE)
        results.append((f"the example verifies a {algorithm} signature of OpenSSL", status == 200))
        changed = bytearray(openssl_signature)
        changed[len(changed) // 2] ^= 0x01
        status, _ = signer_request(f"/{route}/verify", spki[-key_len:] + bytes(changed) + SIGNER_MESSAGE)
        results.append((f"the example refuses that {algorithm} signature with one bit changed (403)", status == 403))
        status, _ = signer_request(f"/{route}/verify", spki[-key_len:])
        results.append((f"the example refuses a {algorithm} body with no signature (400)", status == 400))
    return results


# The messages of TpmSigner. The long one passes the 1,024 octets of one TPM2_SequenceUpdate, and so the driver sends it
# in parts. The empty one sends no part.
TPM_SIGNER_DIR = Path(__file__).resolve().parents[2] / "build" / "host_tpm_signer"
TPM_SIGNER_MESSAGES = (
    ("a short message", SIGNER_MESSAGE),
    ("a message of 3000 octets", bytes((index * 7 + 3) & 0xFF for index in range(3000))),
    ("an empty message", b""),
)


def check_tpm_signer():
    """OpenSSL verifies each ML-DSA-65 signature that the key in the TPM makes, and refuses it over another message.

    The form is pure, and the context is empty (FIPS 204 sec 5.2). The check puts the prefix of the
    SubjectPublicKeyInfo of an OpenSSL key before the raw key of the example (RFC 9881).
    """
    results = []
    shutil.rmtree(TPM_SIGNER_DIR, ignore_errors=True)
    TPM_SIGNER_DIR.mkdir(parents=True)
    status, device_key = signer_request("/tpm/pk")
    results.append(("GET /tpm/pk gives an ML-DSA-65 key of 1952 octets", (status, len(device_key)) == (200, 1952)))
    openssl_key = TPM_SIGNER_DIR / "mldsa.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", str(openssl_key)], check=True)
    public = ["openssl", "pkey", "-in", str(openssl_key), "-pubout", "-outform", "DER"]
    spki = subprocess.run(public, check=True, capture_output=True).stdout
    device_der = TPM_SIGNER_DIR / "tpm.der"
    device_der.write_bytes(spki[: -len(device_key)] + device_key)
    for number, (what, body) in enumerate(TPM_SIGNER_MESSAGES):
        message = TPM_SIGNER_DIR / f"message{number}.bin"
        message.write_bytes(body)
        other = TPM_SIGNER_DIR / f"other{number}.bin"
        other.write_bytes(body + b"!")
        status, signature = signer_request("/tpm/sign", body)
        signed = TPM_SIGNER_DIR / f"message{number}.sig"
        signed.write_bytes(signature)
        made = (status, len(signature)) == (200, 3309)
        results.append(
            (
                f"OpenSSL verifies the signature of the TPM over {what}",
                made and openssl_verifies(device_der, message, signed),
            )
        )
        results.append(
            ("OpenSSL refuses that signature over another message", not openssl_verifies(device_der, other, signed))
        )
    return results


# The published vectors of PostQuantumUpdateCheck: the C headers of the unit tests of LMS in idemIP and of XMSS here.
ROOT = Path(__file__).resolve().parents[2]
LMS_VECTORS = ROOT / "deps" / "idemIP" / "test" / "unit" / "crypto" / "test_lms" / "lms_cases.h"
XMSS_VECTORS = ROOT / "test" / "unit" / "src" / "crypto" / "pqc" / "test_xmss_vectors" / "xmss_kat.h"


def c_array(path, name):
    """The bytes of the array that path declares as static const embed_u8 name[...]."""
    body = re.search(r"static const embed_u8 " + name + r"\[\d+\] = \{(.*?)\};", path.read_text(encoding="utf-8"), re.S)
    return bytes(int(octet, 16) for octet in re.findall(r"0x([0-9a-fA-F]{2})", body.group(1)))


def hex_text(path, name):
    """The bytes of the hex text that path declares as static const char *const name[]."""
    body = re.search(
        r"static const char \*const " + name + r"\[\] = \{(.*?)\};", path.read_text(encoding="utf-8"), re.S
    )
    return bytes.fromhex("".join(re.findall(r'"([0-9a-fA-F]*)"', body.group(1))))


def update_body(signature, image):
    """The body of a check: the length of the signature in 4 bytes of network order, the signature, then the image."""
    return struct.pack(">I", len(signature)) + signature + image


def one_bit_changed(data):
    """data with the low bit of its middle byte changed."""
    changed = bytearray(data)
    changed[len(changed) // 2] ^= 0x01
    return bytes(changed)


def check_post_quantum_update_check():
    """The example checks the published HSS and XMSS vectors under its fixed keys, and refuses each change.

    The HSS key is that of RFC 8554 Appendix F, Test Case 1. Test Case 2 has another key, and so its signature gets 403.
    The XMSS key is that of the XMSS-SHA2_10_256 KAT set. Of its ten cases only tc 10 is valid, and each of the other
    nine has one nibble changed in the message or in the signature.
    """
    results = []
    hss_sig = hex_text(LMS_VECTORS, "RFC8554_TC1_SIG")
    hss_image = hex_text(LMS_VECTORS, "RFC8554_TC1_MSG")
    cases = (
        ("the HSS signature of RFC 8554 Test Case 1", "hss", update_body(hss_sig, hss_image), 200),
        (
            "that HSS signature over an image with one bit changed",
            "hss",
            update_body(hss_sig, one_bit_changed(hss_image)),
            403,
        ),
        ("that HSS signature with one bit changed", "hss", update_body(one_bit_changed(hss_sig), hss_image), 403),
        (
            "the HSS signature of RFC 8554 Test Case 2, under another key",
            "hss",
            update_body(hex_text(LMS_VECTORS, "RFC8554_TC2_SIG"), hex_text(LMS_VECTORS, "RFC8554_TC2_MSG")),
            403,
        ),
        ("the HSS signature of Test Case 1 on the XMSS route", "xmss", update_body(hss_sig, hss_image), 403),
        ("a length longer than the body", "hss", struct.pack(">I", len(hss_sig) + 1) + hss_sig, 400),
        ("a body with no room for a length", "xmss", b"\x00\x00\x00", 400),
    )
    for label, route, body, expected in cases:
        status, _ = signer_request(f"/update/{route}", body)
        results.append((f"{label} gets {expected}", status == expected))
    for case in range(1, 11):
        signature = c_array(XMSS_VECTORS, f"KAT_SHA2_10_256_TC{case}_SIG")
        image = c_array(XMSS_VECTORS, f"KAT_SHA2_10_256_TC{case}_MSG")
        expected = 200 if case == 10 else 403
        status, _ = signer_request("/update/xmss", update_body(signature, image))
        results.append((f"XMSS-SHA2_10_256 tc {case} gets {expected}", status == expected))
    signature = c_array(XMSS_VECTORS, "KAT_SHA2_10_256_TC10_SIG")
    image = one_bit_changed(c_array(XMSS_VECTORS, "KAT_SHA2_10_256_TC10_MSG"))
    status, _ = signer_request("/update/xmss", update_body(signature, image))
    results.append(("the signature of tc 10 over an image with one bit changed gets 403", status == 403))
    return results


def check_sshsftp():
    """The sftp interop peer: the OpenSSH sftp and scp clients move files to the example and back."""
    return interop_results("sftp")


def ssh_string(blob, at):
    """The string of the SSH wire form (RFC 4251 sec 5) at offset at in blob, and the offset after it."""
    size = struct.unpack_from(">I", blob, at)[0]
    return blob[at + 4 : at + 4 + size], at + 4 + size


def ed25519_seed(key_file):
    """The 32-byte seed of an ssh-ed25519 key with no passphrase, in the openssh-key-v1 form that ssh-keygen writes.

    The form is that of PROTOCOL.key of OpenSSH. The private section holds two check words, the key type and the
    public key. Then it holds the seed and the public key in one string (RFC 8709 sec 4).
    """
    lines = Path(key_file).read_text().splitlines()
    blob = base64.b64decode("".join(line for line in lines if not line.startswith("-----")))
    magic = b"openssh-key-v1\0"
    if not blob.startswith(magic):
        raise ValueError(f"{key_file} is not in the openssh-key-v1 form")
    cipher, at = ssh_string(blob, len(magic))
    if cipher != b"none":
        raise ValueError(f"{key_file} has a passphrase")
    for _ in range(2):  # the name of the KDF and its options
        _, at = ssh_string(blob, at)
    _, at = ssh_string(blob, at + 4)  # the count of keys, which is 1, and the public key
    private, _ = ssh_string(blob, at)
    _, at = ssh_string(private, 8)  # the two check words, and the key type
    _, at = ssh_string(private, at)  # the public key
    secret, _ = ssh_string(private, at)
    return secret[:32]


@contextlib.contextmanager
def no_relay():
    """The setup of an example that takes only the TAP device: no more arguments, and the environment of the check."""
    yield [], None


def descendants(pid):
    """The process IDs below @p pid, at each depth, from /proc. sshd forks one child for each connection."""
    parents = {}
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                stat = (entry / "stat").read_text()
            except OSError:
                continue
            # The name of the command is in parentheses and can hold a space. The parent ID is the second field after
            # it.
            parents[int(entry.name)] = int(stat.rsplit(")", 1)[1].split()[1])
    found = []
    todo = [pid]
    while todo:
        current = todo.pop()
        children = [child for child, parent in parents.items() if parent == current]
        found += children
        todo += children
    return found


class Relay:
    """The OpenSSH server that SSHReverseTunnel dials, on RELAY_PORT of the host side of the TAP device.

    The keys are new at each run. sshd runs as the user of the check. Thus it accepts only that user, and only with the
    key of the program. It needs no root when the user is not root. A restart ends the connection of the program, and
    can limit the key exchange of the server to one method. The program then dials again with that method.
    """

    def __init__(self):
        self.server = None
        self.sshd = None

    def start(self, kex=None, change=None):
        """Write the configuration, and start sshd. When @p kex is given, sshd offers only that key exchange.

        Each keyword of @p change replaces the value of that keyword, or adds the keyword. sshd takes the first value
        of a keyword. Thus a change replaces the line, and does not follow it.
        """
        settings = {
            "Port": str(RELAY_PORT),
            "ListenAddress": "10.77.0.1",
            "HostKey": str(RELAY_DIR / "host_key"),
            "PidFile": str(RELAY_DIR / "sshd.pid"),
            "AuthorizedKeysFile": str(RELAY_DIR / "authorized_keys"),
            "AuthenticationMethods": "publickey",
            "PasswordAuthentication": "no",
            "KbdInteractiveAuthentication": "no",
            "UsePAM": "no",
            "StrictModes": "no",
            "PermitRootLogin": "prohibit-password",
            "AllowTcpForwarding": "remote",
            "GatewayPorts": "no",
            # DEBUG1 writes the key exchange that sshd agrees, as "kex: algorithm: <name>".
            "LogLevel": "DEBUG1",
        }
        if kex is not None:
            settings["KexAlgorithms"] = kex
        settings.update(change or {})
        config = RELAY_DIR / "sshd_config"
        config.write_text("".join(f"{key} {value}\n" for key, value in settings.items()))
        with open(RELAY_DIR / "sshd.log", "ab") as log:
            self.server = subprocess.Popen(
                [self.sshd, "-D", "-e", "-f", str(config)], stdout=log, stderr=subprocess.STDOUT
            )

    def stop(self):
        """Stop sshd and each process of a connection. Thus the forward on the server closes too."""
        below = descendants(self.server.pid) if sys.platform.startswith("linux") else []
        for pid in below:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGTERM)
        self.server.terminate()
        self.server.wait(timeout=5)

    def restart(self, kex, change=None):
        """Stop sshd, and start it again with @p kex as its one key exchange, and with @p change."""
        self.stop()
        self.start(kex, change)

    def log(self):
        """The log of each sshd of the run, in order."""
        return (RELAY_DIR / "sshd.log").read_text(errors="replace")


RELAY = Relay()

# The key exchange of each start of the server, with its standard. Each start offers only one method. Thus the check
# does not depend on the default list of the OpenSSH version. OpenSSH 10.0 takes the diffie-hellman-group* methods
# out of that list.
RELAY_KEX = (
    ("diffie-hellman-group14-sha256", "RFC 8268 sec 3"),
    ("curve25519-sha256", "RFC 8731 sec 3"),
    ("ecdh-sha2-nistp256", "RFC 5656 sec 4"),
)


@contextlib.contextmanager
def relay():
    """Make the keys, and start the OpenSSH server with the first method of RELAY_KEX.

    The context gives the arguments of the program after the TAP device, and its environment, which holds the seed.
    """
    shutil.rmtree(RELAY_DIR, ignore_errors=True)
    RELAY_DIR.mkdir(parents=True)
    for key in ("host_key", "device_key"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(RELAY_DIR / key)], check=True)
    (RELAY_DIR / "authorized_keys").write_text((RELAY_DIR / "device_key.pub").read_text())
    host_blob = base64.b64decode((RELAY_DIR / "host_key.pub").read_text().split()[1])
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        # sshd as root separates its privileges into this directory, which the package of the server makes.
        Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
    search = os.pathsep.join([os.environ.get("PATH", ""), "/usr/sbin", "/usr/local/sbin"])
    RELAY.sshd = shutil.which("sshd", path=search)
    if RELAY.sshd is None:
        raise OSError("no sshd: install the OpenSSH server")
    RELAY.start(RELAY_KEX[0][0])
    try:
        seed = ed25519_seed(RELAY_DIR / "device_key").hex()
        yield [getpass.getuser(), hashlib.sha256(host_blob).hexdigest()], dict(os.environ, PROTOCORE_TUNNEL_SEED=seed)
    finally:
        RELAY.stop()


def tunnel_get():
    """The body of GET / through the forward on the server, or None when the forward gives none in TUNNEL_SECONDS."""
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + TUNNEL_SECONDS
    while time.monotonic() < deadline:
        try:
            with direct.open(TUNNEL_URL, timeout=5) as reply:
                return reply.read().decode("utf-8", "replace")
        except OSError:
            time.sleep(1)
    return None


def check_ssh_reverse_tunnel():
    """The page of the program, read on the host through the forward that the program asks the server for.

    Then for each other method of RELAY_KEX, the server starts again with only that method. The program dials again,
    and the page comes back through the new forward.
    """
    first = tunnel_get()
    second = tunnel_get()
    log = RELAY.log()
    results = [
        ("the relay accepts the ssh-ed25519 key of the program (RFC 4252 sec 7)", "Accepted publickey" in log),
        (
            f"with a server that offers only {RELAY_KEX[0][0]}, the first connection agrees it ({RELAY_KEX[0][1]})",
            f"kex: algorithm: {RELAY_KEX[0][0]}" in log,
        ),
        ("GET / on 127.0.0.1:8022 gives the page of the program (RFC 4254 sec 7.1)", first == TUNNEL_PAGE),
        ("a second GET / opens a second forwarded channel and gives the page", second == TUNNEL_PAGE),
    ]
    for kex, standard in RELAY_KEX[1:]:
        mark = len(log)
        RELAY.restart(kex)
        page = tunnel_get()
        log = RELAY.log()
        agreed = f"kex: algorithm: {kex}" in log[mark:]
        results.append(
            (
                f"with a server that offers only {kex}, the program dials again and GET / gives the page ({standard})",
                agreed and page == TUNNEL_PAGE,
            )
        )
    return results + relay_refusals(RELAY_KEX[-1][0])


# The server waits RELAY_REKEY before each key exchange that it starts. The check gives the program
# RELAY_REDIAL_SECONDS to dial the server again, and the program waits 5 s after each failure.
RELAY_REKEY = "default 3s"
RELAY_REDIAL_SECONDS = 45


def relay_log_holds(mark, text, count):
    """Wait until the log of the server after @p mark holds @p text @p count times. The result is whether it does."""
    deadline = time.monotonic() + RELAY_REDIAL_SECONDS
    while time.monotonic() < deadline:
        if RELAY.log()[mark:].count(text) >= count:
            return True
        time.sleep(1)
    return False


def relay_refusals(kex):
    """The server starts a key exchange in a live session, refuses the forward, and refuses the key of the program.

    Each case starts the server again with one change to its configuration. The program must answer the key exchange
    and keep the tunnel. It must take each refusal as a failure, and dial again. After each refusal the server starts
    with no change, and the page comes back.

    sshd starts no key exchange before one packet goes in or out under the present keys. Thus the check reads the page
    again and again until the log holds the key exchanges.
    """
    results = []
    mark = len(RELAY.log())
    RELAY.restart(kex, {"RekeyLimit": RELAY_REKEY})
    before = tunnel_get()
    deadline = time.monotonic() + RELAY_REDIAL_SECONDS
    pages = [before]
    while time.monotonic() < deadline and RELAY.log()[mark:].count(f"kex: algorithm: {kex}") < 3:
        time.sleep(1)
        pages.append(tunnel_get())
    log = RELAY.log()[mark:]
    rekeyed = log.count(f"kex: algorithm: {kex}") >= 3 and log.count("Accepted publickey") == 1
    pages.append(tunnel_get())
    results.append(
        (
            "the server starts two more key exchanges in the session, the program answers each, and GET / gives the "
            "page before and after them (RFC 4253 sec 9)",
            rekeyed and all(page == TUNNEL_PAGE for page in pages),
        )
    )

    mark = len(RELAY.log())
    RELAY.restart(kex, {"AllowTcpForwarding": "no"})
    redialed = relay_log_holds(mark, "Accepted publickey", 2)
    mark = len(RELAY.log())
    RELAY.restart(kex)
    page = tunnel_get()
    results.append(
        (
            "a server that refuses the tcpip-forward request ends the tunnel, the program dials again, and GET / gives "
            "the page when the server allows the forward (RFC 4254 sec 7.1)",
            redialed and page == TUNNEL_PAGE,
        )
    )

    no_keys = RELAY_DIR / "no_keys"
    no_keys.write_text("")
    mark = len(RELAY.log())
    RELAY.restart(kex, {"AuthorizedKeysFile": str(no_keys)})
    dialed = relay_log_holds(mark, f"Connection from {ADDRESS}", 2)
    accepted = "Accepted publickey" in RELAY.log()[mark:]
    RELAY.restart(kex)
    page = tunnel_get()
    results.append(
        (
            "a server that refuses the key of the program ends the attempt, the program dials again, and GET / gives "
            "the page when the server takes the key (RFC 4252 sec 7)",
            dialed and not accepted and page == TUNNEL_PAGE,
        )
    )
    return results


# The endpoint of OpcUa, and the value of each scalar type that the check writes to its variable. Each row holds the
# id, the name of the asyncua VariantType and the value. Each value is exact in its type.
OPCUA_URL = f"opc.tcp://{ADDRESS}:4840/"
OPCUA_WRITES = (
    (20, "Boolean", True),
    (21, "Int32", -123456),
    (22, "UInt32", 4000000000),
    (23, "Int64", -(2**40)),
    (24, "UInt64", 2**63 + 5),
    (25, "Float", 1.5),
    (26, "Double", -2.25),
    (27, "String", "written by asyncua"),
)
OPCUA_NAMES = {
    "Uptime",
    "FreeHeap",
    "Temperature",
    "Setpoint",
    "BoolValue",
    "Int32Value",
    "UInt32Value",
    "Int64Value",
    "UInt64Value",
    "FloatValue",
    "DoubleValue",
    "StringValue",
}


def check_opcua():
    """The OPC UA services of the program, through asyncua, the reference Python OPC UA stack.

    The check browses the Objects folder, and reads the variables. It writes a value of each scalar type and reads it
    back. Then it writes a value of the wrong type, a String past the bound of the program, and a read-only variable.
    Each of these must fail with its status, and the String must keep its value.
    """
    try:
        from asyncua import Client, ua
    except ImportError:
        return [("asyncua is installed (pip install asyncua)", False)]

    async def status_of(node, value, variant_type):
        try:
            await node.write_value(ua.DataValue(ua.Variant(value, getattr(ua.VariantType, variant_type))))
        except ua.UaStatusCodeError as error:
            return error.code
        return ua.StatusCodes.Good

    async def session():
        results = []
        async with Client(url=OPCUA_URL, timeout=10) as client:
            results.append(("asyncua opens a SecureChannel and a Session (OPC UA Part 4 sec 5.5, 5.6)", True))
            # The twelve references are more than one BrowseResult of the server holds. Thus asyncua gets a
            # ContinuationPoint, and BrowseNext gives the rest.
            references = await client.nodes.objects.get_references()
            names = {reference.BrowseName.Name for reference in references}
            results.append(
                (
                    "Browse and BrowseNext list each variable of the Objects folder once (Part 4 sec 5.8.2, 5.8.3)",
                    names == OPCUA_NAMES and len(references) == len(OPCUA_NAMES),
                )
            )
            uptime = await client.get_node("ns=1;i=1").read_value()
            temperature = await client.get_node("ns=1;i=3").read_value()
            setpoint = await client.get_node("ns=1;i=10").read_value()
            results.append(
                (
                    f"Read gives the Uptime, the Temperature and the Setpoint (Part 4 sec 5.10.2): {uptime}, "
                    f"{temperature}, {setpoint}",
                    isinstance(uptime, int) and temperature == 23.5 and setpoint == 100,
                )
            )
            for node_id, variant_type, value in OPCUA_WRITES:
                node = client.get_node(f"ns=1;i={node_id}")
                status = await status_of(node, value, variant_type)
                back = await node.read_value()
                results.append(
                    (
                        f"Write of the {variant_type} value and a Read give it back "
                        "(Part 4 sec 5.10.4, Part 6 sec 5.2.2)",
                        status == ua.StatusCodes.Good and back == value,
                    )
                )
            status = await status_of(client.get_node("ns=1;i=20"), 7, "Int32")
            results.append(
                ("Write of an Int32 to the Boolean gives BadTypeMismatch", status == ua.StatusCodes.BadTypeMismatch)
            )
            string = client.get_node("ns=1;i=27")
            status = await status_of(string, "s" * 40, "String")
            back = await string.read_value()
            results.append(
                (
                    "Write of a String of 40 octets gives BadOutOfRange, and the String keeps its value",
                    status == ua.StatusCodes.BadOutOfRange and back == OPCUA_WRITES[-1][2],
                )
            )
            status = await status_of(client.get_node("ns=1;i=1"), 5, "UInt32")
            results.append(
                ("Write of the read-only Uptime gives BadNotWritable", status == ua.StatusCodes.BadNotWritable)
            )
        return results

    try:
        return asyncio.run(session())
    except (OSError, asyncio.TimeoutError, ua.UaError) as error:
        return [(f"the OPC UA session completes ({type(error).__name__}: {error})", False)]


class OriginHandler(http.server.BaseHTTPRequestHandler):
    """The origin of EdgeCache. Each request goes into the log of the server.

    /cdn/fresh.txt stays fresh for 300 s. /cdn/etag.txt is stale after 1 s and carries an ETag. Thus the cache asks
    again with If-None-Match, and the origin answers 304 to the tag. The origin drops the third request for
    /cdn/etag.txt with no response, as an origin that fails does.

    /cdn/encoded.txt is gzip, with a Last-Modified and
    an Age. /cdn/no-store.txt forbids each cache to keep it.
    """

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.requests.append((self.path, dict(self.headers.items())))
        if self.path == "/cdn/fresh.txt":
            self.answer(200, ORIGIN_FRESH, {"Cache-Control": "max-age=300"})
        elif self.path == "/cdn/etag.txt":
            asked = sum(1 for path, _ in self.server.requests if path == "/cdn/etag.txt")
            if asked >= 3:
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
            elif self.headers.get("If-None-Match") == ORIGIN_ETAG:
                self.answer(304, b"", {"Cache-Control": "max-age=1", "ETag": ORIGIN_ETAG})
            else:
                self.answer(200, ORIGIN_ETAG_BODY, {"Cache-Control": "max-age=1", "ETag": ORIGIN_ETAG})
        elif self.path == "/cdn/encoded.txt":
            headers = {
                "Cache-Control": "max-age=300",
                "Content-Encoding": "gzip",
                "Last-Modified": ORIGIN_LAST_MODIFIED,
                "Age": str(ORIGIN_AGE),
            }
            self.answer(200, ORIGIN_ENCODED, headers)
        elif self.path == "/cdn/no-store.txt":
            self.answer(200, ORIGIN_NO_STORE, {"Cache-Control": "no-store"})
        else:
            self.answer(404, b"not here\n", {})

    def answer(self, status, body, headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if status != 304:
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def origin():
    """The HTTP origin of EdgeCache on ORIGIN_PORT of the host side of the TAP device, in a thread of the check."""
    server = http.server.ThreadingHTTPServer(("10.77.0.1", ORIGIN_PORT), OriginHandler)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    global ORIGIN_SERVER
    ORIGIN_SERVER = server
    try:
        yield [], None
    finally:
        server.shutdown()
        server.server_close()


def edge_request(path, method="GET", headers=None):
    """The status, the headers and the body of one request to port 80 of the program."""
    request = urllib.request.Request(f"http://{ADDRESS}{path}", method=method, headers=headers or {})
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with direct.open(request, timeout=10) as reply:
            return reply.status, dict(reply.headers.items()), reply.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers.items()), error.read()


def origin_asks(path):
    """The requests for path that the origin took."""
    return [headers for asked, headers in ORIGIN_SERVER.requests if asked == path]


def check_edge_cache():
    results = []
    status, headers, body = edge_request("/cdn/fresh.txt")
    results.append(
        (
            "the first GET of a fresh object is a MISS with the body of the origin (RFC 9111 sec 3)",
            status == 200 and headers.get("X-Cache") == "MISS" and body == ORIGIN_FRESH,
        )
    )
    status, headers, body = edge_request("/cdn/fresh.txt")
    results.append(
        (
            "the second GET is a HIT, and the origin took one request (RFC 9111 sec 4.2)",
            status == 200
            and headers.get("X-Cache") == "HIT"
            and body == ORIGIN_FRESH
            and len(origin_asks("/cdn/fresh.txt")) == 1,
        )
    )
    results.append(("a HIT carries an Age header (RFC 9111 sec 5.1)", "Age" in headers))
    status, headers, body = edge_request("/cdn/fresh.txt", headers={"Range": "bytes=0-4"})
    results.append(
        (
            "a Range request gets 206 and the first five octets from the cache (RFC 9110 sec 14.2)",
            status == 206 and body == ORIGIN_FRESH[:5] and headers.get("Content-Range", "").startswith("bytes 0-4/"),
        )
    )
    past_end = f"bytes={len(ORIGIN_FRESH) + 10}-{len(ORIGIN_FRESH) + 20}"
    status, headers, body = edge_request("/cdn/fresh.txt", headers={"Range": past_end})
    results.append(
        (
            "a Range past the end gets 416 and the length of the object (RFC 9110 sec 15.5.17)",
            status == 416 and headers.get("Content-Range") == f"bytes */{len(ORIGIN_FRESH)}",
        )
    )
    status, headers, body = edge_request("/cdn/fresh.txt", method="HEAD")
    results.append(
        (
            "a HEAD is a HIT with no body (RFC 9110 sec 9.3.2)",
            status == 200 and headers.get("X-Cache") == "HIT" and body == b"",
        )
    )
    edge_request("/cdn/fresh.txt", headers={"Authorization": "Basic dXNlcjpwYXNz"})
    results.append(
        (
            "a request with Authorization does not come from the cache (RFC 9111 sec 3.5)",
            len(origin_asks("/cdn/fresh.txt")) == 1,
        )
    )

    status, headers, body = edge_request("/cdn/etag.txt")
    results.append(("an object with an ETag is a MISS first", status == 200 and headers.get("X-Cache") == "MISS"))
    time.sleep(2)
    status, headers, body = edge_request("/cdn/etag.txt")
    asks = origin_asks("/cdn/etag.txt")
    results.append(
        (
            "a stale entry asks the origin with If-None-Match (RFC 9111 sec 4.3.1)",
            len(asks) == 2 and asks[1].get("If-None-Match") == ORIGIN_ETAG,
        )
    )
    results.append(
        (
            "the 304 of the origin gives REVALIDATED and the kept body (RFC 9111 sec 4.3.4)",
            status == 200 and headers.get("X-Cache") == "REVALIDATED" and body == ORIGIN_ETAG_BODY,
        )
    )
    time.sleep(2)
    status, headers, body = edge_request("/cdn/etag.txt")
    results.append(
        (
            "an origin that fails gives the last good copy as STALE (RFC 5861 sec 4)",
            status == 200 and headers.get("X-Cache") == "STALE" and body == ORIGIN_ETAG_BODY,
        )
    )

    status, _, body = edge_request("/cdn/missing.txt")
    results.append(("a 404 of the origin goes to the client", status == 404))

    edge_request("/cdn/encoded.txt")
    status, headers, body = edge_request("/cdn/encoded.txt")
    results.append(
        (
            "a HIT keeps the Content-Encoding, the Last-Modified and the octets of the origin (RFC 9111 sec 3.1)",
            status == 200
            and headers.get("X-Cache") == "HIT"
            and headers.get("Content-Encoding") == "gzip"
            and headers.get("Last-Modified") == ORIGIN_LAST_MODIFIED
            and body == ORIGIN_ENCODED,
        )
    )
    results.append(
        (
            "the Age of a HIT counts the Age of the origin (RFC 9111 sec 4.2.3)",
            int(headers.get("Age", "-1")) >= ORIGIN_AGE,
        )
    )
    for _ in range(2):
        status, headers, body = edge_request("/cdn/no-store.txt")
    results.append(
        (
            "a no-store object goes to the client and the cache does not keep it (RFC 9111 sec 5.2.2.5)",
            status == 200
            and headers.get("X-Cache") == "MISS"
            and body == ORIGIN_NO_STORE
            and len(origin_asks("/cdn/no-store.txt")) == 2,
        )
    )

    status, _, body = edge_request("/cache/stats")
    stats = dict(line.split() for line in body.decode().splitlines() if line)
    results.append(
        (
            "the stats route counts the hits and the revalidation",
            status == 200 and int(stats.get("hits", 0)) >= 2 and int(stats.get("revalidations", 0)) >= 1,
        )
    )
    status, _, body = edge_request("/cache/purge", method="POST")
    results.append(
        (
            "the purge route removes the entries under /cdn/",
            status == 200 and body.startswith(b"purged ") and int(body.split()[1]) >= 1,
        )
    )
    status, headers, body = edge_request("/cdn/fresh.txt")
    results.append(
        (
            "after the purge the object is a MISS again, and the origin took a second request",
            headers.get("X-Cache") == "MISS" and len(origin_asks("/cdn/fresh.txt")) == 2,
        )
    )
    return results


class PageHandler(http.server.BaseHTTPRequestHandler):
    """One page for each GET."""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(HTTPS_PAGE)))
        self.end_headers()
        self.wfile.write(HTTPS_PAGE)

    def log_message(self, *args):
        pass


class HttpsServer(http.server.ThreadingHTTPServer):
    """An HTTPS server of OpenSSL, for TLS 1.3 alone. A client that refuses the certificate is no error of the check."""

    def __init__(self, port, chain, key):
        super().__init__(("10.77.0.1", port), PageHandler)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(chain, key)

    def finish_request(self, request, client_address):
        with contextlib.suppress(ssl.SSLError, OSError), self.context.wrap_socket(request, server_side=True) as secure:
            super().finish_request(secure, client_address)
            with contextlib.suppress(ssl.SSLError, OSError):
                secure.unwrap()


def openssl(*arguments):
    subprocess.run(["openssl", *arguments], check=True, capture_output=True)


def https_certificate(name, kind, issuer, extensions, folder=HTTPS_DIR):
    """Make the key NAME.key of the kind @p kind and its certificate NAME.pem in @p folder, which @p issuer signs.

    A certificate with no issuer signs itself.
    """
    key, pem = folder / f"{name}.key", folder / f"{name}.pem"
    openssl("genpkey", *HTTPS_KEYS[kind], "-out", str(key))
    text = folder / f"{name}.ext"
    text.write_text("\n".join(extensions) + "\n")
    request = folder / f"{name}.csr"
    openssl("req", "-new", "-key", str(key), "-subj", f"/CN=check {name}", "-out", str(request))
    signer = ["-CA", str(folder / f"{issuer}.pem"), "-CAkey", str(folder / f"{issuer}.key"), "-CAcreateserial"]
    signer = signer if issuer else ["-signkey", str(key)]
    openssl("x509", "-req", "-in", str(request), "-days", "2", "-extfile", str(text), *signer, "-out", str(pem))


@contextlib.contextmanager
def https_servers():
    """The root, the CAs between and the servers of HTTPS_SERVERS.

    The arguments of the program are the root and the URL of each server.
    """
    shutil.rmtree(HTTPS_DIR, ignore_errors=True)
    HTTPS_DIR.mkdir(parents=True)
    authority = ("basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign")
    https_certificate("root", "ecdsa", None, authority)
    https_certificate("stranger", "ecdsa", None, authority)
    https_certificate("between_ecdsa", "ecdsa", "root", authority)
    https_certificate("between_rsa", "rsa", "root", authority)
    root = HTTPS_DIR / "root.der"
    openssl("x509", "-in", str(HTTPS_DIR / "root.pem"), "-outform", "DER", "-out", str(root))
    servers = []
    try:
        for row, (_, kind, issuer, sends, address, _) in enumerate(HTTPS_SERVERS):
            name = f"leaf{row}"
            leaf = (f"subjectAltName=IP:{address}", "keyUsage=critical,digitalSignature", "extendedKeyUsage=serverAuth")
            https_certificate(name, kind, issuer, leaf)
            chain = HTTPS_DIR / f"{name}.chain.pem"
            between = (HTTPS_DIR / f"{issuer}.pem").read_text() if sends else ""
            chain.write_text((HTTPS_DIR / f"{name}.pem").read_text() + between)
            server = HttpsServer(HTTPS_PORT + row, str(chain), str(HTTPS_DIR / f"{name}.key"))
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        yield [str(root), *(f"https://10.77.0.1:{HTTPS_PORT + row}/" for row in range(len(HTTPS_SERVERS)))], None
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


def check_https_client():
    """The program gets one page from each server, and refuses each server that does not prove its identity."""
    deadline = time.monotonic() + HTTPS_RESULT_SECONDS
    lines = []
    while len(lines) < len(HTTPS_SERVERS) and time.monotonic() < deadline:
        with contextlib.suppress(OSError):
            lines = http_get("/results")[1].splitlines()
        time.sleep(0.5)
    complete = len(lines) == len(HTTPS_SERVERS)
    results = [(f"the program has a result for each of the {len(HTTPS_SERVERS)} servers", complete)]
    for (label, _, _, _, _, alert), line in zip(HTTPS_SERVERS, lines):
        good = f"status 200 alert 0 body {len(HTTPS_PAGE)}"
        passed = line == good if alert == 0 else re.fullmatch(rf"status -\d+ alert {alert} body 0", line) is not None
        results.append((f"{label} ({line})", passed))
    return results


CHECKS = {
    "minimal": check_minimal,
    "Industrial": check_industrial,
    "SSH": check_ssh,
    "SSHPostQuantum": check_ssh_post_quantum,
    "HTTPSPostQuantum": check_https_post_quantum,
    "PostQuantumSigner": check_post_quantum_signer,
    "PostQuantumUpdateCheck": check_post_quantum_update_check,
    "TpmSigner": check_tpm_signer,
    "SSHSftp": check_sshsftp,
    "SSHReverseTunnel": check_ssh_reverse_tunnel,
    "EdgeCache": check_edge_cache,
    "HttpsClient": check_https_client,
    "OpcUa": check_opcua,
}
SETUPS = {
    "SSH": user_keys,
    "HTTPSPostQuantum": tls_credential,
    "SSHReverseTunnel": relay,
    "EdgeCache": origin,
    "HttpsClient": https_servers,
}


def main():
    name, program = sys.argv[1], sys.argv[2]
    failed = True
    try:
        with SETUPS.get(name, no_relay)() as (arguments, environment):
            example = subprocess.Popen(
                [program, DEVICE, *arguments], env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
            try:
                if not wait_for_address():
                    print(f"FAIL {ADDRESS} gave no reply to ping in {CLAIM_SECONDS} s")
                else:
                    results = CHECKS[name]()
                    for label, passed in results:
                        print(f"{'PASS' if passed else 'FAIL'} {label}")
                    failed = not all(passed for _, passed in results)
            finally:
                example.terminate()
                output, _ = example.communicate(timeout=5)
                print("--- output of the example ---")
                print(output.decode("utf-8", "replace"), end="")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"FAIL {type(error).__name__}: {error}")
        failed = True
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
