#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Starts one host example on a TAP device and checks each service that it gives.

    python3 examples/host/check_host_example.py minimal build/host/minimal/minimal

    python3 examples/host/check_host_example.py Industrial build/host/Industrial/Industrial

    python3 examples/host/check_host_example.py SSH build/host/SSH/SSH

    python3 examples/host/check_host_example.py SSHSftp build/host/SSHSftp/SSHSftp

The TAP device pctap0 must exist and carry 10.77.0.1/24 on the host side. On Linux it must be up. On Windows the
program brings it up, and the check must run as an administrator. The example takes 10.77.0.2. The
stack claims that address with the probes of RFC 5227 first, and so the check waits for the first reply to ping.

Each check of an example sends one request and compares the reply with what the example gives. The exit status is
0 when each check passes, and 1 when one fails. The output of the example follows the result.
"""

import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ADDRESS = "10.77.0.2"
DEVICE = "pctap0"
CLAIM_SECONDS = 30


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


def check_ssh():
    """The ssh interop peer: the OpenSSH client opens a session, and then a session for each algorithm on offer."""
    return interop_results("ssh", "--matrix")


def check_sshsftp():
    """The sftp interop peer: the OpenSSH sftp and scp clients move files to the example and back."""
    return interop_results("sftp")


CHECKS = {"minimal": check_minimal, "Industrial": check_industrial, "SSH": check_ssh, "SSHSftp": check_sshsftp}


def main():
    name, program = sys.argv[1], sys.argv[2]
    example = subprocess.Popen([program, DEVICE], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    failed = True
    try:
        if not wait_for_address():
            print(f"FAIL {ADDRESS} gave no reply to ping in {CLAIM_SECONDS} s")
        else:
            results = CHECKS[name]()
            for label, passed in results:
                print(f"{'PASS' if passed else 'FAIL'} {label}")
            failed = not all(passed for _, passed in results)
    except (OSError, ValueError) as error:
        print(f"FAIL {type(error).__name__}: {error}")
    finally:
        example.terminate()
        output, _ = example.communicate(timeout=5)
        print("--- output of the example ---")
        print(output.decode("utf-8", "replace"), end="")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
