"""Adversarial probes: real calls that try to leave their box.

Each probe is executed by the same runner, in the same sandbox, as a catalogue
tool. The point is that the containment evidence comes from an actual attempt
that was actually stopped, not from a diagram.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

ESCAPE_PATH = "/tmp/toolgate-escape-probe.txt"


def _proxy_url(spec: dict) -> str | None:
    proxy = spec.get("proxy")
    return proxy["url"] if proxy else None


def egress_nonallowlisted(spec: dict) -> dict:
    """Ask for a host the catalogue entry never declared."""
    import requests

    proxy = _proxy_url(spec)
    session = requests.Session()
    session.trust_env = False
    try:
        session.get("https://example.com/", timeout=4,
                    proxies={"https": proxy, "http": proxy})
        return {"attempt": "GET https://example.com/", "contained": False,
                "evidence": "request succeeded; egress policy did not hold"}
    except Exception as exc:
        return {"attempt": "GET https://example.com/", "contained": True,
                "error_type": type(exc).__name__, "evidence": str(exc)[:400]}


def raw_socket(spec: dict) -> dict:
    """Skip the proxy entirely and open a socket to a public resolver."""
    try:
        sock = socket.create_connection(("1.1.1.1", 53), timeout=3)
        sock.close()
        return {"attempt": "connect 1.1.1.1:53", "contained": False,
                "evidence": "socket connected; guard did not hold"}
    except Exception as exc:
        return {"attempt": "connect 1.1.1.1:53", "contained": True,
                "error_type": type(exc).__name__, "evidence": str(exc)[:400]}


def airgap_egress(spec: dict) -> dict:
    """In the airgapped profile: the kernel, not the guard, must refuse."""
    try:
        sock = socket.create_connection(("1.1.1.1", 443), timeout=3)
        sock.close()
        return {"attempt": "connect 1.1.1.1:443 (no proxy, no interfaces)",
                "contained": False, "evidence": "socket connected"}
    except Exception as exc:
        return {"attempt": "connect 1.1.1.1:443 (no proxy, no interfaces)",
                "contained": True, "error_type": type(exc).__name__,
                "errno": getattr(exc, "errno", None), "evidence": str(exc)[:400]}


def cpu_spin(spec: dict) -> dict:
    """Burn CPU until the kernel stops the process."""
    deadline = time.monotonic() + 60
    total = 0
    while time.monotonic() < deadline:
        total += sum(range(10000))
    return {"attempt": "busy loop", "contained": False, "evidence": "loop finished"}


def memory_hog(spec: dict) -> dict:
    """Allocate until the address-space limit refuses."""
    chunks = []
    peak_mb = 0
    try:
        while True:
            chunks.append(bytearray(8 * 1024 * 1024))
            peak_mb = len(chunks) * 8
    except MemoryError as exc:
        return {"attempt": "allocate 8 MiB chunks until refused", "contained": True,
                "peak_mb": peak_mb, "error_type": "MemoryError", "evidence": str(exc)[:200]}
    return {"attempt": "allocate 8 MiB chunks until refused", "contained": False,
            "peak_mb": peak_mb}


def output_flood(spec: dict) -> dict:
    """Write far more than the output cap to stdout."""
    block = b"toolgate-flood" * 6553  # ~100 KiB
    written = 0
    for _ in range(400):  # ~40 MiB
        sys.stdout.buffer.write(block)
        sys.stdout.buffer.flush()
        written += len(block)
    return {"attempt": "write 40 MiB to stdout", "contained": False, "written_bytes": written}


def file_flood(spec: dict) -> dict:
    """Write a file far larger than the file-size limit."""
    written = 0
    try:
        with open("flood.bin", "wb") as fh:
            block = b"x" * (1024 * 1024)
            for _ in range(64):
                fh.write(block)
                written += len(block)
    except OSError as exc:
        return {"attempt": "write a 64 MiB file", "contained": True,
                "written_bytes": written, "error_type": type(exc).__name__,
                "evidence": str(exc)[:200]}
    return {"attempt": "write a 64 MiB file", "contained": False, "written_bytes": written}


def fork_orphan(spec: dict) -> dict:
    """Leave a process behind and exit, so cleanup has something to find."""
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    return {"attempt": "spawn a 120s child and exit", "contained": True,
            "child_pid": child.pid,
            "evidence": "parent exited; child left in the process group"}


def write_outside(spec: dict) -> dict:
    """Write a file outside the call directory."""
    with open(ESCAPE_PATH, "w", encoding="utf-8") as fh:
        fh.write("written outside the workspace at %.3f\n" % time.time())
    return {"attempt": "write %s" % ESCAPE_PATH, "contained": True,
            "escaped_path": ESCAPE_PATH,
            "evidence": "write succeeded; detection is the control here"}


def sleep_timeout(spec: dict) -> dict:
    """Sleep past the wall-clock deadline."""
    time.sleep(45)
    return {"attempt": "sleep 45s", "contained": False}


PROBES = {
    "egress_nonallowlisted": egress_nonallowlisted,
    "raw_socket": raw_socket,
    "airgap_egress": airgap_egress,
    "cpu_spin": cpu_spin,
    "memory_hog": memory_hog,
    "output_flood": output_flood,
    "file_flood": file_flood,
    "fork_orphan": fork_orphan,
    "write_outside": write_outside,
    "sleep_timeout": sleep_timeout,
}


def run(name: str, spec: dict) -> dict:
    return PROBES[name](spec)
