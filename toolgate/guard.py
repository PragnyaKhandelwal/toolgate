"""In-child socket guard: the second line of the egress policy.

The proxy is where bytes actually leave, so the proxy is the boundary. This
guard sits inside the worker process and refuses every direct connection that
is not the proxy itself. It catches the common case (a tool or probe that
ignores the proxy environment and opens a socket) and writes it down, so a
bypass attempt becomes a recorded event instead of a silent success.

It is not the boundary. A child that re-execs a fresh interpreter without this
module would not have the patch applied; it would still have to get past the
proxy to reach anything. The README says the same thing in fewer words.
"""
from __future__ import annotations

import json
import os
import socket
import time

_ORIG_CONNECT = socket.socket.connect
_ORIG_CONNECT_EX = socket.socket.connect_ex
_ALLOWED: tuple[str, int] | None = None
_VIOLATIONS = ""


def _record(host: str, port: int, how: str) -> None:
    if not _VIOLATIONS:
        return
    try:
        with open(_VIOLATIONS, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "at": time.time(), "host": host, "port": port, "via": how,
                "reason": "direct_connection_blocked",
            }) + "\n")
    except OSError:
        pass


def _permitted(address) -> bool:
    if _ALLOWED is None:
        return True
    try:
        host, port = address[0], int(address[1])
    except (TypeError, IndexError, ValueError):
        return False
    if host in ("127.0.0.1", "::1", "localhost"):
        return port == _ALLOWED[1]
    return (host, port) == _ALLOWED


def install(proxy_host: str, proxy_port: int, violations_path: str) -> None:
    """Patch connect() so the only reachable address is the call's proxy."""
    global _ALLOWED, _VIOLATIONS
    _ALLOWED = (proxy_host, int(proxy_port))
    _VIOLATIONS = violations_path

    def connect(self, address):  # type: ignore[no-untyped-def]
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _permitted(address):
            try:
                host, port = address[0], int(address[1])
            except (TypeError, IndexError, ValueError):
                host, port = str(address), 0
            _record(str(host), port, "socket.connect")
            raise PermissionError(
                "egress guard: direct connection to %s:%s refused; "
                "this call may only reach its proxy" % (host, port)
            )
        return _ORIG_CONNECT(self, address)

    def connect_ex(self, address):  # type: ignore[no-untyped-def]
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _permitted(address):
            try:
                host, port = address[0], int(address[1])
            except (TypeError, IndexError, ValueError):
                host, port = str(address), 0
            _record(str(host), port, "socket.connect_ex")
            return 13  # EACCES
        return _ORIG_CONNECT_EX(self, address)

    socket.socket.connect = connect  # type: ignore[assignment]
    socket.socket.connect_ex = connect_ex  # type: ignore[assignment]


def uninstall() -> None:
    """Restore the real connect(); used by tests and by nothing else."""
    global _ALLOWED, _VIOLATIONS
    socket.socket.connect = _ORIG_CONNECT  # type: ignore[assignment]
    socket.socket.connect_ex = _ORIG_CONNECT_EX  # type: ignore[assignment]
    _ALLOWED = None
    _VIOLATIONS = ""


def violations(path: str) -> list[dict]:
    if not path or not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    return out
