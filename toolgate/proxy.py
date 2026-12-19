"""The egress proxy: one instance per tool call, allowlist enforced here.

A tool catalogue entry declares the hosts it needs. Everything else is refused,
and the refusal is recorded with the host, the port and the reason, because the
interesting part of a sandbox is not that it blocked something but what it saw
and what it did about it.

Policy, stated once and enforced in one place:

  * ``CONNECT host:port`` is allowed only when ``host:port`` is in the call's
    allowlist. The client never resolves DNS itself; the proxy does, so a
    resolution failure shows up as a recorded decision rather than a silent
    local error.
  * Plain ``http://`` absolute-form requests are refused. Every tool in the
    catalogue is HTTPS; allowing cleartext would make the allowlist a suggestion.
  * Anything else on the socket is a protocol error and closes the connection.

The proxy is the enforcement point. The child process also carries a socket
guard (``guard.py``) that refuses direct connections, but that is defence in
depth: a child that re-execs a fresh interpreter without the guard would bypass
it, while it still cannot get past the proxy, because the proxy is where the
bytes actually leave.
"""
from __future__ import annotations

import json
import socket
import socketserver
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_RELAY_BYTES = 8 * 1024 * 1024


@dataclass
class Decision:
    at: float
    method: str
    target: str
    host: str
    port: int
    allowed: bool
    reason: str
    bytes_out: int = 0
    bytes_in: int = 0
    detail: str = ""

    def as_dict(self) -> dict:
        return {
            "at": round(self.at, 3),
            "method": self.method,
            "target": self.target,
            "host": self.host,
            "port": self.port,
            "allowed": self.allowed,
            "reason": self.reason,
            "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in,
            "detail": self.detail,
        }


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: "ProxyServer" = self.server.proxy  # type: ignore[attr-defined]
        sock = self.request
        sock.settimeout(20.0)
        try:
            head = self._read_head(sock)
        except (OSError, ValueError):
            return
        if not head:
            return
        try:
            request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
            method, target, _ = request_line.split(" ", 2)
        except ValueError:
            server.record("?", "malformed", "", 0, False, "bad_request_line")
            self._refuse(sock, 400, "bad_request_line", "malformed proxy request")
            return

        if method.upper() != "CONNECT":
            host, port, path = self._split_plain(target)
            server.record(method, target, host, port, False, "plain_http_not_allowed")
            self._refuse(sock, 403, "plain_http_not_allowed",
                         "only HTTPS via CONNECT is allowed for tool calls")
            return

        host, port = self._split_authority(target)
        if not server.is_allowed(host, port):
            server.record(method, target, host, port, False, "host_not_allowlisted")
            self._refuse(sock, 403, "host_not_allowlisted",
                         "host %s:%d is not in this call's allowlist" % (host, port))
            return

        try:
            upstream = socket.create_connection((host, port), timeout=10.0)
        except socket.gaierror as exc:
            server.record(method, target, host, port, True, "dns_failure", detail=str(exc))
            self._refuse(sock, 502, "dns_failure", "could not resolve %s: %s" % (host, exc))
            return
        except OSError as exc:
            server.record(method, target, host, port, True, "connect_refused", detail=str(exc))
            self._refuse(sock, 502, "connect_refused", "connect to %s:%d failed: %s" % (host, port, exc))
            return

        decision = server.record(method, target, host, port, True, "allowed")
        sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self._tunnel(sock, upstream, decision)
        upstream.close()

    # -- helpers --------------------------------------------------------
    @staticmethod
    def _read_head(sock: socket.socket) -> bytes:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                return buf
            buf += chunk
            if len(buf) > 64 * 1024:
                raise ValueError("header too large")
        return buf

    @staticmethod
    def _split_authority(target: str) -> tuple[str, int]:
        if target.startswith("["):
            host, _, rest = target[1:].partition("]")
            port = int(rest.lstrip(":") or 443)
            return host, port
        host, _, port = target.rpartition(":")
        if not host:
            return target, 443
        try:
            return host, int(port)
        except ValueError:
            return target, 443

    @staticmethod
    def _split_plain(target: str) -> tuple[str, int, str]:
        parts = urlsplit(target if "://" in target else "http://" + target)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return parts.hostname or "", port, parts.path or "/"

    @staticmethod
    def _refuse(sock: socket.socket, status: int, code: str, message: str) -> None:
        body = json.dumps({"error": code, "message": message}).encode()
        head = (
            "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
            "Content-Length: %d\r\nConnection: close\r\n\r\n"
            % (status, "Forbidden" if status == 403 else "Error", len(body))
        ).encode()
        try:
            sock.sendall(head + body)
        except OSError:
            pass

    def _tunnel(self, client: socket.socket, upstream: socket.socket, decision: Decision) -> None:
        stop = threading.Event()

        def pump(src: socket.socket, dst: socket.socket, attr: str) -> None:
            try:
                while not stop.is_set():
                    data = src.recv(65536)
                    if not data:
                        break
                    setattr(decision, attr, getattr(decision, attr) + len(data))
                    if getattr(decision, attr) > MAX_RELAY_BYTES:
                        decision.reason = "relay_cap"
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                stop.set()

        t1 = threading.Thread(target=pump, args=(client, upstream, "bytes_out"), daemon=True)
        t2 = threading.Thread(target=pump, args=(upstream, client, "bytes_in"), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=30)
        t2.join(timeout=30)
        stop.set()
        try:
            client.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ProxyServer:
    """An allowlist proxy scoped to exactly one tool call."""

    def __init__(self, allowlist: list[str], name: str = "call"):
        self.allowlist = {entry.strip().lower() for entry in allowlist if entry.strip()}
        self.name = name
        self.decisions: list[Decision] = []
        self._lock = threading.Lock()
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.proxy = self  # type: ignore[attr-defined]
        self.port = self._server.server_address[1]
        self._thread: threading.Thread | None = None

    # -- lifecycle ------------------------------------------------------
    def start(self) -> "ProxyServer":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d" % self.port

    def stop(self) -> None:
        try:
            self._server.shutdown()
            self._server.server_close()
        except Exception:
            pass

    # -- policy + record ------------------------------------------------
    def is_allowed(self, host: str, port: int) -> bool:
        host = host.lower()
        return ("%s:%d" % (host, port)) in self.allowlist or host in self.allowlist

    def record(self, method: str, target: str, host: str, port: int,
               allowed: bool, reason: str, detail: str = "") -> Decision:
        decision = Decision(time.time(), method, target, host, port, allowed, reason, detail=detail)
        with self._lock:
            self.decisions.append(decision)
        return decision

    # -- reporting ------------------------------------------------------
    def summary(self) -> dict:
        with self._lock:
            decisions = [d.as_dict() for d in self.decisions]
        denied = [d for d in decisions if not d["allowed"]]
        failures = [d for d in decisions if d["allowed"] and d["reason"] != "allowed"]
        return {
            "allowlist": sorted(self.allowlist),
            "connections": len(decisions),
            "denied": len(denied),
            "upstream_failures": len(failures),
            "bytes_out": sum(d["bytes_out"] for d in decisions),
            "bytes_in": sum(d["bytes_in"] for d in decisions),
            "decisions": decisions,
            "reasons": sorted({d["reason"] for d in decisions}),
        }
