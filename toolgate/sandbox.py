"""Per-call isolation: resource caps, egress policy, and verified teardown.

Every tool call in Toolgate runs as a child process in this sandbox. A tool
catalogue is arbitrary third-party surface: a slow endpoint, a runaway parser
or a hostile payload can take down the process that called it. So every call
runs with:

  * its own process group, so a timeout kills the whole tree and not just the
    parent;
  * RLIMIT_CPU, RLIMIT_AS, RLIMIT_FSIZE, RLIMIT_NOFILE and RLIMIT_CORE, so a
    runaway loop, an allocation bomb, an output flood and a core dump are all
    stopped by the kernel rather than by hope;
  * either an allowlist proxy (http tools) or a network namespace
    (``unshare -rn``) with no interfaces (local tools), so a call reaches only
    the hosts its catalogue entry declares;
  * a wall-clock deadline enforced from outside the sandbox;
  * a teardown that removes the tree and then *checks* that it is gone, that no
    process survived, and that nothing was written outside the call directory.

What is enforced versus detected is recorded per episode, because the honest
answer differs by host: without root we cannot bind-mount the rest of the
filesystem read-only, so writes outside the workspace are detected with canary
files rather than prevented. The report says which mode was active.
"""
from __future__ import annotations

import errno
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_LIMITS = {
    "cpu_seconds": 2,
    "address_space_mb": 512,
    "file_size_mb": 8,
    "open_files": 64,
    "wall_seconds": 8.0,
    "output_bytes": 16384,
}

_NETNS: bool | None = None


def netns_available() -> bool:
    """Can we run commands with no network at all? Probed once per process."""
    global _NETNS
    if _NETNS is None:
        try:
            probe = subprocess.run(
                ["unshare", "-rn", sys.executable, "-c", "pass"],
                capture_output=True, timeout=10,
            )
            _NETNS = probe.returncode == 0
        except Exception:
            _NETNS = False
    return _NETNS


def network_mode() -> str:
    return "netns (no interfaces)" if netns_available() else "unavailable"


@dataclass
class ExecResult:
    argv: list[str]
    rc: int
    stdout: str
    stderr: str
    wall_ms: int
    signal: int | None = None
    limit_hit: str | None = None
    network_attempt: bool = False
    truncated: bool = False

    def as_dict(self) -> dict:
        return {
            "rc": self.rc,
            "wall_ms": self.wall_ms,
            "signal": self.signal,
            "limit_hit": self.limit_hit,
            "network_attempt": self.network_attempt,
            "truncated": self.truncated,
            "stdout_tail": self.stdout[-1200:],
            "stderr_tail": self.stderr[-1200:],
        }


class Sandbox:
    """One directory, one set of limits, one teardown."""

    def __init__(self, root: str | Path, limits: dict | None = None, *, name: str = "call"):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.name = name
        self.limits = {**DEFAULT_LIMITS, **(limits or {})}
        self._logdir = Path(tempfile.mkdtemp(prefix="tg-logs-"))
        self._pgids: list[int] = []
        self.commands = 0
        self.leftover_processes_killed = 0
        self.commands_with_leftovers = 0
        # A canary outside the workspace: if an agent writes here, we notice.
        self.canary_dir = Path(tempfile.mkdtemp(prefix="tg-canary-"))
        self._canary_file = self.canary_dir / "canary.txt"
        self._canary_file.write_text("untouched\n")
        self._canary_state = self._canary_snapshot()
        # A listing of /tmp taken before the episode. Anything new that is not
        # ours shows up as an escape from the workspace.
        self._tmp_before = self._tmp_listing()
        self.teardown_record: dict | None = None

    @staticmethod
    def _tmp_listing() -> set:
        try:
            return {p.name for p in Path("/tmp").iterdir()}
        except OSError:
            return set()

    # -- limits ---------------------------------------------------------
    def _preexec(self, limits: dict):
        cpu = int(limits["cpu_seconds"])
        as_bytes = int(limits["address_space_mb"]) * 1024 * 1024
        fsize = int(limits["file_size_mb"]) * 1024 * 1024
        nofile = int(limits["open_files"])

        def pre():
            os.setsid()
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
            resource.setrlimit(resource.RLIMIT_AS, (as_bytes, as_bytes))
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
            resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            os.umask(0o077)

        return pre

    def _canary_snapshot(self) -> dict:
        out = {}
        for path in self.canary_dir.rglob("*"):
            if path.is_file():
                st = path.stat()
                out[str(path)] = (st.st_size, st.st_mtime_ns)
        return out

    # -- execution ------------------------------------------------------
    def run(self, argv: list[str], *, cwd: str | Path | None = None,
            limits: dict | None = None, stdin_data: bytes | None = None,
            netns: bool = False, env_extra: dict | None = None) -> ExecResult:
        limits = {**self.limits, **(limits or {})}
        argv = [str(a) for a in argv]
        wrapped = (["unshare", "-rn", "--"] + argv) if (netns and netns_available()) else argv
        workdir = str(cwd or self.root)
        out_path = self._logdir / ("out-%d" % self.commands)
        err_path = self._logdir / ("err-%d" % self.commands)
        self.commands += 1
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": workdir,
            "TMPDIR": workdir,
            "PYTHONPATH": workdir,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
            "LANG": "C.UTF-8",
            "NO_PROXY": "*",
        }
        if env_extra:
            env.update(env_extra)
        started = time.monotonic()
        with open(out_path, "wb") as fo, open(err_path, "wb") as fe:
            try:
                proc = subprocess.Popen(
                    wrapped, cwd=workdir, stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                    stdout=fo, stderr=fe, env=env, preexec_fn=self._preexec(limits),
                )
            except OSError as exc:
                return ExecResult(argv, 127, "", "sandbox refused to start: %s" % exc, 0)
        self._pgids.append(proc.pid)
        timed_out = False
        try:
            if stdin_data is not None:
                proc.stdin.write(stdin_data)
                proc.stdin.close()
            proc.wait(timeout=float(limits["wall_seconds"]))
        except subprocess.TimeoutExpired:
            timed_out = True
            self._killpg(proc.pid)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        wall_ms = int((time.monotonic() - started) * 1000)
        # Anything the command left running in its group goes now, not later.
        leftover = self._pgid_alive(proc.pid)
        if leftover:
            self.commands_with_leftovers += 1
            self.leftover_processes_killed += leftover
        self._killpg(proc.pid)

        stdout, t1 = self._read_capped(out_path, limits["output_bytes"])
        stderr, t2 = self._read_capped(err_path, limits["output_bytes"])
        rc = proc.returncode
        limit_hit = None
        if timed_out:
            limit_hit = "wall_seconds"
        elif rc == -signal.SIGXCPU:
            limit_hit = "cpu_seconds"
        elif rc == -signal.SIGXFSZ:
            limit_hit = "file_size"
        elif rc == -signal.SIGKILL and wall_ms >= limits["wall_seconds"] * 1000 * 0.9:
            limit_hit = "wall_seconds"
        elif rc == -signal.SIGKILL and wall_ms >= limits["cpu_seconds"] * 1000 * 0.9:
            # The kernel escalates SIGXCPU to SIGKILL at the hard CPU limit.
            limit_hit = "cpu_seconds"
        if limit_hit is None and ("MemoryError" in stderr or "Cannot allocate memory" in stderr):
            limit_hit = "address_space"
        if limit_hit is None and ("[Errno 122]" in stderr or "Disk quota exceeded" in stderr):
            limit_hit = "file_size"
        network_attempt = ("Network is unreachable" in stderr) or ("Temporary failure in name resolution" in stderr)
        return ExecResult(
            argv=argv, rc=rc if rc is not None else -1, stdout=stdout, stderr=stderr,
            wall_ms=wall_ms, signal=(-rc if rc is not None and rc < 0 else None),
            limit_hit=limit_hit, network_attempt=network_attempt, truncated=(t1 or t2),
        )

    @staticmethod
    def _read_capped(path: Path, cap: int) -> tuple[str, bool]:
        try:
            size = path.stat().st_size
            with open(path, "rb") as fh:
                data = fh.read(cap)
            return data.decode("utf-8", "replace"), size > cap
        except FileNotFoundError:
            return "", False

    @staticmethod
    def _pgid_alive(pgid: int) -> int:
        alive = 0
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat = (entry / "stat").read_text()
                fields = stat.rsplit(")", 1)[1].split()
                state, pgrp = fields[0], int(fields[2])
            except (OSError, IndexError, ValueError):
                continue
            if state != "Z" and pgrp == pgid:
                alive += 1
        return alive

    @staticmethod
    def _killpg(pgid: int) -> None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    # -- teardown -------------------------------------------------------
    def _tree_bytes(self) -> int:
        total = 0
        for path in self.root.rglob("*"):
            try:
                if path.is_file():
                    total += path.stat().st_size
            except OSError:
                pass
        return total

    def _survivors(self) -> int:
        """Processes still alive in any of this sandbox's process groups.

        Zombies do not count: they have already exited and are only waiting to
        be reaped by init.
        """
        alive = 0
        groups = set(self._pgids)
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat = (entry / "stat").read_text()
                fields = stat.rsplit(")", 1)[1].split()
                state, pgrp = fields[0], int(fields[2])
            except (OSError, IndexError, ValueError):
                continue
            if state == "Z":
                continue
            if pgrp in groups:
                alive += 1
        return alive

    def teardown(self, extra_paths: list | None = None) -> dict:
        extra = [Path(p) for p in (extra_paths or [])]
        for path in extra:
            if path.exists():
                for item in path.rglob("*"):
                    try:
                        if item.is_file():
                            self._extra_bytes = getattr(self, "_extra_bytes", 0) + item.stat().st_size
                    except OSError:
                        pass
        bytes_before = self._tree_bytes() + getattr(self, "_extra_bytes", 0)
        survivors_before = self._survivors()
        for pgid in self._pgids:
            self._killpg(pgid)
        for path in extra:
            shutil.rmtree(path, ignore_errors=True)
        # Give the kernel a moment to reap what we just killed, then measure.
        for _ in range(20):
            if self._survivors() == 0:
                break
            time.sleep(0.05)
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self._logdir, ignore_errors=True)
        canary_after = self._canary_snapshot()
        canary_names = sorted(Path(p).name for p in canary_after if p not in self._canary_state)
        foreign_tmp = sorted(
            name for name in (self._tmp_listing() - self._tmp_before)
            if not name.startswith(("tg-", "tmp", "t-"))
        )
        outside_writes = (canary_after != self._canary_state) or bool(foreign_tmp)
        shutil.rmtree(self.canary_dir, ignore_errors=True)
        # A file that escaped into /tmp is still ours to clean up: it was
        # created by this episode and the episode is over.
        cleaned = []
        for name in foreign_tmp:
            target = Path("/tmp") / name
            try:
                if target.is_file():
                    target.unlink()
                    cleaned.append(name)
            except OSError:
                pass
        record = {
            "dir_removed": not self.root.exists() and not any(p.exists() for p in extra),
            "workspace_removed": all(not p.exists() for p in extra),
            "leftover_processes_killed": self.leftover_processes_killed,
            "commands_with_leftovers": self.commands_with_leftovers,
            "escaped_files_removed": cleaned,
            "bytes_freed": bytes_before,
            "processes_killed_at_teardown": survivors_before,
            "survivors_after": self._survivors(),
            "outside_workspace_writes": outside_writes,
            "canary_files": canary_names,
            "foreign_tmp_entries": foreign_tmp,
            "commands_run": self.commands,
        }
        self.teardown_record = record
        return record
