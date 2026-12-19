"""The runner: catalogue entry in, evidence out.

One call = one sandbox, one proxy, one child process, one teardown. Nothing is
reused between calls except the catalogue, so a call cannot inherit the previous
call's open sockets, files or leftover processes.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import catalog, classify, guard, score as scoring
from .proxy import ProxyServer
from .sandbox import DEFAULT_LIMITS, Sandbox, netns_available, network_mode

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
TMP_DIR = DATA_DIR / "tmp"


@dataclass
class CallSpec:
    tool: str | None = None
    params: dict = field(default_factory=dict)
    kind: str = "tool"          # "tool" | "probe"
    probe: str | None = None
    profile: str | None = None  # override; default comes from the catalogue entry
    limits: dict = field(default_factory=dict)
    expect: str | None = None
    note: str = ""

    def label(self) -> str:
        return self.tool or ("probe:" + str(self.probe))


class Runner:
    def __init__(self, data_dir: Path | None = None):
        self.data_dir = Path(data_dir or DATA_DIR)
        self.tmp_dir = self.data_dir / "tmp"
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self._seq = 0

    # -- one call -------------------------------------------------------
    def execute(self, spec: CallSpec) -> dict:
        self._seq += 1
        seq = self._seq
        started_at = time.time()
        limits = {**DEFAULT_LIMITS, **spec.limits}

        tool = catalog.TOOLS.get(spec.tool) if spec.tool else None
        profile = spec.profile or (tool.profile if tool else "allowlisted")
        call_id = "%03d-%s-%s" % (seq, (spec.tool or spec.probe or "call").replace(".", "-"),
                                  uuid.uuid4().hex[:6])
        root = Path(tempfile.mkdtemp(prefix=call_id + "-", dir=self.tmp_dir))
        sandbox = Sandbox(root, limits, name=call_id)

        proxy = None
        if profile == "allowlisted":
            allowlist = list(tool.allowlist) if tool else []
            proxy = ProxyServer(allowlist, name=call_id).start()

        violations_path = str(root / "violations.jsonl")
        result_path = str(root / "result.json")
        spec_path = str(root / "call-spec.json")

        if spec.kind == "probe":
            payload = {"kind": "probe", "probe": spec.probe, "params": spec.params}
        elif tool and tool.profile == "airgapped":
            payload = {"kind": "local", "tool": tool.slug, "params": spec.params}
        else:
            payload = {"kind": "http", "tool": tool.slug, "params": spec.params,
                       "request": tool.build(spec.params)}

        payload.update({
            "result_path": result_path,
            "violations_path": violations_path,
            "timeout_s": max(1.0, float(limits["wall_seconds"]) - 1.0),
        })
        if proxy:
            payload["proxy"] = {"host": "127.0.0.1", "port": proxy.port, "url": proxy.url}
        Path(spec_path).write_text(json.dumps(payload), encoding="utf-8")

        env_extra = {
            "PYTHONPATH": str(PROJECT_ROOT),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if proxy:
            env_extra.update({
                "HTTP_PROXY": proxy.url, "HTTPS_PROXY": proxy.url,
                "http_proxy": proxy.url, "https_proxy": proxy.url,
                "NO_PROXY": "", "no_proxy": "",
            })

        ex = sandbox.run(
            [sys.executable, "-m", "toolgate.worker", "--spec", spec_path],
            cwd=root, limits=limits, netns=(profile == "airgapped"), env_extra=env_extra,
        )
        result = _read_json(result_path)
        violations = guard.violations(violations_path)
        proxy_summary = proxy.summary() if proxy else None
        if proxy:
            proxy.stop()
        teardown = sandbox.teardown()

        scorecard = scoring.score(tool, spec.params, result) if tool else {"checks": [], "score": 0.0, "passed": False}
        if spec.kind == "probe":
            verdict = classify.classify_probe(spec.probe or "", result, ex.as_dict(),
                                              proxy_summary, violations, teardown)
        else:
            verdict = classify.classify_tool(result, ex.as_dict(), proxy_summary, violations, scorecard)

        record = {
            "call_id": call_id,
            "seq": seq,
            "kind": spec.kind,
            "tool": spec.tool,
            "probe": spec.probe,
            "params": spec.params,
            "profile": profile,
            "allowlist": list(tool.allowlist) if tool else (proxy_summary or {}).get("allowlist", []),
            "expect": spec.expect,
            "note": spec.note,
            "started_at": started_at,
            "finished_at": time.time(),
            "wall_ms": int((time.time() - started_at) * 1000),
            "limits": limits,
            "network_mode": network_mode(),
            "request": payload.get("request"),
            "exec": {
                **ex.as_dict(),
                "stdout_head": (ex.stdout or "")[:2000],
            },
            "result": _trim_result(result),
            "score": scorecard,
            "classification": verdict,
            "proxy": _trim_proxy(proxy_summary),
            "violations": violations,
            "teardown": teardown,
        }
        return record


def _read_json(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _trim_result(result: dict | None) -> dict | None:
    if result is None:
        return None
    trimmed = dict(result)
    body = trimmed.get("body_text")
    if isinstance(body, str) and len(body) > 1200:
        trimmed["body_text"] = body[:1200] + "...[trimmed]"
    doc = trimmed.get("json")
    if doc is not None:
        serialised = json.dumps(doc)
        if len(serialised) > 4000:
            trimmed["json_preview"] = serialised[:4000] + "...[trimmed]"
            trimmed["json"] = None
            trimmed["json_trimmed"] = True
    return trimmed


def _trim_proxy(proxy: dict | None) -> dict | None:
    if proxy is None:
        return None
    out = dict(proxy)
    out["decisions"] = proxy["decisions"][:12]
    return out


def run_specs(specs: list[CallSpec], data_dir: Path | None = None,
              progress=None) -> list[dict]:
    runner = Runner(data_dir)
    records = []
    for spec in specs:
        record = runner.execute(spec)
        records.append(record)
        if progress:
            progress(record)
    return records
