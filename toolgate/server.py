"""FastAPI surface for the UI: runs, calls, catalogue, and a live call button."""
from __future__ import annotations

import time
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import catalog, report
from .runner import DATA_DIR, CallSpec, Runner
from .sandbox import network_mode
from .store import Store, new_run_id

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"

app = FastAPI(title="Toolgate", version="1.0")
app.mount("/static", StaticFiles(directory=str(WEB)), name="static")


def store() -> Store:
    return Store(DATA_DIR / "toolgate.db")


class ExecuteRequest(BaseModel):
    tool: str
    params: dict = {}
    limits: dict = {}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(str(WEB / "index.html"))


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "network_mode": network_mode(), "catalogue": len(catalog.TOOLS)}


@app.get("/api/catalog")
def get_catalog() -> dict:
    return {"tools": catalog.public_catalogue()}


@app.get("/api/runs")
def get_runs() -> dict:
    return {"runs": store().runs()}


@app.get("/api/runs/{run_id}")
def get_run(run_id: str) -> dict:
    db = store()
    meta = db.run_meta(run_id)
    if not meta:
        raise HTTPException(404, "no such run")
    rows = db.calls(run_id)
    records = [db.call(row["call_id"]) for row in rows]
    summary = report.summarise(records, {
        "run_id": run_id,
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(meta.get("started_at") or 0)),
        "duration_s": round((meta.get("finished_at") or 0) - (meta.get("started_at") or 0), 1),
        **(meta.get("meta") or {}),
    })
    summary["calls"] = [{
        "call_id": r["call_id"],
        "seq": r["seq"],
        "target": r.get("tool") or ("probe:" + str(r.get("probe"))),
        "profile": r["profile"],
        "class": (r.get("classification") or {}).get("class"),
        "owner": (r.get("classification") or {}).get("owner"),
        "contained": (r.get("classification") or {}).get("contained"),
        "passed": (r.get("score") or {}).get("passed"),
        "score": (r.get("score") or {}).get("score"),
        "wall_ms": r.get("wall_ms"),
        "expect": r.get("expect"),
        "teardown": {k: (r.get("teardown") or {}).get(k) for k in (
            "dir_removed", "survivors_after", "leftover_processes_killed",
            "outside_workspace_writes", "bytes_freed", "escaped_files_removed")},
    } for r in records]
    return summary


@app.get("/api/calls/{call_id}")
def get_call(call_id: str) -> dict:
    record = store().call(call_id)
    if not record:
        raise HTTPException(404, "no such call")
    return record


@app.post("/api/execute")
def execute(request: ExecuteRequest) -> dict:
    if request.tool not in catalog.TOOLS:
        raise HTTPException(400, "unknown tool %r" % request.tool)
    spec = CallSpec(tool=request.tool, params=request.params, limits=request.limits,
                    expect="live")
    record = Runner().execute(spec)
    record["run_id"] = "live"
    store().save_call("live", record)
    return record
