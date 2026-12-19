"""CLI: run the matrix, read a run back, call one tool, serve the UI."""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from . import catalog, report, scenarios
from .runner import DATA_DIR, CallSpec, Runner
from .sandbox import network_mode
from .store import Store, new_run_id

RESULTS = DATA_DIR.parent / "results"


def _store() -> Store:
    return Store(DATA_DIR / "toolgate.db")


def cmd_run(args: argparse.Namespace) -> int:
    specs = scenarios.default_suite()
    if args.only:
        wanted = set(args.only.split(","))
        specs = [s for s in specs if (s.tool or s.probe) in wanted or s.kind in wanted]
    if not specs:
        print("no calls matched", flush=True)
        return 2

    run_id = new_run_id(args.label or "run")
    store = _store()
    runner = Runner()
    started = time.time()
    records = []
    print("run %s  (%d calls)  network=%s" % (run_id, len(specs), network_mode()), flush=True)
    for spec in specs:
        record = runner.execute(spec)
        record["run_id"] = run_id
        records.append(record)
        store.save_call(run_id, record)
        verdict = record["classification"]
        mark = "PASS" if (record.get("score") or {}).get("passed") else (
            "OK  " if verdict.get("contained") else "FAIL")
        print("  %3d %-34s %-8s %-22s %5dms  %s" % (
            record["seq"], (record.get("tool") or "probe:" + str(record.get("probe")))[:34],
            record["profile"][:8], verdict["class"], record["wall_ms"], mark), flush=True)

    finished = time.time()
    store.save_run(run_id, args.label or "default", started, finished, len(records),
                   {"network_mode": network_mode(), "suite": "default"})
    summary = report.summarise(records, {
        "run_id": run_id,
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)),
        "duration_s": round(finished - started, 1),
        "network_mode": network_mode(),
    })
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / ("summary-%s.json" % run_id)).write_text(json.dumps(summary, indent=2))
    (RESULTS / ("summary-%s.md" % run_id)).write_text(report.to_markdown(summary))
    (DATA_DIR / "runs" / ("%s.jsonl" % run_id)).write_text(
        "\n".join(json.dumps(r) for r in records) + "\n")

    print("\n%d/%d tool calls verified, %d/%d probes contained, %d classes" % (
        summary["totals"]["passed"], summary["totals"]["tool_calls"],
        summary["totals"]["probes_contained"], summary["totals"]["probes"],
        summary["totals"]["distinct_classes"]))
    print("summary: results/summary-%s.md" % run_id)
    if summary["expectations"]["disagreements"]:
        print("\nexpectations that were wrong:")
        for row in summary["expectations"]["disagreements"]:
            print("  %-40s expected %-20s got %s" % (row["target"], row["expect"], row["actual"]))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    store = _store()
    run_id = args.run_id or store.latest_run()
    if not run_id:
        print("no runs recorded")
        return 2
    meta = store.run_meta(run_id) or {}
    records = [store.call(row["call_id"]) for row in store.calls(run_id)]
    summary = report.summarise(records, {
        "run_id": run_id,
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(meta.get("started_at") or 0)),
        **(meta.get("meta") or {}),
    })
    text = report.to_markdown(summary)
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / ("summary-%s.json" % run_id)).write_text(json.dumps(summary, indent=2))
    (RESULTS / ("summary-%s.md" % run_id)).write_text(text)
    print(text)
    return 0


def cmd_call(args: argparse.Namespace) -> int:
    params = json.loads(args.params) if args.params else {}
    spec = CallSpec(tool=args.tool, params=params, limits=json.loads(args.limits) if args.limits else {})
    record = Runner().execute(spec)
    Path("/tmp/toolgate-last.json").write_text(json.dumps(record, indent=2))
    verdict = record["classification"]
    print("%-30s %-22s %s" % (record.get("tool") or record.get("probe"),
                              verdict["class"], verdict["detail"][:100]))
    print("  wall=%dms rc=%s limit=%s proxy=%s" % (
        record["wall_ms"], record["exec"]["rc"], record["exec"]["limit_hit"],
        [d["reason"] for d in (record["proxy"] or {}).get("decisions", [])]))
    print("  full record: /tmp/toolgate-last.json")
    return 0


def cmd_catalog(args: argparse.Namespace) -> int:
    for tool in catalog.TOOLS.values():
        print("%-28s %-12s %-10s %s" % (tool.slug, tool.toolkit, tool.profile,
                                        ",".join(tool.allowlist) or "-"))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn
    uvicorn.run("toolgate.server:app", host=args.host, port=args.port, log_level="warning")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="toolgate")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the scenario matrix")
    run.add_argument("--label", default="")
    run.add_argument("--only", default="", help="comma-separated tool slugs, probe names or 'probe'")
    run.set_defaults(func=cmd_run)

    rep = sub.add_parser("report", help="re-print a run summary")
    rep.add_argument("--run-id", default="")
    rep.set_defaults(func=cmd_report)

    call = sub.add_parser("call", help="execute one tool call")
    call.add_argument("--tool", required=True)
    call.add_argument("--params", default="")
    call.add_argument("--limits", default="")
    call.set_defaults(func=cmd_call)

    cat = sub.add_parser("catalog", help="list the catalogue")
    cat.set_defaults(func=cmd_catalog)

    serve = sub.add_parser("serve", help="serve the UI")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.set_defaults(func=cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
