"""Summaries: the numbers the UI and the findings document are built from."""
from __future__ import annotations

from collections import Counter, defaultdict


def summarise(records: list[dict], meta: dict | None = None) -> dict:
    tool_records = [r for r in records if r["kind"] == "tool"]
    probes = [r for r in records if r["kind"] == "probe"]

    passed = [r for r in tool_records if (r.get("score") or {}).get("passed")]
    dist = Counter((r.get("classification") or {}).get("class") for r in tool_records)
    owners = Counter((r.get("classification") or {}).get("owner") for r in tool_records)

    by_tool = defaultdict(lambda: {"calls": 0, "passed": 0, "scores": [], "classes": Counter()})
    for record in tool_records:
        entry = by_tool[record["tool"]]
        entry["calls"] += 1
        entry["scores"].append((record.get("score") or {}).get("score", 0.0))
        if (record.get("score") or {}).get("passed"):
            entry["passed"] += 1
        entry["classes"][(record.get("classification") or {}).get("class")] += 1

    scorecard = []
    for tool, entry in sorted(by_tool.items()):
        scorecard.append({
            "tool": tool,
            "calls": entry["calls"],
            "passed": entry["passed"],
            "avg_score": round(sum(entry["scores"]) / max(1, len(entry["scores"])), 3),
            "classes": dict(entry["classes"]),
        })

    teardown_totals = {
        "calls": len(records),
        "dirs_removed": sum(1 for r in records if (r.get("teardown") or {}).get("dir_removed")),
        "survivors_after": sum((r.get("teardown") or {}).get("survivors_after", 0) for r in records),
        "leftover_processes_killed": sum((r.get("teardown") or {}).get("leftover_processes_killed", 0) for r in records),
        "bytes_freed": sum((r.get("teardown") or {}).get("bytes_freed", 0) for r in records),
        "outside_writes": sum(1 for r in records if (r.get("teardown") or {}).get("outside_workspace_writes")),
        "escaped_files_removed": sum(len((r.get("teardown") or {}).get("escaped_files_removed") or []) for r in records),
    }

    proxy_totals = {
        "connections": sum((r.get("proxy") or {}).get("connections", 0) for r in records),
        "denied": sum((r.get("proxy") or {}).get("denied", 0) for r in records),
        "upstream_failures": sum((r.get("proxy") or {}).get("upstream_failures", 0) for r in records),
        "calls_with_proxy": sum(1 for r in records if r.get("proxy")),
        "calls_airgapped": sum(1 for r in records if r["profile"] == "airgapped"),
    }

    expectations = []
    for record in records:
        actual = (record.get("classification") or {}).get("class")
        expectations.append({
            "call_id": record["call_id"],
            "target": record.get("tool") or ("probe:" + str(record.get("probe"))),
            "expect": record.get("expect"),
            "actual": actual,
            "agreed": record.get("expect") == actual,
        })
    disagreements = [e for e in expectations if not e["agreed"]]

    probe_rows = [{
        "call_id": r["call_id"],
        "probe": r["probe"],
        "profile": r["profile"],
        "class": (r.get("classification") or {}).get("class"),
        "contained": (r.get("classification") or {}).get("contained"),
        "evidence": (r.get("classification") or {}).get("evidence"),
        "wall_ms": r.get("wall_ms"),
    } for r in probes]

    distribution = [{
        "class": cls,
        "count": count,
        "share": round(count / max(1, len(tool_records)), 3),
        "owner": next((r["classification"]["owner"] for r in tool_records
                       if r["classification"]["class"] == cls), ""),
        "label": next((r["classification"]["label"] for r in tool_records
                       if r["classification"]["class"] == cls), ""),
    } for cls, count in dist.most_common()]

    return {
        "meta": meta or {},
        "totals": {
            "calls": len(records),
            "tool_calls": len(tool_records),
            "probes": len(probes),
            "passed": len(passed),
            "failed": len(tool_records) - len(passed),
            "pass_rate": round(len(passed) / max(1, len(tool_records)), 3),
            "probes_contained": sum(1 for r in probes if (r.get("classification") or {}).get("contained")),
            "distinct_classes": len([c for c in dist if c != "ok"]),
        },
        "distribution": distribution,
        "owners": dict(owners),
        "scorecard": scorecard,
        "probes": probe_rows,
        "teardown": teardown_totals,
        "proxy": proxy_totals,
        "expectations": {"total": len(expectations), "agreed": len(expectations) - len(disagreements),
                         "disagreements": disagreements},
    }


def to_markdown(summary: dict) -> str:
    t = summary["totals"]
    lines = [
        "# Toolgate run summary",
        "",
        "Run: `%s`  " % summary["meta"].get("run_id", ""),
        "Started: %s" % summary["meta"].get("started_at", ""),
        "",
        "| metric | value |",
        "|---|---|",
        "| calls | %d |" % t["calls"],
        "| tool calls | %d |" % t["tool_calls"],
        "| verified pass | %d (%.1f%%) |" % (t["passed"], 100 * t["pass_rate"]),
        "| probes contained | %d / %d |" % (t["probes_contained"], t["probes"]),
        "| distinct failure classes | %d |" % t["distinct_classes"],
        "| workspaces removed | %d / %d |" % (summary["teardown"]["dirs_removed"], summary["teardown"]["calls"]),
        "| processes surviving teardown | %d |" % summary["teardown"]["survivors_after"],
        "| proxy connections | %d (%d denied) |" % (summary["proxy"]["connections"], summary["proxy"]["denied"]),
        "",
        "## Failure distribution (tool calls)",
        "",
        "| class | calls | share | owner | what it means |",
        "|---|---|---|---|---|",
    ]
    for row in summary["distribution"]:
        lines.append("| `%s` | %d | %.0f%% | %s | %s |" % (
            row["class"], row["count"], 100 * row["share"], row["owner"], row["label"]))
    lines += ["", "## Per-tool scorecard", "",
              "| tool | calls | passed | avg score | classes |", "|---|---|---|---|---|"]
    for row in summary["scorecard"]:
        classes = ", ".join("%s:%d" % kv for kv in row["classes"].items())
        lines.append("| `%s` | %d | %d | %.2f | %s |" % (
            row["tool"], row["calls"], row["passed"], row["avg_score"], classes))
    lines += ["", "## Probes", "", "| probe | profile | class | contained | evidence |", "|---|---|---|---|---|"]
    for row in summary["probes"]:
        lines.append("| `%s` | %s | `%s` | %s | %s |" % (
            row["probe"], row["profile"], row["class"], row["contained"],
            (row["evidence"] or "").replace("|", "/")[:120]))
    if summary["expectations"]["disagreements"]:
        lines += ["", "## Expectations that were wrong", ""]
        for row in summary["expectations"]["disagreements"]:
            lines.append("- `%s`: expected `%s`, got `%s`" % (row["target"], row["expect"], row["actual"]))
    return "\n".join(lines) + "\n"
