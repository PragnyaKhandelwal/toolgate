"""Scoring: a call passes only when the response satisfies the published contract."""
from __future__ import annotations


def score(tool, params: dict, result: dict | None) -> dict:
    if result is None:
        return {"checks": [], "score": 0.0, "passed": False,
                "reason": "no result file: the worker did not finish"}
    checks = tool.verify(params, result or {})
    total = sum(c["weight"] for c in checks) or 1.0
    earned = sum(c["weight"] for c in checks if c["ok"])
    return {
        "checks": checks,
        "score": round(earned / total, 3),
        "passed": all(c["ok"] for c in checks),
        "failed": [c["name"] for c in checks if not c["ok"]],
    }
