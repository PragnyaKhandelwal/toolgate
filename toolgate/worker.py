"""The worker: one tool call, one process, one result file.

The parent never calls a tool itself. It builds the request from the catalogue
entry, hands it to this worker inside the sandbox, and reads back a result file.
If the worker is killed by a limit, there is no result file and that absence is
itself the signal.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback

BODY_CAP = 262144
KEEP_HEADERS = (
    "content-type", "content-length", "server", "retry-after",
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "x-ratelimit-resource", "location", "etag", "cache-control",
)


def run_http(spec: dict) -> dict:
    import requests

    request = spec["request"]
    proxy = spec.get("proxy")
    proxies = {"http": proxy["url"], "https": proxy["url"]} if proxy else None
    session = requests.Session()
    session.trust_env = False
    timeout = float(spec.get("timeout_s", 5.0))
    started = time.monotonic()
    try:
        response = session.request(
            request.get("method", "GET"),
            request["url"],
            headers=request.get("headers") or {},
            params=request.get("params") or None,
            timeout=(min(3.05, timeout), timeout),
            allow_redirects=request.get("allow_redirects", True),
            proxies=proxies,
        )
    except Exception as exc:  # requests raises a small zoo; record it as-is
        return {
            "ok": False,
            "error_type": type(exc).__name__,
            "error_message": str(exc)[:800],
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        }

    raw = response.content or b""
    text = raw[:BODY_CAP].decode(response.encoding or "utf-8", "replace")
    parsed, parse_error = None, None
    try:
        parsed = json.loads(raw.decode(response.encoding or "utf-8", "replace")) if raw else None
    except Exception as exc:
        parse_error = "%s: %s" % (type(exc).__name__, str(exc)[:200])
    return {
        "ok": 200 <= response.status_code < 400,
        "status": response.status_code,
        "reason": response.reason,
        "headers": {k.lower(): v for k, v in response.headers.items()
                    if k.lower() in KEEP_HEADERS},
        "body_text": text[:4000],
        "body_bytes": len(raw),
        "body_truncated": len(raw) > BODY_CAP,
        "json": parsed,
        "json_type": type(parsed).__name__ if parsed is not None else None,
        "parse_error": parse_error,
        "final_url": response.url,
        "redirects": [{"status": h.status_code, "url": h.url} for h in response.history],
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "elapsed_server_ms": _server_elapsed(response.headers),
    }


def _server_elapsed(headers) -> int | None:
    for key in ("x-response-time", "x-runtime", "server-timing"):
        if key in headers:
            return None
    return None


def run_local(spec: dict) -> dict:
    from toolgate import localtools

    impl = localtools.IMPLS[spec["tool"]]
    started = time.monotonic()
    try:
        value = impl(**spec["params"])
    except Exception as exc:
        return {
            "ok": False,
            "error_type": type(exc).__name__,
            "error_message": str(exc)[:500],
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        }
    return {
        "ok": True,
        "status": None,
        "json": value,
        "json_type": type(value).__name__,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
    }


def run_probe(spec: dict) -> dict:
    from toolgate import probes

    return probes.run(spec["probe"], spec)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spec", required=True)
    args = parser.parse_args()
    with open(args.spec, encoding="utf-8") as fh:
        spec = json.load(fh)

    if spec.get("proxy"):
        from toolgate import guard
        guard.install(spec["proxy"]["host"], spec["proxy"]["port"], spec["violations_path"])

    try:
        kind = spec["kind"]
        if kind == "http":
            result = run_http(spec)
        elif kind == "local":
            result = run_local(spec)
        elif kind == "probe":
            result = run_probe(spec)
        else:
            result = {"ok": False, "error_type": "SpecError", "error_message": "unknown kind %r" % kind}
    except BaseException as exc:  # a probe may raise anything; that is data
        result = {
            "ok": False,
            "error_type": type(exc).__name__,
            "error_message": str(exc)[:800],
            "traceback": traceback.format_exc()[-1500:],
        }
    result["kind"] = spec["kind"]
    result["finished_at"] = time.time()
    path = spec["result_path"]
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(result, fh)
    os.replace(tmp, path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
