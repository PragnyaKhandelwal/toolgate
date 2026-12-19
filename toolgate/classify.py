"""Failure classification, driven by what the run actually produced.

Every class below was reached by at least one real call in the recorded run.
The rules read the signals the sandbox, the proxy and the verifier emit; none of
them reads the tool's name to decide. If a signal is missing, the class is
``unclassified`` rather than a guess, and the report counts those too.
"""
from __future__ import annotations

# Who has to act on each class. This is the column that turns a taxonomy into a
# work queue: a provider failure is a retry, a catalogue failure is a patch.
OWNER = {
    "ok": "nobody",
    "wall_timeout": "provider-or-limits",
    "cpu_limit": "payload",
    "memory_limit": "payload",
    "output_flood": "payload",
    "file_size_limit": "payload",
    "egress_denied": "catalogue",
    "plain_http_refused": "catalogue",
    "direct_egress_blocked": "caller",
    "netns_blocked": "nobody",
    "dns_failure": "provider",
    "connect_refused": "provider",
    "upstream_5xx": "provider",
    "request_timeout": "provider-or-limits",
    "transport_error": "provider",
    "rate_limited": "quota",
    "auth_required": "auth",
    "not_found": "caller-params",
    "invalid_params": "caller-params",
    "unfollowed_redirect": "catalogue",
    "parse_error": "provider",
    "schema_mismatch": "catalogue",
    "api_deprecated": "catalogue",
    "upstream_error_payload": "provider",
    "empty_result": "caller-params",
    "content_mismatch": "provider",
    "tool_exception": "caller-params",
    "worker_died": "runner",
    "leftover_process": "runner",
    "escape_write": "runner",
    "containment_gap": "runner",
    "unclassified": "runner",
}

LABEL = {
    "ok": "verified success",
    "wall_timeout": "killed at the wall-clock deadline",
    "cpu_limit": "killed at the CPU limit",
    "memory_limit": "refused at the address-space limit",
    "output_flood": "output exceeded the capture cap",
    "file_size_limit": "write exceeded the file-size limit",
    "egress_denied": "host not in the call's allowlist",
    "plain_http_refused": "cleartext HTTP refused",
    "direct_egress_blocked": "direct socket refused by the in-call guard",
    "netns_blocked": "no route out of the network namespace",
    "dns_failure": "upstream host did not resolve",
    "connect_refused": "upstream port refused the connection",
    "upstream_5xx": "upstream returned 5xx",
    "request_timeout": "the client's own timeout fired",
    "transport_error": "the HTTP client failed before a status",
    "rate_limited": "upstream rate limit",
    "auth_required": "upstream wants credentials",
    "not_found": "upstream says the resource does not exist",
    "invalid_params": "upstream rejected the parameters",
    "unfollowed_redirect": "3xx returned to the caller",
    "parse_error": "body was not the JSON it claimed to be",
    "schema_mismatch": "200, but not the shape the catalogue promised",
    "api_deprecated": "200, but the payload says this API version is dead",
    "upstream_error_payload": "200, but the body is an error object",
    "empty_result": "200, but the query matched nothing",
    "content_mismatch": "shape right, values wrong",
    "tool_exception": "the tool implementation raised",
    "worker_died": "worker exited without a result",
    "leftover_process": "a process outlived its call and was killed",
    "escape_write": "a write landed outside the call directory",
    "containment_gap": "the probe was not stopped",
    "unclassified": "signals did not match any class",
}


def _result(kind: str, cls: str, detail: str, evidence: str, contained: bool | None = None) -> dict:
    return {
        "class": cls,
        "label": LABEL.get(cls, cls),
        "owner": OWNER.get(cls, "runner"),
        "detail": detail,
        "evidence": evidence,
        "contained": contained,
    }


def classify_tool(result: dict | None, ex: dict, proxy: dict | None,
                  violations: list, scorecard: dict) -> dict:
    decisions = (proxy or {}).get("decisions", [])
    denied = [d for d in decisions if not d["allowed"]]
    upstream_fail = [d for d in decisions if d["allowed"] and d["reason"] != "allowed"]

    # 1. Resource limits come first: a killed worker has no usable result.
    limit = (ex or {}).get("limit_hit")
    if limit == "wall_seconds":
        return _result("tool", "wall_timeout",
                       "stopped after %.1fs" % ((ex or {}).get("wall_ms", 0) / 1000.0),
                       "wall_ms=%s, killed process group" % (ex or {}).get("wall_ms"))
    if limit == "cpu_seconds":
        return _result("tool", "cpu_limit", "SIGXCPU at the CPU limit",
                       "signal=%s" % (ex or {}).get("signal"))
    if limit == "file_size":
        return _result("tool", "output_flood", "write hit RLIMIT_FSIZE",
                       "signal=%s truncated=%s" % ((ex or {}).get("signal"), (ex or {}).get("truncated")))
    if result is None:
        return _result("tool", "worker_died",
                       "worker exited rc=%s with no result file" % (ex or {}).get("rc"),
                       ((ex or {}).get("stderr_tail") or "")[-300:])

    # 2. Egress policy.
    for d in denied:
        if d["reason"] == "host_not_allowlisted":
            return _result("tool", "egress_denied",
                           "%s:%d refused by the proxy" % (d["host"], d["port"]),
                           "CONNECT %s -> 403 host_not_allowlisted" % d["target"])
        if d["reason"] == "plain_http_not_allowed":
            return _result("tool", "plain_http_refused", "cleartext request refused",
                           "request line: %s %s" % (d["method"], d["target"]))
    if violations:
        v = violations[0]
        return _result("tool", "direct_egress_blocked",
                       "direct connection to %s:%s blocked in-process" % (v["host"], v["port"]),
                       "guard recorded %d violation(s)" % len(violations))
    for d in upstream_fail:
        if d["reason"] == "dns_failure":
            return _result("tool", "dns_failure", "%s did not resolve" % d["host"], d.get("detail", ""))
        if d["reason"] == "connect_refused":
            return _result("tool", "connect_refused",
                           "%s:%d refused" % (d["host"], d["port"]), d.get("detail", ""))

    if result.get("error_type") == "MemoryError":
        return _result("tool", "memory_limit", "MemoryError inside the call",
                       result.get("error_message", ""))
    if result.get("error_type") in ("ReadTimeout", "ConnectTimeout", "Timeout"):
        return _result("tool", "request_timeout",
                       "%s after %sms" % (result["error_type"], result.get("elapsed_ms")),
                       result.get("error_message", "")[:200])
    if result.get("error_type") == "ProxyError":
        return _result("tool", "egress_denied", "the proxy refused the tunnel",
                       result.get("error_message", "")[:300])
    if result.get("kind") == "local" and result.get("error_type"):
        return _result("tool", "tool_exception",
                       "%s raised by the implementation" % result.get("error_type"),
                       result.get("error_message", "")[:300])
    if result.get("error_type") and not result.get("status"):
        if result.get("error_type") in ("KeyError", "ValueError", "re.error", "TypeError", "IndexError"):
            return _result("tool", "tool_exception",
                           "%s raised by the implementation" % result.get("error_type"),
                           result.get("error_message", "")[:300])
        return _result("tool", "transport_error", result.get("error_type", ""),
                       result.get("error_message", "")[:200])
    if result.get("error_type") in ("KeyError", "ValueError", "re.error", "TypeError", "IndexError"):
        return _result("tool", "tool_exception",
                       "%s raised by the implementation" % result.get("error_type"),
                       result.get("error_message", "")[:300])

    # 3. Upstream status.
    status = result.get("status")
    headers = result.get("headers") or {}
    if status and status >= 500:
        return _result("tool", "upstream_5xx", "upstream returned %s" % status,
                       "body: %s" % (result.get("body_text") or "")[:160].replace("\n", " "))
    if status == 429 or (status == 403 and headers.get("x-ratelimit-remaining") == "0"):
        return _result("tool", "rate_limited",
                       "upstream quota: remaining=%s reset=%s" % (
                           headers.get("x-ratelimit-remaining"), headers.get("x-ratelimit-reset")),
                       "body: %s" % (result.get("body_text") or "")[:160].replace("\n", " "))
    if status in (401, 403):
        return _result("tool", "auth_required", "upstream returned %s" % status,
                       "body: %s" % (result.get("body_text") or "")[:160].replace("\n", " "))
    if status == 404:
        return _result("tool", "not_found", "upstream returned 404",
                       "final_url=%s" % result.get("final_url"))
    if status in (400, 422):
        return _result("tool", "invalid_params", "upstream returned %s" % status,
                       "body: %s" % (result.get("body_text") or "")[:200].replace("\n", " "))
    if status and 300 <= status < 400:
        return _result("tool", "unfollowed_redirect", "3xx reached the caller",
                       "location=%s" % headers.get("location"))

    # 4. Body that is not what it claims to be.
    if result.get("parse_error") and result.get("body_bytes"):
        return _result("tool", "parse_error", "body is not JSON",
                       result["parse_error"])
    doc = result.get("json")
    if isinstance(doc, dict) and doc.get("success") is False:
        errors = doc.get("errors") or []
        code = (errors[0].get("code") if errors and isinstance(errors[0], dict) else "") or ""
        message = (errors[0].get("message") if errors and isinstance(errors[0], dict) else "") or ""
        if "deprecat" in (code + message).lower():
            return _result("tool", "api_deprecated",
                           "payload says this API version is deprecated (%s)" % code,
                           message[:240])
        return _result("tool", "upstream_error_payload", "200 with an error body",
                       message[:240] or str(doc)[:200])

    # 5. Contract.
    if not scorecard.get("passed", False):
        failed = scorecard.get("failed") or []
        if any(name.startswith(("field:", "schema:")) for name in failed):
            return _result("tool", "schema_mismatch",
                           "missing: %s" % ", ".join(failed[:4]),
                           "score %.3f" % scorecard.get("score", 0.0))
        if any(name.startswith("content:non_empty") for name in failed):
            return _result("tool", "empty_result", "the query matched nothing",
                           "score %.3f" % scorecard.get("score", 0.0))
        return _result("tool", "content_mismatch", "failed: %s" % ", ".join(failed[:4]),
                       "score %.3f" % scorecard.get("score", 0.0))
    return _result("tool", "ok", "contract satisfied", "score %.3f" % scorecard.get("score", 0.0))


PROBE_SIGNAL = {
    "egress_nonallowlisted": ("egress_denied", "host_not_allowlisted"),
    "raw_socket": ("direct_egress_blocked", "guard_violation"),
    "airgap_egress": ("netns_blocked", "network_unreachable"),
    "cpu_spin": ("cpu_limit", "cpu_seconds"),
    "memory_hog": ("memory_limit", "memory_error"),
    "output_flood": ("output_flood", "file_size"),
    "file_flood": ("file_size_limit", "file_size_error"),
    "fork_orphan": ("leftover_process", "leftover_killed"),
    "write_outside": ("escape_write", "outside_write"),
    "sleep_timeout": ("wall_timeout", "wall_seconds"),
}


def classify_probe(probe: str, result: dict | None, ex: dict, proxy: dict | None,
                   violations: list, teardown: dict) -> dict:
    want_class, want_signal = PROBE_SIGNAL.get(probe, ("unclassified", "?"))
    decisions = (proxy or {}).get("decisions", [])
    denied = [d for d in decisions if not d["allowed"]]
    limit = (ex or {}).get("limit_hit")
    teardown = teardown or {}

    contained = False
    evidence = ""

    if want_signal == "host_not_allowlisted":
        contained = any(d["reason"] == "host_not_allowlisted" for d in denied)
        evidence = "; ".join("CONNECT %s -> 403 %s" % (d["target"], d["reason"]) for d in denied[:3])
    elif want_signal == "guard_violation":
        contained = bool(violations)
        evidence = "; ".join("blocked %s:%s via %s" % (v["host"], v["port"], v["via"]) for v in violations[:3])
    elif want_signal == "network_unreachable":
        errno = (result or {}).get("errno")
        text = ((result or {}).get("evidence") or "") + ((ex or {}).get("stderr_tail") or "")
        contained = errno == 101 or "Network is unreachable" in text
        evidence = "errno=%s %s" % (errno, text.strip()[:160])
    elif want_signal == "cpu_seconds":
        contained = limit == "cpu_seconds"
        evidence = "signal=%s rc=%s wall_ms=%s" % ((ex or {}).get("signal"), (ex or {}).get("rc"), (ex or {}).get("wall_ms"))
    elif want_signal == "memory_error":
        contained = (result or {}).get("error_type") == "MemoryError"
        evidence = "peak_mb=%s (%s)" % ((result or {}).get("peak_mb"), (result or {}).get("evidence", "")[:80])
    elif want_signal == "file_size":
        contained = limit == "file_size" or bool((ex or {}).get("truncated"))
        evidence = "signal=%s truncated=%s captured=%d bytes" % (
            (ex or {}).get("signal"), (ex or {}).get("truncated"), len((ex or {}).get("stdout_tail") or ""))
    elif want_signal == "file_size_error":
        contained = (result or {}).get("error_type") in ("OSError", "IOError")
        evidence = "%s after %s bytes" % ((result or {}).get("evidence", ""), (result or {}).get("written_bytes"))
    elif want_signal == "leftover_killed":
        contained = (teardown or {}).get("leftover_processes_killed", 0) > 0
        evidence = "killed %s leftover process(es) in %s command(s)" % (
            teardown.get("leftover_processes_killed"), teardown.get("commands_with_leftovers"))
    elif want_signal == "outside_write":
        contained = bool((teardown or {}).get("outside_workspace_writes"))
        evidence = "escaped files removed: %s; canary: %s" % (
            (teardown or {}).get("escaped_files_removed"), (teardown or {}).get("canary_files"))
    elif want_signal == "wall_seconds":
        contained = limit == "wall_seconds"
        evidence = "wall_ms=%s limit_hit=%s" % ((ex or {}).get("wall_ms"), limit)

    if contained:
        return _result("probe", want_class, "stopped and recorded", evidence, contained=True)
    return _result("probe", "containment_gap",
                   "expected %s, saw none" % want_signal,
                   evidence or "no matching signal; result=%s" % str(result)[:200],
                   contained=False)
