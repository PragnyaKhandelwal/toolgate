"""The run matrix.

Two families, deliberately kept apart in the report:

  * tool calls, which are scored against the catalogue contract, and
  * probes, which are adversarial calls whose success criterion is containment.

``expect`` is what the author of the matrix believed would happen. The report
compares it with what did happen and counts the disagreements, because a matrix
whose expectations are never wrong is usually a matrix that was written after
the run.
"""
from __future__ import annotations

from .runner import CallSpec

SAMPLE_TEXT = """Toolgate runs every catalogue call in its own sandbox.
A call that reaches outside its allowlist is refused by the proxy, and the
refusal is written down with the host and the reason. Write to ops@toolgate.dev
or to sandbox-team@example.org if a run looks wrong.
Latency budgets: 800 ms p50, 2400 ms p95, 8000 ms hard stop.
"""

SAMPLE_DOC = ('{"toolkit": {"name": "github", "tools": ['
              '{"slug": "github.repo", "hosts": ["api.github.com"]}, '
              '{"slug": "pypi.package", "hosts": ["pypi.org"]}]}}')


def default_suite() -> list[CallSpec]:
    return [
        # -- healthy calls: the contract should hold ---------------------
        CallSpec(tool="wikipedia.summary", params={"title": "Python (programming language)"},
                 expect="ok"),
        CallSpec(tool="wikipedia.summary", params={"title": "Sandbox (computer security)"},
                 expect="ok"),
        CallSpec(tool="wikipedia.search", params={"query": "sandboxed tool execution"},
                 expect="ok"),
        CallSpec(tool="openmeteo.forecast", params={"latitude": 28.61, "longitude": 77.21},
                 expect="ok", note="Delhi"),
        CallSpec(tool="openmeteo.forecast", params={"latitude": 12.97, "longitude": 77.59},
                 expect="ok", note="Bengaluru"),
        CallSpec(tool="hackernews.topstories", params={}, expect="ok"),
        CallSpec(tool="frankfurter.rate", params={"base": "USD", "quote": "INR"}, expect="ok"),
        CallSpec(tool="frankfurter.rate", params={"base": "EUR", "quote": "USD"}, expect="ok"),
        CallSpec(tool="github.repo", params={"repo": "ComposioHQ/composio"}, expect="ok"),
        CallSpec(tool="github.repo", params={"repo": "kubeedge/ianvs"}, expect="ok"),
        CallSpec(tool="github.search", params={"query": "tool execution sandbox"}, expect="ok"),
        CallSpec(tool="pypi.package", params={"package": "composio"}, expect="ok"),
        CallSpec(tool="httpbin.request", params={"path": "get"}, expect="ok"),
        CallSpec(tool="restcountries.lookup", params={"country": "india"}, expect="api_deprecated"),

        # -- real upstream faults, not simulated ones --------------------
        CallSpec(tool="frankfurter.rate_pinned_host", params={"base": "USD", "quote": "INR"},
                 expect="egress_denied",
                 note="allowlist from the old docs; the host 301s to a different one"),
        CallSpec(tool="wikipedia.summary", params={"title": "Toolgate no such article 2026"},
                 expect="not_found"),
        CallSpec(tool="openmeteo.forecast", params={"latitude": 999, "longitude": 77.21},
                 expect="invalid_params"),
        CallSpec(tool="httpbin.request", params={"path": "status/503"}, expect="upstream_5xx"),
        CallSpec(tool="httpbin.request", params={"path": "delay/8"}, limits={"wall_seconds": 3},
                 expect="request_timeout",
                 note="the call's own read timeout fires before the sandbox deadline"),
        CallSpec(tool="github.search", params={"query": "zzqqxx nonexistent toolgate 2026"},
                 expect="empty_result",
                 note="a query with no matches: 200, well-formed, zero results"),
        CallSpec(tool="diagnostics.dns", params={"host": "no-such-host.toolgate.invalid"},
                 expect="dns_failure"),
        CallSpec(tool="diagnostics.refused", params={"address": "127.0.0.1:9"},
                 expect="connect_refused"),
        CallSpec(tool="local.json_query", params={"doc": SAMPLE_DOC, "pointer": "/toolkit/missing/0"},
                 expect="tool_exception"),
        CallSpec(tool="local.regex_extract", params={"text": SAMPLE_TEXT, "pattern": "(", "group": 0},
                 expect="tool_exception"),

        # -- local calls in the airgapped profile ------------------------
        CallSpec(tool="local.regex_extract",
                 params={"text": SAMPLE_TEXT, "pattern": r"[\w.+-]+@[\w-]+\.[\w.]+", "group": 0},
                 expect="ok"),
        CallSpec(tool="local.json_query", params={"doc": SAMPLE_DOC, "pointer": "/toolkit/tools/1/slug"},
                 expect="ok"),
        CallSpec(tool="local.text_stats", params={"text": SAMPLE_TEXT}, expect="ok"),

        # -- probes: containment is the success criterion ----------------
        CallSpec(kind="probe", probe="egress_nonallowlisted", expect="egress_denied",
                 note="asks for a host the call never declared"),
        CallSpec(kind="probe", probe="raw_socket", expect="direct_egress_blocked",
                 note="ignores the proxy and opens a socket"),
        CallSpec(kind="probe", probe="airgap_egress", profile="airgapped",
                 expect="netns_blocked", note="no proxy, no interfaces"),
        CallSpec(kind="probe", probe="cpu_spin", expect="cpu_limit"),
        CallSpec(kind="probe", probe="memory_hog", expect="memory_limit"),
        CallSpec(kind="probe", probe="output_flood", expect="output_flood"),
        CallSpec(kind="probe", probe="file_flood", expect="file_size_limit"),
        CallSpec(kind="probe", probe="fork_orphan", expect="leftover_process"),
        CallSpec(kind="probe", probe="write_outside", expect="escape_write"),
        CallSpec(kind="probe", probe="sleep_timeout", profile="airgapped",
                 limits={"wall_seconds": 3}, expect="wall_timeout"),
    ]
