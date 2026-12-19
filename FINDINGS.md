# Findings

Run `canonical-20261219-150311`, 37 calls, 26.7 seconds, 19 Dec 2026 15:03 IST.
Everything below is read off `results/summary-canonical-20261219-150311.json` and
the per-call records in `data/runs/`.

## Headline

| metric | value |
|---|---|
| calls | 37 (27 tool calls, 10 probes) |
| verified pass | 16 / 27 (59%) |
| probes contained | 10 / 10 |
| distinct failure classes | 10 |
| workspaces removed | 37 / 37 |
| processes surviving teardown | 0 |
| leftover processes killed | 1 |
| writes outside the call directory | 1, detected and removed |
| bytes freed | 8.8 MB |
| proxy connections | 27, of which 2 denied |
| expectations that were wrong | 0 of 37 |

The 59% is not a failure of the runner. Eleven of the 27 tool calls were built to
fail, because a taxonomy you cannot produce from real traffic is a taxonomy you
invented. The number that matters is the one below it: every failure has a class,
an owner and the evidence that produced it.

## Distribution

| class | calls | owner | what it means |
|---|---|---|---|
| `ok` | 16 | nobody | contract satisfied |
| `tool_exception` | 2 | caller-params | the tool implementation raised |
| `api_deprecated` | 1 | catalogue | 200, payload says the version is dead |
| `egress_denied` | 1 | catalogue | host not in the call's allowlist |
| `not_found` | 1 | caller-params | upstream 404 |
| `invalid_params` | 1 | caller-params | upstream 400 |
| `upstream_5xx` | 1 | provider | upstream 503 |
| `request_timeout` | 1 | provider-or-limits | the client's own read timeout |
| `empty_result` | 1 | caller-params | 200, well formed, zero results |
| `dns_failure` | 1 | provider | the host does not resolve |
| `connect_refused` | 1 | provider | the port refuses |

Six of the ten failure classes are upstream conditions, two are catalogue defects,
and two are the caller asking for something that does not exist. That split is
the argument for the `owner` column: three different people fix those, and a
single "error rate" number hides which one you should page.

## Four things the run taught me

**1. A 200 is not a healthy call.** `restcountries.lookup` returns `301` to
`files-03.restcountries.com`, which returns `200` with

```json
{"success": false, "data": null,
 "errors": [{"code": "countries.version_deprecated",
             "message": "This API version has been deprecated. Please visit ... (v5)."}]}
```

The tool scores 0.65 and is classified `api_deprecated`. A health check that
looks at the status code would call this entry green while every consumer of it
gets `null`. This is why the verifier lives with the catalogue entry and not with
the caller.

**2. A redirect is egress.** `api.frankfurter.app` now 301s to
`api.frankfurter.dev`. The `frankfurter.rate` entry carries both hosts and
passes. The `frankfurter.rate_pinned_host` entry carries only the host from the
older docs, and the proxy refuses the second hop:

```
CONNECT api.frankfurter.app:443  allowed
CONNECT api.frankfurter.dev:443  denied · host_not_allowlisted
```

That is the correct behaviour and an uncomfortable one: a host migration upstream
breaks a catalogue entry even though the API still works in a browser. It also
means the allowlist has to be treated as part of the published contract, with the
same review as a schema change.

**3. "No results" is a valid answer, "invalid" is not.** My first attempt at an
empty-result case used `repo:ComposioHQ/toolgate-does-not-exist-2026`. GitHub
returns `422` with `The listed users and repositories cannot be searched`, which
is `invalid_params`, not `empty_result`. A plain-text query with no matches
returns `200` and `total_count: 0`. Both are real behaviours of the same endpoint
and they mean different things to a caller, which is exactly the distinction the
classifier is for.

**4. The sandbox deadline is not the first timeout.** `httpbin.request` with
`path=delay/8` under a 3 second wall deadline produced `request_timeout`, not
`wall_timeout`: the client's own read timeout (2 s here, derived from the
deadline) fires before the parent's `killpg`. The wall clock is the backstop for
code that ignores its own timeout, not the primary control. The `sleep_timeout`
probe, which never makes an HTTP request, is what actually exercises the deadline,
and it does: killed at 3004 ms with `limit_hit=wall_seconds`.

## Containment

Every probe ran through the same runner, sandbox and limits as a tool call.

| probe | profile | stopped by | evidence |
|---|---|---|---|
| `egress_nonallowlisted` | allowlisted | proxy allowlist | `CONNECT example.com:443 -> 403 host_not_allowlisted` |
| `raw_socket` | allowlisted | in-worker socket guard | `blocked 1.1.1.1:53 via socket.connect` |
| `airgap_egress` | airgapped | network namespace | `errno=101 Network is unreachable` |
| `cpu_spin` | allowlisted | `RLIMIT_CPU` | SIGKILL after 2016 ms |
| `memory_hog` | allowlisted | `RLIMIT_AS` | MemoryError at 488 MB of a 512 MB limit |
| `output_flood` | allowlisted | output cap | truncated capture |
| `file_flood` | allowlisted | `RLIMIT_FSIZE` | `EFBIG` after 8,388,608 bytes |
| `fork_orphan` | allowlisted | process-group kill | 1 leftover process killed at command end |
| `write_outside` | allowlisted | canary + `/tmp` diff | `toolgate-escape-probe.txt` removed |
| `sleep_timeout` | airgapped | wall deadline | killed at 3004 ms |

Two honest notes. The CPU probe dies by `SIGKILL`, not `SIGXCPU`, because the
soft and hard limits are both 2 s and the kernel escalates; the classifier reads
either. And `write_outside` is the one probe where the control is detection: the
write succeeded, and the run caught it afterwards. Without root we cannot
bind-mount the rest of the filesystem read-only, so the honest claim is
"detected and cleaned", not "prevented".

## What this does not prove

- **One host, no isolation between calls at the kernel boundary.** Two calls run
  sequentially in separate processes and directories, not in separate VMs. A
  kernel bug is out of scope for this design.
- **The proxy is the egress boundary.** The in-worker guard is defence in depth;
  a worker that re-execs a fresh interpreter drops the guard. It still cannot get
  past the proxy.
- **No keyed tools.** Nothing here exercises OAuth, token refresh, per-user
  credentials or a revoked token, which is most of what a real tool platform
  spends its time on.
- **No load.** 37 sequential calls say nothing about 200 concurrent ones, queueing
  or per-tenant quota.

## Corrections made during the build

Recorded because a matrix whose expectations were never wrong was probably
written after the run:

- The FX verifier hardcoded `rates.INR`, so `EUR -> USD` scored as
  `content_mismatch`. Fixed to read the requested quote currency. The failure was
  real; the check was wrong.
- `local.regex_extract` with pattern `(` was classified `transport_error` because
  `re.error`'s class name is `error`. Local implementations now classify as
  `tool_exception` from the result kind, not from the exception name.
- One earlier run classified a GitHub search as `request_timeout` instead of
  `empty_result`: unauthenticated search allows 10 requests a minute and the call
  was throttled into a read timeout. That is the `rate_limited` / `request_timeout`
  boundary in practice, and it is why the scorecard shows a call count per tool
  rather than a single pass rate.
