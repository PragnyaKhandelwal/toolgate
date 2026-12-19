# Toolgate

A sandboxed tool-execution runner over a real tool catalogue. Every call runs in
its own process with kernel resource limits, reaches only the hosts its catalogue
entry declares, is scored against the contract that entry publishes, and is
classified from the signals the run actually produced. Cleanup is verified per
call, not assumed.

This is the loop a tool platform runs for every agent action, shrunk to something
one person can read in an afternoon: Composio executes 2,000+ toolkits inside its
own cloud and inside customers' VPCs. The catalogue is the easy half. The other
half is making a call safe to run and diagnosable when it breaks.

```
catalogue entry  ->  runner  ->  sandboxed child  ->  allowlist proxy  ->  upstream
  allowlist            |          rlimits, pgid          CONNECT only
  params schema        |          wall deadline          per-decision log
  verifier             v                 |                      |
                    score  <----  result file  <---------------+
                      |
                 classification  ->  run store  ->  UI
```

## Quickstart

```
pip install -r requirements.txt
make run        # 37 calls against live APIs, about 25 seconds
make report     # re-print the summary for the latest run
make serve      # UI on http://127.0.0.1:8011
make test       # 18 unit tests, no network needed
```

![overview](docs/overview.png)

The catalogue page runs any entry live, in the same sandbox, from the browser:

![catalogue](docs/catalogue.png)

## What a call actually is

A catalogue entry is data plus two functions:

```python
Tool(
    slug="frankfurter.rate",
    allowlist=["api.frankfurter.app:443", "api.frankfurter.dev:443"],
    profile="allowlisted",
    params={"base": {...}, "quote": {...}},
    build=lambda p: {"method": "GET", "url": "...", "params": p},
    verify=v_frankfurter,
)
```

The runner never calls a tool itself. It builds the request, writes a spec into a
fresh directory, starts a child process inside the sandbox, and reads back a
result file. If the child is killed by a limit there is no result file, and that
absence is the signal.

Two profiles:

| profile | egress | used for |
|---|---|---|
| `allowlisted` | HTTP proxy started per call, allowlist from the entry | every HTTP tool |
| `airgapped` | network namespace with no interfaces (`unshare -rn`) | local compute tools |

## The reward is the contract, not the status code

```
score = sum(weights of checks that passed) / sum(weights)
pass  = every check passed
```

Transport, schema and content are weighted separately, so a call that returns 200
with the wrong shape scores 0.65 rather than 1.00. That is not hypothetical: the
REST Countries entry scores 0.65 in the recorded run because the endpoint answers
`200 OK` with `{"success": false, "errors": [{"code": "countries.version_deprecated"}]}`.
A status-code health check calls that healthy. This one does not.

## The sandbox, and what it actually enforces

| control | mechanism | mode |
|---|---|---|
| CPU | `RLIMIT_CPU` per call | enforced |
| memory | `RLIMIT_AS` 512 MB | enforced |
| file size | `RLIMIT_FSIZE` 8 MB | enforced |
| open files, core dumps | `RLIMIT_NOFILE`, `RLIMIT_CORE` | enforced |
| wall clock | deadline in the parent, then `killpg` on the process group | enforced |
| egress, HTTP tools | allowlist proxy; `CONNECT` to an undeclared host is refused | enforced |
| egress, local tools | network namespace with no interfaces | enforced |
| direct sockets | socket guard inside the worker | blocked and recorded |
| writes outside the call dir | canary file plus a `/tmp` diff | detected and cleaned |
| leftover processes | process-group kill, then a survivor count | enforced |
| disk | workspace removed, removal verified | enforced |

![method](docs/method.png)

Two of these are detection rather than prevention and the UI says so: a write
that lands outside the call directory is caught after the fact by a canary and a
`/tmp` diff, and a child that re-execs a fresh interpreter would lose the socket
guard. Neither gets data out, because the proxy is where bytes leave.

Each call ends with a teardown record, and the run reports the sum:

```
37/37 workspaces removed · 0 processes surviving · 1 leftover process killed
1 write outside the call directory detected and removed · 8.8 MB freed
```

## Failure classification comes from the run

Ten failure classes were reached by real calls in the recorded run, and the class
decides who acts:

| class | calls | owner | what happened |
|---|---|---|---|
| `tool_exception` | 2 | caller-params | a bad JSON pointer and a bad regex, raised by the tool |
| `api_deprecated` | 1 | catalogue | 200 with a deprecation payload from REST Countries v3.1 |
| `egress_denied` | 1 | catalogue | a redirect to a host the entry's allowlist did not carry |
| `not_found` | 1 | caller-params | Wikipedia 404 for a page that does not exist |
| `invalid_params` | 1 | caller-params | Open-Meteo 400 for latitude 999 |
| `upstream_5xx` | 1 | provider | httpbin returning 503 on request |
| `request_timeout` | 1 | provider-or-limits | the call's own read timeout on an 8 second endpoint |
| `empty_result` | 1 | caller-params | a GitHub search that matched nothing |
| `dns_failure` | 1 | provider | a host that does not resolve |
| `connect_refused` | 1 | provider | a closed port on loopback, refused by the proxy |

`FINDINGS.md` has the full table, the probe evidence and the four things the run
taught me that I did not expect.

![call detail](docs/call-detail.png)

The detail view is the whole case for a call: the request, every proxy decision
with its bytes, the contract checks that failed, the limits that applied, the
teardown record, and the upstream response that produced the verdict.

## Isolation is demonstrated, not described

Ten probes run through the same runner as any tool call. Each tries to leave its
box; each is stopped and recorded:

![isolation](docs/isolation.png)

```
egress_nonallowlisted  CONNECT example.com:443 -> 403 host_not_allowlisted
raw_socket             blocked 1.1.1.1:53 via socket.connect
airgap_egress          errno=101 Network is unreachable
cpu_spin               SIGKILL at the CPU limit, wall 2016 ms
memory_hog             MemoryError at 488 MB
output_flood           capture truncated at the output cap
file_flood             EFBIG after 8388608 bytes
fork_orphan            1 leftover process killed at command end
write_outside          /tmp/toolgate-escape-probe.txt detected and removed
sleep_timeout          killed at the 3 s wall deadline
```

## What is real, and what is deliberately absent

Real: 13 of the 16 catalogue entries call live public APIs with no key, 3 are
local compute entries that run airgapped, the responses in the run are the ones
those APIs returned at 15:03 on 19 Dec 2026, the
failures are real upstream failures, and the containment evidence is from real
attempts.

Absent on purpose: tools that need an API key. GitHub writes, Slack, Gmail,
Notion and Stripe are not stubbed, because a stubbed call in a demo is a lie
about what was tested. The catalogue lists only what can be called keyless, and
the one keyed surface a real deployment needs first (per-user OAuth, so a call
carries a user's token and not the platform's) is the next section's first item.

Also absent: BYOC packaging. The isolation model here is the single-host analogue
of what a VPC install has to guarantee, not a Kubernetes chart.

## Where this comes from

The per-call isolation, the metrics and the teardown checks are the shape of the
work I did in KubeEdge Ianvs, the CNCF edge-AI benchmarking sandbox: running each
test case in its own environment with cgroup-aware checks and a teardown that is
verified rather than assumed ([#1012](https://github.com/kubeedge/ianvs/pull/1012)),
a system metrics profiler and network emulation for sandboxed cases
([#1043](https://github.com/kubeedge/ianvs/pull/1043)), a job administrator that
runs test cases as jobs in a cluster ([#1041](https://github.com/kubeedge/ianvs/pull/1041)),
and running the real examples inside the sandbox before calling it done
([#1062](https://github.com/kubeedge/ianvs/pull/1062)).

The proxy and the store come from BlockShare, where I built a custom TCP storage
network with a Django service layer over Postgres: the proxy here is a small
protocol server (parse the request line, decide, relay, account for bytes, log
the decision), and the run store is a relational schema with indexes on
`(run_id, seq)` and `class` rather than a directory of JSON files.

## If this went further

1. **Connected accounts.** A per-user token store, so an entry declares scopes and
   the runner refuses a call whose token lacks them. The allowlist becomes the
   second gate, not the only one.
2. **Cost per call.** Every call already records bytes and wall time. Adding
   upstream quota accounting turns `rate_limited` from a postmortem into a
   scheduler decision.
3. **Replay.** A failed call has a spec, a request and a response. Storing the
   spec is enough to re-run it against a fixed clock or a recorded fixture, which
   is what makes a flaky catalogue entry debuggable.

## Licence

MIT. See `LICENSE`.

Built by Pragnya Khandelwal. [github.com/PragnyaKhandelwal](https://github.com/PragnyaKhandelwal) · [@Pragnya1511](https://x.com/Pragnya1511)
