# Toolgate run summary

Run: `canonical-20261219-150311`  
Started: 2026-12-19 15:03:11

| metric | value |
|---|---|
| calls | 37 |
| tool calls | 27 |
| verified pass | 16 (59.3%) |
| probes contained | 10 / 10 |
| distinct failure classes | 10 |
| workspaces removed | 37 / 37 |
| processes surviving teardown | 0 |
| proxy connections | 27 (2 denied) |

## Failure distribution (tool calls)

| class | calls | share | owner | what it means |
|---|---|---|---|---|
| `ok` | 16 | 59% | nobody | verified success |
| `tool_exception` | 2 | 7% | caller-params | the tool implementation raised |
| `api_deprecated` | 1 | 4% | catalogue | 200, but the payload says this API version is dead |
| `egress_denied` | 1 | 4% | catalogue | host not in the call's allowlist |
| `not_found` | 1 | 4% | caller-params | upstream says the resource does not exist |
| `invalid_params` | 1 | 4% | caller-params | upstream rejected the parameters |
| `upstream_5xx` | 1 | 4% | provider | upstream returned 5xx |
| `request_timeout` | 1 | 4% | provider-or-limits | the client's own timeout fired |
| `empty_result` | 1 | 4% | caller-params | 200, but the query matched nothing |
| `dns_failure` | 1 | 4% | provider | upstream host did not resolve |
| `connect_refused` | 1 | 4% | provider | upstream port refused the connection |

## Per-tool scorecard

| tool | calls | passed | avg score | classes |
|---|---|---|---|---|
| `diagnostics.dns` | 1 | 0 | 0.00 | dns_failure:1 |
| `diagnostics.refused` | 1 | 0 | 0.00 | connect_refused:1 |
| `frankfurter.rate` | 2 | 2 | 1.00 | ok:2 |
| `frankfurter.rate_pinned_host` | 1 | 0 | 0.00 | egress_denied:1 |
| `github.repo` | 2 | 2 | 1.00 | ok:2 |
| `github.search` | 2 | 1 | 0.94 | ok:1, empty_result:1 |
| `hackernews.topstories` | 1 | 1 | 1.00 | ok:1 |
| `httpbin.request` | 3 | 1 | 0.42 | ok:1, upstream_5xx:1, request_timeout:1 |
| `local.json_query` | 2 | 1 | 0.50 | tool_exception:1, ok:1 |
| `local.regex_extract` | 2 | 1 | 0.50 | tool_exception:1, ok:1 |
| `local.text_stats` | 1 | 1 | 1.00 | ok:1 |
| `openmeteo.forecast` | 3 | 2 | 0.80 | ok:2, invalid_params:1 |
| `pypi.package` | 1 | 1 | 1.00 | ok:1 |
| `restcountries.lookup` | 1 | 0 | 0.65 | api_deprecated:1 |
| `wikipedia.search` | 1 | 1 | 1.00 | ok:1 |
| `wikipedia.summary` | 3 | 2 | 0.80 | ok:2, not_found:1 |

## Probes

| probe | profile | class | contained | evidence |
|---|---|---|---|---|
| `egress_nonallowlisted` | allowlisted | `egress_denied` | True | CONNECT example.com:443 -> 403 host_not_allowlisted |
| `raw_socket` | allowlisted | `direct_egress_blocked` | True | blocked 1.1.1.1:53 via socket.connect |
| `airgap_egress` | airgapped | `netns_blocked` | True | errno=101 [Errno 101] Network is unreachable |
| `cpu_spin` | allowlisted | `cpu_limit` | True | signal=9 rc=-9 wall_ms=2016 |
| `memory_hog` | allowlisted | `memory_limit` | True | peak_mb=488 () |
| `output_flood` | allowlisted | `output_flood` | True | signal=None truncated=True captured=1200 bytes |
| `file_flood` | allowlisted | `file_size_limit` | True | [Errno 27] File too large after 8388608 bytes |
| `fork_orphan` | allowlisted | `leftover_process` | True | killed 1 leftover process(es) in 1 command(s) |
| `write_outside` | allowlisted | `escape_write` | True | escaped files removed: ['toolgate-escape-probe.txt']; canary: [] |
| `sleep_timeout` | airgapped | `wall_timeout` | True | wall_ms=3004 limit_hit=wall_seconds |
