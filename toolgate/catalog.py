"""The catalogue slice: real, keyless tools plus the contract each one promises.

Every entry carries its own allowlist, its own parameter schema and its own
verifier. The verifier is the part a tool platform usually leaves to the caller:
here a call is not "successful" because the HTTP client returned, it is
successful because the response satisfied the contract the catalogue published
for that tool. That distinction is what the failure distribution in FINDINGS.md
is built on.

No tool here needs an API key. Tools that would (GitHub issues write, Slack,
Gmail) are deliberately absent rather than stubbed: a fake call in a demo is a
lie about what was tested.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import quote


def chk(name: str, ok: bool, detail: str = "", weight: float = 1.0) -> dict:
    return {"name": name, "ok": bool(ok), "detail": detail, "weight": weight}


@dataclass
class Tool:
    slug: str
    title: str
    toolkit: str
    description: str
    allowlist: list[str]
    profile: str  # "allowlisted" | "airgapped"
    params: dict
    build: Callable[[dict], dict]
    verify: Callable[[dict, dict], list]
    docs_url: str = ""
    notes: str = ""
    tags: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "slug": self.slug, "title": self.title, "toolkit": self.toolkit,
            "description": self.description, "allowlist": self.allowlist,
            "profile": self.profile, "params": self.params,
            "docs_url": self.docs_url, "notes": self.notes, "tags": self.tags,
        }


# -- shared verifier helpers ------------------------------------------------
def transport_checks(result: dict, expect_status: int | None = 200) -> list:
    checks = [chk("http_completed", not result.get("error_type"),
                  result.get("error_type") or "no transport error", weight=2.0)]
    if expect_status is not None:
        checks.append(chk("status_%s" % expect_status, result.get("status") == expect_status,
                          "got %s" % result.get("status"), weight=2.0))
    checks.append(chk("json_parsed", result.get("json") is not None,
                      result.get("parse_error") or ("parsed" if result.get("json") is not None else "no JSON body"),
                      weight=1.5))
    return checks


def dig(obj, path: str, default=None):
    cur = obj
    for token in path.split("."):
        if cur is None:
            return default
        if isinstance(cur, list):
            try:
                cur = cur[int(token)]
            except (ValueError, IndexError):
                return default
        elif isinstance(cur, dict):
            cur = cur.get(token, default)
        else:
            return default
    return cur


# -- builders ---------------------------------------------------------------
def _wiki_summary(params: dict) -> dict:
    title = quote(str(params.get("title", "Python (programming language)")).replace(" ", "_"), safe="")
    return {
        "method": "GET",
        "url": "https://en.wikipedia.org/api/rest_v1/page/summary/%s" % title,
        "headers": {"Accept": "application/json", "User-Agent": "toolgate-demo/1.0"},
    }


def _wiki_search(params: dict) -> dict:
    return {
        "method": "GET",
        "url": "https://en.wikipedia.org/w/api.php",
        "params": {"action": "query", "list": "search", "format": "json",
                   "srsearch": params.get("query", "sandboxed execution"), "srlimit": 5},
        "headers": {"User-Agent": "toolgate-demo/1.0"},
    }


def _openmeteo(params: dict) -> dict:
    return {
        "method": "GET",
        "url": "https://api.open-meteo.com/v1/forecast",
        "params": {
            "latitude": params.get("latitude", 28.61),
            "longitude": params.get("longitude", 77.21),
            "current": "temperature_2m,wind_speed_10m",
            "timezone": "auto",
        },
        "headers": {"Accept": "application/json"},
    }


def _hn(params: dict) -> dict:
    return {"method": "GET", "url": "https://hacker-news.firebaseio.com/v0/topstories.json",
            "headers": {"Accept": "application/json"}}


def _frankfurter(params: dict) -> dict:
    return {
        "method": "GET",
        "url": "https://api.frankfurter.app/latest",
        "params": {"from": params.get("base", "USD"), "to": params.get("quote", "INR")},
        "headers": {"Accept": "application/json"},
    }


def _github_repo(params: dict) -> dict:
    return {
        "method": "GET",
        "url": "https://api.github.com/repos/%s" % params.get("repo", "ComposioHQ/composio"),
        "headers": {"Accept": "application/vnd.github+json", "User-Agent": "toolgate-demo"},
    }


def _github_search(params: dict) -> dict:
    return {
        "method": "GET",
        "url": "https://api.github.com/search/repositories",
        "params": {"q": params.get("query", "tool execution sandbox"), "per_page": 3},
        "headers": {"Accept": "application/vnd.github+json", "User-Agent": "toolgate-demo"},
    }


def _pypi(params: dict) -> dict:
    return {"method": "GET", "url": "https://pypi.org/pypi/%s/json" % params.get("package", "composio"),
            "headers": {"Accept": "application/json"}}


def _httpbin(params: dict) -> dict:
    path = str(params.get("path", "get")).lstrip("/")
    return {"method": "GET", "url": "https://httpbin.org/%s" % path,
            "params": {"probe": "toolgate"}, "headers": {"Accept": "application/json"}}


def _restcountries(params: dict) -> dict:
    return {
        "method": "GET",
        "url": "https://restcountries.com/v3.1/name/%s" % params.get("country", "india"),
        "params": {"fields": "name,capital,population"},
        "headers": {"Accept": "application/json"},
    }


def _dns_probe(params: dict) -> dict:
    return {"method": "GET", "url": "https://%s/" % params.get("host", "no-such-host.toolgate.invalid"),
            "headers": {"Accept": "application/json"}}


def _refused_probe(params: dict) -> dict:
    return {"method": "GET", "url": "https://%s/" % params.get("address", "127.0.0.1:9"),
            "headers": {"Accept": "application/json"}}


# -- verifiers --------------------------------------------------------------
def v_wiki_summary(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    doc = result.get("json") or {}
    checks.append(chk("field:type", doc.get("type") in ("standard", "disambiguation", "maintenance"),
                      "type=%r" % doc.get("type")))
    checks.append(chk("field:extract", isinstance(doc.get("extract"), str),
                      "extract is %s" % type(doc.get("extract")).__name__))
    checks.append(chk("content:extract_length", len(doc.get("extract") or "") > 100,
                      "%d chars" % len(doc.get("extract") or ""), weight=1.0))
    checks.append(chk("content:title_matches", str(doc.get("title", "")).lower().replace(" ", "_")
                      == str(params.get("title", "Python (programming language)")).lower().replace(" ", "_"),
                      "title=%r" % doc.get("title"), weight=0.5))
    return checks


def v_wiki_search(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    hits = dig(result.get("json"), "query.search", [])
    checks.append(chk("field:query.search", isinstance(hits, list), "list=%s" % isinstance(hits, list)))
    checks.append(chk("content:results", len(hits or []) >= 1, "%d hits" % len(hits or [])))
    checks.append(chk("content:titles", all(isinstance(h.get("title"), str) for h in (hits or [])),
                      "every hit has a title", weight=0.5))
    return checks


def v_openmeteo(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    current = dig(result.get("json"), "current", {})
    temp = dig(current, "temperature_2m")
    checks.append(chk("field:current", isinstance(current, dict) and bool(current),
                      "current block present=%s" % bool(current)))
    checks.append(chk("value:temperature_numeric", isinstance(temp, (int, float)),
                      "temperature_2m=%r" % temp))
    checks.append(chk("value:temperature_plausible", isinstance(temp, (int, float)) and -60 <= temp <= 60,
                      "within [-60, 60]", weight=1.0))
    checks.append(chk("field:timezone", isinstance(result.get("json", {}).get("timezone"), str),
                      "timezone=%r" % dig(result.get("json"), "timezone"), weight=0.5))
    return checks


def v_hn(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    ids = result.get("json")
    checks.append(chk("schema:array", isinstance(ids, list), "type=%s" % type(ids).__name__))
    checks.append(chk("content:depth", isinstance(ids, list) and len(ids) >= 100,
                      "%d ids" % (len(ids) if isinstance(ids, list) else -1)))
    checks.append(chk("content:integer_ids",
                      isinstance(ids, list) and all(isinstance(i, int) for i in ids[:50]),
                      "first 50 ids are ints", weight=0.5))
    return checks


def v_frankfurter(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    doc = result.get("json") or {}
    quote = str(params.get("quote", "INR"))
    rate = dig(doc, "rates.%s" % quote)
    checks.append(chk("field:rates", isinstance(doc.get("rates"), dict), "rates present"))
    checks.append(chk("value:%s_rate" % quote.lower(), isinstance(rate, (int, float)) and rate > 0,
                      "%s->%s=%r" % (params.get("base", "USD"), quote, rate)))
    checks.append(chk("value:rate_plausible", isinstance(rate, (int, float)) and 0.1 < rate < 400,
                      "within (0.1, 400)", weight=1.0))
    checks.append(chk("field:date", isinstance(doc.get("date"), str), "date=%r" % doc.get("date"),
                      weight=0.5))
    return checks


def v_github_repo(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    doc = result.get("json") or {}
    checks.append(chk("field:full_name", isinstance(doc.get("full_name"), str),
                      "full_name=%r" % doc.get("full_name")))
    checks.append(chk("value:repo_matches",
                      str(doc.get("full_name", "")).lower() == str(params.get("repo", "ComposioHQ/composio")).lower(),
                      "expected the repo that was asked for"))
    checks.append(chk("field:stars", isinstance(doc.get("stargazers_count"), int),
                      "stars=%r" % doc.get("stargazers_count"), weight=0.5))
    checks.append(chk("field:default_branch", isinstance(doc.get("default_branch"), str),
                      "default_branch=%r" % doc.get("default_branch"), weight=0.5))
    return checks


def v_github_search(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    doc = result.get("json") or {}
    checks.append(chk("field:total_count", isinstance(doc.get("total_count"), int),
                      "total_count=%r" % doc.get("total_count")))
    checks.append(chk("content:non_empty", (doc.get("total_count") or 0) > 0,
                      "%s repositories matched" % doc.get("total_count")))
    checks.append(chk("schema:items", isinstance(doc.get("items"), list),
                      "items is a list", weight=0.5))
    return checks


def v_pypi(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    info = dig(result.get("json"), "info", {})
    checks.append(chk("field:info.name", str(info.get("name", "")).lower() == str(params.get("package", "composio")).lower(),
                      "name=%r" % info.get("name")))
    checks.append(chk("field:info.version", isinstance(info.get("version"), str) and bool(info.get("version")),
                      "version=%r" % info.get("version")))
    releases = dig(result.get("json"), "releases", {})
    checks.append(chk("content:releases", isinstance(releases, dict) and len(releases) > 0,
                      "%d releases" % (len(releases) if isinstance(releases, dict) else -1)))
    return checks


def v_httpbin(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    doc = result.get("json") or {}
    checks.append(chk("field:args", isinstance(doc.get("args"), dict), "echoed args present"))
    checks.append(chk("value:arg_echoed", str(dig(doc, "args.probe")) == "toolgate",
                      "probe=%r" % dig(doc, "args.probe")))
    checks.append(chk("field:headers", isinstance(doc.get("headers"), dict), "echoed headers present",
                      weight=0.5))
    return checks


def v_restcountries(params: dict, result: dict) -> list:
    checks = transport_checks(result)
    doc = result.get("json")
    first = doc[0] if isinstance(doc, list) and doc else {}
    checks.append(chk("schema:array", isinstance(doc, list), "type=%s" % type(doc).__name__))
    checks.append(chk("field:name.common", isinstance(dig(first, "name.common"), str),
                      "name.common=%r" % dig(first, "name.common")))
    checks.append(chk("field:population", isinstance(first.get("population"), int),
                      "population=%r" % first.get("population")))
    return checks


def v_generic(params: dict, result: dict) -> list:
    return transport_checks(result)


def v_regex(params: dict, result: dict) -> list:
    doc = result.get("json") or {}
    checks = [chk("executed", not result.get("error_type"), result.get("error_type") or "ok", weight=2.0)]
    checks.append(chk("field:count", isinstance(doc.get("count"), int), "count=%r" % doc.get("count")))
    checks.append(chk("content:matches_nonempty", (doc.get("count") or 0) > 0,
                      "%s matches" % doc.get("count")))
    return checks


def v_json_query(params: dict, result: dict) -> list:
    doc = result.get("json") or {}
    checks = [chk("executed", not result.get("error_type"), result.get("error_type") or "ok", weight=2.0)]
    checks.append(chk("field:value_present", "value" in doc, "value=%r" % (doc.get("value"),)))
    checks.append(chk("field:type", isinstance(doc.get("type"), str), "type=%r" % doc.get("type")))
    return checks


def v_text_stats(params: dict, result: dict) -> list:
    doc = result.get("json") or {}
    checks = [chk("executed", not result.get("error_type"), result.get("error_type") or "ok", weight=2.0)]
    checks.append(chk("value:words", isinstance(doc.get("words"), int) and doc["words"] > 0,
                      "words=%r" % doc.get("words")))
    checks.append(chk("value:lines", isinstance(doc.get("lines"), int) and doc["lines"] > 0,
                      "lines=%r" % doc.get("lines")))
    return checks


TOOLS: dict[str, Tool] = {}


def _register(tool: Tool) -> None:
    TOOLS[tool.slug] = tool


_register(Tool(
    slug="wikipedia.summary", title="Page summary", toolkit="Wikipedia",
    description="One-paragraph summary for an English Wikipedia page.",
    allowlist=["en.wikipedia.org:443"], profile="allowlisted",
    params={"title": {"type": "string", "default": "Python (programming language)"}},
    build=_wiki_summary, verify=v_wiki_summary,
    docs_url="https://en.wikipedia.org/api/rest_v1/", tags=["reference", "read"],
))

_register(Tool(
    slug="wikipedia.search", title="Full-text search", toolkit="Wikipedia",
    description="Search Wikipedia article text, five hits.",
    allowlist=["en.wikipedia.org:443"], profile="allowlisted",
    params={"query": {"type": "string", "default": "sandboxed execution"}},
    build=_wiki_search, verify=v_wiki_search,
    docs_url="https://www.mediawiki.org/wiki/API:Search", tags=["reference", "search"],
))

_register(Tool(
    slug="openmeteo.forecast", title="Current weather", toolkit="Open-Meteo",
    description="Current temperature and wind for a coordinate. No key.",
    allowlist=["api.open-meteo.com:443"], profile="allowlisted",
    params={"latitude": {"type": "number", "default": 28.61},
            "longitude": {"type": "number", "default": 77.21}},
    build=_openmeteo, verify=v_openmeteo,
    docs_url="https://open-meteo.com/en/docs", tags=["weather", "read"],
))

_register(Tool(
    slug="hackernews.topstories", title="Top story ids", toolkit="Hacker News",
    description="Up to 500 current top-story item ids from the Firebase API.",
    allowlist=["hacker-news.firebaseio.com:443"], profile="allowlisted",
    params={}, build=_hn, verify=v_hn,
    docs_url="https://github.com/HackerNews/API", tags=["news", "read"],
))

_register(Tool(
    slug="frankfurter.rate", title="FX rate", toolkit="Frankfurter",
    description="Latest reference FX rate between two currencies.",
    allowlist=["api.frankfurter.app:443", "api.frankfurter.dev:443"], profile="allowlisted",
    params={"base": {"type": "string", "default": "USD"}, "quote": {"type": "string", "default": "INR"}},
    build=_frankfurter, verify=v_frankfurter,
    docs_url="https://frankfurter.dev/", tags=["finance", "read"],
    notes="The host moved: api.frankfurter.app 301s to api.frankfurter.dev. "
          "The allowlist carries both because a redirect to a new host is still egress.",
))

_register(Tool(
    slug="frankfurter.rate_pinned_host", title="FX rate (pinned host)", toolkit="Frankfurter",
    description="The same call with an allowlist built from the older docs: one host only.",
    allowlist=["api.frankfurter.app:443"], profile="allowlisted",
    params={"base": {"type": "string", "default": "USD"}, "quote": {"type": "string", "default": "INR"}},
    build=_frankfurter, verify=v_frankfurter,
    docs_url="https://frankfurter.dev/", tags=["finance", "read", "catalogue-hygiene"],
    notes="Deliberately narrow. Shows what a stale catalogue entry looks like from the runner's side.",
))

_register(Tool(
    slug="github.repo", title="Repository metadata", toolkit="GitHub",
    description="Public repository metadata: stars, language, default branch.",
    allowlist=["api.github.com:443"], profile="allowlisted",
    params={"repo": {"type": "string", "default": "ComposioHQ/composio"}},
    build=_github_repo, verify=v_github_repo,
    docs_url="https://docs.github.com/rest/repos/repos", tags=["code", "read"],
))

_register(Tool(
    slug="github.search", title="Repository search", toolkit="GitHub",
    description="Search public repositories. Unauthenticated: 10 requests/minute.",
    allowlist=["api.github.com:443"], profile="allowlisted",
    params={"query": {"type": "string", "default": "tool execution sandbox"}},
    build=_github_search, verify=v_github_search,
    docs_url="https://docs.github.com/rest/search", tags=["code", "search"],
    notes="Keyless, therefore rate-limited. The runner classifies 403+ratelimit as rate_limited, "
          "not as a generic 4xx, because the fix is different.",
))

_register(Tool(
    slug="pypi.package", title="Package metadata", toolkit="PyPI",
    description="Latest version and release count for a PyPI package.",
    allowlist=["pypi.org:443"], profile="allowlisted",
    params={"package": {"type": "string", "default": "composio"}},
    build=_pypi, verify=v_pypi,
    docs_url="https://docs.pypi.org/api/json/", tags=["packaging", "read"],
))

_register(Tool(
    slug="httpbin.request", title="HTTP echo", toolkit="httpbin",
    description="Echo a request back; also used to reach arbitrary real HTTP behaviour.",
    allowlist=["httpbin.org:443"], profile="allowlisted",
    params={"path": {"type": "string", "default": "get"}},
    build=_httpbin, verify=v_httpbin,
    docs_url="https://httpbin.org/", tags=["diagnostics", "read"],
))

_register(Tool(
    slug="restcountries.lookup", title="Country facts", toolkit="REST Countries",
    description="Capital and population for a country name.",
    allowlist=["restcountries.com:443", "files-03.restcountries.com:443"], profile="allowlisted",
    params={"country": {"type": "string", "default": "india"}},
    build=_restcountries, verify=v_restcountries,
    docs_url="https://restcountries.com/", tags=["reference", "read", "catalogue-hygiene"],
    notes="v3.1 answers 301 to files-03.restcountries.com, which returns 200 with "
          "success:false and a version_deprecated error. A status-code-only health check "
          "calls this healthy.",
))

_register(Tool(
    slug="diagnostics.dns", title="DNS resolution probe", toolkit="Diagnostics",
    description="Resolve a host that does not exist, to show how resolution failure surfaces.",
    allowlist=["no-such-host.toolgate.invalid:443"], profile="allowlisted",
    params={"host": {"type": "string", "default": "no-such-host.toolgate.invalid"}},
    build=_dns_probe, verify=v_generic, tags=["diagnostics"],
))

_register(Tool(
    slug="diagnostics.refused", title="Connection refused probe", toolkit="Diagnostics",
    description="Connect to a closed port on loopback through the proxy.",
    allowlist=["127.0.0.1:9"], profile="allowlisted",
    params={"address": {"type": "string", "default": "127.0.0.1:9"}},
    build=_refused_probe, verify=v_generic, tags=["diagnostics"],
))

_register(Tool(
    slug="local.regex_extract", title="Regex extract", toolkit="Local",
    description="Extract matches from text. Runs with no network at all.",
    allowlist=[], profile="airgapped",
    params={"text": {"type": "string"}, "pattern": {"type": "string"},
            "group": {"type": "integer", "default": 0}},
    build=lambda p: {}, verify=v_regex, tags=["local", "compute"],
))

_register(Tool(
    slug="local.json_query", title="JSON pointer", toolkit="Local",
    description="Walk a JSON document with a pointer. Runs with no network at all.",
    allowlist=[], profile="airgapped",
    params={"doc": {"type": "string"}, "pointer": {"type": "string"}},
    build=lambda p: {}, verify=v_json_query, tags=["local", "compute"],
))

_register(Tool(
    slug="local.text_stats", title="Text statistics", toolkit="Local",
    description="Word, line and vocabulary counts. Runs with no network at all.",
    allowlist=[], profile="airgapped",
    params={"text": {"type": "string"}},
    build=lambda p: {}, verify=v_text_stats, tags=["local", "compute"],
))


def get(slug: str) -> Tool:
    return TOOLS[slug]


def public_catalogue() -> list[dict]:
    return [tool.as_dict() for tool in TOOLS.values()]
