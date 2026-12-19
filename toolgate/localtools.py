"""Local (no-network) tool implementations.

These run in the airgapped profile: no proxy, no interfaces, so the kernel is
the thing enforcing "this call cannot phone home".
"""
from __future__ import annotations

import json
import re
from collections import Counter


def regex_extract(text: str, pattern: str, group: int = 0, limit: int = 20) -> dict:
    matches = [m.group(group) for m in re.finditer(pattern, text)]
    return {"count": len(matches), "matches": matches[:limit]}


def json_query(doc: str, pointer: str) -> dict:
    """A tiny RFC-6901 subset: /a/b/0."""
    value = json.loads(doc) if isinstance(doc, str) else doc
    walked = []
    for token in [t for t in pointer.split("/") if t != ""]:
        token = token.replace("~1", "/").replace("~0", "~")
        walked.append(token)
        if isinstance(value, list):
            value = value[int(token)]
        elif isinstance(value, dict):
            value = value[token]
        else:
            raise KeyError("pointer stopped at %r" % "/".join(walked))
    return {"pointer": pointer, "value": value, "type": type(value).__name__}


def text_stats(text: str) -> dict:
    words = re.findall(r"[A-Za-z0-9_'-]+", text)
    lines = text.splitlines() or [""]
    counts = Counter(w.lower() for w in words)
    return {
        "characters": len(text),
        "words": len(words),
        "lines": len(lines),
        "unique_words": len(counts),
        "top": counts.most_common(5),
    }


IMPLS = {
    "local.regex_extract": regex_extract,
    "local.json_query": json_query,
    "local.text_stats": text_stats,
}
