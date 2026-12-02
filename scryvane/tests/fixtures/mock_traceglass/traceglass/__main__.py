"""A stand-in for Traceglass, used to test the integration end to end.

The real Traceglass repository is private, so the stack matrix (Scryvane
alone / +AstraCradle / +Traceglass / +both) is exercised against this fixture.
It implements exactly the surface the adapter and the manifest describe — and
nothing else — so a passing run proves the *plumbing*, not Traceglass itself.
"""

from __future__ import annotations

import json
import sys

VERSION = "0.1.0-fixture"

DATA = {
    "people": ["Ada Lovelace", "Grace Hopper"],
    "places": ["Terramuggus", "Hartford"],
    "items": ["brass astrolabe", "pocket watch"],
}


def find(query: str) -> int:
    q = (query or "").strip().lower()
    if not q:
        print(json.dumps({"error": "empty query"}))
        return 2
    hits = {kind: [v for v in vals if q in v.lower()]
            for kind, vals in DATA.items()}
    hits = {k: v for k, v in hits.items() if v}
    print(json.dumps({"query": q, "hits": hits, "count":
                      sum(len(v) for v in hits.values())}))
    return 0


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print("traceglass: find <query> | --version")
        return 0
    if argv[0] in ("-V", "--version", "version"):
        print(VERSION)
        return 0
    if argv[0] == "find":
        return find(" ".join(argv[1:]))
    print(json.dumps({"error": "unknown command"}))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
