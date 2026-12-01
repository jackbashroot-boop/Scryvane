"""Where is AstraCradle? One answer, used by everything that asks.

Scryvane is standalone by design: with no checkout it still starts, and every
module-bound case reports *skipped* rather than failed. But the moment a
checkout IS present, all three consumers — the module adapter, the unit tests
and the quality stages — must agree, or you get the confusing state where the
UI says "ready" while the suite says "skipped".

Resolution order (first hit wins):

1. ``$SCRYVANE_ASTRA_DIR``       — explicit, always authoritative
2. ``<repo>/AstraCradle``        — vendored inside the repo
3. ``<parent-of-repo>/AstraCradle`` — the usual `git clone` side-by-side layout

A candidate only counts if it actually contains the importable ``astracradle``
package, so an empty directory with the right name cannot masquerade as a
working dependency.
"""

from __future__ import annotations

import os

# <repo>/scryvane/core/astra_path.py -> <repo>
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

#: the importable package a real checkout must contain
PACKAGE = "astracradle"

#: default location when nothing is found (kept for callers that want a path)
DEFAULT = os.path.join(ROOT, "AstraCradle")


def candidates() -> list[str]:
    """Every directory worth probing, highest priority first."""
    out: list[str] = []
    env = os.environ.get("SCRYVANE_ASTRA_DIR")
    if env:
        out.append(env)
    out.append(os.path.join(ROOT, "AstraCradle"))
    out.append(os.path.join(os.path.dirname(ROOT), "AstraCradle"))
    return out


def find() -> str | None:
    """Absolute path of a usable checkout, or ``None`` in standalone mode."""
    for cand in candidates():
        if cand and os.path.isdir(os.path.join(cand, PACKAGE)):
            return os.path.abspath(cand)
    return None


def available() -> bool:
    """True when a usable checkout was found."""
    return find() is not None


def resolved() -> str:
    """Best-known path: the found checkout, else the conventional default."""
    return find() or DEFAULT
