"""Locate module checkouts (AstraCradle, Traceglass, …) — one answer, one place.

Scryvane is standalone by design: with no checkouts it still starts, and every
module-bound case reports *skipped* rather than failed. But the moment a
checkout IS present, every consumer — the module adapter, the unit tests and
the quality stages — must agree, or you get the confusing state where the UI
says "ready" while the suite says "skipped".

Resolution order (first hit wins):

1. the module's own env var      e.g. ``$SCRYVANE_ASTRA_DIR``
2. ``<repo>/<DirName>``          vendored inside the repo
3. ``<parent-of-repo>/<DirName>`` the usual `git clone` side-by-side layout

A candidate only counts if it actually contains the module's importable
package, so an empty directory with the right name cannot masquerade as a
working dependency.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# <repo>/scryvane/core/module_path.py -> <repo>
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@dataclass(frozen=True)
class ModuleSpec:
    """How to find one module checkout."""

    module_id: str        # "astracradle"
    package: str          # importable package that must exist inside it
    dir_name: str         # conventional checkout directory name
    env_var: str          # explicit override
    repo: str = ""        # canonical upstream, for display + the updater

    @property
    def default(self) -> str:
        return os.path.join(ROOT, self.dir_name)

    def candidates(self) -> list[str]:
        out: list[str] = []
        env = os.environ.get(self.env_var)
        if env:
            out.append(env)
        out.append(os.path.join(ROOT, self.dir_name))
        out.append(os.path.join(os.path.dirname(ROOT), self.dir_name))
        return out

    def find(self) -> str | None:
        for cand in self.candidates():
            if cand and os.path.isdir(os.path.join(cand, self.package)):
                return os.path.abspath(cand)
        return None

    def available(self) -> bool:
        return self.find() is not None

    def resolved(self) -> str:
        return self.find() or self.default


ASTRACRADLE = ModuleSpec(
    module_id="astracradle",
    package="astracradle",
    dir_name="AstraCradle",
    env_var="SCRYVANE_ASTRA_DIR",
    repo="github.com/jackbashroot-boop/AstraCradle",
)

TRACEGLASS = ModuleSpec(
    module_id="traceglass",
    package="traceglass",
    dir_name="Traceglass",
    env_var="SCRYVANE_TRACEGLASS_DIR",
    repo="github.com/jackbashroot-boop/Traceglass",
)

SPECS: tuple[ModuleSpec, ...] = (ASTRACRADLE, TRACEGLASS)


def spec(module_id: str) -> ModuleSpec:
    for s in SPECS:
        if s.module_id == module_id:
            return s
    raise KeyError(module_id)
