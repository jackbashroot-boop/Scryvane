"""Scryvane test package.

Tests that spawn a *real* AstraCradle process need that checkout on disk. The
program is deliberately standalone, so a plain clone (no dependency) must still
produce a green suite: those cases skip with a clear reason instead of failing.
"""

from __future__ import annotations

import os
import unittest

# The update engine is on by default in production; a test process must never
# reach the network or re-exec itself. Individual updater tests opt back in by
# constructing AutoUpdater(...) directly with explicit arguments.
os.environ.setdefault("SCRYVANE_AUTO_UPDATE", "0")


def _astra_dir() -> str:
    # Shared resolver: the tests must agree with the module adapter and the
    # gauntlet about whether a checkout exists (imported lazily to keep the
    # test package free of side effects).
    from scryvane.core.astra_path import resolved

    return resolved()


ASTRA_AVAILABLE = os.path.isdir(os.path.join(_astra_dir(), "astracradle"))

requires_astra = unittest.skipUnless(
    ASTRA_AVAILABLE,
    "AstraCradle checkout not found — standalone mode "
    "(clone it beside this repo or set SCRYVANE_ASTRA_DIR to run this case)",
)
