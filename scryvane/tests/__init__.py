"""Scryvane test package.

Tests that spawn a *real* AstraCradle process need that checkout on disk. The
program is deliberately standalone, so a plain clone (no dependency) must still
produce a green suite: those cases skip with a clear reason instead of failing.
"""

from __future__ import annotations

import os
import unittest


def _astra_dir() -> str:
    # Mirror modules/astracradle.py without importing it (import registers state)
    return os.environ.get(
        "SCRYVANE_ASTRA_DIR",
        os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__)))),
            "AstraCradle",
        ),
    )


ASTRA_AVAILABLE = os.path.isdir(_astra_dir())

requires_astra = unittest.skipUnless(
    ASTRA_AVAILABLE,
    "AstraCradle checkout not found — standalone mode "
    "(clone it beside this repo or set SCRYVANE_ASTRA_DIR to run this case)",
)
