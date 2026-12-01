"""Traceglass module adapter — PLACEHOLDER, ready for your repo.

Your Traceglass (the people/places/items finder) will drop in here. The
contract it must satisfy to light up:

  * It exposes either:
      (a) a CLI: `python -m <pkg> <args...>` printing text/JSON, or
      (b) a localhost HTTP API (then replace `register()` below with an
          action set whose runner calls use core.netclient instead).
  * Register one Action per capability via core.registry (read / confirm /
    blocked risk levels), or keep a single `trace` passthrough with
    keyword-validated arguments.

Until the repo arrives this module registers as *disabled*: the command
center shows the slot, `trace ...` commands answer with a clear message,
and no process can be spawned from it.
"""

from __future__ import annotations

from ..core.registry import REGISTRY

MODULE_ID = "traceglass"


def register() -> None:
    REGISTRY.register_module(
        {
            "id": MODULE_ID,
            "name": "Traceglass",
            "description": (
                "Find things, people, places, items, social media — everything. "
                "Integration slot reserved: awaiting your updated repo."
            ),
            "enabled": False,
            "status": "awaiting-repo",
            "version": "",
            "source": "user-supplied (pending)",
        }
    )
    # Actions are registered here once the repo lands, e.g.:
    # REGISTRY.register_action(Action(
    #     id="find", module=MODULE_ID, label="Run finder",
    #     description="Query Traceglass for an entity.",
    #     risk="read",
    #     argv=("-m", "traceglass", "find", "{args.query}"),
    #     args=(("query", "keyword", "person/place/item query"),),
    # ))
