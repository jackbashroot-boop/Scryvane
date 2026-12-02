# TraceGlass as a Scryvane module

TraceGlass 0.6 is a real program with its own gates. This note records exactly
how Scryvane drives it — and, more importantly, what Scryvane deliberately does
**not** do. Nothing here loosens a TraceGlass control.

## What is wired up

| Piece | Where |
|---|---|
| Manifest TraceGlass publishes | `scryvane.module.json` at the root of the TraceGlass checkout |
| Manifest Scryvane ships (reference copy) | `docs/traceglass.module.json` |
| Adapter | `scryvane/modules/traceglass.py` (manifest reader, probe, interpreter) |
| Environment helper | `fish scripts/setup-traceglass.fish [checkout]` |
| Contract | `docs/MODULE_CONTRACT.md` §3 – `python` key |

TraceGlass is a Typer + FastAPI application (`traceglass.cli:app`) with eleven
third-party dependencies, so it **cannot** be imported by Scryvane's own
interpreter. Its manifest names `.venv/bin/python`, and the runner executes its
actions under that interpreter. The exact rules (containment, executable,
`python*` name, symlink-target check) are in the contract.

## The three gates, and who holds the key

1. **Master password / vault.** Scans need an unlocked vault
   (`VaultStore` at `settings.vault_path`, `auth_required`). Scryvane does not
   prompt for it, store it, forward it, or pass it on a command line — a
   password on argv is visible in `ps` and lands in Scryvane's task log. The
   vault stays TraceGlass's business.
2. **Preflight approval token.** TraceGlass builds a plan, then requires a
   five-minute, one-use approval token bound to that plan before it touches the
   network. A task runner that auto-approves turns a human check into a rubber
   stamp, so Scryvane must not run scans at all: there is no "approve" endpoint
   here and no `--yes` in the shipped manifest.
3. **Signed release manifest / integrity.** `enforce_integrity_from_environment()`
   runs before every TraceGlass command. Scryvane gives it a clean environment,
   so integrity verification behaves exactly as it does outside Scryvane.

## So what does the integration actually give you?

* The module card shows the **real version** of the installed TraceGlass
  (read live from its manifest, `0.6.0` today) and whether its CLI can run here
  at all.
* `traceglass.version` runs for real — no network, no unlock, no gate touched.
* `traceglass.scan` and `traceglass.serve` are registered with
  `risk: blocked`. They are **visible** — you can see what the module can do —
  and they refuse to run (`403 action is blocked by policy`) with the reason on
  the tile. Clicking one cannot start a scan, so no gate is ever bypassed by a
  stray click or a scripted API call.
* The operator is told what to do when the environment is missing, with the
  exact command, instead of being shown tiles that fail.

To actually scan, use TraceGlass itself: its UI (`python -m traceglass serve`),
or its CLI, where you unlock the vault and approve the plan. Then come back —
Scryvane's reconnect picks up the same checkout.

## Unchanged guarantees

* Adding TraceGlass adds **no** network egress to Scryvane; Scryvane's own
  egress policy and audit chain are untouched.
* TraceGlass's audit chain (HMAC-linked) remains the record of scans; Scryvane's
  audit records only that an action was launched, refused, or failed.
* Removing the checkout, or its `.venv`, degrades the module to
  `connected` + reason. Nothing else in the command center breaks — that is the
  "skip, never fail" rule the quality stages enforce.
