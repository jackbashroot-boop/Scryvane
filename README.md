# Scryvane

A modular, fully standalone **command center**: your own programs feed it
information (so their windows can stay minimized), and you drive complex
multi-step tasks from one console — by typing a command or clicking a tile.

**Phase 1 module: AstraCradle** (local PC optimizer / diagnostics).
**Phase 2: Traceglass** — a disabled slot is already wired and waiting for its
adapter (`scryvane/modules/traceglass.py`).

```
Scryvane/
├── scryvane/            the program (stdlib-only Python 3.10+)
│   ├── core/            server, security, registry, runner, commands, feeds
│   ├── modules/         astracradle.py (20 actions) · traceglass.py (slot)
│   ├── web/             Neon HUD UI (4 themes, live feeds, identity card)
│   ├── art/             4 × 3840×2160 key art
│   ├── tests/           116 unit + integration cases
│   ├── attacks/         48-vector suite · 11 concurrent AI agents
│   └── quality/         the gauntlet: 9 test techniques, randomized order
├── README.md            this file
└── .github/workflows/   CI: the gauntlet on every push
```

## Run it

```bash
git clone https://github.com/jackbashroot-boop/Scryvane.git
cd Scryvane
python3 -m scryvane.core.server          # → http://localhost:8787
```

Open the URL: the session token is embedded in the page automatically.
Scryvane runs **standalone** — with no AstraCradle checkout it still starts,
shows the module as `unavailable`, and refuses those actions cleanly.

To connect AstraCradle:

```bash
git clone https://github.com/jackbashroot-boop/AstraCradle.git
export SCRYVANE_ASTRA_DIR="$PWD/AstraCradle"   # or place it beside this repo
```

## Test it — the gauntlet

```bash
python3 scryvane/quality/gauntlet.py          # full round (~4 min)
python3 scryvane/quality/gauntlet.py --quick  # pre-commit round
```

Randomized stage order, nine techniques: **fuzzing · boundary/edge · negative ·
stress · soak/endurance · fault injection/chaos · mutation testing ·
optimize & prune · adversarial** (116 unit cases + 48 attack vectors +
11 concurrent AI agents). Exit code = number of findings.

Latest round: **0 findings** · cold start 0.09 s · idle RSS 24 MB ·
page p50 1 ms · first-paint 11 KB · mutation score 11/11 · 0 prune candidates.

* `scryvane/quality/TESTING.md` — the testing policy (run on every change,
  fix, re-run until clean, then optimize and prune)
* `scryvane/quality/GAUNTLET_REPORT.md` — the latest round
* `scryvane/SECURITY_REPORT.md` — full red-team narrative (F-1 … F-14)

## Design notes

* **Stdlib only** — no pip install, no build step, no runtime dependencies.
* **Local-first** — binds `0.0.0.0` for the sandbox preview, but the security
  model assumes loopback/trusted LAN: token-in-page auth, Host/Origin guards,
  layered rate limits, strict CSP, `shell=False` argv execution.
* **Never trusts a subprocess** — bounded output, ANSI/control stripping,
  process-group kill on timeout/cancel, minimal child environment.
* **Themes in everything** — 4 palettes drive the UI, the sparkline accent and
  the artwork filter, not just the text colours.
