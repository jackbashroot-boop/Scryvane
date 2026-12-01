# SCRYVANE

**A fully standalone command center that your programs feed information into —
so they can stay minimized.** Type commands or press buttons; Scryvane spawns
the work, captures the output, and returns the deck to quiet. Modules are
*inputs*, never dependencies: remove AstraCradle entirely and the hub still
boots, reports, and accepts commands (the module simply shows OFFLINE).

> **Name:** *Scryvane* — **scry** (to discover hidden things by looking — what
> Traceglass will do) + **vane** (a weather vane points the way — the hub that
> aims every tool). Verified **zero exact uses anywhere on the web** before
> adoption (only fuzzy matches to unrelated projects).

Current modules:

| Module | State | Role |
|--------|-------|------|
| **AstraCradle** | ✅ live + **feeding** | 18 headless CLI actions as buttons/commands **and a 60 s health feed** streaming its status into the LIVE FEEDS panel while its GUI stays closed |
| **Traceglass** | 🔌 slot reserved | Your finder (people · places · items · social media) — plugs in when the updated repo lands, with its own feed card automatically |

### Standalone guarantees (verified)

Running with `SCRYVANE_ASTRA_DIR=/nonexistent`:

1. Hub serves normally · 2. module marked `unavailable` (OFFLINE badge) ·
3. action catalog still renders · 4. executions fail with a clean 403
explanation, never a crash · 5. its feed degrades to a calm "unavailable"
card · 6. Scryvane's own `/proc` telemetry keeps flowing.

---

## Quick start (Linux)

```bash
# 1. Layout — Scryvane and AstraCradle as siblings:
#    ~/tools/scryvane/
#    ~/tools/AstraCradle/
# 2. (optional) AstraCradle CLI deps for full coverage:
pip install psutil pillow darkdetect
# 3. Launch:
~/tools/scryvane/run.sh
# → open http://localhost:8787
```

Environment overrides:

| Variable | Default | Purpose |
|----------|---------|---------|
| `SCRYVANE_PORT` | `8787` | listen port |
| `SCRYVANE_HOST` | `0.0.0.0` | bind address |
| `SCRYVANE_ASTRA_DIR` | `../AstraCradle` | AstraCradle checkout path |
| `SCRYVANE_ALLOWED_HOSTS` | *(+ `.e2b.app`)* | extra allowed `Host` entries (comma separated, `.suffix` form) |
| `SCRYVANE_FEED_INTERVAL` | `60` | module feed poll interval (seconds, floor 15) |

**Zero third-party dependencies** — Python 3.10+ standard library only. The hub
itself idles at **~25 MB RSS** and keeps **no module processes alive**: every
action is spawn → capture → exit.

---

## Using the deck

**Buttons** (left rail) map 1:1 to AstraCradle's CLI flags:

- ▸ cyan = safe read (diagnose, health snapshot, USB scan, KB search…)
- ▸ violet = **two-step confirm** (safe-fix pass, full discovery, network tests…)
- ▸ dim = **blocked by policy** (uninstall, wifi-optimize — click to see why)

**Command bar** (console):

```
help                          status
modules                       actions [module]
run astracradle.diagnose       run astracradle.help-topic keyword=boot
tasks                          cancel <task-id>
audit                          version
```

**Live feeds** (right): information your programs push in while minimized —
AstraCradle's health score renders as a live progress bar + headline, polled
every 60 s on a hardened spawn-capture-exit path that never clutters the task
rail. Feed polls bypass the click cooldown so they can never starve your own
commands (and vice versa).

**Task rail** (right): live status dots, outputs, and a kill button.
**Audit**: token-gated security event log (refresh on demand).
**Telemetry** (top): CPU · RAM · load · running tasks · 60 s sparkline ·
**theme switcher**.

Two-step flow for confirm-risk actions: press button → modal shows
`NETWORK TRAFFIC` / `CHANGES SYSTEM STATE` flags → *RUN ANYWAY* consumes a
single-use confirmation token (replays and tampered args are rejected).

---

## Architecture

```
scryvane/
├── core/
│   ├── server.py     HTTP routes, Host/Origin/token checks, layered rate limits
│   ├── security.py   validators, session tokens, rate limiters, audit log
│   ├── registry.py   action registry (read/confirm/blocked) + atomic confirms
│   ├── runner.py     hardened subprocess runner (shell=False, minimal env,
│   │                 fixed cwd, timeouts, output caps, concurrency=2)
│   ├── feeds.py      live feed engine — modules push data in while minimized
│   ├── commands.py   typed command parser (fixed grammar, no eval/shell)
│   └── telemetry.py  1 Hz /proc sampler (CPU/mem/load, 60 s history)
├── modules/
│   ├── astracradle.py   20 allowlisted CLI actions (PYTHONPATH injection)
│   └── traceglass.py    ← your repo plugs in here (currently disabled slot)
├── web/               index.html · style.css · app.js (Neon HUD, CSP-strict)
├── art/               4K key art + backdrop (3840×2160)
├── tests/             116 unittest cases (security, parser, registry, HTTP)
├── attacks/           adversarial suite (48 vectors) + 11-agent swarm
├── quality/           the gauntlet: 9 techniques, randomized order, opt/prune
├── SECURITY_REPORT.md full red-team narrative (find → fix → re-verify)
└── run.sh             launcher
```

### Security posture (summary — see `SECURITY_REPORT.md` for the campaign)

- Session token (256-bit) required for every API call; embedded per page load,
  12 h TTL, capped sessions, never in URLs or cookies
- `Host` allowlist (DNS-rebinding) + `Origin` match + **zero CORS headers**
- Strict CSP (`script-src 'self'`, no `unsafe-inline`, `base-uri 'none'`)
- `Transfer-Encoding` rejected (anti-smuggling), 30 s stalled-connection timeout
- Layered rate limits: strict per-IP pre-auth, generous per-token post-auth
- `shell=False` argv execution only; parser + runner double-validate inputs;
  shell metacharacters and path traversal rejected at both layers
- Minimal child env (8 keys, no credentials), fixed cwd, process-group kill on
  timeout/cancel, 256 KB output caps with ANSI stripped
- Path-traversal-proof static serving (extension allowlist + realpath jail)
- **Final: 116/116 unit · 48/48 attack vectors · 11/11 manual probes**
- **Swarm: 11 concurrent AI attackers, 3 consecutive clean rounds (0 findings)**
  - found 5 real defects the scripted suite missed (F-10, S1–S4), all fixed
  - re-run: `python3 scryvane/attacks/swarm.py http://127.0.0.1:8787`

### The gauntlet — run this on every change

```bash
python3 scryvane/quality/gauntlet.py          # full round (~4 min)
python3 scryvane/quality/gauntlet.py --quick  # before a commit
```

Randomized order, nine techniques: fuzzing · boundary/edge · negative ·
stress · soak · fault injection/chaos · mutation testing · optimize & prune ·
adversarial (116 unit + 48 vectors + 11 concurrent agents). Exit code = findings.

**Last round: 0 findings.** Cold start 0.09 s · idle RSS 24 MB · page p50 1 ms ·
first-paint 11 KB (gzip) · mutation score 11/11 · 0 prune candidates.
See `quality/TESTING.md` for the policy and `quality/GAUNTLET_REPORT.md` for
the latest round.

---

## Adding your Traceglass

The slot is live but disabled. To wire it up, edit `modules/traceglass.py`:

1. Set `"enabled": True`, fill `version` / `source`.
2. Register one `Action` per capability, e.g.:

```python
REGISTRY.register_action(Action(
    id="find", module=MODULE_ID, label="Run finder",
    description="Query Traceglass for an entity.",
    risk="read",                      # or "confirm" if it mutates/phones home
    argv=("-m", "traceglass", "find", "{args.query}"),
    args=(("query", "keyword", "person/place/item query"),),
    pythonpath=("/path/to/your/traceglass",),
    timeout_s=120,
))
```

Prefer a localhost API instead of a CLI? Add an action family whose runner
uses a small stdlib HTTP client — the registry/risk/confirm machinery carries
over unchanged. Buttons and `run traceglass.find query=…` commands appear
automatically.

---

## Themes

Click the **THEME** tile in the top bar to cycle four full themes — each one
re-skins *everything*: accents, glows, grid, panels, console, buttons, modal,
sparkline canvas, selection color, and a duotone re-tone of the 4K artwork
(`--art-filter`), so the art always matches the deck:

| Theme | Character |
|-------|-----------|
| **NEON HUD** | electric cyan × violet on near-black (default) |
| **AMBER RACK** | industrial amber / warm steel control-panel |
| **VIRIDIAN** | mint-telemetry green × sky blue |
| **CRIMSON CORE** | alert red × ember orange |

The choice persists in `localStorage` when available (sandboxed previews fall
back to per-session memory automatically). Every color flows from CSS
variables — adding a fifth theme is one `data-theme` block.

## Artwork (all true 3840×2160)

| File | Used for |
|------|----------|
| `art/scryvane-hero-4k.png` | deck banner (modules rail) |
| `art/scryvane-backdrop-4k.png` | full-bleed background |
| `art/scryvane-radar-4k.png` | LIVE FEEDS stream banner |
| `art/scryvane-emblem-4k.png` | IDENTITY card medallion |

Plus the inline SVG emblem (infinite resolution) for the header/favicon.
Type and layout scale fluidly (`clamp()`), so the same deck is legible from
1080p to 4K.
