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

Latest round: **0 findings** in both deployments · cold start 0.09 s ·
idle RSS 24 MB · page p50 1 ms · first-paint 11 KB · 0 prune candidates.

### Two supported deployments — and what "clean" means in each

| | with AstraCradle | standalone (bare clone) |
|---|---|---|
| unit + integration | 116 passed | 101 passed, **15 skipped** |
| attack vectors | 48/48 blocked | **39/39 blocked, 9 skipped** |
| mutation score | **11/11** killed | **8/8** killed, 3 unassessable |
| gauntlet findings | **0** | **0** |

Skipping is never silent: the suite prints the reason, the attack report lists
each skipped vector by name, and `q7` excludes dependency-bound mutants from the
score instead of calling them survivors. The attack suite also asserts that
`passed + skipped == 48`, so a phase that bails out early cannot make a round
look perfect while quietly testing less.

* `scryvane/quality/TESTING.md` — the testing policy (run on every change,
  fix, re-run until clean, then optimize and prune)
* `scryvane/quality/GAUNTLET_REPORT.md` — the latest round
* `scryvane/SECURITY_REPORT.md` — full red-team narrative (F-1 … F-16)

## Pushing / auto-push (maintainer setup)

`scripts/setup-autopush.fish` wires a machine up to push here without prompts
(fish; the credential helper body is plain `sh` so it works from any shell):

```fish
fish scripts/setup-autopush.fish           # store a PAT + configure git
fish scripts/setup-autopush.fish --hook    # also auto-push on every commit to main
fish scripts/setup-autopush.fish --ssh     # or use an SSH key instead of a PAT
```

The token lives in `~/.config/scryvane/github-token` (mode 600) — never in
`.git/config`, never in a remote URL, so `git remote -v` and any clone stay
clean. `--hook` installs a global `post-commit` that pushes `main` after each
commit and never blocks a commit when the network is down.

Token permissions needed for this repo:

* **Contents: read and write** — pushes the code.
* **Workflows: read and write** — required *only* to push
  `.github/workflows/gauntlet.yml`; GitHub rejects workflow changes from a PAT
  without it (the first push here carried the code and held CI back for exactly
  that reason).

Without the workflows scope you can still add CI from the GitHub web editor:
**Add file → Create new file → `.github/workflows/gauntlet.yml`**, paste the
file from a local checkout, commit.

## Design notes

* **Stdlib only** — no pip install, no build step, no runtime dependencies.
* **Local-first** — binds `0.0.0.0` for the sandbox preview, but the security
  model assumes loopback/trusted LAN: token-in-page auth, Host/Origin guards,
  layered rate limits, strict CSP, `shell=False` argv execution.
* **Never trusts a subprocess** — bounded output, ANSI/control stripping,
  process-group kill on timeout/cancel, minimal child environment.
* **Themes in everything** — 4 palettes drive the UI, the sparkline accent and
  the artwork filter, not just the text colours.
