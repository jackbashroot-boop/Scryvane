# Scryvane

A modular, fully standalone **command center**: your own programs feed it
information (so their windows can stay minimized), and you drive complex
multi-step tasks from one console — by typing a command or clicking a tile.

**Modules:** **AstraCradle** (local PC optimizer / diagnostics, 20 actions) and
**Traceglass** (people / places / items finder, driven by a manifest the
checkout publishes) — plus **Scryvane Core**, its own module, which carries the
automatic update engine. Every module is optional: Scryvane runs standalone
with none of them, and says so instead of pretending.

```
Scryvane/
├── scryvane/            the program (stdlib-only Python 3.10+)
│   ├── core/            server, security, registry, runner, commands, feeds,
│   │                    module_path (discovery), updater (auto-update)
│   ├── modules/         astracradle.py (20 actions) · traceglass.py (manifest)
│   │                    system.py (version + update engine)
│   ├── web/             Neon HUD UI (4 themes, live feeds, update tile)
│   ├── art/             4 × 3840×2160 key art
│   ├── tests/           181 cases (incl. updater, manifest, stack)
│   ├── attacks/         55-vector suite · 11 concurrent AI agents
│   ├── packaging/       launcher · desktop entry · icon · installers
│   └── quality/         the gauntlet: 10 techniques, 12 stages, randomized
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
Scryvane runs **standalone** — with no module checkouts it still starts, shows
them as `unavailable`, and refuses their actions cleanly.

To connect the modules (any of these, in any combination):

```bash
git clone https://github.com/jackbashroot-boop/AstraCradle.git
git clone https://github.com/jackbashroot-boop/Traceglass.git
# either keep the checkouts beside this repo, or point at them explicitly:
export SCRYVANE_ASTRA_DIR="$PWD/AstraCradle"
export SCRYVANE_TRACEGLASS_DIR="$PWD/Traceglass"
```

Traceglass 0.6 is a Typer/FastAPI app with its own dependencies, so give it its
own environment once (`python3 -m venv` + `pip install -e .`); it then runs
under that interpreter, not Scryvane's:

```fish
fish scripts/setup-traceglass.fish ~/Traceglass   # creates .venv, installs, verifies
```

A checkout without that environment is reported as `connected — its CLI is not
runnable here (missing Python dependencies)` with the exact fix, rather than
showing tiles that would fail. See `docs/TRACEGLASS.md` for what Scryvane does
and does not do with TraceGlass's vault and approval gates.

Discovery order for every module: `$SCRYVANE_<MODULE>_DIR` → `<repo>/<Name>` →
`<parent-of-repo>/<Name>`, and a candidate only counts if it really contains the
module's package. One resolver (`core/module_path.py`) is shared by the adapter,
the tests and the gauntlet, so "available" can never disagree between the UI and
the suite.

### How a module plugs in

AstraCradle is driven through its own CLI flags. Traceglass publishes a
**manifest** — `scryvane.module.json` at the root of its checkout — which lists
the actions it wants to expose:

```json
{"version": "0.6.0",
 "python": ".venv/bin/python",
 "actions": [{"id": "version", "label": "TraceGlass version", "risk": "read",
              "argv": ["-m", "traceglass", "version"]},
             {"id": "scan", "label": "Scan a target", "risk": "blocked",
              "argv": ["-m", "traceglass", "scan", "{args.target}"]}]}
```

`risk: blocked` is deliberate for TraceGlass's scanning verbs: its master
password and five-minute, one-use plan approval stay with the human, and a tile
that quietly satisfied them would be a rubber stamp.

Scryvane never guesses another program's verbs: no manifest means the module
shows as connected-but-quiet with zero actions, and a manifest that fails
validation (bad risk, shell syntax in `argv`, a path where a flag belongs)
registers **no** actions and says why. `docs/MODULE_CONTRACT.md` is the spec.

## Install it (desktop, one command)

```fish
unzip scryvane-0.2.0.zip
cd Scryvane
fish install.sh --no-autostart   # fish: fish install.fish
scryvane                          # or click the Scryvane icon in your menu
```

That installs, per user and with no sudo:

| Path | What |
|---|---|
| `~/.local/share/scryvane` | the program — a real **git checkout** of this repo |
| `~/.local/bin/scryvane` | launcher: `scryvane`, `--stop`, `--status`, `--foreground` |
| `~/.local/share/applications/scryvane.desktop` | the menu entry (Stop / Show log actions) |
| `~/.local/share/icons/hicolor/scalable/apps/scryvane.svg` | the icon |
| `~/.config/autostart/scryvane.desktop` | starts with your session (skip: `--no-autostart`) |

Because the installed tree *is* a git checkout of this repository, the update
engine pulls straight from GitHub — see below. `scripts/build_release.py`
rebuilds the zip from `git archive HEAD` and refuses to package uncommitted
work.

## Test it — the gauntlet

```bash
python3 scryvane/quality/gauntlet.py          # full round (~4 min)
python3 scryvane/quality/gauntlet.py --quick  # pre-commit round
```

Randomized stage order, ten techniques across twelve stages: **fuzzing ·
boundary/edge · negative · stress · soak/endurance · fault injection/chaos ·
mutation testing · optimize & prune · stack matrix · adversarial** (181 unit
cases + 57 attack vectors + 11 concurrent AI agents). Exit code = number of
findings.

The **stack matrix** stage boots the server in all four supported
configurations — alone, +AstraCradle, +Traceglass, +both — and executes a real
action from each module that claims to be ready. A module that registers but
cannot run is a lie, so it is checked, not assumed.

Latest round: **0 findings** in both deployments · cold start 0.09 s ·
idle RSS 24 MB · page p50 1 ms · first-paint 11 KB · 0 prune candidates.

### Two supported deployments — and what "clean" means in each

| | with AstraCradle | standalone (bare clone) |
|---|---|---|
| unit + integration | 181 passed | 167 passed, **14 skipped** |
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

## Automatic updates

Scryvane updates itself and its modules. On boot (and every
`SCRYVANE_UPDATE_INTERVAL`, default 6 h) it asks each repository whether new
commits exist, fast-forwards the ones that are clean, and — when its own code
changed — re-execs the server in place so the new code is live without you
restarting anything or dropping the port.

```
UPDATE tile   ↓2  behind: scryvane, astracradle      (click to check now)
              auto / restart / idle
```

Safety rules the engine enforces (it pulls code and then runs it, so they are
not negotiable):

| Rule | Why |
|---|---|
| **fast-forward only** — never `merge`, `rebase`, `reset --hard`, `--force` | local history is never rewritten |
| **clean tree only** — refuses a checkout with modified tracked files | an update can never eat uncommitted work |
| **allowlisted hosts** — `SCRYVANE_UPDATE_HOSTS` (default `github.com`) | a poisoned `origin` cannot redirect the pull |
| `core.hooksPath=/dev/null`, `protocol.file.allow=never`, no prompts | a repo cannot run code via hooks, and `origin` cannot be a local path |
| **single flight** + cool-down | concurrent update requests cannot race the worktree |
| **merge abort** if anything does fail partway | never leaves a half-merged checkout |

| Variable | Default | Meaning |
|---|---|---|
| `SCRYVANE_AUTO_UPDATE` | `1` | `0` disables the background engine entirely |
| `SCRYVANE_UPDATE_INTERVAL` | `21600` | seconds between network checks |
| `SCRYVANE_UPDATE_WATCH` | `30` | seconds between local HEAD checks (the restart trigger) |
| `SCRYVANE_UPDATE_RESTART` | `1` | `0` = pull, but wait for a manual restart |
| `SCRYVANE_UPDATE_HOSTS` | `github.com` | comma-separated allowlist |

Manual control, same code path as the buttons:

```bash
python3 -m scryvane.core.updater --status    # local versions, no network
python3 -m scryvane.core.updater --check     # what is behind
python3 -m scryvane.core.updater --apply     # pull now (fast-forward only)
```

When a *module* checkout changes, its adapter is re-registered in place — new
verbs, new version, no restart (`POST /api/reconnect` does the same on demand).

In the UI the update actions live in the **Scryvane Core** module card:
status and check are read-only; *pull & apply* is a **confirmed, audited,
mutating** action — the most powerful one in the program, and it is treated
that way.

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
