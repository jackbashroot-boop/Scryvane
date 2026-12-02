# Module contract — how a program plugs into Scryvane

Scryvane drives other programs; it does not import them. Two integration styles
are supported, and both are opt-in at the module's own repository.

## 1. Where Scryvane looks

For a module named `Foo` with importable package `foo`:

1. `$SCRYVANE_<NAME>_DIR`      (e.g. `SCRYVANE_TRACEGLASS_DIR`)
2. `<scryvane repo>/Foo`
3. `<parent of scryvane repo>/Foo`

A candidate only counts if it actually contains the package directory, so an
empty folder with the right name is not a module. Resolution is done once, in
`scryvane/core/module_path.py`, and every consumer (adapter, unit tests, quality
stages) uses that same answer.

## 2. Adapter style — flags on your CLI (AstraCradle)

Register actions in `scryvane/modules/<module>.py`; each action is an argv
template executed with `shell=False` by the hardened runner:

```python
_act(id="diagnose", module=MODULE_ID, label="Diagnose",
     description="Run AstraCradle's full self-diagnosis.",
     risk="read", argv=("-m", "astracradle", "--diagnose"),
     pythonpath=(_ASTRA_DIR,), timeout_s=180)
```

Every literal token is validated against `[A-Za-z0-9._-]{1,64}` and every
substituted argument against its declared kind (`keyword` / `identifier`), so an
adapter cannot pass shell syntax through.

## 3. Manifest style — you declare your own verbs (Traceglass)

Drop `scryvane.module.json` at the root of your checkout and Scryvane reads it
at startup. No Scryvane release is needed when your CLI grows a verb.

```json
{
  "name": "Traceglass",
  "version": "1.0.0",
  "python": ".venv/bin/python",
  "description": "Find things, people, places, items.",
  "actions": [
    {
      "id": "find",
      "label": "Find anything",
      "description": "Query Traceglass for people, places or items.",
      "risk": "read",
      "argv": ["-m", "traceglass", "find", "{args.query}"],
      "args": [["query", "keyword", "what to look for"]],
      "tags": ["search"],
      "timeout_s": 120
    }
  ]
}
```

### Field rules

| Field | Rules |
|---|---|
| `id` | identifier: `[A-Za-z_][A-Za-z0-9_]*`, ≤ 64 chars, unique in the module |
| `risk` | `read` (runs immediately), `confirm` (two-step token), `blocked` (visible, refuses to run) |
| `argv` | list of strings. Literal tokens must match `[A-Za-z0-9._-]{1,64}`; a path (`/etc/passwd`), a shell metacharacter (`;`, `|`, `$(`, backticks) or `--flag=/path` is **rejected**, and the whole manifest is refused |
| `{args.x}` | placeholder for a declared argument; substituted only after validation |
| `args` | `[[name, kind, doc], …]` where kind is `keyword` (free text, sanitized) or `identifier` |
| `timeout_s` | clamped to 5…900 |
| `network`, `mutating` | hints shown in the UI; `mutating` actions should use `risk: confirm` |
| `python` | optional, top-level. Path to the interpreter that should run your actions, e.g. `.venv/bin/python`. See below |
| size | ≤ 24 actions, manifest ≤ 128 KiB |

A manifest that fails any rule registers **zero** actions and the module shows
as `connected` with the reason in its description. Silence is failure here: a
half-valid manifest must never look healthy.

### Running under your own environment (`python`)

Scryvane's own interpreter has nothing but the standard library, so a module
with third-party dependencies (Traceglass needs `cryptography`, FastAPI, Typer,
…) cannot be imported by it. Declare the environment instead of asking the
operator to install packages globally:

```json
"python": ".venv/bin/python"
```

Rules, all enforced — an interpreter that fails any of them is ignored and the
actions fall back to Scryvane's own python:

1. relative paths resolve **inside your checkout**; `..` escapes and absolute
   paths elsewhere are refused;
2. it must exist, be executable, and be named `python*`;
3. containment is checked on the path **as written**, not its realpath, because
   a virtualenv's `bin/python` is a symlink to the system interpreter. The link
   target is checked separately, so a `python` symlinked to `/bin/sh` is still
   refused;
4. the resolved interpreter is shown in the action catalog (`python` field), so
   nobody has to guess which environment a tile will use.

Before registering anything, the adapter asks that interpreter to import your
package (and `.<pkg>.cli` when present), with a clean environment and a 25 s
cap. If that fails the module reports `connected`, `missing Python
dependencies`, and the exact command that fixes it — it does **not** advertise
tiles that would fail when clicked:

```
Traceglass checkout found (/path/to/Traceglass). connected — its CLI is not
runnable here (missing Python dependencies); create its environment (e.g.
python3 -m venv /path/to/Traceglass/.venv && /path/to/Traceglass/.venv/bin/pip
install -e /path/to/Traceglass) and reconnect.
```

In this repo, `fish scripts/setup-traceglass.fish [checkout]` does exactly that
and verifies the result.

## 4. What your program receives

* `argv` = `[python, *your_argv]` with `PYTHONPATH` set to your checkout. The
  `python` is the one your manifest named, if it passed the checks above,
  otherwise Scryvane's own. Your
  CLI must work headless: no dialogs, no TTY needed, output to stdout/stderr.
* A minimal environment (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TERM`,
  `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE`, `PYTHONPATH`) — no inherited
  secrets, no `SCRYVANE_TOKEN`, no `*_KEY`/`*_TOKEN` variables.
* A process group of its own: cancel/timeout kills the whole group, so spawn
  children freely and they will be cleaned up with you.
* Output caps: 256 KiB per stream, ANSI/control sequences stripped before the
  UI sees them.

## 5. Versioning

Put `version` in the manifest (or expose `python -m yourpkg --version`). It is
shown on the module card, and the update engine reports module checkouts
separately from Scryvane itself.
