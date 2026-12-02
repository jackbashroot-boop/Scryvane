# Scryvane — Testing Policy (standing)

**Rule: every change gets the full gauntlet. No exceptions, no "just a small tweak".**

```bash
python3 scryvane/quality/gauntlet.py            # the round (≈4 min)
python3 scryvane/quality/gauntlet.py --quick    # pre-commit (≈3 min, shorter soak)
python3 scryvane/quality/gauntlet.py --long     # overnight (15 min soak)
```

Exit code = number of findings. `0` means the build is clean.

## The order is randomized every round

Stages run in a random order (seed printed; re-run with `--seed N` to replay a
failure exactly). Randomized ordering is deliberate: it exposes cross-stage
state bugs — a drained rate-limit bucket, an evicted session token, a poisoned
log — that a fixed order hides by always resetting the same things.

## The nine techniques

| # | Technique | Stage | What it proves |
|---|-----------|-------|----------------|
| 1 | **Fuzzing** | `q1_fuzz` | random/malformed input never breaks the parser, validators or wire |
| 2 | **Boundary / edge** | `q2_boundary` | limits hold at n-1, n, n+1; unicode, nesting, Content-Length lies |
| 3 | **Negative testing** | `q3_negative` | everything that *should* fail, fails politely (no 2xx, no 5xx) |
| 4 | **Stress** | `q4_stress` | concurrency, 120-way bursts, sustained load; latency + RSS + fds |
| 5 | **Soak / endurance** | `q5_soak` | 90 s (240 s in `--long`) steady load; memory/fd/thread/task creep |
| 6 | **Fault injection / chaos** | `q6_faultinject` | children that crash, hang, flood, leak, SIGKILL; corrupt logs; broken modules; hard-killed server |
| 7 | **Mutation testing** | `q7_mutation` | 11 hand-built mutants of security-critical code; all must be **killed** by the suite |
| 8 | **Optimize & prune** | `q8_optimize` | budgets (startup/RSS/latency/payload) + unused imports/functions |
| 9 | **Adversarial** | unit (116) · attack suite (48) · swarm (11 agents) | auth, policy, protocol, XSS, leaks, races |

## Turning findings into a clean build

1. **Triage every finding** as *product defect* or *test artifact*. Both get
   fixed — a noisy test that cries wolf is a bug in the harness.
2. **Fix the product**, then add a regression test that **fails against the
   old code**. A test that passes before and after proves nothing.
3. **Re-run the whole round.** Repeat until a round reports `0 findings`.
4. **Confirm with a second consecutive clean round** — one clean round can be
   luck (timing, ordering, warm caches).
5. **Optimize last.** `q8` must come back clean: no prune candidates, and
   every budget met. If a budget is missed, fix the code, not the budget.

## Current budgets (q8)

| Metric | Budget | Now |
|---|---|---|
| cold start | ≤ 3 s | **0.09 s** |
| idle RSS | ≤ 140 MB | **24 MB** |
| idle CPU | ≤ 10 % of one core | **0.0 %** |
| page p50 | ≤ 80 ms | **1 ms** |
| API p50 | ≤ 40 ms | **1 ms** |
| first-paint payload (gzip) | ≤ 120 KB | **11 KB** |
| 4K art p50 | ≤ 250 ms | **1 ms** (cached) |

## Two deployments, one definition of clean

Scryvane runs with **or without** an AstraCradle checkout, and a clean round
means the same thing in both: no findings. What changes is what *can* be
assessed, and the harness must say so out loud rather than quietly grading
itself easier:

| stage | with AstraCradle | standalone |
|---|---|---|
| unit + integration | 181 passed | 167 passed, 14 skipped (reason printed) |
| attack vectors | 57/57 | 48/48, 9 skipped **by name** |
| mutation | 15/15 killed | 12/12 killed, 3 named unassessable |

Rules the harness enforces:

- A dependency-bound check is **never** reported as a failure or a survivor —
  but it is always reported. `attack_suite` prints each skipped vector and
  asserts `passed + skipped == 48`; `q7_mutation` excludes unassessable
  mutants from the score and names them in the report.
- Guards must be **as narrow as the dependency**: only vectors that truly need
  the module get skipped (F7/F8 flood + recovery and G7/G8 blocked actions run
  in every mode). An over-broad early `return` was a real coverage hole, not a
  cosmetic one.
- `gauntlet.py` auto-discovers a checkout (`SCRYVANE_ASTRA_DIR`, `<repo>/AstraCradle`,
  `<parent>/AstraCradle`) and states which mode it is running, so a clone in any
  directory behaves predictably.


## The twelve stages

| Stage | What it proves |
|---|---|
| `unit` | 167 cases: parsing, auth, registry, runner, feeds, updater, manifests |
| `q1-fuzz` | random/mutated requests never produce a 5xx or a traceback |
| `q2-boundary` | size, nesting, unicode and wire edges (incl. HTTP/0.9) |
| `q3-negative` | illegal inputs are refused uniformly, as JSON |
| `q4-stress` | burst concurrency: no resets, no lost requests |
| `q5-soak` | endurance: memory and task history stay bounded |
| `q6-faultinject` | chaos: peers aborting mid-request, stalled bodies, kill -9 |
| `q7-mutation` | 15 deliberate defects — each must be caught by a named test |
| `q8-optimize` | latency/RSS budgets + prune candidates (dead imports etc.) |
| **`q9-stack`** | **all four deployments: alone, +AstraCradle, +Traceglass, +both** |
| `attack-suite` | 52 adversarial vectors across 10 phases |
| `swarm` | 11 concurrent agents attacking while the machine is loaded |

### What the stack stage actually checks

It boots a real server per configuration and compares two independent views:

* `/api/modules` (what the UI believes) against the resolver **evaluated inside
  that configuration's own tree** — the poll for the "UI says ready, tests say
  skipped" bug class.
* then it *executes* an action from every module that claims to be ready and
  inspects the output. A module that registers but cannot run is a lie, and the
  stage fails on it.

Configurations that lack a module are a supported state (a note, never a
finding), and since this repo keeps AstraCradle vendored beside the package,
each configuration runs from a private copy of the tree so "absent" is really
absent.


## Safety rails

- Mutation testing backs up each file, restores it in a `finally`, and
  sha256-verifies the restore (plus an `atexit` guard) — a crash cannot leave
  the tree mutated.
- The swarm and all quality stages are **read-only**: they never submit a
  destructive action and never spend a confirmation on a mutating one.
- A rate-limit `429` is a **defender win**, never a finding. Stages back off
  instead of mistaking it for a defect.
- Every stage runs against a **dedicated server process**, never the live one,
  and measures that process's `/proc` stats directly.
