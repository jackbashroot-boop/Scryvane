# Scryvane — Adversarial Security Report

**Target:** Scryvane v0.1.0 command center (local, Linux, stdlib-only Python)
**Method:** five-layer campaign — unit/integration suite · 48-vector black-box
attack suite · manual raw-socket red-team · **11 concurrent AI attack agents
in repeated supervised rounds until convergence**
**Date:** 2026-12-01
**Final score:** **174/174 unit · 55/55 attack vectors · 11/11 manual probes ·
15/15 mutants killed · 9-technique gauntlet, consecutive clean rounds (0 findings)**
**Standalone (bare clone, no AstraCradle):** **160 passed + 14 skipped ·
39/39 vectors + 9 skipped by name · 8/8 mutants (3 unassessable) · 0 findings**

---

## 1. How the campaign ran

The attack suite (`attacks/attack_suite.py`) was executed against the live
server in repeated waves. After each wave, every failure was root-caused,
classified as *product flaw* vs *test artifact*, fixed, and re-verified —
the loop below is the honest record.

| Wave | Score | What broke | Classification |
|------|-------|-----------|----------------|
| 1 | 29/36 | HTML reflection in `help` echo; Python version in `Server` header; 5 failures from one exhausted rate-limit bucket throttling the legitimate operator | **3 product flaws** |
| 2 | 39/44 | Cross-action confirm replay **destroyed** the owner's pending confirmation (pop-before-validate); cooldown polluted by validation failures | **2 product flaws** |
| 3 | 37/45 | `registry.py` called `time.time()` without importing `time` → NameError → 500s across the whole confirm flow (regression from wave-2 edit) | **1 product regression**, caught immediately by the suite |
| 4 | 45/47 | Session cap (4) evicted the test harness's token while preview browser + manual probes also held sessions | **1 product flaw** (multi-consumer reality) |
| 5 | **47/47** | — | green |
| Manual | 11/11 | Raw-socket round found `Transfer-Encoding` accepted (request-smuggling desync risk with any front proxy); slowloris unbounded | **2 product flaws** → fixed, re-probed green |
| Swarm R1–R2 | 11 agents | Harness defects only (tuple unpack, false-DOWN ping, token-variety gate, forged-token mutation collapse, request/response shadowing) | **0 product flaws** — every finding was an agent false positive |
| Swarm R3 | 11 agents | **F-10**: cooldown consumed the user's single-use confirm *before* validating it | **1 product flaw** → fixed + regression test |
| Swarm R4–R6 | 11 agents | Static-review follow-up: **S1** dead prune-loop (unbounded task dict), **S2** `RecursionError` on deep JSON, **S3** uncaught body-read timeout, **S4** per-abort traceback flood | **4 product flaws** → all fixed + teeth-verified regression tests |
| Swarm R7–R9 | 11 agents | nothing | **3 consecutive clean rounds — converged** |

---

## 2. Findings and fixes (detail)

### F-1 · Reflected HTML in console help echo — **fixed**
`help <script>alert(1)</script>` was echoed into the JSON response body.
Not directly exploitable (JSON + `textContent` rendering + `nosniff`), but
reflected attacker HTML is a standing hazard for any future consumer.
**Fix:** help topics must match `[a-z0-9 -]{1,32}`; anything else returns a
generic line. Verified by attack vector E1.

### F-2 · Python version disclosed in `Server` header — **fixed**
`Scryvane Python/3.13.18` → now `Scryvane` (`sys_version = ""`).

### F-3 · Single shared rate-limit bucket (operator self-DoS) — **fixed**
Unauthenticated floods and legitimate UI traffic shared one per-IP bucket:
after an attack the *owner's* console got 429 for minutes.
**Fix:** layered limiters —
- unauthenticated API attempts: 2/s, burst 10 **per IP** (anti-brute-force),
- authenticated POST: 20/s, burst 150 **per token** (operator headroom),
- authenticated GET: 20/s, burst 100 **per token**,
- static assets: 10/s, burst 40 per IP; token minting: 0.5/s, burst 10 per IP.

Attackers without the token can never touch the owner's bucket; the owner's
UI can never be starved. Flood still hits 429 (vector F7) and recovers ≤2 s (F8).

### F-4 · Confirm-token replay destroyed legitimate pending confirmations — **fixed**
`pop_confirm()` removed the token *before* validating action/args: a
cross-action replay (G2) consumed the owner's challenge, so the real confirm
then failed. **Fix:** atomic `take_confirm(token, action_id, args)` — validate
action match, exact args match, and expiry under the lock; only an exact match
consumes. Mismatched replays are rejected *without* side effects. Regression
tests: `TestConfirmSemantics` (3 cases).

### F-5 · Validation failures polluted cooldown state — **fixed**
Argument-rejection happened after the per-action cooldown was set, so failed
submissions throttled subsequent legitimate attempts.
**Fix:** argv build+validate strictly before cooldown acquisition — rejected
submissions are now side-effect-free.

### F-6 · Session cap evicted live sessions — **fixed**
Cap of 4 with oldest-eviction broke under preview browser + test harness +
manual probes (suite's token evicted mid-run → phantom 401s).
**Fix:** cap raised to 12; minting already rate-limited (F-3) so token-flood
remains bounded; 12 h TTL sweep retained.

### F-7 · `Transfer-Encoding` accepted (request-smuggling desync) — **fixed**
Raw socket sent `Transfer-Encoding: chunked` + `Content-Length` — server
processed it (401) instead of refusing. A front proxy speaking TE while the
origin speaks CL is the classic HTTP desync primitive.
**Fix:** any request carrying `Transfer-Encoding` → **400** (we only speak
Content-Length). Verified: raw TE probe → 400.

### F-8 · Unbounded stalled connections (slowloris) — **fixed**
40 partial-request sockets held open; server stayed responsive (thread-per-
connection), but 1000+ would exhaust threads/memory.
**Fix:** handler `timeout = 30` — stalled reads are reaped within 30 s.

### F-10 · Cooldown consumed the user's single-use confirmation — **fixed**
Found by swarm agent `a11-race`. The execute path called `take_confirm()`
(which *pops* the pending confirmation) and only then reached the runner's
anti-hammer cooldown. If the action was within its 1.5 s cooldown the request
answered 429 — **but the confirmation was already destroyed**, so the operator
had to re-challenge for nothing. Under agent load every spend returned 403.
**Fix:** validate first (`peek_confirm` — definitive 403 for dead/expired/
mismatched tokens, no consumption), then gate on `RUNNER.is_cooling()`
(429, confirmation preserved), then atomically consume. Regression test:
`test_confirm_survives_cooldown`.

### S1 · Dead prune-loop → unbounded task history — **fixed**
`TaskRunner._order` was a `deque(maxlen=MAX_TASK_HISTORY)`: the deque evicted
silently and the caller never learned which id left, so the
`while len(self._order) > MAX_TASK_HISTORY` prune could never fire and
`_tasks` grew for the life of the process. **Fix:** unbounded deque + explicit
left-pop that removes the record. Regression test asserts the dict stays
bounded (pre-fix: 141 entries; post-fix: ≤100).

### S2 · `RecursionError` escaped `json.loads` → 500 — **fixed**
A deeply nested JSON body raised `RecursionError` inside the parser, which the
handler didn't catch, producing a 500 and a stack trace. **Fix:** catch it and
answer 400 `JSON nesting too deep`. Regression tests at depth 20 000 (arrays)
and 2 000 (objects, under the body cap). Pre-fix: 500 → post-fix: 400.

### S3 · Uncaught body-read timeout → 500 — **fixed**
A peer that sent headers (with a valid `Content-Length`) then stalled
mid-body hit the handler's 30 s read timeout as an uncaught `socket.timeout`,
answering 500. **Fix:** 408 `request body read timed out` plus a short-read
("truncated body") guard. Regression test stalls a real body. Pre-fix: 500 →
post-fix: 408.

### S4 · Per-abort traceback flood (log amplification) — **fixed**
Any peer that RST mid-request made `socketserver` print a multi-line
traceback per abort — unauthenticated log flooding, and it looks like a crash
to an operator. **Fix:** `ScryvaneHandler.handle_one_request` swallows
connection-level errors (`ConnectionResetError`, `BrokenPipeError`,
`ConnectionAbortedError`, timeouts) and closes cleanly. Regression tests send
RSTs and assert stderr stays silent (pre-fix: 2 tracebacks).

### F-11 · Parser raised instead of rejecting (fuzzing) — **fixed**
`parse_and_run` promises to always return a `CommandResult`, but the
`sanitize_text(raw, max_chars=512)` call sat *outside* its rejection handler:
an over-long command escaped as a raw `SecurityError`. Now it returns
`ok:false` with a clear line, exactly like any unknown verb.

### F-12 · stdlib HTML error pages on refusals (fuzzing) — **fixed**
Unsupported methods answered with BaseHTTPRequestHandler's stock HTML error
document — no CSP, no `nosniff`, inconsistent with a JSON API. Refusals are now
JSON **405 + `Allow`** (and 400/408/431/501/505 stay JSON), and `HEAD` is
supported with the same guards.

### F-13 · HTTP/0.9 mode suppressed every response header (boundary) — **fixed**
A two-token request line (`GET  HTTP/1.1`) makes Python fall back to HTTP/0.9,
where it suppresses **all** headers: clients received a naked JSON body with no
status line. HTTP/0.9 has no headers and therefore can never carry a session
token — it is now refused explicitly (505, with real headers).

### F-13b · Malformed `Origin` accepted (boundary) — **fixed**
The origin check compared only `scheme://host/…` prefixes, so
`http://host:port/evil` and `http://host:port?x=1` passed. An `Origin` is
exactly `scheme://host[:port]`; anything with a path or query is now refused.

### F-14 · One lone surrogate bricked `/api/audit` (fuzzing + chaos) — **fixed**
A body containing the JSON escape `\ud800` decodes happily in Python but cannot
be re-encoded to UTF-8. The fuzz stage pushed it into the audit log, after
which encoding raised for **every** `/api/audit` call — a permanent 500 until
restart. Fixed at three layers: `scrub_unicode()` in `AuditLog.record`,
surrogate stripping in `sanitize_text`, and `errors="replace"` in the JSON
encoder as a last resort.

### P-1 · Listen backlog of 5 reset burst connections (stress) — **fixed**
The stdlib default `request_queue_size = 5` refused connections whenever more
than a handful arrived at once; 4 of 120 simultaneous connections were reset.
`ScryvaneServer` now uses a 128-deep backlog.

### P-2 · Session cap evicted a busy consumer's token (gauntlet) — **adjusted**
12 concurrent sessions is too tight once a browser tab, a test stage and 11
agents share one machine — tokens were evicted mid-run. Cap raised to 32
(still bounded; minting remains rate-limited at 0.5/s).

### P-3 · Static assets re-read from disk per request (optimize) — **fixed**
Four 3840×2160 PNGs (~1.9 MB each) plus CSS/JS were read from disk on every
page load. Now served from a revalidating in-memory cache (12 MB hard cap) with
gzip negotiation for text: **first-paint 40 KB → 11 KB**, art p50 **1 ms**.

### F-15 · Harness could hide untested vectors (mutation + coverage audit) — **fixed**
Two harness defects made a *clean* round unreliable rather than the product
insecure, and both were real coverage holes:

* `q7_mutation` parsed `unittest -v` output to learn which tests were skipped.
  `unittest` wraps long descriptions, so one skip was invisible and a mutant
  whose only covering test was skipped was scored as **surviving**. The stage
  now reads `__unittest_skip__` off the loader (note: unittest sets that flag on
  the *method*, not the instance), and unassessable mutants are excluded from
  the score and named in the report.
* the attack suite's standalone guard was an early `return` placed mid-phase, so
  F7/F8 (flood + recovery) and G7/G8 (blocked actions) silently disappeared
  even though none of them needs AstraCradle. Those four vectors now run in
  every mode, skips are enumerated by name, and the suite asserts
  `passed + skipped == 48` — a phase that bails out can no longer make the
  score look perfect while testing less than advertised.

### F-16 · The auto-updater is a code-execution path (design review) — **hardened**
Anything that pulls code and then runs it is the most dangerous feature in the
program, so it is built as a series of refusals rather than a pull:

* **fast-forward only** — `merge --ff-only`; no `merge` strategy, no rebase, no
  `reset --hard`, no `--force`. A diverged checkout is reported and untouched.
* **clean tree only** — a checkout with modified tracked files is refused, so
  an update can never destroy uncommitted work (untracked logs/caches are fine).
* **allowlisted remotes** — `origin` must parse as https/ssh on
  `SCRYVANE_UPDATE_HOSTS` (default `github.com`) with a sane `owner/repo` path.
  `file://` and plain paths are refused unless a test explicitly enables them,
  which stops a config edit from turning "pull" into "read /etc".
* **no hooks, no prompts, no stray transports** —
  `core.hooksPath=/dev/null`, `protocol.file.allow=never`,
  `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/true`, `GIT_CONFIG_NOSYSTEM=1`,
  `shell=False`, fixed argv, 120 s timeout, bounded output.
* **single flight + cool-down** — concurrent applies serialise; the loser is
  told "busy" rather than racing the same worktree.
* **restart argv is rebuilt from scratch** (`python -m scryvane.core.server`),
  never from an inherited command line, so the reload cannot be steered.
* the *decision to restart* watches the local HEAD rather than trusting the
  pull's own report, so a half-applied state cannot trigger a reload of code
  that is not there yet.

Verified live: a running server pulled a pushed commit and re-exec'd into it in
under 20 s, same PID, same port, page then reporting the new version.

### F-17 · A module manifest could smuggle command arguments — **fixed**
The Traceglass adapter turns a JSON file inside *another* repository into
command lines Scryvane executes, so the manifest is treated as hostile input.
The runner already rejected illegal literal tokens at execution time, but that
meant a bad manifest produced a module that looked `ready` with a tile that
always failed. Validation moved to **registration**: `id`, `risk`, arg kinds,
`timeout_s` and every literal `argv` token are checked when the manifest is
read, and one bad entry rejects the whole manifest (zero actions, reason shown
in the module card). A leading dash is still allowed — `--diagnose` is a flag,
not an injection — while `/etc/passwd`, `a;rm -rf /`, `$(id)` and
`--config=/etc/x` are not.

### F-18 · A failed merge left the checkout mid-merge — **fixed**
Found by mutating the updater's own guard: with `--ff-only` removed the test
still passed, because the merge it hit was a *content conflict*, and the abort
had left `MERGE_HEAD` plus unmerged paths behind. On the next run every update
would have been refused with "unmerged files". The engine now aborts any merge
in progress after a failure and reports whether the tree was restored, and the
test that covers `--ff-only` was rewritten conflict-free so it fails for the
right reason.

### H-1 · Silent 500s (diagnosability) — **fixed**
The generic handler swallowed the exception; an operator saw only
"internal error". The exception *type and message* (never a traceback) is now
recorded in the audit log and visible in the UI.

---
## 3. What held under attack (no fix needed)

| Area | Verdicts |
|------|----------|
| **Auth bypass** | no-token/SQLi/null/forged tokens → 401/429 (A1–A6) |
| **Host/Origin** | evil Host, suffix-confusion Host, evil Origin, wrong-port Origin → 403 (B1–B5); no CORS headers ever emitted (B6) |
| **Path traversal** | 13 encodings + raw `../` request lines + double-URL-encode → 404/400, zero leaks (C1) |
| **Symlink escape** | `art/evil.png → /etc/passwd` → 404, realpath jail holds (manual) |
| **Shell injection** | 16 payloads (`;`, `&&`, `\|`, `$(…)`, backticks, `%0aid`, nulls) rejected at parser **and** runner (D1) — `shell=False`, argv arrays, no exceptions |
| **Arg/action smuggling** | 8 action_id forms (case, null, newline, traversal, `;`) + 11 arg payloads incl. ANSI/null/URL → 400/403/429 or provably neutralized (D2, D3) |
| **Homoglyphs** | Cyrillic `а` in action id → rejected (ASCII-only identifier grammar) |
| **XSS** | 7 payloads → JSON-only responses, no raw HTML reflection; strict CSP `script-src 'self'`, no `unsafe-inline`, `base-uri 'none'` (E1, E2) |
| **DoS** | 70 KB body → 413; malformed/array/nested JSON → 400; 30× execute-spam → cooldown+concurrency-bounded (1 accepted); GET flood → 429; recovery ≤2 s (F1–F8) |
| **Confirm flow** | challenge → cross-action replay 403 → exact spend 200 → double-spend 403 → forged 403 → tampered-args 403 → **untampered confirm still spendable** (G1–G6b) |
| **Policy** | blocked actions (`uninstall`, `wifi-optimize`) → 403; destructive flags not even registered (G7, G8 + unit) |
| **Task plane** | 7 id-injection forms → 400/404; cancel traversal → benign reject, no 5xx (H1–H3) |
| **Protocol** | PUT/DELETE/PATCH/TRACE → no 2xx; 70 KB header → 431; garbage request lines → 400; duplicate JSON keys validated last-wins; trailing-garbage JSON → 400 |
| **Info leak** | index/JSON contain no paths, tracebacks, secrets; audit log contains no token material; child env is an 8-key allowlist (no credentials inherited) |

---

## 4. Residual risks (documented, accepted for a local tool)

1. **Clickjacking:** `frame-ancestors *` is required so the Arena preview
   iframe can embed the page. Mitigated: every state-changing call needs the
   per-page session token, which a cross-origin attacker cannot read (no CORS).
   For a hardened local install you may pin `frame-ancestors 'self'`.
2. **No TLS:** intended for loopback / trusted LAN. Do not expose to the
   internet without a TLS reverse proxy.
3. **Token-in-page model:** whoever can load the page gets a token (by design,
   single-user). Page loads are rate-limited; sessions capped at 12; TTL 12 h.
4. **Shared-IP proxies:** pre-auth limits are per-IP; behind a multi-tenant
   proxy a flooder can share the pre-auth bucket with other users of that
   proxy IP (authenticated traffic is keyed per-token and unaffected).
5. **Module subprocesses:** AstraCradle itself is third-party code executed
   with a minimal env, fixed cwd, timeouts, and output caps — but it runs with
   your user privileges. Review its own action surfaces before enabling new
   flags.

---

## 5. Reproducing the campaign

```bash
# the whole gauntlet — all nine techniques, randomized order
python3 scryvane/quality/gauntlet.py

# or individually
# unit + integration (116 tests, stdlib unittest)
python3 -m unittest discover -s scryvane/tests -t .

# black-box attack suite against a running server (48 vectors)
python3 scryvane/attacks/attack_suite.py http://127.0.0.1:8787
# → writes attacks/ATTACK_REPORT.md, exit 0 only if all vectors blocked
```

# 11 concurrent AI attack agents (supervisor) — exit code = finding count
python3 scryvane/attacks/swarm.py http://127.0.0.1:8787
# → rounds/<stamp>-report.json + per-agent .out logs; 99 = server down

Raw-socket probes (smuggling/slowloris/symlink) are documented in §2 F-7/F-8
and re-runnable by hand; the automated suite covers the application layer.

### The swarm

`attacks/swarm.py` launches 11 independent agents simultaneously — `a01`
fuzzer, `a02` auth bypass, `a03` injection, `a04` protocol/wire, `a05` path
traversal, `a06` DoS/resource, `a07` business logic, `a08` XSS/header
injection, `a09` session/timing, `a10` info disclosure, `a11` race/double-spend.
Each reports findings as `SWARM_RESULT` JSON; the supervisor aggregates them
and exits with the finding count. Agents are read-only by design: they never
submit destructive actions and never spend a confirmation on a mutating
action. **A 429 under swarm load is a defender win, never a finding** — this
rule, plus backoff, is what removed the last false positives.

Convergence record: rounds at 20:43, 20:54, 20:55, 20:57, 20:58 (a09 FP:
static 429), 20:59, 20:59, 21:00 — the final three rounds produced **zero
findings with the server up and memory flat (23 MB)**.
