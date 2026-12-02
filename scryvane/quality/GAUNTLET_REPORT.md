# Scryvane Gauntlet Report

**Round:** 2026-12-02 12:22:35  ·  **seed:** `52719`  ·  **findings:** **0**
**Rig:** dedicated server on :48141 (AstraCradle: /home/user/AstraCradle)

## Stage order (randomized)

q3-negative → q2-boundary → q8-optimize → q5-soak → q4-stress → q1-fuzz → q9-stack → unit → q6-faultinject → swarm → q7-mutation → attack-suite

## Results

| # | Stage | Technique | Time | Findings | Result |
|---|-------|-----------|------|----------|--------|
| 1 | negative testing | qa | 0.3s | 0 | clean |
| 2 | boundary / edge cases | qa | 5.7s | 0 | clean |
| 3 | optimize & prune | qa | 3.4s | 0 | clean |
| 4 | soak / endurance | qa | 90.8s | 0 | clean |
| 5 | stress | qa | 14.4s | 0 | clean |
| 6 | fuzzing | qa | 0.2s | 0 | clean |
| 7 | stack matrix (4 deployments) | qa | 11.8s | 0 | clean |
| 8 | unit + integration suite | unit | 7.7s | 0 | clean |
| 9 | fault injection / chaos | qa | 32.0s | 0 | clean |
| 10 | AI swarm (11 agents) | swarm | 24.3s | 0 | clean |
| 11 | mutation testing | qa | 117.0s | 0 | clean |
| 12 | attack vectors (57) | attack | 3.8s | 0 | clean |

**No findings.** Every technique came back clean.

## Notes

- `q8-optimize`: prune candidates: 0
- `q8-optimize`: page p50 1ms / p95 1ms · api p50 3ms / p95 3ms
- `q8-optimize`: first-paint payload (gzip): 11 KB
- `q8-optimize`: /art/scryvane-hero-4k.png p50 3ms (200)
- `q8-optimize`: /art/scryvane-emblem-4k.png p50 1ms (200)
- `q5-soak`: rss start 29.2 MB → end 29.3 MB (growth +0.1, late-window drift 0.1 MB)
- `q5-soak`: fds 4 → 4
- `q5-soak`: threads 10 → 5
- `q4-stress`: concurrency phase: 576 req in 0.2s (2903 rps), p50=7ms p95=9ms p99=9ms
- `q4-stress`: burst: 120 simultaneous, 200s=40 429s=80 broken=0
- `q4-stress`: sustained 12s: 1848 req (154 rps), errors=0, p95=3ms
- `q4-stress`: rss 29.3→29.8 MB · fd 4→4 · threads 5→5
- `q9-stack`: A-alone: ok — modules seen: astracradle, system, traceglass (traceglass source: none)
- `q9-stack`: B-astra: ok — modules seen: astracradle, system, traceglass (traceglass source: none)
- `q9-stack`: C-traceglass: using the real TraceGlass checkout at /tmp/tg-fresh
- `q9-stack`: C-traceglass: ok — modules seen: astracradle, system, traceglass (traceglass source: real)
- `q9-stack`: D-both: using the real TraceGlass checkout at /tmp/tg-fresh
- `q9-stack`: D-both: ok — modules seen: astracradle, system, traceglass (traceglass source: real)
- `q9-stack`: traceglass-alone: /tmp/tg-fresh/.venv/bin/python in /tmp/tg-fresh runs its own CLI fine
- `unit`: Ran 181 tests in 6.626s  OK
- `q6-faultinject`: broken checkout surfaced stderr (acceptable: child-side failure is shown, not hidden)
- `swarm`: RESULT: 0 findings  (critical=0 high=0 medium=0 low=0)
- `q7-mutation`: mutation score: 15/15 killed (100%)
- `attack-suite`: RESULT: 57/57 vectors PASSED
