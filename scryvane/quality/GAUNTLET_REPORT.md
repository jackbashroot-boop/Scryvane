# Scryvane Gauntlet Report

**Round:** 2026-12-02 12:05:02  ·  **seed:** `1221`  ·  **findings:** **0**
**Rig:** dedicated server on :35607 (AstraCradle: /home/user/AstraCradle)

## Stage order (randomized)

q7-mutation → swarm → q8-optimize → q2-boundary → q3-negative → attack-suite → q9-stack → q5-soak → q1-fuzz → q4-stress → q6-faultinject → unit

## Results

| # | Stage | Technique | Time | Findings | Result |
|---|-------|-----------|------|----------|--------|
| 1 | mutation testing | qa | 117.6s | 0 | clean |
| 2 | AI swarm (11 agents) | swarm | 24.2s | 0 | clean |
| 3 | optimize & prune | qa | 3.3s | 0 | clean |
| 4 | boundary / edge cases | qa | 3.7s | 0 | clean |
| 5 | negative testing | qa | 0.3s | 0 | clean |
| 6 | attack vectors (52) | attack | 6.2s | 0 | clean |
| 7 | stack matrix (4 deployments) | qa | 11.1s | 0 | clean |
| 8 | soak / endurance | qa | 90.8s | 0 | clean |
| 9 | fuzzing | qa | 0.3s | 0 | clean |
| 10 | stress | qa | 14.4s | 0 | clean |
| 11 | fault injection / chaos | qa | 31.3s | 0 | clean |
| 12 | unit + integration suite | unit | 7.7s | 0 | clean |

**No findings.** Every technique came back clean.

## Notes

- `q7-mutation`: mutation score: 15/15 killed (100%)
- `swarm`: RESULT: 0 findings  (critical=0 high=0 medium=0 low=0)
- `q8-optimize`: prune candidates: 0
- `q8-optimize`: page p50 1ms / p95 1ms · api p50 2ms / p95 2ms
- `q8-optimize`: first-paint payload (gzip): 11 KB
- `q8-optimize`: /art/scryvane-hero-4k.png p50 1ms (200)
- `q8-optimize`: /art/scryvane-emblem-4k.png p50 1ms (200)
- `attack-suite`: RESULT: 57/57 vectors PASSED
- `q9-stack`: A-alone: ok — modules seen: astracradle, system, traceglass (traceglass source: none)
- `q9-stack`: B-astra: ok — modules seen: astracradle, system, traceglass (traceglass source: none)
- `q9-stack`: C-traceglass: using the real TraceGlass checkout at /tmp/tg-fresh
- `q9-stack`: C-traceglass: ok — modules seen: astracradle, system, traceglass (traceglass source: real)
- `q9-stack`: D-both: using the real TraceGlass checkout at /tmp/tg-fresh
- `q9-stack`: D-both: ok — modules seen: astracradle, system, traceglass (traceglass source: real)
- `q9-stack`: traceglass-alone: /tmp/tg-fresh/.venv/bin/python in /tmp/tg-fresh runs its own CLI fine
- `q5-soak`: rss start 34.2 MB → end 34.1 MB (growth -0.1, late-window drift 0.1 MB)
- `q5-soak`: fds 4 → 4
- `q5-soak`: threads 24 → 8
- `q4-stress`: concurrency phase: 576 req in 0.2s (2916 rps), p50=8ms p95=9ms p99=9ms
- `q4-stress`: burst: 120 simultaneous, 200s=40 429s=80 broken=0
- `q4-stress`: sustained 12s: 1849 req (154 rps), errors=0, p95=3ms
- `q4-stress`: rss 34.1→34.1 MB · fd 4→4 · threads 10→9
- `q6-faultinject`: broken checkout surfaced stderr (acceptable: child-side failure is shown, not hidden)
- `unit`: Ran 181 tests in 6.570s  OK
