# Scryvane Gauntlet Report

**Round:** 2026-12-02 00:09:47  ·  **seed:** `59638`  ·  **findings:** **0**
**Rig:** dedicated server on :44319 (AstraCradle: /home/user/AstraCradle)

## Stage order (randomized)

q3-negative → q1-fuzz → q2-boundary → q9-stack → q5-soak → q8-optimize → q4-stress → q7-mutation → attack-suite → unit → q6-faultinject → swarm

## Results

| # | Stage | Technique | Time | Findings | Result |
|---|-------|-----------|------|----------|--------|
| 1 | negative testing | qa | 0.3s | 0 | clean |
| 2 | fuzzing | qa | 0.3s | 0 | clean |
| 3 | boundary / edge cases | qa | 5.6s | 0 | clean |
| 4 | stack matrix (4 deployments) | qa | 2.4s | 0 | clean |
| 5 | soak / endurance | qa | 90.8s | 0 | clean |
| 6 | optimize & prune | qa | 3.1s | 0 | clean |
| 7 | stress | qa | 14.5s | 0 | clean |
| 8 | mutation testing | qa | 88.8s | 0 | clean |
| 9 | attack vectors (52) | attack | 3.7s | 0 | clean |
| 10 | unit + integration suite | unit | 5.9s | 0 | clean |
| 11 | fault injection / chaos | qa | 25.2s | 0 | clean |
| 12 | AI swarm (11 agents) | swarm | 24.2s | 0 | clean |

**No findings.** Every technique came back clean.

## Notes

- `q9-stack`: A-alone: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: B-astra: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: C-traceglass: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: D-both: ok — modules seen: astracradle, system, traceglass
- `q5-soak`: rss start 25.2 MB → end 25.2 MB (growth +0.1, late-window drift 0.1 MB)
- `q5-soak`: fds 4 → 4
- `q5-soak`: threads 10 → 5
- `q8-optimize`: prune candidates: 0
- `q8-optimize`: page p50 1ms / p95 1ms · api p50 1ms / p95 1ms
- `q8-optimize`: first-paint payload (gzip): 11 KB
- `q8-optimize`: /art/scryvane-hero-4k.png p50 1ms (200)
- `q8-optimize`: /art/scryvane-emblem-4k.png p50 1ms (200)
- `q4-stress`: concurrency phase: 576 req in 0.3s (2129 rps), p50=8ms p95=15ms p99=16ms
- `q4-stress`: burst: 120 simultaneous, 200s=40 429s=80 broken=0
- `q4-stress`: sustained 12s: 1856 req (155 rps), errors=0, p95=3ms
- `q4-stress`: rss 29.2→29.7 MB · fd 4→4 · threads 5→5
- `q7-mutation`: mutation score: 15/15 killed (100%)
- `attack-suite`: RESULT: 52/52 vectors PASSED
- `unit`: Ran 168 tests in 5.755s  OK
- `q6-faultinject`: broken checkout surfaced stderr (acceptable: child-side failure is shown, not hidden)
- `swarm`: RESULT: 0 findings  (critical=0 high=0 medium=0 low=0)
