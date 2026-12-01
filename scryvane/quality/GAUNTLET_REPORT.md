# Scryvane Gauntlet Report

**Round:** 2026-12-01 23:23:39  ·  **seed:** `64241`  ·  **findings:** **0**
**Rig:** dedicated server on :41557 (AstraCradle: /home/user/AstraCradle)

## Stage order (randomized)

q7-mutation → q4-stress → attack-suite → swarm → q6-faultinject → q2-boundary → q8-optimize → q5-soak → q1-fuzz → unit → q3-negative

## Results

| # | Stage | Technique | Time | Findings | Result |
|---|-------|-----------|------|----------|--------|
| 1 | mutation testing | qa | 45.7s | 0 | clean |
| 2 | stress | qa | 14.4s | 0 | clean |
| 3 | attack vectors (48) | attack | 3.5s | 0 | clean |
| 4 | AI swarm (11 agents) | swarm | 39.5s | 0 | clean |
| 5 | fault injection / chaos | qa | 24.2s | 0 | clean |
| 6 | boundary / edge cases | qa | 3.7s | 0 | clean |
| 7 | optimize & prune | qa | 2.6s | 0 | clean |
| 8 | soak / endurance | qa | 90.8s | 0 | clean |
| 9 | fuzzing | qa | 0.2s | 0 | clean |
| 10 | unit + integration suite | unit | 4.1s | 0 | clean |
| 11 | negative testing | qa | 0.2s | 0 | clean |

**No findings.** Every technique came back clean.

## Notes

- `q7-mutation`: mutation score: 11/11 killed (100%)
- `q4-stress`: concurrency phase: 576 req in 0.2s (2614 rps), p50=9ms p95=10ms p99=11ms
- `q4-stress`: burst: 120 simultaneous, 200s=40 429s=80 broken=0
- `q4-stress`: sustained 12s: 1848 req (154 rps), errors=0, p95=3ms
- `q4-stress`: rss 24.1→25.3 MB · fd 4→4 · threads 5→4
- `attack-suite`: RESULT: 48/48 vectors PASSED
- `swarm`: RESULT: 0 findings  (critical=0 high=0 medium=0 low=0)
- `q6-faultinject`: broken checkout surfaced stderr (acceptable: child-side failure is shown, not hidden)
- `q8-optimize`: prune candidates: 0
- `q8-optimize`: page p50 1ms / p95 1ms · api p50 1ms / p95 1ms
- `q8-optimize`: first-paint payload (gzip): 11 KB
- `q8-optimize`: /art/scryvane-hero-4k.png p50 1ms (200)
- `q8-optimize`: /art/scryvane-emblem-4k.png p50 1ms (200)
- `q5-soak`: rss start 33.9 MB → end 33.8 MB (growth -0.1, late-window drift 0.0 MB)
- `q5-soak`: fds 4 → 4
- `q5-soak`: threads 17 → 5
- `unit`: Ran 116 tests in 3.938s  OK
