# Scryvane Gauntlet Report

**Round:** 2026-12-01 23:13:24  ·  **seed:** `47765`  ·  **findings:** **0**
**Rig:** dedicated server on :39323 (AstraCradle: /home/user/AstraCradle)

## Stage order (randomized)

q4-stress → q1-fuzz → q3-negative → q6-faultinject → swarm → q8-optimize → q7-mutation → q2-boundary → attack-suite → unit → q5-soak

## Results

| # | Stage | Technique | Time | Findings | Result |
|---|-------|-----------|------|----------|--------|
| 1 | stress | qa | 14.4s | 0 | clean |
| 2 | fuzzing | qa | 0.3s | 0 | clean |
| 3 | negative testing | qa | 0.2s | 0 | clean |
| 4 | fault injection / chaos | qa | 24.3s | 0 | clean |
| 5 | AI swarm (11 agents) | swarm | 35.3s | 0 | clean |
| 6 | optimize & prune | qa | 2.7s | 0 | clean |
| 7 | mutation testing | qa | 45.4s | 0 | clean |
| 8 | boundary / edge cases | qa | 3.7s | 0 | clean |
| 9 | attack vectors (48) | attack | 3.4s | 0 | clean |
| 10 | unit + integration suite | unit | 4.1s | 0 | clean |
| 11 | soak / endurance | qa | 90.8s | 0 | clean |

**No findings.** Every technique came back clean.

## Notes

- `q4-stress`: concurrency phase: 576 req in 0.2s (2533 rps), p50=8ms p95=16ms p99=16ms
- `q4-stress`: burst: 120 simultaneous, 200s=40 429s=80 broken=0
- `q4-stress`: sustained 12s: 1856 req (155 rps), errors=0, p95=3ms
- `q4-stress`: rss 24.0→25.2 MB · fd 7→4 · threads 6→5
- `q6-faultinject`: broken checkout surfaced stderr (acceptable: child-side failure is shown, not hidden)
- `swarm`: RESULT: 0 findings  (critical=0 high=0 medium=0 low=0)
- `q8-optimize`: prune candidates: 0
- `q8-optimize`: page p50 1ms / p95 1ms · api p50 1ms / p95 1ms
- `q8-optimize`: first-paint payload (gzip): 11 KB
- `q8-optimize`: /art/scryvane-hero-4k.png p50 1ms (200)
- `q8-optimize`: /art/scryvane-emblem-4k.png p50 1ms (200)
- `q7-mutation`: mutation score: 11/11 killed (100%)
- `attack-suite`: RESULT: 48/48 vectors PASSED
- `unit`: Ran 116 tests in 3.941s  OK
- `q5-soak`: rss start 33.5 MB → end 33.6 MB (growth +0.1, late-window drift 0.1 MB)
- `q5-soak`: fds 4 → 4
- `q5-soak`: threads 13 → 7
