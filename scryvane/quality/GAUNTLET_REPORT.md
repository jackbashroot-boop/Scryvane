# Scryvane Gauntlet Report

**Round:** 2026-12-01 23:57:18  ·  **seed:** `51176`  ·  **findings:** **1**
**Rig:** dedicated server on :60681 (AstraCradle: /home/user/AstraCradle)

## Stage order (randomized)

unit → q9-stack → q4-stress → q6-faultinject → q3-negative → q8-optimize → q2-boundary → swarm → attack-suite → q1-fuzz → q7-mutation → q5-soak

## Results

| # | Stage | Technique | Time | Findings | Result |
|---|-------|-----------|------|----------|--------|
| 1 | unit + integration suite | unit | 5.9s | 0 | clean |
| 2 | stack matrix (4 deployments) | qa | 1.6s | 0 | clean |
| 3 | stress | qa | 14.5s | 0 | clean |
| 4 | fault injection / chaos | qa | 24.2s | 0 | clean |
| 5 | negative testing | qa | 0.2s | 0 | clean |
| 6 | optimize & prune | qa | 3.3s | 1 | **1 finding(s)** |
| 7 | boundary / edge cases | qa | 3.7s | 0 | clean |
| 8 | AI swarm (11 agents) | swarm | 18.1s | 0 | clean |
| 9 | attack vectors (48) | attack | 6.1s | 0 | clean |
| 10 | fuzzing | qa | 0.2s | 0 | clean |
| 11 | mutation testing | qa | 87.8s | 0 | clean |
| 12 | soak / endurance | qa | 30.8s | 0 | clean |

## Findings

- **LOW** `q8-optimize` · opt/prune-candidates — 3 prune candidates — see PRUNE_REPORT.md

## Notes

- `unit`: Ran 167 tests in 5.822s  OK
- `q9-stack`: A-alone: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: B-astra: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: C-traceglass: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: D-both: ok — modules seen: astracradle, system, traceglass
- `q4-stress`: concurrency phase: 576 req in 0.3s (2175 rps), p50=9ms p95=20ms p99=23ms
- `q4-stress`: burst: 120 simultaneous, 200s=40 429s=80 broken=0
- `q4-stress`: sustained 12s: 1832 req (153 rps), errors=0, p95=5ms
- `q4-stress`: rss 24.6→25.8 MB · fd 4→4 · threads 5→5
- `q6-faultinject`: broken checkout surfaced stderr (acceptable: child-side failure is shown, not hidden)
- `q8-optimize`: prune candidates: 3
- `q8-optimize`: page p50 1ms / p95 1ms · api p50 4ms / p95 5ms
- `q8-optimize`: first-paint payload (gzip): 11 KB
- `q8-optimize`: /art/scryvane-hero-4k.png p50 2ms (200)
- `q8-optimize`: /art/scryvane-emblem-4k.png p50 1ms (200)
- `swarm`: RESULT: 0 findings  (critical=0 high=0 medium=0 low=0)
- `attack-suite`: RESULT: 52/52 vectors PASSED
- `q7-mutation`: mutation score: 15/15 killed (100%)
- `q5-soak`: rss start 33.6 MB → end 33.7 MB (growth +0.0, late-window drift 0.0 MB)
- `q5-soak`: fds 4 → 4
- `q5-soak`: threads 10 → 11
