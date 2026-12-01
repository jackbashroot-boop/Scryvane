# Scryvane Gauntlet Report

**Round:** 2026-12-01 22:27:57  ·  **seed:** `18421`  ·  **findings:** **0**
**Rig:** dedicated server on :51855 (ASTRA_DIR default)

## Stage order (randomized)

swarm → q4-stress → q3-negative → q6-faultinject → attack-suite → unit → q5-soak → q1-fuzz → q2-boundary → q8-optimize → q7-mutation

## Results

| # | Stage | Technique | Time | Findings | Result |
|---|-------|-----------|------|----------|--------|
| 1 | AI swarm (11 agents) | swarm | 49.6s | 0 | clean |
| 2 | stress | qa | 14.4s | 0 | clean |
| 3 | negative testing | qa | 0.2s | 0 | clean |
| 4 | fault injection / chaos | qa | 24.2s | 0 | clean |
| 5 | attack vectors (48) | attack | 3.5s | 0 | clean |
| 6 | unit + integration suite | unit | 4.1s | 0 | clean |
| 7 | soak / endurance | qa | 90.9s | 0 | clean |
| 8 | fuzzing | qa | 0.3s | 0 | clean |
| 9 | boundary / edge cases | qa | 3.8s | 0 | clean |
| 10 | optimize & prune | qa | 2.6s | 0 | clean |
| 11 | mutation testing | qa | 46.3s | 0 | clean |

**No findings.** Every technique came back clean.

## Notes

- `swarm`: RESULT: 0 findings  (critical=0 high=0 medium=0 low=0)
- `q4-stress`: concurrency phase: 576 req in 0.2s (2847 rps), p50=8ms p95=10ms p99=11ms
- `q4-stress`: burst: 120 simultaneous, 200s=40 429s=80 broken=0
- `q4-stress`: sustained 12s: 1848 req (154 rps), errors=0, p95=3ms
- `q4-stress`: rss 32.9→33.0 MB · fd 4→4 · threads 20→16
- `q6-faultinject`: broken checkout surfaced stderr (acceptable: child-side failure is shown, not hidden)
- `attack-suite`: RESULT: 48/48 vectors PASSED
- `unit`: Ran 116 tests in 3.945s  OK
- `q5-soak`: rss start 33.3 MB → end 33.3 MB (growth +0.0, late-window drift 0.0 MB)
- `q5-soak`: fds 4 → 4
- `q5-soak`: threads 12 → 7
- `q8-optimize`: prune candidates: 0
- `q8-optimize`: page p50 1ms / p95 1ms · api p50 1ms / p95 1ms
- `q8-optimize`: first-paint payload (gzip): 11 KB
- `q8-optimize`: /art/scryvane-hero-4k.png p50 1ms (200)
- `q8-optimize`: /art/scryvane-emblem-4k.png p50 1ms (200)
- `q7-mutation`: mutation score: 11/11 killed (100%)
