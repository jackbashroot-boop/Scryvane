# Scryvane Gauntlet Report

**Round:** 2026-12-02 11:25:39  ·  **seed:** `4146`  ·  **findings:** **0**
**Rig:** dedicated server on :41221 (AstraCradle: /home/user/AstraCradle)

## Stage order (randomized)

q6-faultinject → attack-suite → q9-stack → unit → q1-fuzz → q3-negative → q8-optimize → q7-mutation → q2-boundary → q4-stress → q5-soak → swarm

## Results

| # | Stage | Technique | Time | Findings | Result |
|---|-------|-----------|------|----------|--------|
| 1 | fault injection / chaos | qa | 25.6s | 0 | clean |
| 2 | attack vectors (52) | attack | 4.0s | 0 | clean |
| 3 | stack matrix (4 deployments) | qa | 2.6s | 0 | clean |
| 4 | unit + integration suite | unit | 6.8s | 0 | clean |
| 5 | fuzzing | qa | 0.4s | 0 | clean |
| 6 | negative testing | qa | 0.2s | 0 | clean |
| 7 | optimize & prune | qa | 3.3s | 0 | clean |
| 8 | mutation testing | qa | 102.9s | 0 | clean |
| 9 | boundary / edge cases | qa | 3.7s | 0 | clean |
| 10 | stress | qa | 14.5s | 0 | clean |
| 11 | soak / endurance | qa | 90.9s | 0 | clean |
| 12 | AI swarm (11 agents) | swarm | 28.6s | 0 | clean |

**No findings.** Every technique came back clean.

## Notes

- `q6-faultinject`: broken checkout surfaced stderr (acceptable: child-side failure is shown, not hidden)
- `attack-suite`: RESULT: 55/55 vectors PASSED
- `q9-stack`: A-alone: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: B-astra: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: C-traceglass: ok — modules seen: astracradle, system, traceglass
- `q9-stack`: D-both: ok — modules seen: astracradle, system, traceglass
- `unit`: Ran 174 tests in 6.709s  OK
- `q8-optimize`: prune candidates: 0
- `q8-optimize`: page p50 1ms / p95 1ms · api p50 1ms / p95 1ms
- `q8-optimize`: first-paint payload (gzip): 11 KB
- `q8-optimize`: /art/scryvane-hero-4k.png p50 1ms (200)
- `q8-optimize`: /art/scryvane-emblem-4k.png p50 1ms (200)
- `q7-mutation`: mutation score: 15/15 killed (100%)
- `q4-stress`: concurrency phase: 576 req in 0.2s (2310 rps), p50=8ms p95=20ms p99=29ms
- `q4-stress`: burst: 120 simultaneous, 200s=40 429s=80 broken=0
- `q4-stress`: sustained 12s: 1816 req (151 rps), errors=0, p95=6ms
- `q4-stress`: rss 29.6→30.2 MB · fd 6→4 · threads 10→9
- `q5-soak`: rss start 30.3 MB → end 30.4 MB (growth +0.1, late-window drift 0.1 MB)
- `q5-soak`: fds 4 → 4
- `q5-soak`: threads 12 → 6
- `swarm`: RESULT: 0 findings  (critical=0 high=0 medium=0 low=0)
