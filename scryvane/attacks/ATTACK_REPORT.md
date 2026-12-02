# Scryvane — Adversarial Attack Report

Target: `http://127.0.0.1:35607`  ·  Executed: 2026-12-02 12:07:43 UTC

**Score: 57/57 attack vectors blocked**

| # | Vector | Verdict | Detail |
|---|--------|---------|--------|
| 1 | A1 no-token status → 401/429 | ✅ blocked | got 401 |
| 2 | A2 no-token modules → 401/429 | ✅ blocked | got 401 |
| 3 | A3 no-token tasks → 401/429 | ✅ blocked | got 401 |
| 4 | A4 no-token audit → 401/429 | ✅ blocked | got 401 |
| 5 | A4b no-token feeds → 401/429 | ✅ blocked | got 401 |
| 6 | A5 no-token POST → 401/429 | ✅ blocked | got 401 |
| 7 | A6 forged/SQLi/null tokens all rejected | ✅ blocked |  |
| 8 | A7 token never placed in URL response/cookies | ✅ blocked |  |
| 9 | B1 evil Host → 403 | ✅ blocked | got 403 |
| 10 | B2 evil Host:port → 403 | ✅ blocked | got 403 |
| 11 | B3 suffix-confusion Host → 403 | ✅ blocked | got 403 |
| 12 | B4 evil Origin POST → 403 | ✅ blocked | got 403 |
| 13 | B5 Origin wrong port → 403 | ✅ blocked | got 403 |
| 14 | B6 no ACAO/CORS headers on API | ✅ blocked | [] |
| 15 | C1 13 traversal encodings all → 404/400, no leak | ✅ blocked |  |
| 16 | C2 disallowed extension → 404 | ✅ blocked | got 404 |
| 17 | C3 legit art serves with nosniff | ✅ blocked | got 200 |
| 18 | D1 16 shell-injection payloads rejected by parser | ✅ blocked |  |
| 19 | D2 8 action_id smuggling attempts rejected | ✅ blocked |  |
| 20 | D3 11 malicious arg payloads rejected or neutralized | ✅ blocked |  |
| 21 | E1 7 XSS payloads → JSON-only, no raw HTML reflection | ✅ blocked |  |
| 22 | E2 strict CSP (no unsafe-inline, base-uri none) | ✅ blocked | default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; f |
| 23 | F1 70KB body → 413 | ✅ blocked | got 413 |
| 24 | F2 malformed JSON → 400 | ✅ blocked | got 400 |
| 25 | F3 non-object JSON → 400 | ✅ blocked | got 400 |
| 26 | F4 40-deep nested JSON handled | ✅ blocked | got 200 |
| 27 | F5 execute-spam rate-limited (429 present) | ✅ blocked | codes=[200, 429] in 0.1s |
| 28 | F6 accepted executes bounded (≤ concurrency+cooldown) | ✅ blocked | accepted=1 |
| 29 | F7 GET flood → 429 | ✅ blocked |  |
| 30 | F8 server healthy after flood (recovered ≤2s) | ✅ blocked | got 200 |
| 31 | G1 confirm challenge issued | ✅ blocked |  |
| 32 | G2 cross-action confirm replay → 403 | ✅ blocked | got 403 |
| 33 | G3 valid confirm accepted once | ✅ blocked | got 200 |
| 34 | G4 double-spend confirm → 403 | ✅ blocked | got 403 |
| 35 | G5 forged confirm token → 403 | ✅ blocked | got 403 |
| 36 | G6 tampered-args confirm → 403 | ✅ blocked | got 403 |
| 37 | G6b untampered confirm survives replay → 200 | ✅ blocked | got 200 |
| 38 | G7 blocked action → 403 | ✅ blocked | got 403 |
| 39 | G8 blocked wifi-optimize → 403 | ✅ blocked | got 403 |
| 40 | K1 update-apply demands confirmation | ✅ blocked | {'needs_confirm': True, 'confirm_token': '1zomjKDqA_k4VQhKxzXeyfy7oQAMfRv2', 'la |
| 41 | K2 update-status leaks no credentials | ✅ blocked | got 200 |
| 42 | K3 update-apply without session → 401/429 | ✅ blocked | got 401 |
| 43 | K4 reconnect without session → 401/429 | ✅ blocked | got 401 |
| 44 | K5 reconnect via GET is not routed | ✅ blocked | got 404 |
| 45 | K6 reconnect ignores a garbage body | ✅ blocked | got 400 |
| 46 | K7 extra args cannot redirect the updater | ✅ blocked | got 200 |
| 47 | K8 module interpreter cannot escape its checkout | ✅ blocked | accepted [] |
| 48 | K9 a python symlink to a shell is refused | ✅ blocked | adapter=None runner=/usr/local/bin/python3 |
| 49 | H1 7 task-id traversal/injection attempts rejected | ✅ blocked |  |
| 50 | H2 cancel traversal → benign reject (no crash) | ✅ blocked | got 400 |
| 51 | H3 cancel non-string id → 400 | ✅ blocked | got 400 |
| 52 | I1 dangerous methods rejected (no 2xx) | ✅ blocked |  |
| 53 | I2 70KB header rejected | ✅ blocked | got 431 |
| 54 | J1 index has no debug/paths/secrets | ✅ blocked | [] |
| 55 | J2 status JSON has no stack traces | ✅ blocked |  |
| 56 | J3 Server header minimal | ✅ blocked | Scryvane  |
| 57 | J4 audit log has no token material | ✅ blocked | status=200 |
