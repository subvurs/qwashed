# Finding 2026-12-07: TLS audit blind to hybrid-preferring servers

Evidence for the two defects recorded in CHANGELOG `[0.2.0a2]`:

| File | What it shows |
|---|---|
| `targets.yaml` | the three public targets probed |
| `native_probe_report.json` | **before**: every target `status="malformed"`, `error_detail="key_share too short"`, category `unknown` |
| `stdlib_probe_report.json`, `sslyze_probe_report.json` | fallback probes also `unknown` (stdlib cannot see the group by design; sslyze path returned no group) |
| `openssl_hrr_*.txt` | OpenSSL 3.6.2 `s_client -msg` transcripts: each server answers a classical-share ClientHello with a HelloRetryRequest and then negotiates `X25519MLKEM768` |
| `native_probe_report_after_fix.json` | **after**: all three `status="ok"`, `key_exchange_group="X25519MLKEM768"`, `handshake_completed="true"`, category `hybrid_pq` |

Reproduce: `qwashed audit run targets.yaml --probe native --deterministic -o out.json`
(needs `qwashed[vault]` for liboqs; without it the HRR is still reported as
evidence with `handshake_completed="false"`).
