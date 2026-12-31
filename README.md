# mtawaf — More Than A WAF

**mtawaf** is a standalone, lightweight, privacy-preserving web application firewall for **Envoy / Envoy Gateway** (via Envoy `ext_proc` gRPC, HTTP `ext_authz`, or out-of-band log tailing).

It needs no other WAF in front of it. Six CPU-fast detection engines, plus static rules and request body limits:

0. **Engine 0 — RFC Protocol Sanity, Positive-Security Envelope & Leak Guard (`protocol.py`, `normalizer.py`)**
   - Performs RFC-faithful parsing (`multipart/form-data`, nested JSON, JSON keys like `__proto__`/`$where`, all non-boilerplate headers, and safe `gzip`/`deflate`/`br` request-body decompression).
   - Catches parser differentials (`..;/`, double-encoded traversal), header control/CRLF injection, and malformed declared encodings (`Authorization: Basic`, corrupted compressed streams).
   - Learns per-host/per-route positive-security envelopes in `HostModel` (normal headers, lengths, `Content-Type`s, `Content-Encoding`s, and baseline `5xx` rates) and only escalates deviations when corroborated by an upstream `5xx` crash, a payload hit, or multi-deviation rare origin.
   - Optional response-body guard (`OUTBOUND_SECRET_LEAK`) stops `/etc/passwd`, PEM private keys, cloud credentials, and `.env` leaks.
   - Static rules (`STATIC_*`): scanner User-Agents, probes of `/.env`, `/.git/`, web shells and similar paths, disallowed methods, unsupported request encodings.
   - Request body limits (`body_limits`, `PROTOCOL_BODY_LIMIT_EXCEEDED`): a body over 128 KiB (or a path's own limit), a multipart upload over 8 MiB, or form fields together over 512 KiB is logged or refused with `413`.
1. **Engine 1 — Burst Abuse (`burst_abuse.py`)**
   - Detects path fuzzing (`404` floods), upstream `5xx` crash bursts (`UPSTREAM_CRASH_5XX_BURST`, auto-suppressed during global outages), IDOR/BOLA enumeration, credential stuffing (single-IP + distributed same-JA4), and repeated attack probing (`REPEATED_PROBING`).
2. **Engine 2 — Account / Session / Host UEBA (`ueba.py`, `geo.py`)**
   - Persists per-account, hashed-session (`JSESSIONID`/`PHPSESSID`/etc.), and client behavioral baselines in WAL-mode SQLite with bounded LRU caching.
   - **Impossible Travel + JA4/ASN fusion**: flags geo-velocity anomalies with new TLS JA4 fingerprints while dampening same-JA4 VPN toggles.
   - **Markov Workflow + Bulk Exfiltration**: detects anomalous transitions and abnormal response sizes (`>10x` actor baseline, excluding WebSocket `101` upgrades and normal host-learned large-file routes).
   - **`HostModel` Cold-Start Session Surprisal (`HOST_NOVEL_SESSION_ANOMALY`)**: information-theoretic top-*k* endpoint surprisal catching novel write/error chains from datacenter/rare origins with zero hardcoded endpoint names.
3. **Engine 3 — Selective Byte/Char-Level Payload Classifier (`payload_ml.py`)**
   - Runs selectively on high-entropy or suspicious decoded parameter leaves (`<0.5%` of traffic) with multi-window scanning beyond 512 bytes.
   - Supports `BytePayloadNetV2` (FP32 ONNX depthwise-separable dilated SE-ResNet + 4-head attention, trained exclusively on public/synthetic corpora via `training/train_payload_colab.py`) with a pure-NumPy fallback.
4. **Engine 4 — Generic L7 Capability Tracking (`capability.py`)**
   - Learns response-granted object capabilities via zero-hardcoding Value-Flow Producer→Consumer discovery (JSON, XML, HTML, `Location` headers) scoped to `(host, resource_family, obj_id)`.
   - Capability holders are the verified actor, else the session cookie, else the Bearer token's principal (a hash of the JWT's `iss`+`sub`, or of an opaque token). Bearer principals are unverified, so they gain capabilities only from 2xx answers, and their enumeration counters stay on the client IP.
   - Uses a 3-signal `RoutePrivacyModel` (auth rate, `Cache-Control`/`Vary`, object exclusivity) and graduated colleague-safe BOLA scoring (`CAPABILITY_CROSS_OWNER_BOLA_SINGLE`, `CAPABILITY_CROSS_OWNER_BOLA`, `CAPABILITY_UNSEEN_ID_ENUM`).
5. **Engine 5 — Active Defense (`active_defense.py`)**
   - Stateless HMAC-signed SHA-256 Proof-of-Work challenges (`/__mtawaf/verify`, HTML browser auto-solver + JSON API mode) for gray-zone `STEP_UP` requests.
   - Injects tamper-evident canary cookies and `Link` traps (`/__mtawaf/trap/...`) with instant quarantine on a forged or altered cookie, or on trap access. Cookies are signed per host, not per client, so they stay valid when a client logs in or changes IP. Quarantine holds the tripping entity (`quarantine_scope: entity`); `entity_and_ip` also holds its whole IP.
   - The HMAC key comes from `secret_key`, `secret_key_file` or `MTAWAF_ACTIVE_DEFENSE_SECRET`, else is generated once and kept in the state database, so tokens survive a restart.

See [docs/ROADMAP.md](docs/ROADMAP.md) for the milestone history and measured benchmarks.

### Native Rust Hot Data Plane (`mtawaf-rs`)

The inline Envoy `ext_proc` v3 and HTTP sidecar hot path ships as a **pure-Rust** runtime in `native/mtawaf-rs/` (`134 MB` Python-free `slim-rust` image):
- **Certified `v0.8.0 + payload_v13` benchmarks (`waf-bench` Standard 422, WCP-600, WCP-73.9k):**
  - **`waf-bench standard` (422 cases):** **94.83% TPR (220/232) / 0.00% FPR (0/190, Tier A, Util@10 = +0.948 — 2.15× #2 WAF)**, **Clean p50 `5.66 ms` (`+2.72 ms` over bare Envoy)**, **Peak Mem `149.7 MB`** (`4.60 ms` / `134.6 MB` on smoke).
  - **Track 3 behavioral (`0.0%` benign FP):** `c1_agentic_scan` **62.5% (50/80)**, `c2_single_ip_stuffing` **95.0%**, `c3–c6` **100.0%**.
  - **Official WCP-600 (live container):** **93.67% TPR (281/300) / 1.00% FPR (3/300, Tier C, Util@10 = +0.837)** (other open-source WAFs `-1.213` to `-8.673`).
  - **Full 73,924-payload Official WCP stateless sweep:** **69,245 / 73,924 (93.67% TPR)** in `89.6s`.
- **Rust microbench (`payload_v13` ONNX):** **76,426 RPS**, **10.54 µs p50**, **22.71 µs p95**, **37.91 µs p99**, **61.7 MB RSS**.
- Engine 0 `STATIC_*` rules (`/.env`, `/.git/config`, scanner UAs) and body limits obey `capabilities.static_rules`.
- `mtawaf ext-proc` and `mtawaf serve` accept `--engine {auto,rust,python}` (default `auto` / `$MTAWAF_ENGINE`) and `os.execv()` directly into `mtawaf-rs` when installed (zero Python interpreter on the hot path).
- Build a Python-free container with `docker build --target slim-rust -t mtawaf:slim-rust .`.

### Breaking Changes (`v0.9.0`)

- **Standalone:** mtawaf no longer reads or trusts any other WAF's signals. Removed: the embedded rule-engine config section and its `ext_proc` header options, the two rule-engine capabilities, the Engine 1 GBDT and its training command, and the matching reason codes and OCSF fields. An old section is ignored.
- **New `body_limits` section** (`mode: off | log | reject`, `default_kib`, `multipart_kib`, `max_fields_kib`, `exceptions_kib`) replaces the body limits of the removed section.
- **Renamed:** the Engine 1 config section is now `burst_abuse` (with `low_attack_accum_count` / `low_attack_accum_sum`), and its repeated-probing reason code is `REPEATED_PROBING`.

---

## Deployment Modes

| Mode | Command | How it integrates |
|---|---|---|
| **Envoy `ext_proc` v3 (Recommended)** | `mtawaf ext-proc --config ...` | Bidirectional gRPC (`:9090`) seeing headers, POST bodies, response status & `bytes_sent` + active `X-Risk-Action: step_up_mfa` or `403`/`429` via `policy.enforce_tiers` |
| **Out-of-band VictoriaLogs Shadow** | `mtawaf shadow --config ...` | Continuous incremental log tailer (`shadow_mode: true`) emitting OCSF (`class_uid=2004`) JSON + `/metrics`, `/healthz`, `/readyz` |
| **HTTP Sidecar / `ext_authz`** | `mtawaf serve --config ...` | Lightweight HTTP `/v1/score` & `/v1/ext_authz` server |
| **Offline Forensics & Replay** | `mtawaf replay-nginx` / `replay-jsonl` / `replay-victorialogs` | Batch evaluation against Nginx (`logfmt`/combined/all `.gz`), Envoy JSONL, or VictoriaLogs |

---

## Installation

```bash
# Slim production runtime (ONNX Runtime, gRPC ext_proc, MaxMind GeoIP, orjson — no PyTorch)
pip install ".[runtime]"

# Optional training extras (PyTorch, ONNX export, LightGBM, scikit-learn)
pip install ".[train]"

# Optional free CC-BY DB-IP Lite City + ASN GeoIP MMDBs
mtawaf fetch-geoip --out-dir data/geoip
```

---

## Quickstart

### 1. Run Tests & Benchmarks
```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 pytest -v
mtawaf bench-synthetic
mtawaf bench-stacks
mtawaf bench-cves
mtawaf bench-bola
```

### 2. Run Envoy `ext_proc` gRPC Server
```bash
mtawaf ext-proc --config configs/example-ext-proc.yaml
```
- Supports granular `policy.enforce_tiers` (e.g. `["step_up"]` to actively inject `X-Risk-Action: step_up_mfa` while keeping `block`/`throttle` in shadow/alert mode).
- Supports narrow, auditable `exceptions:` rules that strip only named reason codes on matching `(host, prev_route, route, cidr)` tuples without disabling unrelated exploit checks.
- See [docs/envoy-gateway-ext-proc.yaml](docs/envoy-gateway-ext-proc.yaml) for the Envoy Gateway wiring.

### 3. Replay Nginx or VictoriaLogs Offline
```bash
# Nginx rotated logs (logfmt or combined, plain or .gz)
mtawaf replay-nginx --log '/var/log/nginx/access.log*' --geo-city data/geoip/city.mmdb --geo-asn data/geoip/asn.mmdb

# Read-only VictoriaLogs replay
mtawaf replay-victorialogs --config configs/example-victorialogs.yaml --hours 24 --public-only
```

### 4. Docker & Kubernetes (Kustomize)
```bash
# Slim non-root runtime image (Python + native Rust mtawaf-rs)
docker build -t mtawaf:0.9.0 .
docker run --rm mtawaf:0.9.0 bench-synthetic

# Ultra-slim Python-free Rust hot-path image
docker build --target slim-rust -t mtawaf:slim-rust .
docker run --rm mtawaf:slim-rust bench --iters 50000

# Deploy to Kubernetes with Envoy Gateway ext_proc
kubectl apply -k deploy/kustomize/overlays/envoy-gateway

# Or deploy as an out-of-band VictoriaLogs shadow pod
kubectl apply -k deploy/kustomize/overlays/shadow-victorialogs
```

### 5. Pre-Trained ONNX Payload Bundle
- Download the pre-trained public/synthetic ONNX bundle (`mtawaf-payload-bundle.zip`, **`payload-v14`**, two-stage cascade) from [GitHub Releases (`payload-v14`)](https://github.com/Sebiee/mtawaf/releases/tag/payload-v14), unzip it into `models/payload_v14/`, and set `payload_ml.onnx_model_path: "models/payload_v14"`. (Container images bake it as `/models/payload_v14` and link `/models/current` and the older path `/models/payload_v5` to it.)
- The optional sequence and request-graph models live in the repository (`models/behavior_seq_v2`, `models/request_graph_v2`; trained on synthetic data by `src/mtawaf/training/train_behavior_seq.py` and `train_request_graph.py`) and are baked into images under `/models/`. They are off unless configured: `ueba.sequence_model_path: /models/behavior_seq_v2`, `payload_ml.request_graph_model_path: /models/request_graph_v2`.
- Or retrain Engine 3 from scratch on a Colab T4/L4 GPU using [src/mtawaf/training/train_payload_colab.py](src/mtawaf/training/train_payload_colab.py) (**exclusively public & synthetic corpora** via `corpus.py`).

## License
Apache-2.0 — see [LICENSE](LICENSE).
