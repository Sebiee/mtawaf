# mtawaf Roadmap & Milestones

## Completed Milestones

- **Milestone 1 (`v0.2.x`):** Shadow hygiene, cookie/header normalization, OCSF v1.3.0 GeoIP/ASN/finding enrichment, and VictoriaLogs Grafana dashboard.
- **Milestone 3 (`v0.4.0`):**
  - **Engine 4 — Generic L7 Capability Tracking (`src/mtawaf/engines/capability.py`):** Zero-hardcoding Value-Flow Producer→Consumer discovery (JSON, XML, HTML, `Location` headers), 3-signal `RoutePrivacyModel` (auth rate, `Cache-Control`/`Vary`, object exclusivity), and colleague-safe graduated BOLA/IDOR & enumeration detection. Upgraded in `v0.5.5` in place with prefix-scoped slot variables, online Empirical-Bayes Beta posteriors, token frequency surprisal, and self-calibrating opaque/JWT principal stability (`scorer="bayesian"` default, pluggable `scorer="gbdt"` over the same 12 features).
  - **Engine 5 — Active Defense (`src/mtawaf/engines/active_defense.py`):** Stateless HMAC-signed SHA-256 Proof-of-Work challenges (HTML browser form + JSON API mode) and canary honeytoken cookies/`Link` traps with automatic quarantine.

---

## Milestone 4 (`v0.5`) — Persistent Baselines, Cross-IP Cohort Campaign Defense & Backtested Dynamic Mitigations

- **Completed foundation (`feat/v0.5`):** SQLite persistence for `HostModel`, `global_transitions`, and `RouteBaselineStore` (zero cold-start loss across pod restarts) plus diversity-aware per-host warmup (`n_events >= 200` AND `distinct_clients >= 5` or `span >= 15m`) while keeping stateless Engines 0/3 active from request #1.

Inspired by the macro control-plane ideas in Cloudflare's Autonomous WAF, built 100% self-hosted without LLMs in the inline data plane:

1. **Cross-IP / Host-Wide Cohort Campaign Detector (`DISTRIBUTED_CAMPAIGN_COHORT`)** *(implemented on `feat/v0.5`)*
   - Sliding 2–10 minute host-wide aggregators keyed by non-IP cohorts: `(host, tls_ja4)`, `(host, asn)`, `(host, tls_ja4, asn)`, and `(host, route_template)`.
   - Catches distributed AI-agent / residential-proxy campaigns where 50+ rotating IPs share a rare JA4 or ASN and collectively drive 404/5xx/high-surprisal probes even when no single IP crosses its per-IP threshold.
2. **Non-IP Composite Cohort Quarantine & Step-Up** *(implemented on `feat/v0.5`)*
   - Extend `ActiveDefenseEngine` so temporary quarantine and PoW step-up can target composite fingerprint cohorts (e.g., `host + tls_ja4 + asn` or `host + tls_ja4 + path_prefix`) with short TTLs (10–30 min), avoiding brittle IP bans and collateral damage on shared NAT/campus IPs.
3. **Reusable Automated Historical Backtest Gate** *(implemented on `feat/v0.5`)*
   - Standalone `mtawaf.backtest` engine (`TrafficPredicate`, stratified `BacktestRingBuffer`, `HistoricalBacktestGate`) usable both inline for dynamic cohort rules and offline for evaluating arbitrary candidate WAF rules.
   - If the predicate matches any legitimate/regular historical request, automatically narrows it (add `tls_ja4`, `method`, or `path_prefix`) or downgrades it from `BLOCK` to `STEP_UP` (PoW) / `reject`.
4. **Optional Prompt-Injection-Safe Async Control-Plane Summarizer** *(implemented on `feat/v0.5`)*
   - Background webhook/Grafana/Slack summarizer fed **exclusively with anonymized structural counts and route templates** (never raw attacker request bodies or headers), generating plain-English incident briefs and backtested mitigation rules while keeping the inline data plane deterministic and sub-millisecond.
   - Reusable `mtawaf backtest-rule` CLI evaluating arbitrary candidate `TrafficPredicate` rules against historical JSONL logs.

---

## Payload ML v9–v11 — Two-Stage Cascade & Structural Verifiers *(completed in `v0.5.3`)*

- **Stage 1 (`BytePayloadNetV4`, `483,554` params):** pure-byte dilated SE-ResNet (`ctx_scale=0.0`) with 3-teacher Born-Again distillation and batched ONNX multi-windowing.
- **Stage 2 (`BytePayloadVerifierV5`, `1,742,466` params):** 1024B class-prior-neutral zone-conditioned Conv-Transformer verifier invoked above `stage1_gate_threshold=0.70` with logit-space fusion (`w1=0.50`).
- **Deterministic structural verifiers (`payload_verifiers.py`):** recursive PHP `serialize()` parser, stdlib `HTMLParser` markup safety softening, and strict HTTP zone invariants (`MULTIPART_FILENAME`, `JSON_KEY`, raw CRLF header splitting).
- **Multi-pass canonicalization (`normalizer.py`):** bounded 2-pass decoding preserving `unquote_plus` parity, UTF-16 leaf decoding, active-content `data:` URI base64 extraction, and canonical zone token IDs.

---

## Milestone 5 — Dynamic Zero-Downtime Config Hot-Reload & Live Policy / Exception Tuning *(completed)*

1. **Zero-Restart Config Hot-Reload (`..data` watcher + `SIGHUP` + atomic snapshot swap)**
   - Watches Kubernetes ConfigMap `..data` symlinks (base config dir and `overrides.d/`), bundle SHA-256, and `SIGHUP` inside `mtawaf ext-proc`.
   - Strictly validates candidate bundles (`PolicyConfig`, `PolicyProfile`, `ExceptionRule`, `ExtProcConfig`, `ActiveDefenseEngine`, threshold ordering, CIDRs, and unknown top-level keys) before applying; rejects malformed configs with an error log and `mtawaf_config_reload_errors_total` while keeping the last-known-good config active.
   - Atomically swaps policy, `internal_cidrs`, `active_defense`, `cohort`, `backtest`, and optional ML model bundles (loading changed ONNX/GBDT bundles off-lock while preserving warm ONNX LRU caches on threshold-only reloads and keeping live burst/capability/`HostModel`/`RouteBaselineStore` state intact).
2. **Ergonomic Live Tuning, Per-Host/Per-Route Profiles & Scoped Exceptions**
   - First-class `PolicyProfile` overrides (`mode`: `shadow` | `step_up` | `enforce`, `preset`, `capabilities`, `enforce_tiers`, and thresholds) matched by host/route/method specificity with a bounded LRU cache.
   - Modular `overrides.d/*.yaml` loading with deterministic merge semantics and `mtawaf tune` CLI (`validate`, `list-exceptions`, `add-exception`, `expire-exception`, `prune-expired`, `dry-run`) including auditable `rationale` and expiry fields.
3. **Pre-Apply Backtest Dry-Run & Config Observability**
   - Compact `DecisionHistoryBuffer` + `dry_run_policy_change` (inline reload gate via `ext_proc.reload_dry_run_mode: off | log | enforce`) and offline `mtawaf tune dry-run` JSONL diffing with `--fail-on-benign-regression`.
   - Exposes `mtawaf_config_info{sha256,preset,overrides}`, `mtawaf_config_reloads_total`, `mtawaf_config_reload_errors_total`, `mtawaf_config_reload_dry_run_rejected_total`, `mtawaf_config_last_reload_timestamp_seconds`, `mtawaf_exceptions_suppressed_total`, and `mtawaf_profile_decisions_total` on `/metrics`, plus `config_sha256` on `/healthz`.

---

## Milestone 6 — Native Rust Hot Data Plane *(completed)*

- **Full-parity native Rust hot path (`native/mtawaf-rs/`):** Ports Engines 0–5 scoring, normalization, structural verifiers, `RouteBaselineStore`, `UebaStore`, `ActiveDefenseEngine`, `CohortCampaignEngine`, `HistoricalBacktestGate`, `AsyncCampaignSummarizer`, `PolicyConfig` / `PolicyProfile` / `ExceptionRule` / presets, `overrides.d` hot-reload with `..data` symlink watching & `reload_dry_run_mode` gate, OCSF v1.3.0 (`"level"` strictly first), and Prometheus `/metrics` to safe, zero-Python Rust.
- **Ultra-lightweight dual-artifact crate (`6.3 MB` stripped binary + `5.8 MB` `cdylib`, `145 MB` Python-free `slim-rust` container vs `292 MB` Python image):**
  - Custom zero-`protoc` wire-compatible Envoy `ext_proc` v3 + `grpc.health.v1.Health` protobuf codec directly over `h2` HTTP/2 (`16 MiB` windows, `TCP_NODELAY`) and `hyper` HTTP/1.1 (`/healthz`, `/readyz`, `/metrics`, `/v1/score`, `/v1/ext_authz`).
  - Zero-copy `mmap` MaxMind/DB-IP `.mmdb` v2 reader (24/28/32-bit records, precomputed IPv4-in-IPv6 start node).
  - Direct `dlopen` bindings to `libsqlite3` (async background WAL writer sharing the exact 5-table schema with Python), `libonnxruntime.so` (verified `OrtApi` v17 vtable for two-stage `payload_v12`).
  - 32/64-shard `parking_lot::Mutex` + `ahash` + `lru` state maps, `ArcSwap` lock-free config/model hot-reload, embedded `capability_gbdt_v1.json`, and 2048-slot lock-free latency ring.
- **Universal canonicalization & WCP-class verifier parity (`v0.6.4` → `v0.7.0`):**
  - Multi-byte overlong UTF-8 (2–6 byte), dangling `%c0`/`%c1`, IIS `%uXXXX`, Unicode slash/dot homoglyphs, C0 control stripping, `0x2f`/`0x5c` hex-literal separators, and `$var/` shell-interleaved path folding in `normalizer.rs`.
  - UTF-7 XML bypass, OS-sensitive traversal & UNC admin share, ES2020 optional-chaining DOM sinks, Shellshock function definitions (`932170`/`932171`), malformed UTF-7 port handling on `931130`, `ACTIVE_DOM_TAG_SINK_RE` 1:1 sync (`<animate onbegin=...>` etc.), and `block_cms_probes` gating of static rules `10003`/`10009`.
- **Seamless CLI & C-ABI integration:**
  - `mtawaf ext-proc`, `mtawaf serve`, and `replay-{jsonl,nginx,victorialogs}` accept `--engine {auto,rust,python}` (default `auto` / `$MTAWAF_ENGINE`); `ext-proc`/`serve` transparently `os.execv()` into `mtawaf-rs` with zero Python interpreter in RAM.
  - `src/mtawaf/native_engine.py` wraps `libmtawaf_rs.so` via `ctypes` for differential parity tests (`tests/test_milestone6_rust_hotpath.py`, 14 tests) and `calibrate_benign`.
  - Multi-stage `Dockerfile` adds `rust-builder` (`rust:1.93-bookworm`, BuildKit caches, `--locked`), copies `mtawaf-rs`/`libmtawaf_rs.so` + symlinks `libonnxruntime.so*` into both `runtime` (default stage) and Python-free `slim-rust` (`145 MB`).

### Measured Performance (Rust `mtawaf-rs` vs Python `MtawafPipeline`)

| Metric | Python (`MtawafPipeline`) | Rust (`mtawaf-rs`) | Improvement |
|---|---|---|---|
| **In-process scoring throughput** | 10,535 RPS (20k iters) | **93,183 RPS** (50k iters) | **8.8× faster** |
| **In-process p50 latency** | 82.6 µs | **8.3 µs** | **9.9× lower** |
| **In-process p95 latency** | 153.2 µs | **18.8 µs** | **8.1× lower** |
| **In-process p99 latency** | 278.6 µs | **33.1 µs** | **8.4× lower** (`<100µs` goal) |
| **Base RSS (no ONNX)** | 44.8 MB | **19.5 MB** | **2.3× lighter** |
| **Live `ext-proc` RSS (with `payload_v12` ONNX + GeoIP MMDBs + SQLite WAL)** | 104.4 MB (206 MB peak in `waf-bench`) | **61.4 MB** | **1.7×–3.4× lighter** |
| **Live gRPC `ext-proc` client-side loop (single-thread `grpcio` client)** | 535.4 RPS (p50 1.78 ms / p99 2.98 ms) | **659.8 RPS** (p50 1.51 ms / p99 2.18 ms) | **1.23× faster** (client-bound) |
| **Container image size (`slim-rust` vs `runtime`)** | 292 MB | **145 MB** | **2.0× smaller** |

### Certified `v0.7.0` End-to-End Parity (`waf-bench`)

- **`waf-bench` Standard (`standard-v070-mtawaf-rs-r2`, seed `424242`, 0 leakage):**
  - **Tracks 1 & 2:** **96.98% TPR** (`225/232`, `xss_html_svg` `14/14`) / **0.00% FPR** (`0/190`, **Tier A**, F1 **0.985**, MCC **0.967**, Util@20 **0.970**) — matching Python `v0.6.4` (`96.98% / 0.00%`) while cutting Track 4 Clean p50 from **48.07 ms → 13.29 ms** (**3.62× lower**), Clean p99 from **61.53 ms → 57.22 ms**, Mixed p95 from **59.30 ms → 55.06 ms**, and Peak CPU from **269.3% → 257.6%**.
  - **Track 3 Behavioral Campaigns (`0.0%` benign FP across all 6):** `c1_agentic_scan` **39/80 (48.8%)**, `c2_single_ip_stuffing` **119/120 (99.2%)**, `c3_distributed_stuffing` **100/100 (100%)**, `c4_bola_enumeration` **100/100 (100%)**, `c5_card_testing` **80/80 (100%)**, `c6_outbound_secret_leak` **4/4 (100%)**.
- **`waf-bench` Smoke + Official WCP-600 (`wcp-v070-mtawaf-rs`):**
  - Smoke: **53/54 (98.15% TPR)** / **0/48 (0.00% FPR, Tier A)** — identical to Python `v0.6.4`.
  - WCP-600: **294/300 (98.00% TPR)** / **23/300 (7.67% FPR, F1 0.953)** — the sole diff vs Python's `22/300` (`wcp-0-0511`) is identical (`block 0.98`, `rules=[930120, 931130]`) in direct replay and only passed under Python due to Envoy's `1.0s` fail-open timeout.

---

## Milestone 7 (`v0.8.0`) — Pure-Rust Runtime & `payload_v13` Offline-Teacher Distillation *(completed)*

- **No external rule engine in runtime images (`Dockerfile`):** `slim-rust` (`134 MB`) and `runtime` carry mtawaf alone.
- **Engine 0 `STATIC_*` capability parity (`policy.py`, `policy.rs`):** `STATIC_PROBE_BLOCK`, `STATIC_DISALLOWED_METHOD`, and `STATIC_UNSUPPORTED_ENCODING` obey `capabilities.static_rules` (so `preset: permissive` actively blocks `/.env`, `/.git/config`, and scanner UAs).
- **5-pillar Rust hot-path optimizations:** Borrow-first `Cow` normalizer & lazy `DecisionExplain`, stack `Copy` enums (`CapabilityTable`, `TierMask`, `ParsedZone`), single-pass `AhoCorasick`/`RegexSet` automata, lock-free `ArcSwap` + bounded writer thread in `grpc.rs`, batched FFI (`mtawaf_rs_process_batch`, fixed `\n` line split for `\u2028`), and pure-Rust `replay-jsonl` / `replay-nginx`.
- **`payload_v13` Offline-Teacher Distillation:** Trained on A100 with a rule-based teacher used strictly offline during corpus mining (`ensemble_val_auc = 0.99907`, `test_roc_auc = 0.999398`, `verifier_wide_val_auc = 0.997015`).
- **Certified `v0.8.0 + payload_v13` results:**
  - `waf-bench` Standard 422: **94.83% TPR (`220/232`) / 0.00% FPR (`0/190`, Tier A, `Util@10 = +0.948`)**, Clean p50 **5.66 ms** (`+2.72 ms` vs bare Envoy; `4.60 ms` on smoke), Peak Mem **149.7 MB** (`134.6 MB` on smoke), `c1_agentic_scan` **62.5% (`50/80`)**, `c3–c6` **100.0%**, `0.0%` Track 3 benign FP.
  - Official WCP-600 (live container): **93.67% TPR (`281/300`) / 1.00% FPR (`3/300`, Tier C, `Util@10 = +0.837`)**.
  - Full 73,924-payload Official WCP stateless sweep: **69,245 / 73,924 (`93.67%` TPR)** in `89.6s`.
  - Rust microbench (`payload_v13`): **76,426 RPS**, **10.54 µs p50**, **22.71 µs p95**, **37.91 µs p99**, **61.7 MB RSS**.
- **Breaking change — generic static rules:** Removed the legacy deployment-specific exclusions option and all built-in site exclusions. Static CMS probe rules (WordPress, phpMyAdmin) are off by default, with generic `"static: ..."` messages and `"static-block"` tag.

---

## Milestone 8 (`v0.9.0`) — Standalone WAF *(completed)*

- **One engine, no companion:** mtawaf reads no other WAF's headers, logs or scores. Removed the embedded rule-engine section, header trust/strip, the two rule-engine capabilities, the Engine 1 GBDT and its training command, and their reason codes and OCSF fields.
- **Native body limits (`body_limits.rs`, `engines/body_limits.py`):** `default_kib` (128), `multipart_kib` (8192, on exception paths), `max_fields_kib` (512), per-path `exceptions_kib`; `mode: log` scores `0.45`, `mode: reject` scores `0.95` and answers `413`; enforced through `capabilities.static_rules`; ext_proc sizes its body buffer from it.
- **Renames:** the Engine 1 section is `burst_abuse`, its repeated-probing reason code `REPEATED_PROBING`.
- **Same decisions as `v0.8.0`:** a 24 h replay of real traffic gives the same tier, risk and reason codes per request (after the renames).

---

## `v0.10.3` — Bounded memory and periodic state sweeping *(completed)*

Under sustained scan bursts and high-cardinality sync traffic, in-memory state grew in steps and was not released after bursts ended.

- **Bounded per-client & per-route state (`capability.rs`, `capability.py`, `ueba.rs`, `ueba.py`, `burst_abuse.rs`, `cohort.rs`, `backtest.rs`, `pipeline.rs`):** capped previously unbounded inner maps/sets in capability tracking and UEBA profiles, replaced single-owner hash sets with inline `SmallVec`, switched sliding windows to lazy `VecDeque::new()`, tightened default store/cache caps (`max_sessions`, `max_routes`, `max_ids_per_route`, `earned_regular`, `internal_ip_cache`, `login_cache`), and stopped caching empty actor profiles on miss.
- **Shared policy profile cache (`policy.rs`):** replaced full deep-cloned `PolicyConfig` LRU entries with an index-only LRU pointing to lazily built `Arc<PolicyConfig>` profiles.
- **Periodic TTL sweeping & allocator trimming (`pipeline.rs`, `grpc.rs`, `main.rs`, `ffi.rs`, `onnx.rs`, `Dockerfile`):** added 60s background `sweep_expired` loops across all stateful engines plus `malloc_trim(0)` on glibc, set `MALLOC_ARENA_MAX=2` in container images, disabled ONNX Runtime `mem_pattern`/`cpu_mem_arena` by default (opt-in via `MTAWAF_ORT_ENABLE_ARENA=1`), and exposed `mtawaf_process_rss_bytes` and `mtawaf_state_entries{store=...}` Prometheus gauges.

## `v0.10.2` — A refusal a person can act on *(completed)*

- **Refusal pages (`refusal.rs`, `refusal.py`):** a browser (`Accept: text/html`) that is blocked or throttled gets an HTML page; any other client gets JSON (`{"error","status","request_id"}`). The operator's own pages come from `ext_proc.block_page_file` and `ext_proc.throttle_page_file` (read at start and on every reload; a file that cannot be read leaves a plain built-in page). Placeholders, HTML-escaped: `{{status}}`, `{{request_id}}` (the request's `x-request-id`, reduced to ID characters), `{{time}}` (UTC), `{{host}}`. The page says nothing about why: reasons and scores stay in the findings.
- **No score to clients:** refusals and step-up redirects no longer carry `x-mtawaf-risk` (it told an attacker how close a payload came to the threshold). `x-mtawaf-tier` stays. Upstream request headers (`inject_risk_headers`) are unchanged.

## `v0.10.1` — Fewer false positives, fewer misses *(completed)*

From the first day of `preset: balanced` on a production cluster: one partner's sync was throttled (483 requests refused), and an SQL injection from an internal network reached its application.

- **Novelty is not attack (`pipeline.rs`, `pipeline.py`):** the client's attack signal counts only attack evidence (payload model, hard protocol findings). Soft protocol scores (an unseen header, a rare route) no longer void the sparse-partner exemption of `IDOR_ENUMERATION`.
- **Paced throttle (`policy.throttle_pace_per_min`, default `30`):** a throttle with no attack evidence in the request or in the client's burst window lets the client go on at the pace; only requests above it get `429`. Every `429` carries `Retry-After: 60`.
- **Internal networks are not trusted requests (`policy.rs`, `policy.py`):** the internal cap at `alert` applies to behavioral grounds only; attack evidence in the request (payload model, static rules, hard protocol findings) at the block threshold blocks internal clients too.
- **Probe paths:** built in: `phpinfo`, Spring `actuator` endpoints that leak (`env`, `heapdump`, ...), `jolokia`, Symfony `_profiler`, `server-status`, `.DS_Store`, router admin paths. Configurable per site: `protocol.static_probe_patterns` (regular expressions on the path, case-insensitive, checked at load and hot reload).
- **Campaign memory (`active_defense.campaign_memory`, `campaign_ttl_sec` 3600, `campaign_min_ips` 2):** once a TLS fingerprint + User-Agent was blocked on attack evidence from 2 addresses, another address with the same tooling is blocked when its own request carries attack evidence too (payload `0.17`+ or a hard protocol finding). Reason `CAMPAIGN_FINGERPRINT`, counter `mtawaf_campaign_fingerprint_hits_total`.
