# Separ v3 Reading Notes (Phase V3-0)

This summary records the baseline architecture, hard invariants, privacy guarantees, evaluation methodology, and current UI state of **Separ v2.4.0** (`refmon`) prior to any v3 changes.

---

## 1. Six-Stage Deterministic Pipeline

Separ evaluates post-compromise and pre-execution behaviour across 13 event types (`content_in`, `request_in`, `exec`, `net_connect`, `file_write`, `persist`, `asset_access`, `priv_change`, `security_tamper`, `user_input`, `admin_input`, `request_end`, `response_out`, plus identity events `auth`, `mail_rule`, `oauth_grant`) without signatures or machine learning:

1. **Observe (`src/refmon/pipeline/observe.py`)**:
   - Consumes `RawEvent` objects in memory only and emits `Event` objects.
   - Replaces raw content (`object.content`) with keyed HMAC-SHA256 digests (`hmac:<64-hex>`) under a random 256-bit per-device key (`device.key`, mode `0600`) after whitespace normalisation.
   - Computes obfuscation features (`entropy_bits`, `encoded_char_ratio`, `longest_ws_run`) before dropping raw text.
   - Resolves `trusted_source`, `destination_class`, `exec_class`, `protected_asset`, `threat_list_hit` (two-stage Bloom filter + exact digest confirmation), `canary_hit`, `network_class`, `forward_external`, and `app_approved` inside Observe, discarding raw `domain`, `host`, `ip`, `url_path`, `program`, and `signer`.
   - Passes sensor-reported `pid` values directly to `Enforcer.note_pid` and drops them from `Event`.
2. **Tag (`src/refmon/pipeline/tag.py`, `calculus/labels.py`)**:
   - Assigns external provenance labels (`s_0 = 1.0`) to untrusted `content_in` and `request_in` sources (`web`, `mail`, `removable`, `download`, `inbound_request`, `outbound_response`, `package`, `agent_input`).
   - Propagates labels across handling processes, matching command fingerprints, child processes, written files, and persistence items. Channel roles (`browser`, `mail`, `launcher`, `decoy_service`) do not carry labels onto unrelated actions.
   - Applies exponential half-life decay (`T_half = 30m` default), freezing strength `s(t_f)` when Contract evidence attaches or when written to a persistent target. Multiple labels combine monotonically via Noisy-OR (`1 - prod(1 - s_i)`). Trusted root sources propagate a narrower lineage trust mark cancelled by any live external label.
3. **Link (`src/refmon/pipeline/link.py`, `pipeline/rates.py`)**:
   - Groups related events into causal `StoryRecord` graphs along process ancestry, shared object fingerprints, and live labels within `story_quiet_window` (`10m`), with optional bounded retention (`retain = 6h` in the daemon).
   - Tracks statistical rate anomalies using two-window (`60s` and `1h`) Poisson upper-tail burst tests (`mass_change`, `lateral` fan-out, repeated `response_anomaly`) and z-score CUSUM (`exfil` byte drift), freezing EMA baselines while an incident is open.
4. **Judge (`src/refmon/pipeline/judge.py`, `calculus/evidence.py`)**:
   - Scores three behavioural questions—**Origin**, **Contract**, and **Effect**—using expert-elicited log-likelihood-ratio weights (`math.weights`, 26 signals in nats).
   - Combines evidence monotonically: `L = ln(pi / (1 - pi)) + sum_q max_{j in q} (w_j * s_j)`, where Origin uses label strength and Contract/Effect signals count at strength `1.0` (A55).
   - Enforces universal contracts (forbidding tampering, mass file change, lateral fan-out, repeated oversized responses, and external command-text execution unless explicitly allowed by role contract) and launcher signature checks (`signed` is `true`, `false`, or `unknown`).
5. **Gate (`src/refmon/gate.py`)**:
   - Compares `L` against cost-derived thresholds (`tau_h = -4.94`, `tau_b = -3.91` nats under default costs; expected-cost boundaries behind `math.decision_rule` flag A82).
   - Applies absolute overrides first: canary touch (`OVR-CANARY`), labeled access to protected assets (`OVR-PROTECTED-ASSET`), and tampering with Separ (`OVR-SELF-TAMPER`) force `BLOCK`; `OVR-TRUSTED-ROOT` forces `ALLOW`.
   - Enforces the **Contract Gate** (`D13`): `BLOCK` requires a Contract violation or an absolute override; suspicion-only scores above `tau_b` are capped at `HOLD`. Identity-only stories are capped at `HOLD` (`A75`).
   - Applies mode downgrade (`observe` never acts; `warn` sends notices only; `block` enforces) and manages endpoint (`60s` timeout -> stop) and server (`keep_quarantined`) hold lifecycles.
6. **Contain & Report (`src/refmon/contain.py`, `enforcer_linux.py`, `report.py`)**:
   - Emits reversible `Action` records targeting labeled objects (or documented signal-producer fallbacks sparing channel roles): `hold` (`SIGSTOP`/cgroup freeze), `kill_process_tree`, `cut_network` (`nftables`), `quarantine_file` (`0400` rename without following symlinks), `revert_persistence`, `restore_file`, `isolate_host`.
   - Containment is simulated by default and real only under `separ serve --enforce` as root.
   - `Reporter` emits deterministic template-based plain-language explanations mapped to the 14 MITRE ATT&CK Enterprise tactics, pseudonymising users and devices on export.

---

## 2. Core Invariants and Non-Negotiable Constraints

- **Deterministic Core & Frozen Weights**: Decisions (`ALLOW`, `HOLD`, `BLOCK`) come strictly from counted baselines, signed contracts, and fixed log-likelihood-ratio math. Weights and structural rules are frozen; any structural proposal requires evaluation on a freshly recorded variant seed (`docs/variant-seeds.md`) that is retired after one run.
- **No Hard-Coded Thresholds**: `tests/test_no_hardcoded_thresholds.py` parses the AST of pipeline, calculus, learning, gate, and contain modules and forbids numeric literals outside `{0, 1, 2, 3, -1}`. All thresholds, weights, budgets, and gates live in `Policy` (`src/refmon/policy.py`).
- **Zero-Raw Privacy Wall**: No raw command text, URLs, request bodies, or file contents survive `Observe`. `Event.attrs` enforces a strict key allowlist (`EVENT_ATTR_KEYS`) and identifier regex. `separ audit` verifies zero raw leaks, zero dictionary HMAC reversals under unknown keys, and four-eyes Ed25519 escrow (`Vault`) for pseudonym re-identification. (The sole documented raw-IP exception is external decoy-hit proposals in mode `0600`, expiring after 7 days, A71.)
- **Missing Information Never Generates Evidence**: Absent sensor capabilities (`signed=unknown`, unconfigured kernel ingest, simulated containment) never raise suspicion signals; they are surfaced as `degraded` conditions in `heartbeat.json` and `separ health`.
- **Privilege & Signing Split**: Policies (`policy.yaml`) and rule packs are Ed25519-signed over canonical JSON. The daemon holds only `admin.pub`, verifies signatures on start and reload (`SIGHUP` / `/api/reload`), keeps the last valid policy if a reload fails, and never holds `admin.key` or modifies policy itself. Per-daemon local API requests require `X-Separ-Token` (`0600` `api.token`) and localhost `Host` validation against DNS rebinding.
- **Publishability Gate**: `scripts/check_publishable.py` scans tracked files and git history for secrets, personal emails, home paths, machine usernames/hostnames, public IPs, disallowed external URLs, and non-post-Observe `.events.jsonl` fixtures.

---

## 3. What the Current GUI (`src/refmon/live_ui.py`) Shows

The current GUI is a single-page offline HTML/CSS/JS string (`DASHBOARD_HTML`) served by `LiveBarrier` at `GET /` on `127.0.0.1:8765` and opened via `separ gui` in browser `--app` mode, polling `GET /api/state` every 1.5 seconds:

- **Top Header & Metric Strip**: Brand pulse dot, workspace/policy paths, 8 summary tiles (`Signed Policy`, `Active Mode`, `Events Traced`, `Attacks Blocked`, `Holds`, `Quarantined`, `Rootkit Scan`, `Suite Checks`), plus Web Audio chime mute toggle and browser desktop notification button.
- **Banners**: API token authentication prompt (on HTTP `401`), unconfigured server sensor notice (when `ingest_runners` is empty), and a slide-down threat alert card showing the latest `BLOCK`/`HOLD` verdict, 3-question pass/fail grid, containment summary, and log-odds in nats.
- **Live Event Ledger**: Wireshark-style table filterable by `All`, `Blocked Attacks`, `Holds`, and `Benign`, displaying story ID, timestamp, platform, attack/input stream, verdict & override badges, Origin/Contract/Effect chips, fail count, posterior log-odds `L` with signal contributions, MITRE ATT&CK tactics, and truncated `hmac:...` digests.
- **Signed Policy, Scope, Rootkit, Health & Holds Panel**: Read-only mode indicators (`Block`, `Warn`, `Observe`) with `Reload Policy` button, Ed25519 digest, prior/hold/block thresholds, canaries, containment backend capabilities, campus network/mail/app scope, rootkit scan summary with `Scan Now` trigger, heartbeat/self-test status, and interactive `Stop & Block` / `Release` buttons for pending holds.
- **Live Infrastructure Sensors Panel**: Static status cards describing SSH journald, Cilium Tetragon, and Shibboleth IdP socket/log feeds.
- **Collapsible Diagnostics & Attack Lab Drawer**: Buttons to run individual presets (`PRESET_CATALOG`, 16 scenarios) or all 16 at once, golden scenario replay (`S01`–`S66`), manual CLI Guard command evaluation (`POST /api/guard`), and quarantined file listing (`0400`).
- **Logs & Contracts Footer**: Scrolling tails of `barrier.log` (last 50 lines) and post-Observe `events.jsonl` (last 25 lines), plus an expandable list of active role contracts and protected assets.

*Note on Design Decision Numbering*: `docs/design-decisions.md` already contains `A80`–`A82` from the v2.4 review (and `main.tex` cites `A83` for clipboard selection capping). In v3 we preserve `A80`–`A83` intact and record the new v3 architectural decisions starting at `A84` (cross-referenced to the v3 prompt topics `V3-A80` through `V3-A84`).
