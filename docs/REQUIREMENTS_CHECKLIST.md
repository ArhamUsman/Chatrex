# Project 2 Requirements and Evidence Checklist

This checklist maps every Project 2 requirement to its implementation location, automated verification, and completed routed-lab benchmark evidence in `results/full-lab/`.

### Status Meanings

- **Implemented** — source, script, or document is implemented and wired into the project.
- **Verified (full-lab)** — supported by the completed **81 / 81** routed laboratory benchmark suite (`results/full-lab/`: 27 conditions × 3 runs × 1,000 messages = **81,000 validated sender messages**, 0 failures, capture enabled, 4 generated plots) and/or the 123-test suite.
- **Verified (tests & live UI)** — verified by automated unit/integration tests and live client verification.
- **Documented procedure** — manual interactive Wireshark/terminal capture workflow documented in [EVIDENCE_GUIDE.md](EVIDENCE_GUIDE.md); raw sensitive session captures and key logs are intentionally excluded from the repository working tree.

## 1. Functional and Security Requirements

| Requirement | Implementation and evidence location | Implementation status | Evidence status |
|---|---|---|---|
| TCP relay and clients | Threaded relay in `chatrex/relay.py`; shared client in `chatrex/client.py`; `server.py`/`client.py`; integration tests; 81 routed lab runs. | Implemented | Verified (full-lab) |
| Deterministic length framing | Four-byte unsigned big-endian length + exact-length UTF-8 JSON body in `chatrex/protocol.py`; malformed/partial-frame tests; 81,000 validated echoed frames. | Implemented | Verified (full-lab) |
| Versioned registration, room create/join, roster, send/delivery | `register`, `welcome`, `roster`, `send`, `deliver`, and `error` paths; six-digit rooms and 200k-iteration PBKDF2 verifier; CLI/GUI share core. | Implemented | Verified (full-lab) |
| Plaintext baseline | Separate TCP 8080 listener accepting only `plaintext`; explicit warnings in CLI, NiceGUI console, and README; 27 routed plaintext runs (`results/full-lab/`). | Implemented | Verified (full-lab) |
| TLS 1.3 with local CA | `gen_certs.sh`; CA/server SANs (`10.0.3.10`, `127.0.0.1`, `localhost`); TLS 1.3-only contexts and hostname/IP verification; TCP 8443; 27 routed TLS runs with no session reuse. | Implemented | Verified (full-lab) |
| Immediate secure handshake / no plaintext upgrade | Relay wraps accepted secure sockets before reading registration; secure listener accepts only `tls`/`e2e`; tested in `tests/test_integration.py`. | Implemented | Verified (full-lab) |
| TLS + E2E using X25519 NaCl Box | Persistent X25519 identities; fresh 24-byte nonces; per-recipient authenticated Box; inner metadata validation in `chatrex/security.py`; 27 routed E2E runs (`results/full-lab/`). | Implemented | Verified (full-lab) |
| Full fingerprints and explicit peer verification | Domain-separated SHA-256 fingerprint binding username + key; room-scoped trust store; CLI `/fingerprint`, `/peers`, `/verify`; NiceGUI 4×4 fingerprint grid + paste-to-compare + explicit verify/revoke; unverified sends blocked. | Implemented | Verified (full-lab & live UI) |
| Relay cannot decrypt verified E2E content | Relay forwards nonce/ciphertext opaquely with zero PyNaCl imports/calls; confirmed empirically by lower relay CPU in E2E vs. TLS across all payload sizes (`results/full-lab/summary.csv`). | Implemented | Verified (full-lab) |
| Distinct trust boundaries documented | [ARCHITECTURE.md](ARCHITECTURE.md), [architecture.svg](architecture.svg), NiceGUI live trust-boundary inspector, and [TECHNICAL_REPORT.md](TECHNICAL_REPORT.md) Section 4.2. | Implemented | Verified (full-lab) |
| NiceGUI cryptographic console on port 8081 | `main.py`; default bind `127.0.0.1:8081`, configurable `--relay-host` (default `10.0.3.10`), never auto-starts a relay; interactive mode cards, 4×4 fingerprint grids, session telemetry, startup banner, clean Ctrl+C shutdown. | Implemented | Verified (tests & live UI) |
| Secure local state handling | Atomic `0600` identity/trust writes on POSIX; PBKDF2 password verifier stored rather than plaintext room password; `.gitignore` excludes `.venv/`, `results/`, and key logs. | Implemented | Verified (tests & live UI) |

## 2. Network Topology Requirements

| Requirement | Implementation and evidence location | Implementation status | Evidence status |
|---|---|---|---|
| Two routers and three subnets | `setup_topology.sh` creates `client`, `r1`, `r2`, `server`; subnets `10.0.1.0/24`, `10.0.2.0/24`, `10.0.3.0/24`; static routes and IPv4 forwarding. | Implemented | Verified (full-lab) |
| Correct endpoint addressing | Client `10.0.1.10`; relay `10.0.3.10`; router interfaces `10.0.1.1`, `10.0.2.1`, `10.0.2.2`, `10.0.3.1`; recorded in `results/full-lab/manifest.json`. | Implemented | Verified (full-lab) |
| Relay ports in routed lab | Plaintext `8080` and TLS/E2E `8443` on `10.0.3.10`; verified across all 81 routed runs. | Implemented | Verified (full-lab) |
| No localhost in routed measurements | Benchmark sender runs in `client` (`10.0.1.10`), echo runs separately in `server` connecting to `10.0.3.10`; confirmed in `manifest.json` (`network_architecture`). | Implemented | Verified (full-lab) |
| Configurable RTT/loss/jitter | `setup_topology.sh [RTT_MS] [LOSS_PERCENT] [JITTER_MS]`; input validation and qdisc verification. | Implemented | Verified (full-lab) |
| Delay applied in both directions | `RTT/2` on R1 `veth-r1-b` request egress and R2 `veth-r2-b` response egress; benchmark reconfigures and validates per RTT block. | Implemented | Verified (full-lab) |
| Connectivity and RTT validation | Measured ping averages recorded across all 81 runs in `results/full-lab/runs.csv`: **20.678 ms** (20 ms), **100.713 ms** (100 ms), **200.675 ms** (200 ms). | Implemented | Verified (full-lab) |
| Common architecture diagram | [ARCHITECTURE.md](ARCHITECTURE.md) tables + Mermaid and standalone [architecture.svg](architecture.svg). | Implemented | Verified (full-lab) |

## 3. Full Benchmark Matrix Requirements

| Requirement | Implementation and evidence location | Implementation status | Evidence status |
|---|---|---|---|
| 1,000 messages per run | `PROJECT_MESSAGES = 1000`; all 81 runs completed 1,000 validated sender messages (`results/full-lab/runs.csv`). | Implemented | Verified (full-lab) |
| Payloads 64, 1,024, and 16,384 B | `DEFAULT_SIZES`; deterministic seeded payload generation and exact-byte echo validation across all 27 conditions. | Implemented | Verified (full-lab) |
| All three modes at every size/RTT | Full Cartesian product (`plaintext`, `tls`, `e2e` × 3 sizes × 3 RTTs) completed in `results/full-lab/summary.csv`. | Implemented | Verified (full-lab) |
| Added RTTs 20, 100, and 200 ms | All three RTT blocks completed (27 runs each) with measured ping averages 20.678, 100.713, and 200.675 ms. | Implemented | Verified (full-lab) |
| Three independent runs per condition | `PROJECT_RUNS = 3`; fresh relay/clients per run and no TLS session reuse; `3 / 3` successful for every condition. | Implemented | Verified (full-lab) |
| Complete 81-run / 81,000-message evaluation | `results/full-lab/manifest.json` reports `"status": "complete"`, `81 / 81` successful, `0` failed, `0` resumed, `reduced_from_project_defaults: false`. | Implemented | Verified (full-lab) |
| Runtime expectation documented | ~144-minute delay lower bound and actual ~3 h 55 m observed execution window (`2026-11-14T15:16:53Z` – `19:11:44Z`) documented in README and report. | Implemented | Verified (full-lab) |

### Execution Ledger (`results/full-lab/`)

| Evidence item | Current state |
|---|---|
| Automated tests | **123 passed** via `.venv/bin/python -m pytest -q` (48 test functions expanding to 123 test cases across 5 test modules). |
| Full routed matrix | **Complete — 27 / 27 conditions, 81 / 81 successful runs, 0 failed, 0 resumed** (`results/full-lab/manifest.json`). |
| Full routed sender messages | **Complete — 81,000 / 81,000 validated sender messages** (+ 81,000 validated echo replies). |
| Validated 20 / 100 / 200 ms RTT blocks | **Complete — measured ping averages: 20.678 ms, 100.713 ms, 200.675 ms** (`results/full-lab/runs.csv`). |
| Routed packet capture & wire ratios | **Complete — `capture: true` across all 81 runs**; all 27 conditions have capture-backed `wire_ratio_mean` and `wire_ratio_sample_sd` in `results/full-lab/summary.csv`. |
| Summary plots | **Complete — 4 high-DPI plots generated** in `results/full-lab/plots/` (`setup_vs_rtt.png`, `latency_by_size.png`, `cpu_overhead.png`, `wire_overhead.png`). |
| Technical report | **Complete** — all 27 conditions, setup/RTT ratios, p95/p99 tails, CPU breakdown, wire ratios, figures, and conclusions populated in [TECHNICAL_REPORT.md](TECHNICAL_REPORT.md). |

## 4. Measurement and Statistical Requirements

| Requirement | Implementation and evidence location | Implementation status | Evidence status |
|---|---|---|---|
| Connection setup time in ms | `setup_ms_mean` ± `setup_ms_sample_sd` reported for all 27 conditions in `results/full-lab/summary.csv` and report Section 6.2. | Implemented | Verified (full-lab) |
| Setup compared with network RTT | `setup_rtt_ratio` recorded for all 81 runs in `runs.csv`, tabulated in report Section 6.3, and plotted in `setup_vs_rtt.png`. | Implemented | Verified (full-lab) |
| Message round-trip latency | Monotonic timestamps, per-run mean/SD/p95/p99 in `runs.csv`, between-run mean ± sample SD in `summary.csv`, tabulated in report Sections 6.2–6.3. | Implemented | Verified (full-lab) |
| Wire bytes / payload bytes | Capture-backed `wire_ratio_mean` ± `wire_ratio_sample_sd` across all 27 conditions in `summary.csv` and `wire_overhead.png`. | Implemented | Verified (full-lab) |
| PCAPNG pipeline | Automatic per-run `tcpdump` on `r1/veth-r1-b` and stdlib PCAP→PCAPNG converter (`chatrex/pcap.py`); enabled (`capture: true`) for all 81 runs. | Implemented | Verified (full-lab) |
| Client CPU | Sender setup/message/total CPU seconds and `ms/message` recorded across all 81 runs and plotted in `cpu_overhead.png`. | Implemented | Verified (full-lab) |
| Server CPU | Exact relay PID user+system CPU from `/proc/<pid>/stat` recorded across all 81 runs and plotted in `cpu_overhead.png`. | Implemented | Verified (full-lab) |
| Mean and spread | Three-run mean and sample SD (`n = 3`) across all 27 conditions, plus within-run latency SD and p95/p99 percentiles. | Implemented | Verified (full-lab) |
| Validated message integrity | Exact ID and payload byte verification on every echo exchange across all 81,000 messages (`0` failed runs). | Implemented | Verified (full-lab) |
| Raw and aggregate output schema | `manifest.json`, `runs.csv`, `summary.csv`, and `plots/*.png` present in `results/full-lab/` and documented in README and report. | Implemented | Verified (full-lab) |

## 5. Capture, Screenshot, and Report Requirements

| Requirement | Implementation and evidence location | Implementation status | Evidence status |
|---|---|---|---|
| Capture & Wireshark/`tshark` inspection guide | [EVIDENCE_GUIDE.md](EVIDENCE_GUIDE.md) documents automatic/manual `tcpdump`, PCAPNG conversion, display filters, `tshark` commands, key-log handling, and screenshot annotations per mode. | Implemented | Documented procedure |
| Technical report with full results & plots | [TECHNICAL_REPORT.md](TECHNICAL_REPORT.md) populated with all 27 conditions, setup/RTT ratios, p95/p99, CPU, wire ratios, embedded plot references, and empirical discussion. | Implemented | Verified (full-lab) |
| Polished README / reproducible quickstart | [../README.md](../README.md) documents venv setup, certificates, CLI `/peers`/`/verify`, NiceGUI console, routed lab commands, completed full-lab results, plotting, and tests. | Implemented | Verified (full-lab) |
| Separate AI disclosure | [AI_USE.md](AI_USE.md) documents assistance scope, verification boundaries, and evidence provenance. | Implemented | Verified (full-lab) |
| Requirements checklist | This document maps every Project 2 requirement to implementation and completed results. | Implemented | Verified (full-lab) |

## 6. Packaging and Publication Safety Controls

| Requirement | Implementation and evidence location | Implementation status | Evidence status |
|---|---|---|---|
| Python dependencies with minimums | `requirements.txt`: `PyNaCl>=1.5.0`, `nicegui>=2.0.0`, `matplotlib>=3.8.0`, `pytest>=8.0.0`. | Implemented | Verified (full-lab) |
| Generated-file & secret exclusion | `.gitignore` excludes `.venv/`, `results/`, `__pycache__/`, `sslkeylog.txt`, and `.pytest_cache/`; raw per-run `*-tls.keys` and `user_data/` are kept out of git. | Implemented | Verified (tests & live UI) |
| Accurate, sourced reporting | Every reported statistic in `README.md`, `TECHNICAL_REPORT.md`, and this checklist traces directly to `results/full-lab/manifest.json`, `summary.csv`, and `runs.csv`. | Implemented | Verified (full-lab) |

## 7. Submission Verification Checklist

- [x] Execute full 81-run routed lab matrix (`27 conditions × 3 runs × 1,000 messages`) with `tcpdump` capture enabled (`results/full-lab/`).
- [x] Verify all three RTT blocks (`20.678`, `100.713`, `200.675 ms`), `81 / 81` successful runs, `0` failed runs, and capture-backed wire ratios across every condition.
- [x] Generate all four high-DPI figures (`setup_vs_rtt.png`, `latency_by_size.png`, `cpu_overhead.png`, `wire_overhead.png`) from `results/full-lab/summary.csv`.
- [x] Populate [TECHNICAL_REPORT.md](TECHNICAL_REPORT.md), [../README.md](../README.md), [EVIDENCE_GUIDE.md](EVIDENCE_GUIDE.md), [AI_USE.md](AI_USE.md), and this checklist with sourced mean ± sample SD metrics and empirical analysis.
- [x] Overhaul and verify the NiceGUI cryptographic console (`main.py`) across Plaintext, TLS 1.3, and E2E fingerprint-verification workflows.
- [x] Ensure private keys (`*.key`), TLS key logs (`*.keys`/`sslkeylog.txt`), and local `user_data/` identities remain excluded from published archives.
