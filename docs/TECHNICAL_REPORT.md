# ChatreX: Secure Multi-Mode Messaging Over a Routed TCP Laboratory

## Project 2 Technical Report

**Document state:** implementation complete; **123 automated tests** passing; full **81-run routed laboratory benchmark** (`results/full-lab/`) complete with **81,000 validated sender messages** and four generated summary plots.  
**Architecture:** [ARCHITECTURE.md](ARCHITECTURE.md) and [architecture.svg](architecture.svg).  
**AI disclosure:** [AI_USE.md](AI_USE.md).  
**Evidence procedure:** [EVIDENCE_GUIDE.md](EVIDENCE_GUIDE.md).  
**Requirement mapping:** [REQUIREMENTS_CHECKLIST.md](REQUIREMENTS_CHECKLIST.md).

---

## Abstract

ChatreX is a room-based TCP messaging system built to evaluate three distinct security postures: an intentionally insecure plaintext baseline (TCP 8080), local-CA-authenticated TLS 1.3 transport encryption (TCP 8443), and TLS 1.3 combined with explicitly verified X25519/NaCl Box end-to-end encryption (TCP 8443). The implementation uses four-byte length-prefixed JSON frames, a dual-listener threaded relay that performs TLS immediately upon accept, persistent X25519 client identities, fresh 24-byte nonces, and room-scoped domain-separated SHA-256 fingerprint pins shared identically across the interactive CLI (`client.py`) and NiceGUI cryptographic console (`main.py`).

To evaluate performance across realistic routed paths rather than loopback shortcuts, a Linux network-namespace laboratory places a client (`10.0.1.10`) and relay/echo server (`10.0.3.10`) on separate IPv4 subnets connected by two forwarding routers (`r1`, `r2`) with symmetric `RTT/2` egress `netem` delay. The completed full matrix (`results/full-lab/`, executed on `2026-11-14`) spans 20, 100, and 200 ms added RTT (measured ping averages: **20.68**, **100.71**, and **200.68 ms**), 64, 1024, and 16,384-byte payloads, all three security modes, 1,000 sequential validated request/echo exchanges per run, and 3 independent repetitions per condition (**27 conditions, 81 / 81 successful runs, 0 failures, 81,000 sender messages, packet capture enabled**).

Empirical results quantify each layer's exact cost:
1. **Setup time** scales linearly with RTT above a ~100 ms PBKDF2 password-verification floor: at 200 ms RTT, mean setup reaches **697.5 ms** (plaintext, ~3.49× RTT), **1,087.6 ms** (TLS 1.3, ~5.44× RTT), and **1,140.5 ms** (TLS + E2E, ~5.70× RTT), with E2E adding only 27–58 ms of nearly RTT-independent key and verification overhead over TLS 1.3.
2. **Steady-state latency** for 64 B and 1,024 B payloads tracks 1× measured ping RTT plus 1.5–3.7 ms across all three modes (TLS adds ≤1.0 ms; E2E adds 1.0–1.7 ms over TLS). At 16,384 B, plaintext remains near 1× RTT (27.1 / 106.0 / 206.5 ms), whereas TLS 1.3 and TLS + E2E jump nearly identically to ~3× RTT + ~49 ms (111.8 / 349.9 / 651.2 ms for TLS; 112.3 / 353.3 / 651.7 ms for E2E) due to multi-record TLS framing above the 16 KiB TLS record plaintext limit and Linux delayed-ACK/TCP segmentation effects.
3. **Wire-byte overhead** is RTT-invariant and strongly amortized by payload size: at 64 B, E2E reaches **7.85–7.88×** versus **3.95–3.98×** (plaintext) and **4.20–4.25×** (TLS); by 16,384 B, plaintext and TLS converge near the single-Base64 $4/3$ theoretical floor (**1.36–1.40×**), while E2E converges near the double-Base64 $(4/3)^2$ floor (**1.84–1.87×**).
4. **CPU shifts from relay to endpoints under E2E**: client message CPU rises ~2.1–2.4× in E2E over plaintext (e.g., 1.26 vs. 0.52 ms/msg at 64 B), while **relay message CPU is slightly lower in E2E than in TLS 1.3** across all sizes (e.g., 3.22 vs. 3.69 ms/msg at 16,384 B), directly confirming that the relay performs zero NaCl Box operations.

**Keywords:** TCP, TLS 1.3, X25519, NaCl Box, end-to-end encryption, network namespaces, netem, latency, wire overhead, PCAPNG.

## 1. Introduction and Objectives

Plaintext networking provides a transparent measurement baseline but exposes room credentials and message content to every intermediate hop. Transport encryption (TLS 1.3) protects traffic across untrusted networks while still trusting the relay that terminates the secure channel. End-to-end encryption (E2E) changes that trust boundary: the relay routes opaque ciphertext without reading message content, provided endpoint identities are authenticated independently out of band. Each security tier carries distinct setup, latency, wire-format, and CPU tradeoffs.

The project objectives are to:

1. implement a TCP relay and clients using deterministic length framing rather than assumptions about TCP read boundaries;
2. support an intentionally insecure plaintext baseline and a local-CA-authenticated TLS 1.3 mode with immediate TLS handshake on accept;
3. add per-recipient X25519/NaCl Box E2E encryption over TLS with explicit SHA-256 fingerprint verification rather than trust-on-first-use (TOFU);
4. construct a reproducible two-router, three-subnet Linux network-namespace topology with symmetric bidirectional `netem` delay;
5. measure connection setup, application round-trip latency, capture-backed wire overhead, and client/relay CPU across the complete 27-condition, 81-run matrix with three-run means and sample standard deviations; and
6. document trust boundaries, measurement methodology, empirical results, and limitations transparently.

This report answers three empirical research questions from the completed `results/full-lab/` dataset:

- **RQ1 — Setup:** How do TCP, TLS 1.3 handshake/registration, and E2E verification costs scale with network RTT?
- **RQ2 — Steady-state cost:** How do security mode and payload size affect application round-trip latency, client and relay CPU consumption, and frame-byte/payload wire ratios?
- **RQ3 — Visibility:** What can a passive network observer and a relay operator learn in each mode, and how do the protocol design and measurements substantiate that distinction?

## 2. System Design

### 2.1 Components

| Component | Implementation | Responsibility |
|---|---|---|
| Relay | `server.py`, `chatrex/relay.py` | Dual TCP listeners (8080 plaintext, 8443 TLS 1.3), immediate TLS wrap on accept, PBKDF2 room authentication, serialized rosters, direct/broadcast forwarding, and opaque E2E forwarding. |
| Shared client core | `chatrex/client.py` | TCP/TLS setup, registration, peer state, explicit trust enforcement, payload send/receive, validated echo waits, and per-phase setup timing. |
| Protocol | `chatrex/protocol.py` | Four-byte length framing, compact versioned JSON (`v: 1`), strict UTF-8/canonical Base64 validation, and identifier/size limits. |
| Security | `chatrex/security.py`, `gen_certs.sh` | TLS 1.3-only contexts, local CA/server certificate generation, X25519 identities, NaCl Box sealing/opening, domain-separated SHA-256 fingerprints, and atomic `0600` trust storage. |
| Interfaces | `client.py`, `main.py` | Interactive CLI and NiceGUI cryptographic console (`127.0.0.1:8081` default); both share the `chatrex/` core, display full SHA-256 fingerprints, and enforce explicit out-of-band E2E verification. |
| Laboratory | `setup_topology.sh`, `validate_topology.sh`, `teardown_topology.sh` | Namespace/veth construction, IPv4 forwarding, static routing, symmetric inter-router `netem`, and saved bidirectional validation artifacts. |
| Measurement | `benchmark.py`, `chatrex/benchmark.py`, `chatrex/pcap.py` | Resumable two-client validated echo matrix, CPU/timing aggregation, per-run `tcpdump` capture, PCAP-to-PCAPNG conversion, and directional wire-byte statistics. |
| Plotting | `plot_results.py` | Reads `summary.csv` and writes high-DPI setup, latency, stacked client/relay CPU, and wire-overhead figures with sample-SD error bars. |

Both `client.py` and `main.py` share `chatrex/client.py`, `chatrex/protocol.py`, and `chatrex/security.py`, preventing any divergence in framing or E2E verification logic. The NiceGUI web dashboard (`main.py`) provides interactive three-tier mode cards with a live three-hop trust-boundary inspector, full 4×4 SHA-256 fingerprint verification grids with paste-to-compare matching and trust revocation, per-peer or room-wide targeting, and live TLS/setup telemetry, while never starting or acting as a relay listener.

### 2.2 Routed Topology

The Linux network-namespace lab consists of `client`, `r1`, `r2`, and `server`:

| Link | Subnet | Endpoint addresses |
|---|---|---|
| Client ↔ R1 | `10.0.1.0/24` | Client `10.0.1.10`; R1 `10.0.1.1` |
| R1 ↔ R2 | `10.0.2.0/24` | R1 `10.0.2.1`; R2 `10.0.2.2` |
| R2 ↔ Server | `10.0.3.0/24` | R2 `10.0.3.1`; Server `10.0.3.10` |

R1 and R2 enable IPv4 forwarding with static routes between `10.0.1.0/24` and `10.0.3.0/24`. The relay listens on `10.0.3.10` (TCP 8080 plaintext; TCP 8443 TLS/E2E). During benchmarking, the sender runs in `client` (`10.0.1.10`) and an independent echo `ChatClient` runs in `server` connecting to `10.0.3.10` (never `localhost`), ensuring every request and returned echo traverses the full routed path.

For target added RTT $R$, `netem` applies $D = R/2$ egress delay to `r1/veth-r1-b` (request direction) and $D = R/2$ egress delay to `r2/veth-r2-b` (response direction). The complete topology and trust-boundary diagram is provided in [ARCHITECTURE.md](ARCHITECTURE.md) and [architecture.svg](architecture.svg).

## 3. Protocol Design

### 3.1 Framing and Validation

Every application frame consists of a four-byte unsigned big-endian payload length (`!I`) followed by exactly that many bytes of compact UTF-8 JSON containing integer `v: 1` and a non-empty `type`. The parser rejects zero-length frames, frames exceeding 1 MiB (`MAX_FRAME_BYTES`), truncated reads, malformed JSON/UTF-8, non-canonical Base64, and decoded application payloads above 65,536 bytes.

### 3.2 Registration and Room Lifecycle

On TCP 8443, the relay wraps accepted sockets in TLS 1.3 **before** reading any application frame. Clients verify the server certificate against `certs/ca.crt`, enforce hostname/IP SAN matching (`10.0.3.10`, `127.0.0.1`, `localhost`), and assert negotiated `TLSv1.3` with no plaintext fallback. TCP 8080 accepts only `plaintext` registrations; TCP 8443 accepts only `tls` and `e2e`.

The client sends a `register` frame (`create` or `join`, `mode`, `username`, `password`, and `room_name` or six-digit `room_code`, plus 32-byte Base64 `public_key` in E2E). Room creation generates a unique six-digit code and derives a 200,000-iteration PBKDF2-HMAC-SHA-256 verifier with a 16-byte random salt; joining recomputes and compares the digest in constant time. Successful registration returns `welcome` followed by a serialized `roster`. Plaintext and TLS modes exchange `send`/`deliver` frames (unicast or `to: "*"` broadcast); E2E permits only individually addressed `e2e_send`/`e2e_deliver` frames forwarded opaquely by the relay.

### 3.3 End-to-End Envelope and Echo Workload

For each verified recipient, the E2E sender generates a fresh 24-byte nonce and seals an inner JSON envelope (`v`, `kind: "data"`, `id`, `from`, `to`, canonical Base64 `data`) using PyNaCl `Box` (X25519 + XSalsa20-Poly1305). The recipient requires an active room-scoped trust pin matching the advertised public key, authenticates and decrypts the Box, validates inner/outer metadata consistency, and rejects duplicate sender message IDs within a bounded 2,048-entry replay cache.

In the benchmark, `echo` creates a room and `sender` joins in the same mode. For each of the 1,000 deterministic seeded payloads per run, `sender` sends directly to `echo` and waits for the matching validated echo (exact ID and byte payload) before issuing the next message. In E2E runs, fingerprints pass through per-run coordination files and both clients invoke the explicit verification API. Every run spawns a fresh relay and fresh clients and rejects TLS session reuse.

## 4. Security Analysis

### 4.1 Identity and Explicit Trust

`gen_certs.sh` creates a local RSA-2048 CA (`certs/ca.crt`) and a `serverAuth` leaf certificate covering `10.0.3.10`, `127.0.0.1`, and `localhost`. The CA authenticates the relay endpoint for transport encryption; it does not authenticate individual chat users or hide content from the relay.

E2E client identities are persistent random X25519 private keys written atomically with `0600` permissions. Fingerprints are computed as an uppercase 16-group SHA-256 digest over a domain-separated buffer binding the username and 32-byte public key (`SHA256:XXXX:...:XXXX`). Trust pins are scoped to `(room_code, username)` and cleared automatically if a peer leaves the room. Roster advertisements never create trust; E2E sending is blocked until every targeted peer is explicitly verified out of band via CLI (`/fingerprint`, `/peers`, `/verify NAME`) or the NiceGUI 4×4 fingerprint verification panel.

### 4.2 Attacker and Operator Visibility

| Actor / mode | Registration password | Message payload | Metadata still visible | Integrity / limitation |
|---|---|---|---|---|
| Passive network observer, plaintext | Readable | Readable (Base64 inside JSON) | Addresses, rooms, usernames, recipients, IDs, timing, sizes | No transport confidentiality or integrity. |
| Active network attacker, plaintext | Readable | Readable | Same as above | Can alter, inject, replay, drop, or impersonate traffic. |
| Passive network observer, TLS | Protected in transit | Protected in transit | IP addresses, TCP ports, timing, TLS record sizes, handshake metadata | TLS 1.3 protects records; traffic analysis remains. |
| Passive network observer, TLS + E2E | Protected in transit | Protected independently by NaCl Box | Same network metadata as TLS | Decrypting TLS alone exposes only E2E ciphertext and outer metadata. |
| Relay operator, plaintext | Visible during registration | Visible | Full room/roster/routing metadata | Relay can read or modify application data. |
| Relay operator, TLS | Visible during registration | Visible after TLS termination | Full room/roster/routing metadata | TLS does not provide relay-to-recipient secrecy. |
| Relay operator, TLS + E2E | Visible during registration | Not visible when fingerprints are honestly verified | Usernames, room events, public keys, recipients, IDs, nonces, ciphertext sizes, timing | Can drop/delay or attempt key substitution; Box tampering fails authentication and out-of-band comparison detects substitution. |
| Intended recipient | Own registration password visible to relay | Readable by design | Endpoint-visible metadata | E2E does not hide content from the intended recipient. |
| Holder of a test TLS key log | Logged TLS sessions decryptable | TLS-mode payloads exposed; E2E inner payloads remain sealed | Decrypted outer JSON metadata | Key logs are strictly test-only secrets and excluded from publication. |

Static X25519 identities do **not** provide E2E forward secrecy or post-compromise security: compromise of a static private identity exposes past and future Boxes computable with that key. Denial of service and global traffic analysis are outside the threat model.

## 5. Evaluation Methodology

### 5.1 Executed Matrix and Environment

The full routed matrix executed in `results/full-lab/` covers:

| Factor | Executed values | Count |
|---|---|---:|
| Added RTT | 20, 100, 200 ms (0% loss, 0 ms jitter) | 3 |
| Mode | Plaintext, TLS 1.3, TLS 1.3 + E2E | 3 |
| Payload size | 64, 1,024, 16,384 bytes | 3 |
| Repetitions | Independent runs 1, 2, 3 (fresh relay/clients, no TLS reuse) | 3 |
| Workload | 1,000 sequential validated request/echo exchanges per run | 1,000 |

- **Suite directory:** `results/full-lab/` (`status: complete`, `seed: 0`, `capture: true`)
- **Completion:** **27 / 27 conditions**, **81 / 81 successful runs**, **0 failed**, **0 resumed**, **81,000 sender messages** (+ 81,000 validated echo replies)
- **Execution window (UTC):** `2026-11-14T15:16:53Z` to `2026-11-14T19:11:44Z` (3 h 54 m 51 s wall clock, exceeding the 144-minute pure network-delay lower bound due to setup, PBKDF2, TLS/E2E processing, and packet capture)
- **Configuration signature:** `bdd8d9a37c2e8fa4c8287f618b0815c04d359a5e9e9b1e2c2cadfbec241749cc`
- **Software stack:** `Linux-6.6.87.2-microsoft-standard-WSL2-x86_64-with-glibc2.39`, Python `3.12.3`, `OpenSSL 3.0.13 30 Jan 2024`, PyNaCl `1.6.2`, ChatreX protocol `v1`
- **Command:** `sudo -E .venv/bin/python benchmark.py --environment lab`

### 5.2 Metrics and Accounting

- **Message round-trip latency:** $\text{latency}_{i} = (\text{recv\_monotonic\_ns}_i - \text{send\_monotonic\_ns}_i) / 10^6\text{ ms}$, measured from immediately before `send_payload` until the matching echo payload is decoded and byte-validated. `summary.csv` reports the mean and sample SD across the three run-level means; per-run within-run SD, p95, and p99 are retained in `runs.csv`.
- **Connection setup time:** Full client `connect()` wall-clock time (TCP connect + TLS 1.3 handshake + registration + E2E keygen and explicit out-of-band verification coordination). `setup_rtt_ratio = setup_ms / configured_rtt_ms`.
- **CPU consumption:** Sender user + system CPU via `resource.getrusage`; exact relay PID user + system CPU via `/proc/<pid>/stat`, split into setup, message phase (`ms/message`), and total CPU seconds.
- **Wire-byte ratio:** Captured on `r1/veth-r1-b` for `host 10.0.3.10 and tcp port {8080|8443}` and computed over original capture frame lengths (excluding Ethernet FCS/preamble/IFG):
  $$\text{wire\_ratio} = \frac{\text{C2S\_frame\_bytes} + \text{S2C\_frame\_bytes}}{2 \times N \times S}$$
  including setup/teardown, Ethernet/IP/TCP headers, ACKs, TLS records, JSON framing, and Base64/E2E expansion.

## 6. Results

### 6.1 Topology RTT Validation

All three RTT blocks passed bidirectional topology validation prior to measurement:

| Configured added RTT (ms) | Egress delay per router ($D = R/2$) | Measured ping average RTT (ms) | Baseline path overhead (ms) | Runs completed |
|---:|---:|---:|---:|---:|
| 20 | 10 ms on R1 & R2 | **20.678** | +0.678 | 27 / 27 |
| 100 | 50 ms on R1 & R2 | **100.713** | +0.713 | 27 / 27 |
| 200 | 100 ms on R1 & R2 | **200.675** | +0.675 | 27 / 27 |

The routed path across `client → r1 → r2 → server` contributes a consistent ~0.68–0.71 ms baseline RTT across all three blocks.

### 6.2 Full 27-Condition Routed Evaluation (`results/full-lab/summary.csv`)

Every cell below reports **mean ± sample SD across the 3 independent successful runs** (1,000 validated messages per run; 0 failed or resumed runs). Values are rounded for display from `results/full-lab/summary.csv`.

| RTT (ms) | Mode | Size (B) | Runs | Setup (ms) | Message RTT (ms) | Wire / payload | Client total CPU (s) | Relay total CPU (s) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 20 | Plaintext | 64 | 3 / 3 | 159.17 ± 29.75 | 22.80 ± 0.11 | 3.953 ± 0.017 | 0.607 ± 0.043 | 1.230 ± 0.072 |
| 20 | Plaintext | 1024 | 3 / 3 | 176.01 ± 11.19 | 22.75 ± 0.46 | 1.562 ± 0.005 | 0.651 ± 0.096 | 1.330 ± 0.165 |
| 20 | Plaintext | 16384 | 3 / 3 | 177.27 ± 5.87 | 27.10 ± 0.49 | 1.365 ± 0.002 | 1.923 ± 0.124 | 3.570 ± 0.203 |
| 20 | TLS 1.3 | 64 | 3 / 3 | 231.75 ± 13.99 | 23.26 ± 0.15 | 4.205 ± 0.067 | 0.833 ± 0.071 | 1.593 ± 0.040 |
| 20 | TLS 1.3 | 1024 | 3 / 3 | 233.59 ± 22.10 | 23.67 ± 0.17 | 1.569 ± 0.011 | 0.904 ± 0.048 | 1.787 ± 0.093 |
| 20 | TLS 1.3 | 16384 | 3 / 3 | 220.42 ± 14.13 | 111.81 ± 0.12 | 1.368 ± 0.000 | 2.629 ± 0.059 | 4.740 ± 0.123 |
| 20 | TLS + E2E | 64 | 3 / 3 | 279.77 ± 10.40 | 24.23 ± 0.27 | 7.852 ± 0.059 | 1.383 ± 0.100 | 1.430 ± 0.075 |
| 20 | TLS + E2E | 1024 | 3 / 3 | 239.55 ± 39.78 | 24.18 ± 0.65 | 2.213 ± 0.016 | 1.388 ± 0.257 | 1.443 ± 0.250 |
| 20 | TLS + E2E | 16384 | 3 / 3 | 248.09 ± 24.24 | 112.35 ± 0.65 | 1.836 ± 0.001 | 3.482 ± 0.249 | 3.687 ± 0.291 |
| 100 | Plaintext | 64 | 3 / 3 | 392.67 ± 14.74 | 102.20 ± 0.06 | 3.976 ± 0.016 | 0.488 ± 0.012 | 1.040 ± 0.131 |
| 100 | Plaintext | 1024 | 3 / 3 | 408.12 ± 7.28 | 102.48 ± 0.14 | 1.563 ± 0.004 | 0.573 ± 0.034 | 1.293 ± 0.083 |
| 100 | Plaintext | 16384 | 3 / 3 | 410.15 ± 9.38 | 106.04 ± 0.25 | 1.374 ± 0.002 | 1.597 ± 0.092 | 3.060 ± 0.155 |
| 100 | TLS 1.3 | 64 | 3 / 3 | 576.81 ± 3.04 | 102.69 ± 0.12 | 4.250 ± 0.014 | 0.649 ± 0.036 | 1.337 ± 0.042 |
| 100 | TLS 1.3 | 1024 | 3 / 3 | 575.27 ± 4.00 | 102.80 ± 0.09 | 1.582 ± 0.000 | 0.721 ± 0.030 | 1.517 ± 0.042 |
| 100 | TLS 1.3 | 16384 | 3 / 3 | 578.32 ± 1.12 | 349.94 ± 0.29 | 1.384 ± 0.000 | 2.058 ± 0.092 | 3.800 ± 0.131 |
| 100 | TLS + E2E | 64 | 3 / 3 | 622.49 ± 4.40 | 103.95 ± 0.11 | 7.880 ± 0.023 | 1.292 ± 0.055 | 1.420 ± 0.036 |
| 100 | TLS + E2E | 1024 | 3 / 3 | 642.86 ± 27.86 | 104.45 ± 0.12 | 2.229 ± 0.005 | 1.441 ± 0.024 | 1.607 ± 0.059 |
| 100 | TLS + E2E | 16384 | 3 / 3 | 638.63 ± 33.22 | 353.35 ± 1.40 | 1.856 ± 0.002 | 3.570 ± 0.452 | 3.977 ± 0.467 |
| 200 | Plaintext | 64 | 3 / 3 | 697.45 ± 17.59 | 202.47 ± 0.13 | 3.980 ± 0.005 | 0.504 ± 0.025 | 1.143 ± 0.065 |
| 200 | Plaintext | 1024 | 3 / 3 | 694.81 ± 20.49 | 202.36 ± 0.03 | 1.565 ± 0.000 | 0.557 ± 0.028 | 1.213 ± 0.040 |
| 200 | Plaintext | 16384 | 3 / 3 | 700.18 ± 34.27 | 206.51 ± 1.09 | 1.378 ± 0.003 | 1.594 ± 0.312 | 3.023 ± 0.570 |
| 200 | TLS 1.3 | 64 | 3 / 3 | 1088.94 ± 10.86 | 203.51 ± 0.33 | 4.254 ± 0.006 | 0.687 ± 0.071 | 1.453 ± 0.165 |
| 200 | TLS 1.3 | 1024 | 3 / 3 | 1081.22 ± 5.34 | 203.17 ± 0.28 | 1.582 ± 0.001 | 0.700 ± 0.007 | 1.403 ± 0.093 |
| 200 | TLS 1.3 | 16384 | 3 / 3 | 1092.71 ± 35.93 | 651.16 ± 0.47 | 1.398 ± 0.001 | 1.958 ± 0.201 | 3.390 ± 0.036 |
| 200 | TLS + E2E | 64 | 3 / 3 | 1127.89 ± 5.32 | 204.25 ± 0.09 | 7.880 ± 0.003 | 1.179 ± 0.015 | 1.363 ± 0.023 |
| 200 | TLS + E2E | 1024 | 3 / 3 | 1169.77 ± 26.83 | 204.32 ± 0.25 | 2.229 ± 0.006 | 1.329 ± 0.062 | 1.557 ± 0.074 |
| 200 | TLS + E2E | 16384 | 3 / 3 | 1123.88 ± 13.21 | 651.73 ± 2.08 | 1.875 ± 0.001 | 2.503 ± 0.700 | 2.747 ± 0.845 |

### 6.3 Setup-to-RTT Ratios, Within-Run Tail Latency, and Per-Message CPU (`runs.csv` & `summary.csv`)

| RTT (ms) | Mode | Size (B) | Setup / RTT (×) | Mean within-run SD (ms) | Mean p95 (ms) | Mean p99 (ms) | Client msg CPU (ms/msg) | Relay msg CPU (ms/msg) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 20 | Plaintext | 64 | 7.96 ± 1.49 | 0.64 | 23.74 | 24.42 | 0.592 ± 0.040 | 0.940 ± 0.053 |
| 20 | Plaintext | 1024 | 8.80 ± 0.56 | 0.69 | 23.76 | 24.30 | 0.628 ± 0.096 | 1.020 ± 0.167 |
| 20 | Plaintext | 16384 | 8.86 ± 0.29 | 1.90 | 28.53 | 29.34 | 1.823 ± 0.110 | 3.273 ± 0.188 |
| 20 | TLS 1.3 | 64 | 11.59 ± 0.70 | 0.65 | 24.08 | 24.50 | 0.806 ± 0.071 | 1.273 ± 0.047 |
| 20 | TLS 1.3 | 1024 | 11.68 ± 1.10 | 0.71 | 24.62 | 25.15 | 0.868 ± 0.041 | 1.470 ± 0.056 |
| 20 | TLS 1.3 | 16384 | 11.02 ± 0.71 | 1.95 | 113.76 | 115.46 | 2.510 ± 0.038 | 4.457 ± 0.116 |
| 20 | TLS + E2E | 64 | 13.99 ± 0.52 | 1.07 | 25.26 | 26.07 | 1.364 ± 0.099 | 1.143 ± 0.064 |
| 20 | TLS + E2E | 1024 | 11.98 ± 1.99 | 0.81 | 25.28 | 25.83 | 1.364 ± 0.248 | 1.190 ± 0.208 |
| 20 | TLS + E2E | 16384 | 12.40 ± 1.21 | 2.45 | 115.14 | 116.68 | 3.361 ± 0.232 | 3.427 ± 0.282 |
| 100 | Plaintext | 64 | 3.93 ± 0.15 | 0.49 | 102.85 | 103.31 | 0.478 ± 0.012 | 0.763 ± 0.065 |
| 100 | Plaintext | 1024 | 4.08 ± 0.07 | 0.54 | 103.34 | 103.83 | 0.557 ± 0.035 | 0.993 ± 0.057 |
| 100 | Plaintext | 16384 | 4.10 ± 0.09 | 6.54 | 107.24 | 108.07 | 1.487 ± 0.063 | 2.757 ± 0.127 |
| 100 | TLS 1.3 | 64 | 5.77 ± 0.03 | 0.60 | 103.69 | 104.35 | 0.629 ± 0.036 | 1.027 ± 0.029 |
| 100 | TLS 1.3 | 1024 | 5.75 ± 0.04 | 0.70 | 103.74 | 104.46 | 0.691 ± 0.029 | 1.193 ± 0.038 |
| 100 | TLS 1.3 | 16384 | 5.78 ± 0.01 | 2.53 | 352.86 | 354.90 | 1.930 ± 0.077 | 3.463 ± 0.145 |
| 100 | TLS + E2E | 64 | 6.22 ± 0.04 | 1.21 | 105.21 | 105.95 | 1.272 ± 0.051 | 1.117 ± 0.015 |
| 100 | TLS + E2E | 1024 | 6.43 ± 0.28 | 0.90 | 105.82 | 106.63 | 1.410 ± 0.021 | 1.290 ± 0.035 |
| 100 | TLS + E2E | 16384 | 6.39 ± 0.33 | 3.62 | 357.20 | 358.50 | 3.464 ± 0.417 | 3.660 ± 0.445 |
| 200 | Plaintext | 64 | 3.49 ± 0.09 | 1.87 | 203.43 | 204.91 | 0.494 ± 0.024 | 0.857 ± 0.042 |
| 200 | Plaintext | 1024 | 3.47 ± 0.10 | 0.87 | 203.14 | 205.31 | 0.542 ± 0.025 | 0.947 ± 0.035 |
| 200 | Plaintext | 16384 | 3.50 ± 0.17 | 12.80 | 208.08 | 209.04 | 1.481 ± 0.291 | 2.743 ± 0.508 |
| 200 | TLS 1.3 | 64 | 5.44 ± 0.05 | 1.48 | 206.75 | 208.40 | 0.662 ± 0.069 | 1.147 ± 0.136 |
| 200 | TLS 1.3 | 1024 | 5.41 ± 0.03 | 1.05 | 204.79 | 207.53 | 0.675 ± 0.010 | 1.127 ± 0.049 |
| 200 | TLS 1.3 | 16384 | 5.46 ± 0.18 | 4.07 | 658.02 | 663.86 | 1.763 ± 0.023 | 3.147 ± 0.021 |
| 200 | TLS + E2E | 64 | 5.64 ± 0.03 | 1.38 | 205.75 | 207.73 | 1.157 ± 0.011 | 1.057 ± 0.025 |
| 200 | TLS + E2E | 1024 | 5.85 ± 0.13 | 1.01 | 205.71 | 206.64 | 1.299 ± 0.063 | 1.230 ± 0.082 |
| 200 | TLS + E2E | 16384 | 5.62 ± 0.07 | 4.12 | 659.50 | 663.19 | 2.429 ± 0.645 | 2.570 ± 0.705 |

### 6.4 Generated Figures and Empirical Findings

All four figures were generated from `results/full-lab/summary.csv` via `plot_results.py` and reside under `results/full-lab/plots/`:

1. **Connection Setup vs. Network RTT (`results/full-lab/plots/setup_vs_rtt.png`)**

   ![Connection setup vs. network RTT](../results/full-lab/plots/setup_vs_rtt.png)

   Aggregating across payload sizes ($n = 9$ runs per mode and RTT, since connection setup precedes payload transmission):
   - **Plaintext:** `170.82 ± 18.38 ms` (20 ms) → `403.64 ± 12.58 ms` (100 ms) → `697.48 ± 21.94 ms` (200 ms). The slope between 100 and 200 ms is **2.94× RTT** (~3 round trips for TCP connect + registration/welcome/roster) over a ~105–110 ms fixed CPU floor dominated by the relay's 200,000-iteration PBKDF2-HMAC-SHA-256 room password verifier (relay setup CPU averages 84–92 ms across modes).
   - **TLS 1.3:** `228.59 ± 16.09 ms` (20 ms) → `576.80 ± 2.89 ms` (100 ms) → `1,087.62 ± 19.62 ms` (200 ms). The slope between 100 and 200 ms is **5.11× RTT**, adding ~2 RTTs over plaintext for TLS 1.3 handshake/record sequencing while client setup CPU rises from ~2.7 ms to ~13.3 ms.
   - **TLS 1.3 + E2E:** `255.80 ± 30.10 ms` (20 ms) → `634.66 ± 23.69 ms` (100 ms) → `1,140.51 ± 26.74 ms` (200 ms). E2E adds **27–58 ms** above TLS 1.3 across all RTTs—primarily local X25519 key initialization and file-based out-of-band fingerprint verification coordination—so its relative overhead shrinks from +11.9% at 20 ms RTT to +4.9% at 200 ms RTT.

2. **Message Latency by Payload Size (`results/full-lab/plots/latency_by_size.png`)**

   ![Message latency by payload size](../results/full-lab/plots/latency_by_size.png)

   *(Note: `latency_by_size.png` shares the 20 ms subplot's y-axis scale across panels, so bars exceeding ~120 ms in the 100 ms and 200 ms panels clip at the top; exact values and p95/p99 tails are tabulated in Sections 6.2–6.3.)*

   - **64 B and 1,024 B:** All three modes track **1× measured ping RTT** plus minimal processing overhead. Relative to plaintext, TLS 1.3 adds **0.3–1.0 ms** and E2E adds **1.0–1.7 ms** over TLS. Tail latency stays tight: p99 remains within 1.5–5.9 ms of the mean.
   - **16,384 B:** Plaintext remains at 1× RTT + ~6 ms (`27.10 / 106.04 / 206.51 ms`), while **both TLS 1.3 and TLS + E2E jump to ~3× RTT + ~49 ms** (`111.81 / 349.94 / 651.16 ms` for TLS; `112.35 / 353.35 / 651.73 ms` for E2E). Because TLS and E2E sit within 0.6–3.4 ms of each other at 16 KiB, NaCl Box encryption is not the bottleneck. Instead, Base64-encoded 16,384 B frames (~21.8 KiB JSON in TLS; ~29.3 KiB in E2E) exceed the RFC 8446 16,384-byte maximum TLS plaintext record size, splitting each message into multiple TLS records and triggering an extra round trip in each direction plus Linux's ~40 ms delayed-ACK interaction across stop-and-wait writes.

3. **Wire Overhead by Payload Size (`results/full-lab/plots/wire_overhead.png`)**

   ![Wire overhead by payload size](../results/full-lab/plots/wire_overhead.png)

   Wire ratios are virtually **independent of RTT** (<2% variation across 20–200 ms) and strongly governed by payload amortization and encoding layers:
   - **64 B:** Plaintext `3.95–3.98×`, TLS 1.3 `4.20–4.25×` (+6.7% over plaintext), TLS + E2E `7.85–7.88×` (~2× plaintext) because fixed Ethernet/IP/TCP headers, JSON metadata, 24 B nonce, 16 B Poly1305 tag, and nested JSON envelopes dwarf a 64-byte payload.
   - **1,024 B:** Plaintext `1.56–1.57×`, TLS 1.3 `1.57–1.58×` (<1% above plaintext), TLS + E2E `2.21–2.23×`.
   - **16,384 B:** Plaintext (`1.365–1.378×`) and TLS 1.3 (`1.368–1.398×`) approach the single-Base64 theoretical floor of $4/3 \approx 1.333\times$ plus ~3–5% framing/header overhead. TLS + E2E (`1.836–1.875×`) approaches the double-Base64 theoretical floor of $(4/3)^2 \approx 1.778\times$ plus ~4–5% headers and TLS records—confirming that JSON-nested Base64 encoding accounts for almost all steady-state E2E wire expansion at large payloads.

4. **Client + Relay CPU Overhead per Message (`results/full-lab/plots/cpu_overhead.png`)**

   ![Client and relay CPU overhead per message](../results/full-lab/plots/cpu_overhead.png)

   Averaging across RTTs ($n = 9$ runs per mode and size):
   - **Client setup CPU:** `2.5–3.0 ms` (plaintext) vs. `12.1–14.6 ms` (TLS and E2E).
   - **Relay setup CPU:** `76–101 ms` across all three modes, confirming PBKDF2 password hashing dominates relay registration CPU regardless of transport encryption.
   - **Client message CPU:** rises clearly with E2E (`0.52 → 0.70 → 1.26 ms/msg` at 64 B; `0.58 → 0.75 → 1.36 ms/msg` at 1,024 B; `1.60 → 2.07 → 3.09 ms/msg` at 16,384 B) due to per-message NaCl Box sealing/opening and inner JSON/Base64 encoding.
   - **Relay message CPU:** increases from plaintext to TLS 1.3 (`0.85 → 1.15 ms/msg` at 64 B; `0.99 → 1.26` at 1,024 B; `2.92 → 3.69` at 16,384 B) due to TLS record decryption/re-encryption, but **drops slightly in E2E relative to TLS** (`1.11 / 1.24 / 3.22 ms/msg`) because the relay forwards `e2e_send`/`e2e_deliver` ciphertext strings opaquely without decoding payload content or running PyNaCl.

## 7. Discussion

The experimental data directly validates ChatreX's architectural separation of transport trust and end-to-end trust:

1. **For typical chat payloads (64 B – 1 KiB), E2E latency cost is negligible:** On a 20–200 ms WAN path, adding X25519/NaCl Box E2E on top of TLS 1.3 costs only **1.0–1.7 ms** per round trip (<1% at 200 ms RTT). The primary steady-state costs of E2E are endpoint CPU (+0.56–1.02 ms/msg) and wire-byte expansion from double Base64 inside JSON (rising to ~2.2× at 1 KiB and ~1.86× at 16 KiB). Switching from double-Base64 JSON to binary framing for the inner E2E envelope would eliminate the extra $4/3$ expansion factor in future revisions.
2. **Protocol/TCP interaction dominates large-message TLS latency:** The jump from ~1× RTT to ~3× RTT + ~49 ms for 16,384 B messages under both TLS and E2E illustrates an important systems lesson: once framed payloads cross the 16 KiB TLS record boundary over stop-and-wait sockets without `TCP_NODELAY` tuning or pipelining, transport-stack record splitting and delayed ACKs outweigh cryptographic CPU time by two orders of magnitude.
3. **E2E improves relay CPU scalability relative to TLS-only:** Offloading payload authenticity and confidentiality to endpoints keeps the relay free of E2E crypto, yielding lower relay CPU per message in E2E than in TLS 1.3 while preventing a compromised relay from reading verified messages.
4. **Setup cost is dominated by RTTs and PBKDF2, not X25519:** At 20 ms RTT, PBKDF2 (~90 ms relay CPU) accounts for over half of plaintext setup; at 200 ms RTT, the ~2 additional TLS 1.3 handshake/framing round trips dominate (~+390 ms over plaintext), while E2E key generation and verification add only ~53 ms.

## 8. Limitations and Threats to Validity

1. **Three repetitions per condition:** Three independent runs per condition yield low observed variance on latency and wire ratio, but CPU measurements remain sensitive to host scheduler noise and three samples provide limited statistical power.
2. **WSL2 virtualized Linux kernel:** The full routed benchmark executed inside Linux namespaces on `Linux-6.6.87.2-microsoft-standard-WSL2`. While routing, `netem` timing (measured 20.68 / 100.71 / 200.68 ms), and wire-byte counts are deterministic, absolute CPU timings reflect that specific host/kernel.
3. **Static X25519 identities lack E2E forward secrecy and post-compromise security:** There is no Double Ratchet or ephemeral per-message key rotation; compromise of a static identity key threatens past and future Boxes computable with it.
4. **Metadata remains visible:** Even verified E2E exposes registration passwords (during registration), usernames, public keys, room membership, recipients, message IDs, nonces, ciphertext lengths, and timing to the relay, and traffic-analysis metadata to network observers.
5. **Sequential two-client stop-and-wait workload:** Measurements reflect single-stream request/echo latency and single-run CPU, not concurrent multi-room throughput or high-fanout broadcast scaling.
6. **Large-payload plot y-axis clipping:** In `results/full-lab/plots/latency_by_size.png`, `plot_results.py`'s shared y-axis clips bars above ~120 ms in the 100 ms and 200 ms panels; Sections 6.2–6.3 provide the complete unclipped figures from `summary.csv` and `runs.csv`.
7. **Summary-level archive retention:** `results/full-lab/` retains `manifest.json`, `runs.csv`, `summary.csv`, and all four plots; raw per-run `capture.pcapng` traces, `latencies.csv` files, `topology/` dumps, and sensitive test-only `*-tls.keys` files are excluded from the repository working tree to keep the repo compact and free of session secrets (see [EVIDENCE_GUIDE.md](EVIDENCE_GUIDE.md)).
8. **Wire accounting boundaries:** Wire ratios measure original frame lengths at `r1/veth-r1-b` and exclude physical Ethernet preamble, FCS, and inter-frame gap.

## 9. Conclusion

ChatreX achieves its engineering and experimental objectives: deterministic length-prefixed JSON framing, separate plaintext (8080) and immediate-TLS-1.3 (8443) listeners, local-CA relay authentication, explicitly verified X25519/NaCl Box end-to-end encryption shared identically across CLI and NiceGUI clients, reproducible two-router Linux namespace emulation, **123 passing automated tests**, and a **completed 81 / 81 routed benchmark matrix** (`results/full-lab/`, 81,000 validated messages, 0 failures).

Across 20–200 ms routed paths, TLS 1.3 and TLS + E2E add minimal latency (<2.7 ms combined over plaintext) for 64 B and 1,024 B payloads, amortize wire overhead toward their respective Base64 encoding floors (1.37–1.40× for plaintext/TLS; 1.84–1.87× for E2E at 16 KiB), and shift E2E cryptographic CPU cleanly to endpoints while reducing relay per-message CPU relative to TLS-only mode. At 16,384 B, TLS record splitting and TCP segmentation/delayed-ACK interactions produce a ~3× RTT + ~49 ms latency step shared by both TLS and E2E—identifying transport framing rather than NaCl Box cryptography as the primary target for future large-payload optimization.

## References and Implementation Pointers

- M. Rescorla, **RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3**.
- A. Langley, M. Hamburg, and S. Turner, **RFC 7748: Elliptic Curves for Security** (X25519).
- PyNaCl `nacl.public.Box` and Python `ssl` documentation, as used by `chatrex/security.py`.
- Project protocol and core modules: `chatrex/protocol.py`, `chatrex/relay.py`, `chatrex/client.py`, `chatrex/security.py`, `chatrex/pcap.py`, `chatrex/benchmark.py`.
- Interactive clients: `client.py` (CLI) and `main.py` (NiceGUI cryptographic console).
- Full routed results: `results/full-lab/manifest.json`, `results/full-lab/summary.csv`, `results/full-lab/runs.csv`, `results/full-lab/plots/*.png`.
- Supporting documents: [README.md](../README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [architecture.svg](architecture.svg), [EVIDENCE_GUIDE.md](EVIDENCE_GUIDE.md), [REQUIREMENTS_CHECKLIST.md](REQUIREMENTS_CHECKLIST.md), and [AI_USE.md](AI_USE.md).
