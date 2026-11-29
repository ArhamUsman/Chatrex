# ChatreX — Project 2

ChatreX is a TCP room relay with interactive CLI and NiceGUI cryptographic console clients, three security modes (`plaintext`, `tls`, `e2e`), a two-router Linux network-namespace lab, and a resumable benchmark pipeline.

> **Evaluation status:** implementation complete (**123 automated tests**), and the full routed laboratory matrix is **complete** in `results/full-lab/` (**27 / 27 conditions, 81 / 81 successful runs, 0 failures, 81,000 validated sender messages, packet capture enabled**, measured ping RTTs **20.68 / 100.71 / 200.68 ms**, plus four plots under `results/full-lab/plots/`). See [TECHNICAL_REPORT.md](docs/TECHNICAL_REPORT.md) for the full tables and empirical analysis.

## Documentation

- [Architecture, addressing, protocol flow, and trust boundaries](docs/ARCHITECTURE.md)
- [Technical report (with complete 81-run routed results)](docs/TECHNICAL_REPORT.md)
- [Packet-capture and screenshot evidence guide](docs/EVIDENCE_GUIDE.md)
- [Requirements and evidence checklist](docs/REQUIREMENTS_CHECKLIST.md)
- [AI-use disclosure](docs/AI_USE.md)

## 1. Quickstart

Use Linux (or WSL2) with Python 3.10+ and OpenSSL for the routed namespace lab; the NiceGUI web console also runs locally on Windows/macOS for loopback demos (E2E on-disk `0600` key persistence uses POSIX `os.fchmod` on Linux/WSL). The routed lab additionally requires `ip`, `tc`, `ping`, `traceroute`, root privileges, and—for packet capture—`tcpdump`; Wireshark/`tshark` are used for trace inspection.

From the project root:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

On Windows PowerShell (local UI/loopback development):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Generate the local CA and relay certificate in `certs/`:

```bash
./gen_certs.sh
```

The script refuses to overwrite an existing CA/server set. `certs/server.crt` includes identities for `10.0.3.10`, `127.0.0.1`, and `localhost`. Regeneration with `./gen_certs.sh certs --force` replaces the CA and server credentials and invalidates the previous trust configuration; use it deliberately.

## 2. Local Relay and Two CLI Clients

All commands below run from the project root in separate terminals.

**Terminal 1 — relay, bound only to loopback:**

```bash
.venv/bin/python server.py --host 127.0.0.1
```

**Terminal 2 — Alice creates an E2E room:**

```bash
.venv/bin/python client.py --host 127.0.0.1 --username alice --mode e2e --create demo
```

Enter a lab-only room password when prompted. Alice's terminal displays the six-digit room code.

**Terminal 3 — Bob joins that room** (replace `123456` with Alice's displayed code):

```bash
.venv/bin/python client.py --host 127.0.0.1 --username bob --mode e2e --join 123456
```

E2E sending is intentionally blocked until every recipient is verified. Perform these steps explicitly:

1. In **each** client, run `/fingerprint` and share the full value with the other user through a separate authenticated channel.
2. In **each** client, run `/peers` and compare the peer's full fingerprint with the independently supplied value.
3. Only after a match, Alice runs:

   ```text
   /verify bob
   ```

   and Bob runs:

   ```text
   /verify alice
   ```

4. Type a message. `/help` lists all commands; `/quit` leaves the room.

Never approve a fingerprint supplied only through the relayed chat. Trust pins are scoped by room code and username under `user_data/`.

For the other modes, use `--mode plaintext` (TCP 8080) or `--mode tls` (TCP 8443), with the same mode for creator and joiner. Plaintext is an insecure measurement baseline: room credentials and messages are exposed on the network. TLS authenticates the relay and protects transport, but the relay can read messages.

## 3. NiceGUI Cryptographic Console

With a relay already running, start the web console in another terminal:

```bash
.venv/bin/python main.py --host 127.0.0.1 --port 8081 --relay-host 127.0.0.1
```

Open <http://127.0.0.1:8081> (the terminal prints a startup banner with the bound URL, relay host, and `certs/ca.crt` readiness). The console does **not** start a relay. Its default relay is the routed-lab address `10.0.3.10`; the command above overrides it for local use. Port 8081 is the local web interface, not a relay listener.

Console capabilities:
- **Interactive 3-tier mode selector & live trust-boundary inspector**: switch between `TLS 1.3 + E2E (:8443)`, `TLS 1.3 (:8443)`, and `Plaintext — INSECURE (:8080)` with real-time 3-hop visibility diagrams and optional custom port override.
- **4×4 SHA-256 fingerprint verification grids**: own and unverified peer fingerprints render immediately in 16 four-hex groups with one-click copy, optional paste-to-compare live cell matching, explicit out-of-band verification, and per-peer trust revocation.
- **Recipient targeting & live crypto telemetry**: target all peers or an individual `@peer`, monitor UTF-8 byte limits (`65,536 B`), and inspect negotiated TLS 1.3 cipher suite and client setup timing breakdown in the `Session & Crypto` tab.

## 4. Routed Two-Router Lab

The scripts create/remove only the namespaces `client`, `r1`, `r2`, and `server`. Setup removes any pre-existing namespaces with those exact names. Review [the architecture](docs/ARCHITECTURE.md) before running privileged commands.

From the project root, create the topology and save independent validation evidence:

```bash
sudo ./setup_topology.sh 20 0 0
sudo env EXPECTED_RTT_MS=20 ./validate_topology.sh results/topology-rtt20
```

Arguments are `[RTT_MS] [LOSS_PERCENT] [JITTER_MS]`; the full measurement matrix uses zero loss and jitter. Setup applies `RTT/2` to each inter-router egress and verifies ping and traceroute in both directions.

To exercise the CLI in the lab, start the relay in the `server` namespace:

```bash
ROOT="$(pwd)"
sudo ip netns exec server "$ROOT/.venv/bin/python" "$ROOT/server.py" --host 0.0.0.0 --cert "$ROOT/certs/server.crt" --key "$ROOT/certs/server.key"
```

In two other terminals, run Alice and Bob in the `client` namespace, always using the routed address—**never `localhost` or `127.0.0.1` in the lab**:

```bash
ROOT="$(pwd)"
sudo ip netns exec client "$ROOT/.venv/bin/python" "$ROOT/client.py" --host 10.0.3.10 --username alice --mode e2e --create routed-demo --ca "$ROOT/certs/ca.crt"
```

```bash
ROOT="$(pwd)"
sudo ip netns exec client "$ROOT/.venv/bin/python" "$ROOT/client.py" --host 10.0.3.10 --username bob --mode e2e --join 123456 --ca "$ROOT/certs/ca.crt"
```

Replace the example room code and repeat the `/fingerprint`, `/peers`, out-of-band comparison, and `/verify NAME` procedure above.

Remove the lab when finished:

```bash
sudo ./teardown_topology.sh
```

## 5. Benchmarks and Completed Results

### Completed full routed matrix (`results/full-lab/`)

The full 81-run routed evaluation has been executed on `Linux-6.6.87.2-microsoft-standard-WSL2` (`2026-11-14T15:16:53Z` – `19:11:44Z`, Python `3.12.3`, OpenSSL `3.0.13`, PyNaCl `1.6.2`) with packet capture enabled:

| Dimension | Values |
|---|---|
| Added network RTT | 20, 100, 200 ms (measured ping averages: **20.68, 100.71, 200.68 ms**) |
| Modes | `plaintext`, `tls`, `e2e` |
| Payloads | 64, 1,024, 16,384 bytes |
| Messages per run | 1,000 sequential validated request/echo exchanges |
| Repetitions per condition | 3 independent runs (fresh relay/clients, no TLS session reuse) |
| Completion | **27 / 27 conditions, 81 / 81 successful runs, 0 failures, 81,000 sender messages** |

**Key findings from `results/full-lab/summary.csv`:**
- **Setup time (200 ms RTT):** Plaintext `697.5 ms` (~3.49× RTT), TLS 1.3 `1,087.6 ms` (~5.44× RTT), TLS + E2E `1,140.5 ms` (~5.70× RTT); E2E adds only 27–58 ms over TLS across all RTTs.
- **Message latency (64 B & 1,024 B):** Tracks 1× measured RTT + 1.5–3.7 ms across all modes (TLS adds ≤1.0 ms; E2E adds 1.0–1.7 ms over TLS). At **16,384 B**, plaintext stays near 1× RTT (`27.1 / 106.0 / 206.5 ms`), while TLS 1.3 and E2E both jump to ~3× RTT + ~49 ms (`111.8 / 349.9 / 651.2 ms` and `112.3 / 353.3 / 651.7 ms`) due to multi-record TLS framing above 16 KiB and Linux delayed-ACK/TCP segmentation.
- **Wire-byte ratio:** RTT-invariant; drops from `3.95–3.98×` (plaintext), `4.20–4.25×` (TLS), and `7.85–7.88×` (E2E) at 64 B down to `1.36–1.40×` (plaintext/TLS, near $4/3$) and `1.84–1.87×` (E2E, near $(4/3)^2$) at 16,384 B.
- **CPU shift:** Client message CPU rises ~2.1–2.4× in E2E over plaintext, whereas **relay message CPU is lower in E2E than in TLS 1.3** across all sizes (e.g., `3.22` vs. `3.69 ms/msg` at 16,384 B), confirming zero E2E crypto on the relay.

### Reproducing the full routed benchmark

Stop manually started relay/clients first; the benchmark launches its own relay, sender, and echo client for every run. Create the lab with `sudo ./setup_topology.sh 20 0 0`, ensure `tcpdump` is installed, then run:

```bash
sudo -E .venv/bin/python benchmark.py --environment lab
```

The configured network delay alone gives a ~144-minute lower bound (`(20 + 100 + 200) ms × 9 × 3 × 1000 = 8,640 s`); the completed run in `results/full-lab/` took ~3 h 55 m wall clock including setup, PBKDF2, crypto, capture conversion, and validation.

To resume an interrupted matching run:

```bash
sudo -E .venv/bin/python benchmark.py --environment lab --resume results/<UTC timestamp>-lab
```

### Reduced local smoke test

For a quick local orchestration check (3 runs, 15 messages total, capture disabled):

```bash
.venv/bin/python benchmark.py --environment local --messages 5 --runs 1 --rtts 0 --sizes 64 --seed 123 --output results/local-smoke
```

### Plotting

```bash
.venv/bin/python plot_results.py results/full-lab
```

`plot_results.py` reads `summary.csv` and writes high-DPI `setup_vs_rtt.png`, `latency_by_size.png`, `cpu_overhead.png`, and `wire_overhead.png` into `<suite>/plots/`. All four plots for the completed full matrix are present in `results/full-lab/plots/`.

## 6. Output Schema

| Artifact | Meaning |
|---|---|
| `manifest.json` | Exact configuration/signature, software versions, intended matrix, architecture, capture policy, completion counters, and fatal errors. |
| `runs.csv` | One row per run: condition, run number, status/error, timestamps, setup/latency statistics (mean, SD, p95, p99), client and relay CPU, wire ratio, configured/measured RTT, and artifact paths. |
| `summary.csv` | One row per condition with successful/failed/running counts and `<metric>_mean` plus `<metric>_sample_sd` across successful runs. |
| `plots/*.png` | Generated setup, latency, stacked client/relay CPU, and wire-overhead charts. |
| `rtt-<N>ms_<mode>_<size>B/run-<R>/run.json` | Per-run detailed setup phases, TLS version/session reuse, E2E verification flags, latency distribution, CPU, wire statistics, and capture metadata (generated on the lab runner). |
| `.../latencies.csv` | `run_id,seq,send_monotonic_ns,recv_monotonic_ns,latency_ms,echo_ok`; one validated row per sender message. |
| `.../capture.pcapng` | Routed capture on `r1/veth-r1-b` when enabled. |
| `topology/rtt-<N>ms/` | Netem qdiscs, bidirectional addresses/routes/ping/traceroute, measured RTT, and validation result. |
| `.../*-tls.keys` | Sensitive TLS session key logs generated for secure benchmark runs. **Test-only; never publish.** |

The wire ratio is `(client→server frame bytes + server→client frame bytes) / (2 × messages × payload bytes)`. It includes both echo directions, setup/teardown, Ethernet/IP/TCP headers, ACKs, TLS records, framing, and any retransmissions; ordinary frame lengths exclude Ethernet FCS, preamble, and inter-frame gap.

## 7. Tests

From the project root (on Linux/WSL):

```bash
.venv/bin/python -m pytest -q
```

Verified result: **123 passed** (`tests/test_protocol.py`, `tests/test_security.py`, `tests/test_pcap.py`, `tests/test_integration.py`, `tests/test_benchmark.py`).

## 8. Security and Trust Boundaries

| Mode | Network observer | Relay |
|---|---|---|
| Plaintext (`:8080`) | Can observe/modify registration, room credentials, metadata, and message content. | Same visibility and control. |
| TLS 1.3 (`:8443`) | Sees addresses, ports, timing, and sizes; application content is transport-encrypted. | Terminates TLS and can read room credentials and messages. |
| TLS 1.3 + E2E (`:8443`) | Sees TLS metadata only. | Sees registration credentials, usernames, public keys, recipients, message IDs, nonces, ciphertext lengths, and timing, but not verified message plaintext. |

The secure listener performs TLS immediately after accept; no plaintext registration precedes it. E2E uses persistent X25519 identities, explicit SHA-256 fingerprint verification, fresh 24-byte nonces, and an authenticated NaCl Box sealed separately for each recipient. Trust is never automatic.

Important limits: static X25519 E2E keys provide no E2E forward secrecy; relay-visible metadata remains; a recipient can read messages by design; and TLS key logs enable decryption of the corresponding TLS sessions but not the inner NaCl Boxes. Key logging is for controlled evidence collection only.

## 9. Publication Safety

Do not publish any private key (`*.key`), E2E identity, trust store, TLS key log (`*.keys`/`sslkeylog.txt`), room password, or unreviewed raw capture containing sensitive credentials. See [EVIDENCE_GUIDE.md](docs/EVIDENCE_GUIDE.md).
