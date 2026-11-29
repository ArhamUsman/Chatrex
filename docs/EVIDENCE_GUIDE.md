# Evidence Guide: Routed Captures, Screenshots, and Traces

> **Current suite summary:** the completed 81-run routed laboratory benchmark resides in `results/full-lab/` (`manifest.json`, `runs.csv`, `summary.csv`, and `plots/{setup_vs_rtt,latency_by_size,cpu_overhead,wire_overhead}.png`), executed on `2026-11-14` with `capture: true` across all 81 runs (measured ping RTTs **20.678**, **100.713**, and **200.675 ms**). Raw per-run `capture.pcapng` traces and sensitive test-only `*-tls.keys` key logs are excluded from the repository working tree for size and secret hygiene; use the procedures below on the Linux lab host whenever regenerating or inspecting raw PCAPNG files and Wireshark screenshots.

## 1. Evidence Set and Naming

Run the full lab into a timestamped `results/<UTC timestamp>-lab/` directory (or inspect an archived full run directory on the Linux lab machine). Preserve raw artifacts offline and curate only reviewed, secret-free copies for submission.

Set variables to the target suite and run before executing the inspection commands:

```bash
ROOT="$(pwd)"
SUITE="$ROOT/results/full-lab"
RUN="$SUITE/rtt-20ms_tls_64B/run-1"
TRACE="$RUN/capture.pcapng"
KEYS="$RUN/relay-tls.keys"
test -f "$TRACE" || printf 'Raw trace not stored in working tree: %s\n' "$TRACE"
```

A complete offline evidence bundle contains:

- the common [architecture diagram](architecture.svg);
- `manifest.json`, `runs.csv`, `summary.csv`, and `plots/*.png` from the completed full suite (`results/full-lab/`);
- per-run `run.json`, `latencies.csv`, logs, and `capture.pcapng` when archived from the lab host;
- `topology/rtt-{20,100,200}ms/` address, route, qdisc, ping, traceroute, and validation files;
- annotated screenshots for plaintext, TLS, and E2E, plus explicit fingerprint verification;
- capture metadata/hashes mapping each screenshot to its suite, condition, run, stream, and annotations; and
- **no** private keys, E2E identity/trust files, TLS key logs, or real credentials in any shared bundle.

## 2. Automatic Per-Run Benchmark Capture

### 2.1 Prerequisites and Execution

On a Linux/WSL2 host with root privileges, OpenSSL, `ip`, `tc`, `ping`, `traceroute`, and `tcpdump`:

```bash
sudo ./setup_topology.sh 20 0 0
sudo env EXPECTED_RTT_MS=20 ./validate_topology.sh results/topology-rtt20
sudo -E .venv/bin/python benchmark.py --environment lab --capture
```

`--capture` makes unavailable `tcpdump` a hard configuration error rather than silently running without wire measurements. Do not run another relay on ports 8080/8443 while the benchmark runs.

### 2.2 What the Benchmark Records

Before starting the relay for each run, `chatrex/benchmark.py` launches:

```text
ip netns exec r1 tcpdump -i veth-r1-b -s 0 -U -w capture.pcap \
  'host 10.0.3.10 and tcp port PORT'
```

`PORT` is `8080` for plaintext and `8443` for TLS/E2E. After the 1,000 validated request/echo exchanges finish, the runner stops `tcpdump`, computes directional wire statistics for `10.0.1.10 ↔ 10.0.3.10` via `chatrex.pcap.wire_statistics`, converts classic PCAP to `capture.pcapng`, removes the intermediate `.pcap`, and records capture metadata in `run.json` and `capture.log`.

In `results/full-lab/runs.csv`, all 81 runs record `status: success`, non-null `wire_ratio`, and relative paths `rtt-<N>ms_<mode>_<size>B/run-<R>/capture.pcapng`.

## 3. Manual `tcpdump` Procedure for Supplementary Evidence

Use a separate directory so benchmark artifacts are never overwritten. Start capture right before the interactive session and stop with **Ctrl+C** after clean disconnect:

```bash
ROOT="$(pwd)"
CAP="$ROOT/results/manual-evidence"
sudo mkdir -p "$CAP"
```

**Plaintext, port 8080:**

```bash
sudo ip netns exec r1 tcpdump -i veth-r1-b -s 0 -U -w "$CAP/plaintext-rtt20-64B-run1.pcap" 'host 10.0.3.10 and tcp port 8080'
```

**TLS or E2E, port 8443:**

```bash
sudo ip netns exec r1 tcpdump -i veth-r1-b -s 0 -U -w "$CAP/secure-rtt20-64B-run1.pcap" 'host 10.0.3.10 and tcp port 8443'
```

Convert to PCAPNG using `editcap` or ChatreX's built-in converter:

```bash
editcap "$CAP/secure-rtt20-64B-run1.pcap" "$CAP/secure-rtt20-64B-run1.pcapng"
```

```bash
.venv/bin/python -c 'import sys; from chatrex.pcap import convert_pcap_to_pcapng; convert_pcap_to_pcapng(sys.argv[1], sys.argv[2])' "$CAP/secure-rtt20-64B-run1.pcap" "$CAP/secure-rtt20-64B-run1.pcapng"
```

Record a SHA-256 digest and container metadata:

```bash
sha256sum "$CAP/secure-rtt20-64B-run1.pcapng"
capinfos "$CAP/secure-rtt20-64B-run1.pcapng"
```

## 4. Topology and Traceroute Evidence

Use `validate_topology.sh` to capture interfaces, routes, qdiscs, bidirectional ping, and traceroute with pass/fail verification:

```bash
sudo env EXPECTED_RTT_MS=20 ./validate_topology.sh results/topology-rtt20
```

Direct terminal commands for topology inspection:

```bash
sudo ip netns exec client ip addr show
sudo ip netns exec client ip route show
sudo ip netns exec server ip addr show
sudo ip netns exec server ip route show
sudo ip netns exec r1 tc -s qdisc show dev veth-r1-b
sudo ip netns exec r2 tc -s qdisc show dev veth-r2-b
sudo ip netns exec client ping -n -c 5 -W 2 10.0.3.10
sudo ip netns exec server ping -n -c 5 -W 2 10.0.1.10
sudo ip netns exec client traceroute -n -w 1 -q 1 10.0.3.10
sudo ip netns exec server traceroute -n -w 1 -q 1 10.0.1.10
```

| Direction | Expected routed hops |
|---|---|
| Client `10.0.1.10` → server `10.0.3.10` | R1 `10.0.1.1` → R2 `10.0.2.2` → server `10.0.3.10` |
| Server `10.0.3.10` → client `10.0.1.10` | R2 `10.0.3.1` → R1 `10.0.2.1` → client `10.0.1.10` |

In `results/full-lab/runs.csv`, the three validated RTT blocks measured **20.678 ms** (20 ms block), **100.713 ms** (100 ms block), and **200.675 ms** (200 ms block).

## 5. Wireshark Inspection by Mode

Open a trace with `wireshark "$TRACE"`. Useful display filters:

```text
ip.addr == 10.0.1.10 && ip.addr == 10.0.3.10 && tcp.port == 8080
ip.addr == 10.0.1.10 && ip.addr == 10.0.3.10 && tcp.port == 8443
tcp.len > 0
tls.handshake
tcp.analysis.retransmission
tcp.analysis.duplicate_ack
```

Use **Analyze → Follow → TCP Stream** on the selected stream and record the actual `tcp.stream` index in annotations.

### 5.1 Plaintext — TCP 8080

1. Confirm routed endpoints `10.0.1.10 ↔ 10.0.3.10` on TCP 8080.
2. Follow the TCP stream to show the four-byte big-endian length prefix and versioned JSON `register`, `send`, and `deliver` records.
3. Annotate that credentials and JSON fields are cleartext on the wire, with payload bytes Base64-encoded inside `data`.
4. Label screenshots `PLAINTEXT — insecure baseline` with RTT, payload size, run, stream, and frame numbers.

### 5.2 TLS 1.3 — TCP 8443

1. **Without key log (network observer view):** inspect `ClientHello`/`ServerHello` (`supported_versions` TLS 1.3, local-CA certificate) and verify post-handshake application records contain no readable JSON.
2. **With test-only key log (relay visibility view):** configure the run's `relay-tls.keys` in Wireshark (Section 6), reload, and verify `register`/`send`/`deliver` outer JSON becomes readable—illustrating what the TLS-terminating relay sees. Label screenshots `keylog-assisted (test only)` and never publish the key-log file.

### 5.3 TLS 1.3 + E2E — TCP 8443

1. **Without key log:** verify opaque TLS 1.3 records identical at the network layer to TLS mode.
2. **With test-only key log:** decode the outer TLS session and identify `e2e_send`/`e2e_deliver` frames containing outer metadata (`from`, `to`, `id`, `nonce`, `ciphertext`) with **no readable inner plaintext**—demonstrating that TLS decryption does not open the NaCl Box.
3. **Endpoint verification evidence:** capture either CLI (`/fingerprint`, `/peers`, out-of-band comparison, `/verify NAME`) or the NiceGUI cryptographic console (`main.py`, showing both own and peer **4×4 SHA-256 fingerprint grids**, paste-to-compare live match or explicit out-of-band verification button, and exchanged E2E-tagged messages), without exposing private identity keys.

## 6. TLS Key-Log Use — Controlled Testing Only

The benchmark writes `relay-tls.keys`, `sender-tls.keys`, and `echo-tls.keys` inside each secure run directory on the lab host. In Wireshark:

1. Open **Edit → Preferences → Protocols → TLS**.
2. Set **(Pre)-Master-Secret log filename** to the absolute key-log path (`$RUN/relay-tls.keys`).
3. Reload the capture to inspect decrypted outer frames; remove the path or switch to a no-keylog profile before taking network-observer screenshots.

For manual sessions, pass `--keylog PATH` to `server.py` or `client.py`:

```bash
ROOT="$(pwd)"
sudo ip netns exec client env SSLKEYLOGFILE="$CAP/sender-tls.keys" "$ROOT/.venv/bin/python" "$ROOT/client.py" --host 10.0.3.10 --username alice --mode tls --create evidence --ca "$ROOT/certs/ca.crt" --keylog "$CAP/sender-tls.keys"
```

**Publication rule:** TLS key logs, CA/server private keys, E2E identities, and trust stores are secrets. Never publish them or embed them in screenshots.

## 7. `tshark` and `capinfos` Reference Commands

```bash
capinfos "$TRACE"
sha256sum "$TRACE"

# Directional packet/byte table (secure port 8443)
tshark -r "$TRACE" -Y 'ip.addr == 10.0.1.10 && ip.addr == 10.0.3.10 && tcp.port == 8443' \
  -T fields -E header=y -E separator=, \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.stream -e frame.len -e tcp.len

# TCP conversations and anomaly checks
tshark -r "$TRACE" -q -z conv,tcp
tshark -r "$TRACE" -Y 'tcp.analysis.retransmission || tcp.analysis.duplicate_ack' \
  -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.stream -e tcp.seq -e tcp.ack -e tcp.len -e _ws.col.info

# TLS handshake versions
tshark -r "$TRACE" -Y 'tls.handshake' \
  -T fields -E header=y -e frame.number -e tcp.stream -e ip.src -e ip.dst -e tls.handshake.type -e tls.handshake.version -e tls.handshake.extensions.supported_version

# Plaintext stream follow (set STREAM from packet table)
STREAM=0
tshark -r "$TRACE" -q -z "follow,tcp,ascii,$STREAM"

# Outer TLS decode with test-only key log
tshark -r "$TRACE" -o "tls.keylog_file:$KEYS" -Y 'tls.handshake || tls.record.content_type == 23' -V
```

## 8. Evidence Artifact & Screenshot Reference

| Artifact / suggested screenshot path | Required visible evidence and annotations | Artifact / workflow status |
|---|---|---|
| `results/full-lab/manifest.json`, `summary.csv`, `runs.csv` | Complete `81 / 81` matrix, 27 conditions, 3 runs each, 0 failures, measured ping RTTs (`20.678 / 100.713 / 200.675 ms`), wire ratios, CPU, and latency tails. | Generated (`results/full-lab/`) |
| `results/full-lab/plots/{setup_vs_rtt,latency_by_size,cpu_overhead,wire_overhead}.png` | High-DPI setup, latency, stacked client/relay CPU, and wire-overhead plots with three-run sample SD error bars. | Generated (`results/full-lab/plots/`) |
| `docs/architecture.svg` | Common routed two-router, three-subnet topology, ports (`8080`, `8443`, `8081`), and trust boundaries. | Generated (`docs/architecture.svg`) |
| `docs/evidence/01-topology-addressing.png` | Four namespaces, all interface IPs, static routes; label all three subnets. | Interactive capture procedure (Section 4) |
| `docs/evidence/02-traceroute-client-server.png` | Client → R1 → R2 → server hops with actual addresses. | Interactive capture procedure (Section 4) |
| `docs/evidence/03-traceroute-server-client.png` | Reverse server → R2 → R1 → client path. | Interactive capture procedure (Section 4) |
| `docs/evidence/04-netem-and-ping.png` | Both directional egress qdiscs (`RTT/2`) and bidirectional ping averages. | Interactive capture procedure (Section 4) |
| `docs/evidence/10-plaintext-stream.png` | Port 8080, 4-byte length prefix + JSON registration/send/deliver, Base64 `data`, frame/stream IDs. | Interactive capture procedure (Section 5.1) |
| `docs/evidence/20-tls13-handshake.png` | Port 8443, ClientHello/ServerHello, TLS 1.3 `supported_versions`, local-CA cert, no key log. | Interactive capture procedure (Section 5.2) |
| `docs/evidence/21-tls-opaque-records.png` | Encrypted application records on 8443 without key log; no readable JSON. | Interactive capture procedure (Section 5.2) |
| `docs/evidence/22-tls-keylog-decoded.png` | Same TLS session with test key log loaded; registration/send/deliver visible; labeled test-only. | Interactive capture procedure (Section 5.2) |
| `docs/evidence/30-e2e-fingerprint-verification.png` | Own and peer full SHA-256 fingerprints (CLI or NiceGUI 4×4 grid), out-of-band comparison, explicit verify, and sealed message. | Interactive capture procedure (Section 5.3) |
| `docs/evidence/31-e2e-keylog-ciphertext.png` | Keylog-decoded outer TLS showing `e2e_send`/`e2e_deliver` nonce/ciphertext with opaque inner payload. | Interactive capture procedure (Section 5.3) |
| `docs/evidence/32-e2e-no-keylog.png` | Routed encrypted records and traffic metadata without key log. | Interactive capture procedure (Section 5.3) |

## 9. Final Integrity and Publication Review

1. Confirm `results/full-lab/manifest.json` reports `"status": "complete"` and `81 / 81` successful runs with `0` failures.
2. Confirm every number in [TECHNICAL_REPORT.md](TECHNICAL_REPORT.md) and [../README.md](../README.md) matches `results/full-lab/summary.csv` and `results/full-lab/runs.csv`.
3. Verify no private keys (`*.key`), TLS key logs (`*.keys`/`sslkeylog.txt`), `user_data/` identities/trust stores, or unreviewed raw captures containing sensitive credentials are included in any public archive.
