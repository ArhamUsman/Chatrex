# AI-Use Disclosure

## Disclosure Statement

AI-based coding assistance was used during preparation of ChatreX for software-design reasoning, implementation/test review, debugging support, NiceGUI web interface redesign (`main.py`), and technical documentation. Exact model versions, private prompts, and unrecorded earlier history are not invented here, and no team member names or individual contributions are inferred.

## How Assistance Was Used

| Area | AI-assisted activity | Verification / boundary |
|---|---|---|
| Protocol and security | Reviewed framing, TLS 1.3 termination, X25519/NaCl Box E2E identity/trust behavior, and threat-boundary explanations. | Checked directly against `chatrex/protocol.py`, `chatrex/security.py`, `chatrex/client.py`, and `chatrex/relay.py`. Design review does not replace a formal security audit. |
| NiceGUI web console (`main.py`) | Overhauled the NiceGUI web dashboard (interactive mode cards, live trust-boundary diagram, 4×4 SHA-256 fingerprint verification grids with paste-to-compare and trust revocation, recipient targeting, TLS/setup telemetry, startup console banner, and clean Windows/POSIX Ctrl+C shutdown). | Verified with `py_compile`, helper assertions, and live headless Chromium sessions against local `server.py` across Plaintext, TLS 1.3, and E2E verification workflows. |
| Benchmark analysis & documentation | Parsed the completed 81-run routed laboratory dataset (`results/full-lab/manifest.json`, `summary.csv`, `runs.csv`, and `plots/*.png`) and updated `README.md`, `docs/TECHNICAL_REPORT.md`, `docs/REQUIREMENTS_CHECKLIST.md`, `docs/EVIDENCE_GUIDE.md`, and this disclosure. | Every reported table value, RTT validation figure, CPU average, wire ratio, and plot observation was computed directly from the existing `results/full-lab/` files on disk; no benchmark values were modified or fabricated. |
| Tests | Checked the automated test suite across `tests/`. | Verified **123 automated test cases** across 5 test modules (`test_protocol.py`, `test_security.py`, `test_pcap.py`, `test_integration.py`, `test_benchmark.py`). |

## Evidence and Academic-Integrity Boundaries

- All 81 routed laboratory benchmark runs (`results/full-lab/`) were executed externally on a privileged Linux/WSL2 host (`2026-11-14`) prior to the documentation and UI overhaul; the assistant did not fabricate or alter any benchmark numbers or plots.
- TLS key logs, private keys, E2E identities, trust stores, and credentials are never sent to external services or committed to publication archives.
- The submitting author(s) remain responsible for reviewing code, documentation, and any additional interactive Wireshark screenshots included in the final submission bundle.
