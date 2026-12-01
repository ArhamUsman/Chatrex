"""NiceGUI cryptographic security console for the ChatreX chat client.

Importing this module only defines the web page. Run it as a script to start
NiceGUI; relay connections are created independently for each browser page
and the dashboard never starts or acts as a relay server.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import queue
import re
import socket
import ssl
import sys
import weakref
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

from nicegui import app, ui

from chatrex.client import ChatClient, ChatClientError, SetupTiming, TrustError
from chatrex.protocol import (
    Mode,
    PROTOCOL_VERSION,
    validate_room_code,
    validate_room_name,
    validate_username,
)
from chatrex.security import Identity, TrustStore


ROOT = Path(__file__).resolve().parent
USER_DATA = ROOT / "user_data"
CA_FILE = ROOT / "certs" / "ca.crt"
DEFAULT_RELAY_HOST = "10.0.3.10"
MAX_MESSAGE_BYTES = 65_536
MAX_DISPLAYED_MESSAGES = 500


@dataclass(frozen=True)
class ModeSpec:
    """Declarative metadata and honest trust boundaries for each mode."""

    mode: Mode
    short_label: str
    full_label: str
    tagline: str
    default_port: int
    icon: str
    theme_class: str
    accent_hex: str
    button_color: str
    cta_verb: str
    wire_badge: str
    hop_network: tuple[str, str]   # (status pill, tone)
    hop_relay: tuple[str, str]     # (status pill, tone)
    network_sees: str
    relay_sees: str
    trust_model: str
    caveat: str


MODE_SPECS: dict[Mode, ModeSpec] = {
    Mode.E2E: ModeSpec(
        mode=Mode.E2E,
        short_label="TLS 1.3 + E2E",
        full_label="TLS 1.3 + X25519 E2E",
        tagline="Per-recipient NaCl Box over TLS 1.3",
        default_port=8443,
        icon="verified_user",
        theme_class="tone-e2e",
        accent_hex="#10b981",
        button_color="positive",
        cta_verb="E2E room",
        wire_badge="E2E",
        hop_network=("TLS 1.3 Encrypted", "good"),
        hop_relay=("Opaque Ciphertext", "good"),
        network_sees=(
            "IP/port metadata, packet timing, and encrypted TLS 1.3 record sizes only."
        ),
        relay_sees=(
            "Room registration credentials, usernames, public keys, membership, "
            "recipients, message IDs, nonces, ciphertext lengths, and timing — "
            "never verified message plaintext."
        ),
        trust_model=(
            "CA (certs/ca.crt) authenticates relay; X25519 peers require explicit "
            "out-of-band SHA-256 fingerprint verification (room-scoped pin, no TOFU)."
        ),
        caveat=(
            "Static X25519 keys provide no E2E forward secrecy; relay-visible "
            "metadata remains."
        ),
    ),
    Mode.TLS: ModeSpec(
        mode=Mode.TLS,
        short_label="TLS 1.3",
        full_label="TLS 1.3 Transport",
        tagline="Encrypted transit, relay-readable",
        default_port=8443,
        icon="lock",
        theme_class="tone-tls",
        accent_hex="#38bdf8",
        button_color="info",
        cta_verb="TLS room",
        wire_badge="TLS",
        hop_network=("TLS 1.3 Encrypted", "info"),
        hop_relay=("Plaintext at Relay", "warn"),
        network_sees=(
            "IP/port metadata, packet timing, and encrypted TLS 1.3 record sizes only."
        ),
        relay_sees=(
            "Terminates TLS 1.3 and can read room credentials, metadata, and all "
            "message plaintext."
        ),
        trust_model=(
            "Local CA (certs/ca.crt) authenticates the relay server. No per-user "
            "end-to-end keys or peer fingerprints."
        ),
        caveat=(
            "Transport security protects against network observers, not a curious "
            "or compromised relay."
        ),
    ),
    Mode.PLAINTEXT: ModeSpec(
        mode=Mode.PLAINTEXT,
        short_label="Plaintext",
        full_label="INSECURE Plaintext",
        tagline="Unencrypted baseline · lab use only",
        default_port=8080,
        icon="gpp_bad",
        theme_class="tone-plain",
        accent_hex="#f43f5e",
        button_color="negative",
        cta_verb="INSECURE plaintext room",
        wire_badge="PLAIN",
        hop_network=("EXPOSED Cleartext", "bad"),
        hop_relay=("EXPOSED Cleartext", "bad"),
        network_sees=(
            "Full cleartext: room credentials, usernames, membership, and every "
            "message can be read or modified in transit."
        ),
        relay_sees=(
            "Full cleartext visibility and control over all room credentials and "
            "messages."
        ),
        trust_model=(
            "None. Intentionally insecure baseline provided strictly for isolated "
            "protocol and performance comparisons."
        ),
        caveat=(
            "Never use sensitive passwords or real data in plaintext mode."
        ),
    ),
}

MODE_ORDER = (Mode.E2E, Mode.TLS, Mode.PLAINTEXT)


DASHBOARD_CSS = r"""
:root {
    --cx-bg: #090b0f;
    --cx-surface: #10131a;
    --cx-surface-2: #151923;
    --cx-well: #0c0f15;
    --cx-border: rgba(226, 232, 240, 0.09);
    --cx-border-strong: rgba(226, 232, 240, 0.17);
    --cx-text: #edf1f7;
    --cx-text-2: #a5b1c2;
    --cx-muted: #6e7b8f;

    --cx-e2e: #10b981;
    --cx-e2e-soft: rgba(16, 185, 129, 0.11);
    --cx-e2e-line: rgba(16, 185, 129, 0.34);

    --cx-tls: #38bdf8;
    --cx-tls-soft: rgba(56, 189, 248, 0.11);
    --cx-tls-line: rgba(56, 189, 248, 0.34);

    --cx-warn: #f59e0b;
    --cx-warn-soft: rgba(245, 158, 11, 0.11);
    --cx-warn-line: rgba(245, 158, 11, 0.34);

    --cx-bad: #f43f5e;
    --cx-bad-soft: rgba(244, 63, 94, 0.11);
    --cx-bad-line: rgba(244, 63, 94, 0.36);

    --cx-mono: "JetBrains Mono", "IBM Plex Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --cx-sans: "Inter", "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}

*, *::before, *::after { box-sizing: border-box; }

body {
    margin: 0;
    background: var(--cx-bg);
    color: var(--cx-text);
    font-family: var(--cx-sans);
    -webkit-font-smoothing: antialiased;
}

.nicegui-content {
    width: 100% !important;
    max-width: none !important;
    align-items: stretch !important;
    padding: 0 !important;
    gap: 0 !important;
}

/* ---------- Shell & Topbar ---------- */

.cx-shell {
    width: 100%;
    min-height: 100vh;
    min-height: 100dvh;
    display: flex;
    flex-direction: column;
    background-color: var(--cx-bg);
    background-image:
        radial-gradient(ellipse 80% 42% at 50% -12%, rgba(56, 189, 248, 0.08), transparent 70%),
        linear-gradient(rgba(255, 255, 255, 0.022) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255, 255, 255, 0.022) 1px, transparent 1px);
    background-size: 100% 100%, 32px 32px, 32px 32px;
}

.cx-shell.chat-active {
    height: 100vh;
    height: 100dvh;
    min-height: 0;
    overflow: hidden;
    background-image: none;
}

.cx-topbar {
    flex: 0 0 auto;
    width: 100%;
    min-height: 58px;
    padding: 0 22px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    border-bottom: 1px solid var(--cx-border);
    background: rgba(16, 19, 26, 0.92);
    backdrop-filter: blur(10px);
    z-index: 20;
}

.cx-brand {
    display: flex;
    align-items: center;
    gap: 11px;
    min-width: 0;
}

.cx-brand-mark {
    width: 32px;
    height: 32px;
    flex: 0 0 auto;
    display: grid;
    place-items: center;
    border-radius: 8px;
    border: 1px solid rgba(255, 255, 255, 0.14);
    background: linear-gradient(155deg, #1b2230, #10131a);
    color: #e2e8f0;
}

.cx-brand-name {
    font-family: var(--cx-mono);
    font-size: 14px;
    font-weight: 700;
    letter-spacing: 0.18em;
    color: var(--cx-text);
    line-height: 1;
}

.cx-proto-tag {
    font-family: var(--cx-mono);
    font-size: 10px;
    font-weight: 600;
    color: var(--cx-muted);
    padding: 2px 6px;
    border-radius: 4px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
}

.cx-topbar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    justify-content: flex-end;
}

/* ---------- Chips & Pills ---------- */

.cx-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 6px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
    color: var(--cx-text-2);
    font-family: var(--cx-mono);
    font-size: 11px;
    font-weight: 500;
    line-height: 1.3;
    white-space: nowrap;
}

.cx-chip.tone-e2e, .cx-chip.good {
    color: #6ee7b7;
    border-color: var(--cx-e2e-line);
    background: var(--cx-e2e-soft);
}
.cx-chip.tone-tls, .cx-chip.info {
    color: #7dd3fc;
    border-color: var(--cx-tls-line);
    background: var(--cx-tls-soft);
}
.cx-chip.warn {
    color: #fcd34d;
    border-color: var(--cx-warn-line);
    background: var(--cx-warn-soft);
}
.cx-chip.tone-plain, .cx-chip.bad {
    color: #fda4af;
    border-color: var(--cx-bad-line);
    background: var(--cx-bad-soft);
}

.cx-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    display: inline-block;
    flex: 0 0 auto;
}
.cx-dot.good { background: var(--cx-e2e); box-shadow: 0 0 8px rgba(16, 185, 129, 0.55); }
.cx-dot.info { background: var(--cx-tls); }
.cx-dot.warn { background: var(--cx-warn); }
.cx-dot.bad  { background: var(--cx-bad); }

/* ---------- Workspace container ---------- */

.cx-workspace {
    width: 100%;
    flex: 1 1 auto;
    display: flex;
    flex-direction: column;
    min-height: 0;
}

.cx-workspace.chat-active {
    flex: 1 1 0;
    min-height: 0;
    overflow: hidden;
}

/* ---------- Lobby ---------- */

.cx-lobby-wrap {
    width: 100%;
    max-width: 1240px;
    margin: 0 auto;
    padding: 34px 24px 48px;
    display: grid;
    grid-template-columns: minmax(0, 1.18fr) minmax(330px, 0.82fr);
    gap: 24px;
    align-items: start;
}

.cx-card {
    border: 1px solid var(--cx-border);
    border-radius: 14px;
    background: var(--cx-surface);
    padding: 24px;
}

.cx-card-tight {
    border: 1px solid var(--cx-border);
    border-radius: 12px;
    background: var(--cx-surface);
    padding: 16px;
}

.cx-eyebrow {
    font-family: var(--cx-mono);
    font-size: 10px;
    font-weight: 650;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--cx-muted);
}

.cx-h2 {
    font-size: 20px;
    font-weight: 680;
    letter-spacing: -0.025em;
    color: var(--cx-text);
    line-height: 1.25;
}

.cx-subcopy {
    font-size: 13px;
    line-height: 1.55;
    color: var(--cx-text-2);
}

/* Mode selector cards */
.cx-mode-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
    margin-top: 10px;
}

.cx-mode-card {
    cursor: pointer;
    padding: 13px 13px 12px;
    border-radius: 10px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
    transition: border-color 140ms ease, background-color 140ms ease, transform 140ms ease;
    display: flex;
    flex-direction: column;
    gap: 6px;
    user-select: none;
}

.cx-mode-card:hover {
    border-color: var(--cx-border-strong);
    background: #121620;
}

.cx-mode-card.active.tone-e2e {
    border-color: var(--cx-e2e-line);
    background: linear-gradient(180deg, rgba(16, 185, 129, 0.13), rgba(16, 185, 129, 0.04));
    box-shadow: inset 0 1px 0 rgba(16, 185, 129, 0.25);
}

.cx-mode-card.active.tone-tls {
    border-color: var(--cx-tls-line);
    background: linear-gradient(180deg, rgba(56, 189, 248, 0.13), rgba(56, 189, 248, 0.04));
    box-shadow: inset 0 1px 0 rgba(56, 189, 248, 0.25);
}

.cx-mode-card.active.tone-plain {
    border-color: var(--cx-bad-line);
    background: linear-gradient(180deg, rgba(244, 63, 94, 0.14), rgba(244, 63, 94, 0.05));
    box-shadow: inset 0 1px 0 rgba(244, 63, 94, 0.28);
}

.cx-mode-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
}

.cx-mode-card-title {
    font-size: 13px;
    font-weight: 680;
    color: var(--cx-text);
    line-height: 1.25;
}

.cx-mode-card-port {
    font-family: var(--cx-mono);
    font-size: 10px;
    color: var(--cx-muted);
    padding: 1px 5px;
    border-radius: 4px;
    background: rgba(255, 255, 255, 0.04);
    border: 1px solid var(--cx-border);
}

.cx-mode-card-desc {
    font-size: 11px;
    line-height: 1.45;
    color: var(--cx-text-2);
}

/* Segmented tabs */
.cx-seg-bar {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 4px;
    padding: 4px;
    border-radius: 9px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
}

.cx-seg-btn,
.cx-seg-btn .q-btn__content,
.cx-seg-btn .q-icon {
    color: var(--cx-text-2) !important;
}
.cx-seg-btn {
    border-radius: 6px !important;
    font-size: 12px !important;
    font-weight: 600 !important;
    min-height: 34px !important;
}
.cx-seg-btn.active {
    background: var(--cx-surface-2) !important;
    box-shadow: inset 0 0 0 1px var(--cx-border-strong);
}
.cx-seg-btn.active,
.cx-seg-btn.active .q-btn__content,
.cx-seg-btn.active .q-icon {
    color: var(--cx-text) !important;
}
.cx-ghost-btn,
.cx-ghost-btn .q-btn__content,
.cx-ghost-btn .q-icon {
    color: var(--cx-text-2) !important;
}
.cx-ghost-btn:hover,
.cx-ghost-btn:hover .q-btn__content,
.cx-ghost-btn:hover .q-icon {
    color: var(--cx-text) !important;
}
/* Keep NiceGUI toast notifications above the chat composer bar */
.q-notifications__list--bottom {
    bottom: 84px !important;
}

/* Inputs */
.cx-field .q-field__control {
    background: var(--cx-well) !important;
    border-radius: 8px !important;
    color: var(--cx-text) !important;
}
.cx-field .q-field__control::before {
    border-color: var(--cx-border) !important;
}
.cx-field:hover .q-field__control::before {
    border-color: var(--cx-border-strong) !important;
}
.cx-field .q-field__label {
    color: var(--cx-muted) !important;
    font-size: 12px !important;
}
.cx-field .q-field__native,
.cx-field .q-field__input {
    color: var(--cx-text) !important;
    font-size: 13px !important;
}
.cx-mono-input .q-field__native {
    font-family: var(--cx-mono) !important;
    letter-spacing: 0.14em;
}

.cx-form-grid-2 {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: 12px;
}

.cx-primary-cta {
    width: 100%;
    min-height: 42px;
    border-radius: 9px !important;
    font-weight: 680 !important;
    letter-spacing: 0.01em !important;
}

/* Lobby Threat Model Inspector */
.cx-hop-chain {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 14px;
    padding: 14px;
    border-radius: 10px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
}

.cx-hop-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 10px;
    border-radius: 7px;
    background: var(--cx-surface);
    border: 1px solid var(--cx-border);
}

.cx-hop-node {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    font-weight: 600;
    color: var(--cx-text);
}

.cx-hop-arrow {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    color: var(--cx-muted);
    font-family: var(--cx-mono);
    font-size: 10px;
    padding: 1px 0;
}

.cx-boundary-item {
    width: 100%;
    padding: 11px 12px;
    border-radius: 9px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
}

.cx-boundary-title {
    font-family: var(--cx-mono);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--cx-muted);
    margin-bottom: 4px;
}

.cx-boundary-body {
    font-size: 12px;
    line-height: 1.55;
    color: var(--cx-text-2);
}

.cx-caveat-box {
    width: 100%;
    display: flex;
    align-items: flex-start;
    gap: 9px;
    padding: 11px 12px;
    border-radius: 9px;
    border: 1px solid var(--cx-border);
    background: rgba(255, 255, 255, 0.02);
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--cx-text-2);
}

.cx-caveat-box.bad {
    border-color: var(--cx-bad-line);
    background: var(--cx-bad-soft);
    color: #fecdd3;
}

/* ---------- Connected Chat Workspace ---------- */

.cx-chat-shell {
    flex: 1 1 0;
    min-height: 0;
    display: grid;
    grid-template-columns: minmax(0, 1fr) 392px;
    width: 100%;
    overflow: hidden;
}

.cx-stage {
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
    border-right: 1px solid var(--cx-border);
    background: var(--cx-bg);
}

/* Mode / Trust Banner */
.cx-ribbon {
    flex: 0 0 auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 9px 18px;
    border-bottom: 1px solid var(--cx-border);
    font-size: 12px;
    line-height: 1.45;
}
.cx-ribbon.good {
    background: rgba(16, 185, 129, 0.08);
    border-bottom-color: rgba(16, 185, 129, 0.24);
    color: #a7f3d0;
}
.cx-ribbon.info {
    background: rgba(56, 189, 248, 0.08);
    border-bottom-color: rgba(56, 189, 248, 0.24);
    color: #bae6fd;
}
.cx-ribbon.warn {
    background: rgba(245, 158, 11, 0.09);
    border-bottom-color: rgba(245, 158, 11, 0.28);
    color: #fde68a;
}
.cx-ribbon.bad {
    background: rgba(244, 63, 94, 0.11);
    border-bottom-color: rgba(244, 63, 94, 0.32);
    color: #fecdd3;
}

/* Room Code Box */
.cx-code-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 3px 6px 3px 10px;
    border-radius: 7px;
    border: 1px solid var(--cx-border-strong);
    background: var(--cx-well);
}
.cx-code-digits {
    font-family: var(--cx-mono);
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.16em;
    color: var(--cx-text);
}

/* Message Stream */
.cx-stream-scroll {
    flex: 1 1 0;
    min-height: 0;
    width: 100%;
}
.cx-stream-scroll .q-scrollarea__content {
    width: 100% !important;
    min-height: 100%;
}

.cx-stream-inner {
    width: 100%;
    max-width: 900px;
    margin: 0 auto;
    padding: 20px 22px 24px;
    display: flex;
    flex-direction: column;
    min-height: 100%;
}

.cx-empty-stage {
    margin: auto;
    width: 100%;
    max-width: 480px;
    padding: 26px 24px;
    border-radius: 14px;
    border: 1px dashed var(--cx-border-strong);
    background: rgba(16, 19, 26, 0.55);
    text-align: left;
}

.cx-step-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 8px 10px;
    border-radius: 8px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
    font-size: 12px;
    color: var(--cx-text-2);
}
.cx-step-row.done {
    border-color: var(--cx-e2e-line);
    background: var(--cx-e2e-soft);
    color: #a7f3d0;
}

/* Messages */
.cx-msg-row {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    width: 100%;
    margin-bottom: 12px;
}
.cx-msg-row.own {
    justify-content: flex-end;
}

.cx-avatar {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    display: grid;
    place-items: center;
    flex: 0 0 auto;
    font-family: var(--cx-mono);
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    border: 1px solid var(--cx-border-strong);
    background: var(--cx-surface-2);
    color: var(--cx-text-2);
}
.cx-avatar.verified {
    border-color: var(--cx-e2e-line);
    background: var(--cx-e2e-soft);
    color: #6ee7b7;
}
.cx-avatar.unverified {
    border-color: var(--cx-warn-line);
    background: var(--cx-warn-soft);
    color: #fcd34d;
}

.cx-msg-col {
    max-width: min(76%, 640px);
    min-width: 0;
    display: flex;
    flex-direction: column;
}
.cx-msg-row.own .cx-msg-col {
    align-items: flex-end;
}

.cx-msg-meta {
    display: flex;
    align-items: center;
    gap: 7px;
    margin: 0 4px 4px;
    font-size: 11px;
    color: var(--cx-muted);
}
.cx-msg-sender {
    font-weight: 650;
    color: var(--cx-text-2);
}
.cx-msg-time {
    font-family: var(--cx-mono);
    font-size: 10px;
}
.cx-msg-tag {
    font-family: var(--cx-mono);
    font-size: 9.5px;
    font-weight: 650;
    padding: 1px 5px;
    border-radius: 4px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
    color: var(--cx-muted);
}
.cx-msg-tag.e2e { color: #6ee7b7; border-color: var(--cx-e2e-line); background: var(--cx-e2e-soft); }
.cx-msg-tag.tls { color: #7dd3fc; border-color: var(--cx-tls-line); background: var(--cx-tls-soft); }
.cx-msg-tag.plain { color: #fda4af; border-color: var(--cx-bad-line); background: var(--cx-bad-soft); }

.cx-bubble {
    padding: 10px 14px;
    border-radius: 12px 12px 12px 4px;
    border: 1px solid var(--cx-border-strong);
    background: var(--cx-surface-2);
    color: var(--cx-text);
    font-size: 13.5px;
    line-height: 1.55;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
}
.cx-msg-row.own .cx-bubble {
    border-radius: 12px 12px 4px 12px;
    background: #1a2433;
    border-color: rgba(148, 163, 184, 0.24);
}
.cx-msg-row.own .cx-bubble.tone-e2e {
    background: rgba(16, 185, 129, 0.14);
    border-color: rgba(16, 185, 129, 0.34);
    color: #ecfdf5;
}
.cx-msg-row.own .cx-bubble.tone-tls {
    background: rgba(56, 189, 248, 0.13);
    border-color: rgba(56, 189, 248, 0.34);
    color: #f0f9ff;
}
.cx-msg-row.own .cx-bubble.tone-plain {
    background: rgba(244, 63, 94, 0.13);
    border-color: rgba(244, 63, 94, 0.34);
    color: #fff1f2;
}

.cx-sys-pill {
    align-self: center;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 11px;
    margin: 6px 0 12px;
    border-radius: 999px;
    border: 1px solid var(--cx-border);
    background: var(--cx-surface);
    color: var(--cx-text-2);
    font-size: 11px;
    line-height: 1.4;
    max-width: 90%;
}
.cx-sys-pill.verify { border-color: var(--cx-e2e-line); color: #a7f3d0; background: var(--cx-e2e-soft); }
.cx-sys-pill.warn   { border-color: var(--cx-warn-line); color: #fde68a; background: var(--cx-warn-soft); }
.cx-sys-pill.error  { border-color: var(--cx-bad-line); color: #fecdd3; background: var(--cx-bad-soft); }

/* Composer */
.cx-composer {
    flex: 0 0 auto;
    padding: 12px 18px 14px;
    border-top: 1px solid var(--cx-border);
    background: var(--cx-surface);
}

.cx-composer-inner {
    width: 100%;
    max-width: 900px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.cx-target-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
}

.cx-target-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
}

.cx-target-chip {
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: 6px;
    border: 1px solid var(--cx-border);
    background: var(--cx-well);
    color: var(--cx-text-2);
    font-size: 11px;
    font-weight: 550;
    user-select: none;
    transition: border-color 120ms ease, background-color 120ms ease;
}
.cx-target-chip:hover {
    border-color: var(--cx-border-strong);
    color: var(--cx-text);
}
.cx-target-chip.active {
    border-color: rgba(226, 232, 240, 0.34);
    background: var(--cx-surface-2);
    color: var(--cx-text);
}

.cx-byte-counter {
    font-family: var(--cx-mono);
    font-size: 10.5px;
    color: var(--cx-muted);
    white-space: nowrap;
}
.cx-byte-counter.warn { color: var(--cx-warn); }
.cx-byte-counter.bad  { color: var(--cx-bad); font-weight: 700; }

.cx-composer-row {
    display: flex;
    align-items: flex-end;
    gap: 9px;
    width: 100%;
}

.cx-composer-input .q-field__control {
    min-height: 42px !important;
    max-height: 150px;
    overflow-y: auto;
}

.cx-send-btn {
    min-height: 42px;
    min-width: 96px;
    border-radius: 8px !important;
    font-weight: 650 !important;
    flex: 0 0 auto;
}

/* ---------- Right Inspector Sidebar ---------- */

.cx-inspector {
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
    background: var(--cx-surface);
    overflow: hidden;
}

.cx-inspector-tabs {
    flex: 0 0 auto;
    padding: 12px 14px 10px;
    border-bottom: 1px solid var(--cx-border);
}

.cx-inspector-scroll {
    flex: 1 1 0;
    min-height: 0;
    overflow-y: auto;
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    scrollbar-gutter: stable;
}

.cx-side-section {
    border: 1px solid var(--cx-border);
    border-radius: 11px;
    background: var(--cx-well);
    padding: 13px;
}

.cx-side-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 10px;
}

/* 4x4 Fingerprint Verification Grid */
.cx-fp-box {
    margin-top: 9px;
    padding: 10px;
    border-radius: 8px;
    border: 1px solid var(--cx-border);
    background: #080a0e;
}

.cx-fp-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 7px;
}

.cx-fp-algo {
    font-family: var(--cx-mono);
    font-size: 9.5px;
    font-weight: 700;
    letter-spacing: 0.12em;
    color: var(--cx-muted);
}

.cx-fp-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 5px;
    user-select: all;
}

.cx-fp-cell {
    font-family: var(--cx-mono);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-align: center;
    padding: 4px 2px;
    border-radius: 4px;
    background: rgba(255, 255, 255, 0.03);
    border: 1px solid rgba(255, 255, 255, 0.05);
    color: #dbe4f0;
}

.cx-fp-cell.match {
    background: var(--cx-e2e-soft);
    border-color: var(--cx-e2e-line);
    color: #6ee7b7;
}

.cx-fp-cell.mismatch {
    background: var(--cx-bad-soft);
    border-color: var(--cx-bad-line);
    color: #fda4af;
}

.cx-fp-raw {
    font-family: var(--cx-mono);
    font-size: 10px;
    line-height: 1.65;
    color: #cbd5e1;
    word-break: break-all;
    user-select: all;
}

/* Peer Cards */
.cx-peer-card {
    border: 1px solid var(--cx-border);
    border-radius: 10px;
    background: var(--cx-surface);
    padding: 12px;
    margin-bottom: 10px;
}
.cx-peer-card:last-child { margin-bottom: 0; }
.cx-peer-card.unverified {
    border-color: var(--cx-warn-line);
}
.cx-peer-card.verified {
    border-color: rgba(16, 185, 129, 0.24);
}

/* Telemetry KV & Timing Bars */
.cx-kv-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px;
    padding: 6px 0;
    border-bottom: 1px solid rgba(226, 232, 240, 0.05);
    font-size: 11.5px;
}
.cx-kv-row:last-child { border-bottom: none; }
.cx-kv-key { color: var(--cx-muted); flex: 0 0 auto; }
.cx-kv-val {
    font-family: var(--cx-mono);
    font-size: 11px;
    color: var(--cx-text);
    text-align: right;
    overflow-wrap: anywhere;
}

.cx-bar-track {
    width: 100%;
    height: 5px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.06);
    overflow: hidden;
    margin-top: 4px;
}
.cx-bar-fill {
    height: 100%;
    border-radius: 999px;
    background: var(--cx-tls);
}
.cx-bar-fill.e2e { background: var(--cx-e2e); }
.cx-bar-fill.warn { background: var(--cx-warn); }

/* ---------- Responsive ---------- */

@media (max-width: 1060px) {
    .cx-lobby-wrap {
        grid-template-columns: 1fr;
        padding: 20px 16px 36px;
    }
    .cx-shell.chat-active {
        height: auto;
        min-height: 100vh;
        min-height: 100dvh;
        overflow: visible;
    }
    .cx-workspace.chat-active {
        overflow: visible;
    }
    .cx-chat-shell {
        grid-template-columns: 1fr;
        overflow: visible;
    }
    .cx-stage {
        border-right: none;
        border-bottom: 1px solid var(--cx-border);
        height: calc(100vh - 64px);
        height: calc(100dvh - 64px);
        min-height: 480px;
    }
    .cx-inspector {
        overflow: visible;
    }
    .cx-inspector-scroll {
        overflow: visible;
    }
}

@media (max-width: 680px) {
    .cx-topbar { padding: 8px 14px; }
    .cx-mode-grid { grid-template-columns: 1fr; }
    .cx-form-grid-2 { grid-template-columns: 1fr; }
    .cx-card { padding: 18px 15px; }
    .cx-stream-inner { padding: 14px 12px 18px; }
    .cx-msg-col { max-width: 88%; }
    .cx-composer { padding: 10px 12px; }
    .cx-send-btn { min-width: 48px; }
}
"""


@dataclass
class DisplayMessage:
    """A safe, already-decoded message rendered on the UI thread."""

    sender: str
    text: str
    time: str
    own: bool = False
    system: bool = False
    system_kind: str = "info"
    recipient: str | None = None
    mode: Mode | None = None


@dataclass(frozen=True)
class SessionTelemetry:
    """Thread-safe snapshot of connection crypto & setup timings."""

    relay_host: str
    relay_port: int
    mode: Mode
    tls_version: str | None
    cipher_name: str | None
    cipher_bits: int | None
    session_reused: bool | None
    setup_timing: SetupTiming | None


def _now() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _normalized_relay_host(value: str | None, fallback: str) -> str:
    """Validate IPv4/DNS relay names supported by ChatClient's AF_INET socket."""

    host = (value or "").strip() or fallback
    if not host or len(host) > 253 or host != host.strip():
        raise ValueError("invalid relay host")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise ValueError("invalid relay host")
    labels = host.split(".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("invalid relay host")
    if any(label.startswith("-") or label.endswith("-") for label in labels):
        raise ValueError("invalid relay host")
    return host


def _parse_optional_port(value: str | None) -> int | None:
    raw = (value or "").strip()
    if not raw:
        return None
    port = int(raw)
    if not 1 <= port <= 65_535:
        raise ValueError("port must be between 1 and 65535")
    return port


def _split_fingerprint(fp: str) -> tuple[str, list[str]]:
    """Split 'SHA256:XXXX:...:XXXX' into prefix and 16 uppercase 4-hex groups."""

    parts = fp.split(":")
    if len(parts) == 17 and parts[0] == "SHA256":
        return parts[0], parts[1:]
    return "FINGERPRINT", []


def _normalize_pasted_fingerprint(value: str) -> str:
    """Normalize pasted fingerprint spacing/case while preserving strict structure."""

    cleaned = re.sub(r"\s+", "", (value or "").strip()).upper()
    if not cleaned:
        return ""
    if cleaned.startswith("SHA256:"):
        return cleaned
    # Support pasting 16 colon-separated hex groups without the SHA256: prefix.
    if re.fullmatch(r"[0-9A-F]{4}(:[0-9A-F]{4}){15}", cleaned):
        return f"SHA256:{cleaned}"
    # Support pasting 64 raw hex chars.
    if re.fullmatch(r"[0-9A-F]{64}", cleaned):
        groups = [cleaned[i : i + 4] for i in range(0, 64, 4)]
        return "SHA256:" + ":".join(groups)
    return cleaned


def _format_room_code(code: str | None) -> str:
    if not code or len(code) != 6:
        return "------"
    return f"{code[:3]} {code[3:]}"


def _initials(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]", "", name)
    return (cleaned[:2] or "?").upper()


def _capture_telemetry(client: ChatClient, relay_host: str) -> SessionTelemetry:
    """Snapshot TLS socket metadata and setup timing once right after connect."""

    spec = MODE_SPECS[client.mode]
    port = client.port if client.port is not None else spec.default_port
    tls_version: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    session_reused: bool | None = None

    sock = client.socket
    if isinstance(sock, ssl.SSLSocket):
        try:
            tls_version = sock.version()
        except Exception:
            tls_version = None
        try:
            cipher = sock.cipher()
            if cipher is not None:
                cipher_name = str(cipher[0])
                cipher_bits = int(cipher[2]) if cipher[2] is not None else None
        except Exception:
            pass
        session_reused = getattr(sock, "session_reused", None)

    return SessionTelemetry(
        relay_host=relay_host,
        relay_port=port,
        mode=client.mode,
        tls_version=tls_version,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        session_reused=session_reused,
        setup_timing=client.setup_timing,
    )


def _close_client(client: ChatClient) -> None:
    """Best-effort shutdown without emitting secrets or raising into the UI."""

    try:
        client.close()
    except Exception:
        pass
    finally:
        client.password = ""


class DashboardController:
    """Own exactly one ChatClient and all UI state for one NiceGUI page."""

    def __init__(self, default_relay_host: str):
        self.default_relay_host = default_relay_host
        self.client: ChatClient | None = None
        self.telemetry: SessionTelemetry | None = None
        self.status = "idle"  # idle | connected | disconnected | closed
        self.form_mode = Mode.E2E
        self.form_action = "create"  # create | join
        self.show_advanced_port = False

        self.messages: list[DisplayMessage] = []
        self.peer_names: set[str] = set()
        self.selected_recipient: str | None = None  # None = all peers / broadcast
        self.inspector_tab = "trust"  # trust | telemetry
        self.own_fp_expanded = True
        self.verified_fp_expanded: set[str] = set()
        self.peer_paste_values: dict[str, str] = {}

        self.events: queue.Queue[tuple[int, dict[str, Any]]] = queue.Queue()
        self.generation = 0
        self.busy = False
        self.send_in_flight = False

        # Form values preserved across mode/tab refreshes (passwords never preserved)
        self.draft_username = ""
        self.draft_relay_host = default_relay_host
        self.draft_custom_port = ""
        self.draft_room_name = ""
        self.draft_room_code = ""

        # Live widget refs
        self.shell_element: Any = None
        self.workspace_element: Any = None
        self.action_buttons: list[Any] = []
        self.busy_row: Any = None
        self.busy_label: Any = None
        self.username_input: Any = None
        self.server_input: Any = None
        self.port_input: Any = None
        self.room_name_input: Any = None
        self.room_code_input: Any = None
        self.create_password_input: Any = None
        self.join_password_input: Any = None
        self.message_input: Any = None
        self.send_button: Any = None
        self.byte_counter_label: Any = None

    def build(self) -> None:
        ui.colors(
            primary="#38bdf8",
            secondary="#151923",
            positive="#10b981",
            info="#38bdf8",
            warning="#f59e0b",
            negative="#f43f5e",
        )
        ui.dark_mode().enable()
        ui.add_css(DASHBOARD_CSS)

        with ui.element("div").classes("cx-shell") as self.shell_element:
            self.render_topbar()
            with ui.element("main").classes("cx-workspace") as self.workspace_element:
                self.render_workspace()

        _ACTIVE_CONTROLLERS.add(self)
        # Listener callbacks only enqueue; all UI updates occur on the page thread.
        ui.timer(0.12, self._poll_events)
        ui.context.client.on_disconnect(self._page_disconnected)

    # ------------------------------------------------------------------ Topbar

    @ui.refreshable
    def render_topbar(self) -> None:
        in_room = self.status in {"connected", "disconnected"} and self.client is not None
        with ui.element("header").classes("cx-topbar"):
            with ui.element("div").classes("cx-brand"):
                with ui.element("div").classes("cx-brand-mark"):
                    ui.icon("shield", size="18px")
                ui.label("CHATREX").classes("cx-brand-name")
                ui.label(f"v{PROTOCOL_VERSION}").classes("cx-proto-tag")

                if in_room and self.client is not None:
                    ui.label("/").classes("text-slate-600 font-mono text-xs")
                    ui.label(self.client.room_name or "Room").classes(
                        "text-sm font-semibold text-slate-100 truncate max-w-[240px]"
                    )

            with ui.element("div").classes("cx-topbar-right"):
                if in_room and self.client is not None:
                    spec = MODE_SPECS[self.client.mode]
                    connected = self.status == "connected"
                    with ui.element("div").classes(f"cx-chip {spec.theme_class}"):
                        ui.icon(spec.icon, size="14px")
                        ui.label(spec.full_label)

                    with ui.element("div").classes(
                        "cx-chip " + ("good" if connected else "bad")
                    ):
                        ui.element("span").classes(
                            "cx-dot " + ("good" if connected else "bad")
                        )
                        ui.label("CONNECTED" if connected else "DISCONNECTED")

                    code = self.client.room_code or ""
                    with ui.element("div").classes("cx-code-pill"):
                        ui.label("CODE").classes("cx-eyebrow")
                        ui.label(_format_room_code(code)).classes("cx-code-digits")
                        ui.button(
                            icon="content_copy",
                            on_click=lambda c=code: self._copy_text(c, "Room code"),
                        ).props("flat round dense size=xs").classes("text-slate-300")

                    ui.button(
                        "Leave",
                        icon="logout",
                        on_click=self._leave,
                    ).props("flat dense no-caps").classes(
                        "text-rose-300 text-xs font-semibold px-2"
                    )
                else:
                    ca_ok = CA_FILE.is_file()
                    with ui.element("div").classes(
                        "cx-chip " + ("good" if ca_ok else "bad")
                    ):
                        ui.icon(
                            "verified" if ca_ok else "error_outline", size="14px"
                        )
                        ui.label("CA certs/ca.crt" if ca_ok else "CA missing")

                    with ui.element("div").classes("cx-chip"):
                        ui.icon("dns", size="14px")
                        ui.label(f"Relay {self.default_relay_host}")

                    with ui.element("div").classes("cx-chip"):
                        ui.icon("terminal", size="14px")
                        ui.label("External relay only")

    # --------------------------------------------------------------- Workspace

    @ui.refreshable
    def render_workspace(self) -> None:
        if self.status in {"connected", "disconnected"} and self.client is not None:
            self._render_chat()
        else:
            self._render_lobby()

    # ------------------------------------------------------------------- Lobby

    def _render_lobby(self) -> None:
        self.shell_element.classes(remove="chat-active")
        self.workspace_element.classes(remove="chat-active")
        self.message_input = None
        self.send_button = None
        self.byte_counter_label = None
        self.action_buttons = []
        self.busy_row = None
        self.busy_label = None

        with ui.element("div").classes("cx-lobby-wrap"):
            # Left column: Session Configuration & Room Access
            with ui.element("section").classes("cx-card"):
                ui.label("Session setup").classes("cx-eyebrow")
                ui.label("Connect to a ChatreX room").classes("cx-h2 mt-1")
                ui.label(
                    "Select a security mode, identify yourself, then create a new "
                    "room or join an existing six-digit code."
                ).classes("cx-subcopy mt-1")

                # 1. Interactive 3-tier mode cards
                ui.label("1. Security mode").classes("cx-eyebrow mt-5")
                self.render_mode_selector()

                # 2. Identity & Relay
                ui.label("2. Identity & relay").classes("cx-eyebrow mt-5 mb-2")
                with ui.element("div").classes("cx-form-grid-2"):
                    self.username_input = (
                        ui.input(
                            "Username",
                            value=self.draft_username,
                            placeholder="alice",
                            on_change=lambda e: setattr(
                                self, "draft_username", e.value or ""
                            ),
                        )
                        .classes("cx-field w-full")
                        .props(
                            "dark outlined dense maxlength=24 autocomplete=off spellcheck=false"
                        )
                    )
                    self.server_input = (
                        ui.input(
                            "Relay host",
                            value=self.draft_relay_host,
                            placeholder=self.default_relay_host,
                            on_change=lambda e: setattr(
                                self, "draft_relay_host", e.value or ""
                            ),
                        )
                        .classes("cx-field w-full")
                        .props(
                            "dark outlined dense maxlength=253 autocomplete=off spellcheck=false"
                        )
                    )

                with ui.row().classes("w-full items-center justify-between mt-2"):
                    self.render_port_summary()
                    ui.button(
                        "Custom port" if not self.show_advanced_port else "Hide custom port",
                        icon="tune",
                        on_click=self._toggle_advanced_port,
                    ).props("flat dense no-caps size=sm").classes("cx-ghost-btn")

                self.render_advanced_port()

                # 3. Create / Join action switch
                ui.label("3. Room access").classes("cx-eyebrow mt-4 mb-2")
                self.render_room_form()

                self.busy_row = ui.row().classes(
                    "w-full items-center justify-center gap-2 mt-4"
                )
                with self.busy_row:
                    ui.spinner("dots", size="18px", color="primary")
                    self.busy_label = ui.label("Connecting...").classes(
                        "text-xs text-slate-300 font-mono"
                    )
                self.busy_row.set_visibility(self.busy)

                ui.label(
                    "Room passwords are used only for registration and are cleared "
                    "from memory immediately; never written to disk."
                ).classes("text-[11px] text-slate-500 text-center mt-4")

            # Right column: Live Mode Threat Model & Protocol Inspector
            with ui.element("aside").classes("flex flex-col gap-4"):
                self.render_threat_inspector()

    @ui.refreshable
    def render_mode_selector(self) -> None:
        with ui.element("div").classes("cx-mode-grid"):
            for mode in MODE_ORDER:
                spec = MODE_SPECS[mode]
                active = mode is self.form_mode
                card_cls = f"cx-mode-card {spec.theme_class}" + (
                    " active" if active else ""
                )
                with ui.element("div").classes(card_cls).on(
                    "click", lambda _, m=mode: self._select_mode(m)
                ):
                    with ui.element("div").classes("cx-mode-card-top"):
                        ui.icon(spec.icon, size="18px").style(
                            f"color: {spec.accent_hex}"
                        )
                        ui.label(f":{spec.default_port}").classes("cx-mode-card-port")
                    ui.label(spec.short_label).classes("cx-mode-card-title")
                    ui.label(spec.tagline).classes("cx-mode-card-desc")

    @ui.refreshable
    def render_port_summary(self) -> None:
        spec = MODE_SPECS[self.form_mode]
        ui.label(
            f"Default TCP port for {spec.short_label}: {spec.default_port}"
        ).classes("text-[11px] font-mono text-slate-500")

    @ui.refreshable
    def render_advanced_port(self) -> None:
        if not self.show_advanced_port:
            self.port_input = None
            return
        spec = MODE_SPECS[self.form_mode]
        self.port_input = (
            ui.input(
                "Custom relay port (optional)",
                value=self.draft_custom_port,
                placeholder=f"Auto ({spec.default_port})",
                on_change=lambda e: setattr(
                    self, "draft_custom_port", e.value or ""
                ),
            )
            .classes("cx-field cx-mono-input w-full mt-2")
            .props("dark outlined dense maxlength=5 inputmode=numeric autocomplete=off")
        )

    @ui.refreshable
    def render_room_form(self) -> None:
        spec = MODE_SPECS[self.form_mode]
        self.action_buttons = []

        with ui.element("div").classes("cx-seg-bar mb-4"):
            ui.button(
                "Create room",
                icon="add_circle_outline",
                on_click=lambda: self._select_action("create"),
            ).props("flat dense no-caps").classes(
                "cx-seg-btn" + (" active" if self.form_action == "create" else "")
            )
            ui.button(
                "Join with code",
                icon="login",
                on_click=lambda: self._select_action("join"),
            ).props("flat dense no-caps").classes(
                "cx-seg-btn" + (" active" if self.form_action == "join" else "")
            )

        if self.form_action == "create":
            self.room_code_input = None
            self.join_password_input = None
            self.room_name_input = (
                ui.input(
                    "Room name",
                    value=self.draft_room_name,
                    placeholder="e.g. routed-security-lab",
                    on_change=lambda e: setattr(
                        self, "draft_room_name", e.value or ""
                    ),
                )
                .classes("cx-field w-full mb-3")
                .props("dark outlined dense maxlength=32 autocomplete=off")
            )
            self.create_password_input = (
                ui.input(
                    "Room password",
                    placeholder="Required (1–256 chars; never saved)",
                    password=True,
                    password_toggle_button=True,
                )
                .classes("cx-field w-full mb-4")
                .props("dark outlined dense maxlength=256 autocomplete=off")
            )
            self.create_password_input.on(
                "keydown.enter", lambda: self._connect("create")
            )
            btn = (
                ui.button(
                    f"Create {spec.cta_verb}",
                    icon="arrow_forward",
                    on_click=lambda: self._connect("create"),
                )
                .classes("cx-primary-cta")
                .props(
                    f"color={spec.button_color} text-color=dark unelevated no-caps"
                )
            )
            if self.busy:
                btn.disable()
            self.action_buttons.append(btn)
        else:
            self.room_name_input = None
            self.create_password_input = None
            self.room_code_input = (
                ui.input(
                    "Six-digit room code",
                    value=self.draft_room_code,
                    placeholder="048215",
                    on_change=lambda e: setattr(
                        self, "draft_room_code", e.value or ""
                    ),
                )
                .classes("cx-field cx-mono-input w-full mb-3")
                .props(
                    "dark outlined dense maxlength=6 inputmode=numeric autocomplete=off"
                )
            )
            self.join_password_input = (
                ui.input(
                    "Room password",
                    placeholder="Required (1–256 chars; never saved)",
                    password=True,
                    password_toggle_button=True,
                )
                .classes("cx-field w-full mb-4")
                .props("dark outlined dense maxlength=256 autocomplete=off")
            )
            self.join_password_input.on(
                "keydown.enter", lambda: self._connect("join")
            )
            btn = (
                ui.button(
                    f"Join {spec.cta_verb}",
                    icon="arrow_forward",
                    on_click=lambda: self._connect("join"),
                )
                .classes("cx-primary-cta")
                .props(
                    f"color={spec.button_color} text-color=dark unelevated no-caps"
                )
            )
            if self.busy:
                btn.disable()
            self.action_buttons.append(btn)

    @ui.refreshable
    def render_threat_inspector(self) -> None:
        spec = MODE_SPECS[self.form_mode]
        with ui.element("section").classes("cx-card"):
            with ui.row().classes("w-full items-center justify-between gap-2"):
                ui.label("Live trust boundary").classes("cx-eyebrow")
                with ui.element("div").classes(f"cx-chip {spec.theme_class}"):
                    ui.icon(spec.icon, size="13px")
                    ui.label(f"TCP :{spec.default_port}")

            ui.label(spec.full_label).classes("text-base font-semibold mt-2")

            # Visual hop path
            with ui.element("div").classes("cx-hop-chain"):
                with ui.element("div").classes("cx-hop-row"):
                    with ui.element("div").classes("cx-hop-node"):
                        ui.icon("laptop_mac", size="15px").classes("text-slate-400")
                        ui.label("You (Client)")
                    ui.label("Origin").classes("cx-chip")

                with ui.element("div").classes("cx-hop-arrow"):
                    ui.icon("south", size="13px")
                    ui.label(
                        "TLS 1.3 + NaCl Box"
                        if spec.mode is Mode.E2E
                        else ("TLS 1.3" if spec.mode is Mode.TLS else "CLEARTEXT TCP")
                    )

                with ui.element("div").classes("cx-hop-row"):
                    with ui.element("div").classes("cx-hop-node"):
                        ui.icon("router", size="15px").classes("text-slate-400")
                        ui.label("Network / Routers")
                    net_label, net_tone = spec.hop_network
                    ui.label(net_label).classes(f"cx-chip {net_tone}")

                with ui.element("div").classes("cx-hop-arrow"):
                    ui.icon("south", size="13px")
                    ui.label(f"Port {spec.default_port}")

                with ui.element("div").classes("cx-hop-row"):
                    with ui.element("div").classes("cx-hop-node"):
                        ui.icon("dns", size="15px").classes("text-slate-400")
                        ui.label("Relay Server")
                    rel_label, rel_tone = spec.hop_relay
                    ui.label(rel_label).classes(f"cx-chip {rel_tone}")

            with ui.column().classes("w-full gap-2.5 mt-4"):
                with ui.element("div").classes("cx-boundary-item"):
                    ui.label("Network observer sees").classes("cx-boundary-title")
                    ui.label(spec.network_sees).classes("cx-boundary-body")

                with ui.element("div").classes("cx-boundary-item"):
                    ui.label("Relay server sees").classes("cx-boundary-title")
                    ui.label(spec.relay_sees).classes("cx-boundary-body")

                with ui.element("div").classes("cx-boundary-item"):
                    ui.label("Authentication & trust").classes("cx-boundary-title")
                    ui.label(spec.trust_model).classes("cx-boundary-body")

            caveat_cls = "cx-caveat-box mt-4" + (
                " bad" if spec.mode is Mode.PLAINTEXT else ""
            )
            with ui.element("div").classes(caveat_cls):
                ui.icon(
                    "warning" if spec.mode is Mode.PLAINTEXT else "info",
                    size="16px",
                ).classes("mt-0.5 shrink-0")
                ui.label(spec.caveat)

        with ui.element("section").classes("cx-card-tight"):
            with ui.row().classes("items-center justify-between gap-2"):
                ui.label("Relay prerequisite").classes("cx-eyebrow")
                ui.label("server.py").classes("cx-proto-tag")
            ui.label(
                f"This console never launches a relay automatically. Start "
                f"server.py separately (default routed lab address: "
                f"{self.default_relay_host})."
            ).classes("text-xs text-slate-400 leading-relaxed mt-2")

    def _select_mode(self, mode: Mode) -> None:
        if self.busy or mode is self.form_mode:
            return
        self.form_mode = mode
        self.render_mode_selector.refresh()
        self.render_port_summary.refresh()
        self.render_advanced_port.refresh()
        self.render_room_form.refresh()
        self.render_threat_inspector.refresh()

    def _select_action(self, action: str) -> None:
        if self.busy or action == self.form_action:
            return
        self.form_action = action
        self.render_room_form.refresh()

    def _toggle_advanced_port(self) -> None:
        self.show_advanced_port = not self.show_advanced_port
        self.render_workspace.refresh()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        for button in self.action_buttons:
            if busy:
                button.disable()
            else:
                button.enable()
        if self.busy_row is not None:
            self.busy_row.set_visibility(busy)

    # -------------------------------------------------------------- Connection

    async def _connect(self, action: str) -> None:
        if self.busy or self.status not in {"idle", "disconnected"}:
            return

        username = (
            (self.username_input.value if self.username_input is not None else self.draft_username)
            or ""
        ).strip()
        if not validate_username(username):
            ui.notify(
                "Username must be 1–24 ASCII letters, digits, underscores, or hyphens.",
                type="warning",
            )
            return

        raw_host = (
            self.server_input.value
            if self.server_input is not None
            else self.draft_relay_host
        )
        try:
            relay_host = _normalized_relay_host(raw_host, self.default_relay_host)
        except ValueError:
            ui.notify(
                "Enter a valid IPv4 address or DNS hostname for the relay.",
                type="warning",
            )
            return

        raw_port = (
            self.port_input.value
            if self.port_input is not None
            else (self.draft_custom_port if self.show_advanced_port else "")
        )
        try:
            custom_port = _parse_optional_port(raw_port)
        except ValueError:
            ui.notify("Custom port must be an integer between 1 and 65535.", type="warning")
            return

        mode = self.form_mode
        room_name: str | None = None
        room_code: str | None = None
        if action == "create":
            room_name = (
                (self.room_name_input.value if self.room_name_input is not None else self.draft_room_name)
                or ""
            ).strip()
            password = (
                self.create_password_input.value
                if self.create_password_input is not None
                else ""
            ) or ""
            if not validate_room_name(room_name):
                ui.notify(
                    "Room name must be 1–32 printable characters.", type="warning"
                )
                return
        else:
            room_code = (
                (self.room_code_input.value if self.room_code_input is not None else self.draft_room_code)
                or ""
            ).strip()
            password = (
                self.join_password_input.value
                if self.join_password_input is not None
                else ""
            ) or ""
            if not validate_room_code(room_code):
                ui.notify(
                    "Room code must contain exactly six ASCII digits.", type="warning"
                )
                return

        if not password or len(password) > 256:
            ui.notify("Room password must contain 1–256 characters.", type="warning")
            return

        if mode is not Mode.PLAINTEXT and not CA_FILE.is_file():
            ui.notify(
                "Secure connection unavailable: certs/ca.crt is missing.",
                type="negative",
            )
            return

        # Clear passwords from widgets immediately before starting network work.
        if self.create_password_input is not None:
            self.create_password_input.value = ""
        if self.join_password_input is not None:
            self.join_password_input.value = ""

        self.draft_username = username
        self.draft_relay_host = relay_host
        self.generation += 1
        generation = self.generation
        self._set_busy(True)
        if self.busy_label is not None:
            self.busy_label.set_text(
                "Negotiating TLS 1.3 and registering..."
                if mode is not Mode.PLAINTEXT
                else "Connecting to plaintext baseline relay..."
            )

        try:
            client, telemetry = await asyncio.to_thread(
                self._connect_worker,
                generation,
                relay_host,
                custom_port,
                username,
                password,
                mode,
                room_name,
                room_code,
            )
        except Exception as exc:
            if generation != self.generation or self.status == "closed":
                return
            self._notify_connect_error(exc)
            self._set_busy(False)
            return

        if generation != self.generation or self.status == "closed":
            await asyncio.to_thread(_close_client, client)
            return

        self.client = client
        self.telemetry = telemetry
        self.status = "connected"
        self.messages = []
        self.peer_names = set(client.peers)
        self.selected_recipient = None
        self.inspector_tab = "trust"
        self.own_fp_expanded = True
        self.verified_fp_expanded.clear()
        self.peer_paste_values.clear()
        self.send_in_flight = False

        if room_name is not None:
            self._append_system(
                f"Room created (code {client.room_code}). Share the code only with intended participants.",
                kind="info",
            )
        else:
            self._append_system(
                f"Joined room {client.room_code}. Connection established.",
                kind="info",
            )

        if mode is Mode.PLAINTEXT:
            self._append_system(
                "INSECURE plaintext baseline active: messages and credentials are unencrypted on the wire.",
                kind="error",
            )
        elif mode is Mode.TLS:
            self._append_system(
                "TLS 1.3 transport active. Network observers cannot read payloads, but the relay can.",
                kind="info",
            )
        elif mode is Mode.E2E:
            self._append_system(
                "E2E active: compare each peer's full SHA-256 fingerprint out of band before sending.",
                kind="warn",
            )

        self._set_busy(False)
        self._drop_lobby_references()
        self.render_topbar.refresh()
        self.render_workspace.refresh()
        ui.notify(
            f"Connected to room {client.room_code} ({MODE_SPECS[mode].short_label}).",
            type="positive",
            timeout=3200,
        )

    def _connect_worker(
        self,
        generation: int,
        relay_host: str,
        custom_port: int | None,
        username: str,
        password: str,
        mode: Mode,
        room_name: str | None,
        room_code: str | None,
    ) -> tuple[ChatClient, SessionTelemetry]:
        """Perform blocking disk and network work away from NiceGUI's event loop."""

        identity: Identity | None = None
        trust_store: TrustStore | None = None
        identity_path: Path | None = None
        if mode is Mode.E2E:
            USER_DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
            identity_path = USER_DATA / f"{username}.identity"
            trust_path = USER_DATA / f"{username}.trust.json"
            try:
                identity = Identity.load(identity_path)
            except FileNotFoundError:
                identity = None
            trust_store = TrustStore(trust_path)

        def on_event(event: dict[str, Any]) -> None:
            self.events.put((generation, event))

        client = ChatClient(
            relay_host,
            username,
            password,
            mode,
            port=custom_port,
            ca_file=CA_FILE,
            identity=identity,
            trust_store=trust_store,
            on_event=on_event,
        )
        try:
            client.connect(room_name=room_name, room_code=room_code)
            if mode is Mode.E2E:
                if client.identity is None or identity_path is None:
                    raise ChatClientError("E2E identity was not initialized")
                client.identity.save(identity_path)
            if not client.connected:
                raise ChatClientError("relay closed during connection setup")
            client.password = ""
            telemetry = _capture_telemetry(client, relay_host)
            return client, telemetry
        except Exception:
            _close_client(client)
            raise

    @staticmethod
    def _notify_connect_error(exc: Exception) -> None:
        if isinstance(exc, ssl.SSLCertVerificationError):
            message = (
                "TLS certificate verification failed. Verify the relay hostname "
                "and that its certificate is issued by certs/ca.crt."
            )
        elif isinstance(exc, ssl.SSLError):
            message = "TLS 1.3 handshake failed. No insecure fallback was attempted."
        elif isinstance(exc, ChatClientError):
            detail = str(exc).strip()
            message = (
                f"Connection rejected: {detail[:240]}"
                if detail
                else "Connection rejected by the relay."
            )
        elif isinstance(exc, AttributeError) and "fchmod" in str(exc):
            message = (
                "E2E key persistence requires POSIX file permissions (os.fchmod). "
                "Run E2E persistence on Linux/WSL."
            )
        elif isinstance(exc, PermissionError):
            message = "Local identity or trust files could not be accessed safely."
        elif isinstance(
            exc, (socket.gaierror, ConnectionRefusedError, TimeoutError, OSError)
        ):
            message = (
                "Could not reach the relay. Verify the host/port and confirm "
                "server.py is running."
            )
        elif isinstance(exc, ValueError):
            message = "Local identity or trust data could not be loaded safely."
        else:
            message = (
                "Connection failed safely. Check the room details and local security files."
            )
        ui.notify(message, type="negative", timeout=6500, multi_line=True)

    def _drop_lobby_references(self) -> None:
        self.action_buttons = []
        self.busy_row = None
        self.busy_label = None
        self.username_input = None
        self.server_input = None
        self.port_input = None
        self.room_name_input = None
        self.room_code_input = None
        self.create_password_input = None
        self.join_password_input = None

    # --------------------------------------------------------------- Chat View

    def _render_chat(self) -> None:
        assert self.client is not None
        self.shell_element.classes(add="chat-active")
        self.workspace_element.classes(add="chat-active")
        connected = self.status == "connected"

        with ui.element("div").classes("cx-chat-shell"):
            # Main Conversation Stage
            with ui.element("section").classes("cx-stage"):
                self.render_status_ribbon()
                self.render_messages()

                with ui.element("div").classes("cx-composer"):
                    with ui.element("div").classes("cx-composer-inner"):
                        self.render_composer_bar()
                        with ui.element("div").classes("cx-composer-row"):
                            self.message_input = (
                                ui.textarea(
                                    placeholder=(
                                        "Write a message (Enter to send, Shift+Enter for newline)..."
                                        if connected
                                        else "Disconnected from relay"
                                    ),
                                    on_change=self._update_byte_counter,
                                )
                                .classes("cx-field cx-composer-input flex-1")
                                .props(
                                    "dark outlined dense autogrow rows=1 maxlength=65536 autocomplete=off spellcheck=false"
                                )
                            )
                            self.message_input.on(
                                "keydown.enter.exact.prevent", self._send_message
                            )
                            self.send_button = (
                                ui.button(
                                    "Send",
                                    icon="send",
                                    on_click=self._send_message,
                                )
                                .classes("cx-send-btn")
                                .props("unelevated no-caps text-color=dark")
                            )
                            self._sync_send_controls()

            # Right Security & Verification Inspector
            with ui.element("aside").classes("cx-inspector"):
                self.render_inspector()

    @ui.refreshable
    def render_status_ribbon(self) -> None:
        client = self.client
        if client is None:
            return
        if self.status != "connected":
            with ui.element("div").classes("cx-ribbon bad"):
                with ui.row().classes("items-center gap-2 min-w-0"):
                    ui.icon("link_off", size="17px")
                    ui.label(
                        "Connection to the relay closed. Transcript remains readable; sending is disabled."
                    )
                ui.button(
                    "Return to lobby",
                    icon="arrow_back",
                    on_click=self._leave,
                ).props("flat dense no-caps size=sm").classes("text-rose-200 shrink-0")
            return

        if client.mode is Mode.PLAINTEXT:
            with ui.element("div").classes("cx-ribbon bad"):
                with ui.row().classes("items-center gap-2"):
                    ui.icon("gpp_bad", size="17px")
                    ui.label(
                        "INSECURE PLAINTEXT BASELINE — Traffic travels unencrypted on the network and is fully visible to the relay."
                    )
            return

        if client.mode is Mode.TLS:
            with ui.element("div").classes("cx-ribbon info"):
                with ui.row().classes("items-center gap-2"):
                    ui.icon("lock", size="17px")
                    ui.label(
                        "TLS 1.3 transport encryption active — Network is protected, but the relay terminates TLS and can read messages."
                    )
            return

        # Mode.E2E dynamic trust gate ribbon
        peers = dict(client.peers)
        if not peers:
            with ui.element("div").classes("cx-ribbon info"):
                with ui.row().classes("items-center gap-2"):
                    ui.icon("hourglass_empty", size="17px")
                    ui.label(
                        f"Waiting for peers to join room {client.room_code}. Share the six-digit code, then verify their full SHA-256 fingerprint out of band."
                    )
            return

        targets = self._active_e2e_targets(peers)
        unverified_targets = [
            name for name in targets if not client.is_peer_verified(name)
        ]
        all_unverified = sorted(
            name for name in peers if not client.is_peer_verified(name)
        )

        if unverified_targets:
            with ui.element("div").classes("cx-ribbon warn"):
                with ui.row().classes("items-center gap-2 min-w-0"):
                    ui.icon("gpp_maybe", size="17px").classes("shrink-0")
                    ui.label(
                        "Sending blocked — unverified peer(s): "
                        + ", ".join(unverified_targets)
                        + ". Compare full fingerprints out of band in the Trust panel."
                    )
        elif all_unverified and self.selected_recipient is not None:
            with ui.element("div").classes("cx-ribbon good"):
                with ui.row().classes("items-center gap-2 min-w-0"):
                    ui.icon("verified_user", size="17px").classes("shrink-0")
                    ui.label(
                        f"Direct E2E ready for verified peer @{self.selected_recipient}. "
                        f"Room-wide sending remains blocked until {', '.join(all_unverified)} verified."
                    )
        else:
            with ui.element("div").classes("cx-ribbon good"):
                with ui.row().classes("items-center gap-2"):
                    ui.icon("verified_user", size="17px")
                    ui.label(
                        f"All {len(peers)} peer identity pin(s) verified for room {client.room_code} · Per-recipient X25519 + NaCl Box active."
                    )

    @ui.refreshable
    def render_composer_bar(self) -> None:
        client = self.client
        if client is None:
            return
        peers = dict(client.peers)
        if (
            self.selected_recipient is not None
            and self.selected_recipient not in peers
        ):
            self.selected_recipient = None

        with ui.element("div").classes("cx-target-bar"):
            with ui.element("div").classes("cx-target-chips"):
                ui.label("TO").classes("cx-eyebrow mr-1")
                all_label = (
                    f"All peers ({len(peers)})"
                    if client.mode is Mode.E2E
                    else (
                        f"Room broadcast ({len(peers)})"
                        if peers
                        else "Room broadcast (*)"
                    )
                )
                with ui.element("div").classes(
                    "cx-target-chip"
                    + (" active" if self.selected_recipient is None else "")
                ).on("click", lambda _: self._select_recipient(None)):
                    ui.icon("groups", size="13px")
                    ui.label(all_label)

                for name in sorted(peers):
                    verified = (
                        client.is_peer_verified(name)
                        if client.mode is Mode.E2E
                        else True
                    )
                    with ui.element("div").classes(
                        "cx-target-chip"
                        + (" active" if self.selected_recipient == name else "")
                    ).on("click", lambda _, n=name: self._select_recipient(n)):
                        if client.mode is Mode.E2E:
                            ui.element("span").classes(
                                "cx-dot " + ("good" if verified else "warn")
                            )
                        ui.label(f"@{name}")

            text = (
                self.message_input.value if self.message_input is not None else ""
            ) or ""
            byte_len = len(text.encode("utf-8"))
            self.byte_counter_label = ui.label(
                f"{byte_len:,} / {MAX_MESSAGE_BYTES:,} B"
            ).classes(self._byte_counter_class(byte_len))

    def _select_recipient(self, recipient: str | None) -> None:
        if self.selected_recipient == recipient:
            return
        self.selected_recipient = recipient
        self.render_composer_bar.refresh()
        self.render_status_ribbon.refresh()
        self._sync_send_controls()

    @staticmethod
    def _byte_counter_class(byte_len: int) -> str:
        if byte_len > MAX_MESSAGE_BYTES:
            return "cx-byte-counter bad"
        if byte_len > 50_000:
            return "cx-byte-counter warn"
        return "cx-byte-counter"

    def _update_byte_counter(self, event: Any = None) -> None:
        if self.byte_counter_label is None:
            return
        value = (
            event.value
            if event is not None and hasattr(event, "value")
            else (self.message_input.value if self.message_input is not None else "")
        ) or ""
        byte_len = len(value.encode("utf-8"))
        self.byte_counter_label.set_text(f"{byte_len:,} / {MAX_MESSAGE_BYTES:,} B")
        self.byte_counter_label.classes(replace=self._byte_counter_class(byte_len))

    @ui.refreshable
    def render_messages(self) -> None:
        client = self.client
        scroll = ui.scroll_area().classes("cx-stream-scroll")
        with scroll:
            with ui.element("div").classes("cx-stream-inner"):
                non_system_count = sum(1 for m in self.messages if not m.system)
                if non_system_count == 0 and client is not None:
                    self._render_empty_stage(client)

                for msg in self.messages:
                    if msg.system:
                        self._render_system_pill(msg)
                        continue
                    self._render_chat_bubble(msg, client)

        scroll.scroll_to(percent=1.0)

    def _render_empty_stage(self, client: ChatClient) -> None:
        peers = dict(client.peers)
        with ui.element("div").classes("cx-empty-stage mb-4"):
            if client.mode is Mode.E2E:
                has_peer = bool(peers)
                all_verified = has_peer and all(
                    client.is_peer_verified(p) for p in peers
                )
                ui.label("E2E SESSION CHECKLIST").classes("cx-eyebrow")
                ui.label("Verify identities before sending").classes(
                    "text-base font-semibold text-slate-100 mt-1 mb-3"
                )
                with ui.column().classes("w-full gap-2"):
                    with ui.element("div").classes("cx-step-row done"):
                        ui.icon("check_circle", size="16px")
                        ui.label(
                            f"1. Connected to room {client.room_code} over TLS 1.3"
                        )
                    with ui.element("div").classes(
                        "cx-step-row" + (" done" if has_peer else "")
                    ):
                        ui.icon(
                            "check_circle" if has_peer else "radio_button_unchecked",
                            size="16px",
                        )
                        ui.label(
                            f"2. Peer joined ({len(peers)} present)"
                            if has_peer
                            else f"2. Share code {client.room_code} with your peer"
                        )
                    with ui.element("div").classes(
                        "cx-step-row" + (" done" if all_verified else "")
                    ):
                        ui.icon(
                            "check_circle" if all_verified else "fingerprint",
                            size="16px",
                        )
                        ui.label(
                            "3. All peer SHA-256 fingerprints verified — ready to send"
                            if all_verified
                            else "3. Compare full 4×4 fingerprints out of band & verify in the Trust panel"
                        )
            elif client.mode is Mode.TLS:
                ui.label("TLS 1.3 SESSION READY").classes("cx-eyebrow")
                ui.label("Transport-encrypted room").classes(
                    "text-base font-semibold text-slate-100 mt-1"
                )
                ui.label(
                    f"Share room code {client.room_code} with participants. Messages are encrypted on the wire via TLS 1.3."
                ).classes("text-xs text-slate-400 mt-1 leading-relaxed")
            else:
                ui.label("PLAINTEXT BASELINE").classes("cx-eyebrow text-rose-300")
                ui.label("Unencrypted measurement room").classes(
                    "text-base font-semibold text-rose-100 mt-1"
                )
                ui.label(
                    f"Room code {client.room_code}. Everything sent here travels in cleartext on TCP port 8080."
                ).classes("text-xs text-rose-200/80 mt-1 leading-relaxed")

    @staticmethod
    def _render_system_pill(msg: DisplayMessage) -> None:
        icon_map = {
            "info": "info",
            "join": "person_add",
            "leave": "person_remove",
            "verify": "verified_user",
            "warn": "gpp_maybe",
            "error": "error_outline",
        }
        icon = icon_map.get(msg.system_kind, "info")
        cls = "cx-sys-pill"
        if msg.system_kind in {"verify", "warn", "error"}:
            cls += f" {msg.system_kind}"
        with ui.element("div").classes(cls):
            ui.icon(icon, size="13px")
            ui.label(msg.text)

    @staticmethod
    def _render_chat_bubble(
        msg: DisplayMessage, client: ChatClient | None
    ) -> None:
        active_mode = msg.mode or (client.mode if client is not None else Mode.E2E)
        spec = MODE_SPECS[active_mode]
        row_cls = "cx-msg-row" + (" own" if msg.own else "")

        with ui.element("div").classes(row_cls):
            if not msg.own:
                avatar_cls = "cx-avatar"
                if (
                    client is not None
                    and client.mode is Mode.E2E
                    and msg.sender in client.peers
                ):
                    avatar_cls += (
                        " verified"
                        if client.is_peer_verified(msg.sender)
                        else " unverified"
                    )
                with ui.element("div").classes(avatar_cls):
                    ui.label(_initials(msg.sender))

            with ui.element("div").classes("cx-msg-col"):
                with ui.element("div").classes("cx-msg-meta"):
                    ui.label("You" if msg.own else msg.sender).classes(
                        "cx-msg-sender"
                    )
                    if msg.own and msg.recipient and msg.recipient != "*":
                        ui.label(f"→ @{msg.recipient}").classes("cx-msg-tag")
                    ui.label(spec.wire_badge).classes(
                        f"cx-msg-tag {active_mode.value}"
                    )
                    ui.label(msg.time).classes("cx-msg-time")

                bubble_cls = "cx-bubble" + (
                    f" {spec.theme_class}" if msg.own else ""
                )
                ui.label(msg.text).classes(bubble_cls)

    # --------------------------------------------------------- Right Inspector

    @ui.refreshable
    def render_inspector(self) -> None:
        client = self.client
        if client is None:
            return
        peers = dict(client.peers)
        verified_count = (
            sum(1 for name in peers if client.is_peer_verified(name))
            if client.mode is Mode.E2E
            else len(peers)
        )
        trust_label = (
            f"Trust ({verified_count}/{len(peers)})"
            if client.mode is Mode.E2E
            else f"Members ({len(peers) + 1})"
        )

        with ui.element("div").classes("cx-inspector-tabs"):
            with ui.element("div").classes("cx-seg-bar"):
                ui.button(
                    trust_label,
                    icon="verified_user" if client.mode is Mode.E2E else "group",
                    on_click=lambda: self._switch_inspector_tab("trust"),
                ).props("flat dense no-caps").classes(
                    "cx-seg-btn"
                    + (" active" if self.inspector_tab == "trust" else "")
                )
                ui.button(
                    "Session & Crypto",
                    icon="analytics",
                    on_click=lambda: self._switch_inspector_tab("telemetry"),
                ).props("flat dense no-caps").classes(
                    "cx-seg-btn"
                    + (" active" if self.inspector_tab == "telemetry" else "")
                )

        with ui.element("div").classes("cx-inspector-scroll"):
            if self.inspector_tab == "trust":
                self._render_own_identity_section(client)
                self._render_peers_section(client, peers)
            else:
                self._render_telemetry_section(client)

    def _switch_inspector_tab(self, tab: str) -> None:
        if self.inspector_tab == tab:
            return
        self.inspector_tab = tab
        self.render_inspector.refresh()

    def _render_own_identity_section(self, client: ChatClient) -> None:
        with ui.element("section").classes("cx-side-section"):
            with ui.element("div").classes("cx-side-header"):
                ui.label("YOUR IDENTITY").classes("cx-eyebrow")
                ui.label("YOU").classes("cx-chip info")

            with ui.row().classes("items-center justify-between gap-2"):
                with ui.row().classes("items-center gap-2.5 min-w-0"):
                    with ui.element("div").classes("cx-avatar verified" if client.mode is Mode.E2E else "cx-avatar"):
                        ui.label(_initials(client.username))
                    with ui.column().classes("gap-0 min-w-0"):
                        ui.label(client.username).classes(
                            "text-sm font-semibold text-slate-100 truncate"
                        )
                        ui.label(
                            "Persistent X25519 identity"
                            if client.mode is Mode.E2E
                            else f"{MODE_SPECS[client.mode].short_label} participant"
                        ).classes("text-[11px] text-slate-400")

                if client.mode is Mode.E2E:
                    ui.button(
                        icon="expand_less" if self.own_fp_expanded else "expand_more",
                        on_click=self._toggle_own_fp,
                    ).props("flat round dense size=sm").classes("text-slate-400")

            if client.mode is Mode.E2E:
                own_fp = client.own_fingerprint
                if not own_fp:
                    ui.label(
                        "Identity unavailable. Leave and reconnect before using E2E."
                    ).classes("text-xs text-rose-300 mt-2")
                elif self.own_fp_expanded:
                    ui.label(
                        "Share this full fingerprint with peers over a separate authenticated channel."
                    ).classes("text-[11px] text-slate-400 leading-relaxed mt-2")
                    self._render_fingerprint_grid(
                        own_fp,
                        copy_label="Own fingerprint",
                    )
            else:
                ui.label(
                    "X25519 identity fingerprints are only generated and enforced in E2E mode."
                ).classes("text-[11px] text-slate-500 mt-2 leading-relaxed")

    def _toggle_own_fp(self) -> None:
        self.own_fp_expanded = not self.own_fp_expanded
        self.render_inspector.refresh()

    def _render_peers_section(
        self, client: ChatClient, peers: dict[str, Any]
    ) -> None:
        with ui.element("section").classes("cx-side-section"):
            with ui.element("div").classes("cx-side-header"):
                ui.label("ROOM PEERS").classes("cx-eyebrow")
                if client.mode is Mode.E2E and peers:
                    verified_n = sum(
                        1 for name in peers if client.is_peer_verified(name)
                    )
                    tone = "good" if verified_n == len(peers) else "warn"
                    ui.label(f"{verified_n}/{len(peers)} verified").classes(
                        f"cx-chip {tone}"
                    )
                else:
                    ui.label(f"{len(peers)} peer(s)").classes("cx-chip")

            if not peers:
                ui.label(
                    "No other members in this room yet. Share the six-digit room code with an intended participant."
                ).classes("text-xs text-slate-400 leading-relaxed")
                if client.room_code:
                    ui.button(
                        f"Copy code {client.room_code}",
                        icon="content_copy",
                        on_click=lambda c=client.room_code: self._copy_text(
                            c or "", "Room code"
                        ),
                    ).props("outline dense no-caps size=sm color=primary").classes(
                        "w-full mt-3"
                    )
                return

            for username, peer in sorted(peers.items()):
                self._render_peer_card(client, username, peer)

    def _render_peer_card(
        self, client: ChatClient, username: str, peer: Any
    ) -> None:
        is_e2e = client.mode is Mode.E2E
        verified = client.is_peer_verified(username) if is_e2e else False
        card_cls = "cx-peer-card" + (
            (" verified" if verified else " unverified") if is_e2e else ""
        )

        with ui.element("div").classes(card_cls):
            with ui.row().classes("w-full items-center justify-between gap-2"):
                with ui.row().classes("items-center gap-2 min-w-0"):
                    avatar_cls = "cx-avatar" + (
                        (" verified" if verified else " unverified")
                        if is_e2e
                        else ""
                    )
                    with ui.element("div").classes(avatar_cls):
                        ui.label(_initials(username))
                    with ui.column().classes("gap-0 min-w-0"):
                        ui.label(username).classes(
                            "text-sm font-semibold text-slate-100 truncate"
                        )
                        if is_e2e:
                            ui.label(
                                "Pinned for this room"
                                if verified
                                else "Unverified — sends blocked"
                            ).classes(
                                "text-[11px] "
                                + ("text-emerald-300" if verified else "text-amber-300")
                            )
                        else:
                            ui.label("Connected member").classes(
                                "text-[11px] text-slate-400"
                            )

                if is_e2e:
                    if verified:
                        ui.label("VERIFIED").classes("cx-chip good")
                    else:
                        ui.label("UNVERIFIED").classes("cx-chip warn")

            if not is_e2e:
                return

            fp = peer.fingerprint
            if fp is None:
                ui.label("No valid X25519 key advertised by this peer.").classes(
                    "text-xs text-rose-300 mt-2"
                )
                return

            if verified:
                expanded = username in self.verified_fp_expanded
                with ui.row().classes("w-full items-center justify-between gap-2 mt-2"):
                    ui.button(
                        "Hide fingerprint" if expanded else "Inspect fingerprint",
                        icon="fingerprint",
                        on_click=lambda u=username: self._toggle_peer_fp(u),
                    ).props("flat dense no-caps size=sm").classes("text-slate-300")
                    ui.button(
                        "Revoke trust",
                        icon="remove_moderator",
                        on_click=lambda u=username: self._revoke_peer(u),
                    ).props("flat dense no-caps size=sm").classes("text-rose-300")

                if expanded:
                    self._render_fingerprint_grid(fp, copy_label=f"{username}'s fingerprint")
                return

            # Unverified peer: full 4x4 fingerprint immediately visible for out-of-band check
            pasted_raw = self.peer_paste_values.get(username, "")
            pasted_norm = _normalize_pasted_fingerprint(pasted_raw)
            self._render_fingerprint_grid(
                fp,
                copy_label=f"{username}'s fingerprint",
                compare_against=pasted_norm or None,
            )

            ui.label(
                "Advertised by the relay — NEVER trust without comparing every group via an independent channel."
            ).classes("text-[10.5px] text-slate-400 leading-relaxed mt-2")

            # Optional paste-to-verify input
            paste_input = (
                ui.input(
                    "Paste out-of-band fingerprint to check",
                    value=pasted_raw,
                    placeholder="SHA256:XXXX:XXXX:...",
                    on_change=lambda e, u=username: self._on_peer_paste_changed(
                        u, e.value or ""
                    ),
                )
                .classes("cx-field cx-mono-input w-full mt-2")
                .props("dark outlined dense autocomplete=off spellcheck=false")
            )
            paste_input.on(
                "keydown.enter",
                lambda _, u=username: self._verify_peer_with_paste(u),
            )

            if pasted_norm:
                if pasted_norm == fp:
                    with ui.row().classes("items-center gap-1.5 mt-1.5 text-emerald-300 text-[11px]"):
                        ui.icon("check_circle", size="14px")
                        ui.label("Exact match across all 16 groups.")
                else:
                    with ui.row().classes("items-center gap-1.5 mt-1.5 text-rose-300 text-[11px]"):
                        ui.icon("cancel", size="14px")
                        ui.label("Mismatch — do NOT approve this key!")

            with ui.column().classes("w-full gap-1.5 mt-2.5"):
                if pasted_norm:
                    verify_pasted_btn = (
                        ui.button(
                            "Verify using pasted fingerprint",
                            icon="verified",
                            on_click=lambda u=username: self._verify_peer_with_paste(u),
                        )
                        .classes("w-full")
                        .props(
                            "color=positive text-color=dark unelevated dense no-caps"
                        )
                    )
                    if pasted_norm != fp:
                        verify_pasted_btn.disable()

                ui.button(
                    "I compared out of band — Verify peer",
                    icon="how_to_reg",
                    on_click=lambda u=username: self._verify_peer(u),
                ).classes("w-full").props(
                    "color=positive text-color=dark unelevated dense no-caps"
                    if not pasted_norm
                    else "outline color=positive dense no-caps"
                )

    def _render_fingerprint_grid(
        self,
        fp: str,
        *,
        copy_label: str,
        compare_against: str | None = None,
    ) -> None:
        prefix, groups = _split_fingerprint(fp)
        cmp_groups: list[str] = []
        if compare_against:
            _, cmp_groups = _split_fingerprint(compare_against)

        with ui.element("div").classes("cx-fp-box"):
            with ui.element("div").classes("cx-fp-header"):
                ui.label(f"{prefix} · 256-BIT").classes("cx-fp-algo")
                ui.button(
                    "Copy",
                    icon="content_copy",
                    on_click=lambda v=fp, lbl=copy_label: self._copy_text(v, lbl),
                ).props("flat dense no-caps size=xs").classes("text-slate-300")

            if len(groups) == 16:
                with ui.element("div").classes("cx-fp-grid"):
                    for idx, group in enumerate(groups):
                        cell_cls = "cx-fp-cell"
                        if compare_against:
                            if len(cmp_groups) == 16 and cmp_groups[idx] == group:
                                cell_cls += " match"
                            else:
                                cell_cls += " mismatch"
                        ui.label(group).classes(cell_cls)
            else:
                ui.label(fp).classes("cx-fp-raw")

    def _toggle_peer_fp(self, username: str) -> None:
        if username in self.verified_fp_expanded:
            self.verified_fp_expanded.remove(username)
        else:
            self.verified_fp_expanded.add(username)
        self.render_inspector.refresh()

    def _on_peer_paste_changed(self, username: str, value: str) -> None:
        self.peer_paste_values[username] = value
        self.render_inspector.refresh()

    def _render_telemetry_section(self, client: ChatClient) -> None:
        spec = MODE_SPECS[client.mode]
        tel = self.telemetry

        with ui.element("section").classes("cx-side-section"):
            with ui.element("div").classes("cx-side-header"):
                ui.label("TRANSPORT & CRYPTO").classes("cx-eyebrow")
                ui.label(spec.short_label).classes(f"cx-chip {spec.theme_class}")

            rows: list[tuple[str, str]] = [
                ("Protocol", f"ChatreX v{PROTOCOL_VERSION} (4B length + JSON)"),
                (
                    "Relay endpoint",
                    f"{tel.relay_host}:{tel.relay_port}" if tel else client.host,
                ),
                ("Room code", client.room_code or "—"),
                (
                    "TLS version",
                    (tel.tls_version or "Active")
                    if client.mode is not Mode.PLAINTEXT and tel
                    else "None (INSECURE)",
                ),
            ]
            if client.mode is not Mode.PLAINTEXT and tel is not None:
                cipher_str = tel.cipher_name or "Unavailable"
                if tel.cipher_bits:
                    cipher_str = f"{cipher_str} ({tel.cipher_bits}b)"
                rows.append(("Cipher suite", cipher_str))
                if tel.session_reused is not None:
                    rows.append(
                        ("Session reused", "Yes" if tel.session_reused else "No (fresh)")
                    )
                rows.append(("CA bundle", "certs/ca.crt"))

            rows.append(
                (
                    "E2E layer",
                    "X25519 + XSalsa20-Poly1305"
                    if client.mode is Mode.E2E
                    else "Disabled",
                )
            )
            rows.append(("Max payload", f"{MAX_MESSAGE_BYTES:,} bytes"))

            for key, val in rows:
                with ui.element("div").classes("cx-kv-row"):
                    ui.label(key).classes("cx-kv-key")
                    ui.label(val).classes("cx-kv-val")

        # Setup Timing Breakdown
        timing = tel.setup_timing if tel is not None else client.setup_timing
        if timing is not None:
            with ui.element("section").classes("cx-side-section"):
                with ui.element("div").classes("cx-side-header"):
                    ui.label("CLIENT SETUP TIMING").classes("cx-eyebrow")
                    ui.label(f"{timing.total_setup_ms:.2f} ms").classes("cx-chip")

                total = max(timing.total_setup_ms, 0.001)
                phases: list[tuple[str, float, str]] = [
                    ("TCP connect", timing.tcp_connect_ms, ""),
                ]
                if timing.tls_handshake_ms is not None:
                    phases.append(("TLS 1.3 handshake", timing.tls_handshake_ms, ""))
                if timing.e2e_keygen_ms is not None:
                    phases.append(("E2E key init", timing.e2e_keygen_ms, "e2e"))
                phases.append(("Room registration", timing.registration_ms, "warn"))

                with ui.column().classes("w-full gap-2.5"):
                    for label, ms, bar_tone in phases:
                        pct = min(100.0, max(2.0, (ms / total) * 100.0))
                        with ui.column().classes("w-full gap-0"):
                            with ui.row().classes(
                                "w-full items-center justify-between text-[11px]"
                            ):
                                ui.label(label).classes("text-slate-400")
                                ui.label(f"{ms:.2f} ms").classes(
                                    "font-mono text-slate-200"
                                )
                            with ui.element("div").classes("cx-bar-track"):
                                ui.element("div").classes(
                                    f"cx-bar-fill {bar_tone}"
                                ).style(f"width: {pct:.1f}%")

        # Trust Boundary Reference
        with ui.element("section").classes("cx-side-section"):
            ui.label("ACTIVE TRUST BOUNDARIES").classes("cx-eyebrow mb-2.5")
            with ui.column().classes("w-full gap-2"):
                with ui.element("div").classes("cx-boundary-item"):
                    ui.label("Network observer").classes("cx-boundary-title")
                    ui.label(spec.network_sees).classes("cx-boundary-body")
                with ui.element("div").classes("cx-boundary-item"):
                    ui.label("Relay server").classes("cx-boundary-title")
                    ui.label(spec.relay_sees).classes("cx-boundary-body")
                with ui.element("div").classes("cx-boundary-item"):
                    ui.label("Known limits").classes("cx-boundary-title")
                    ui.label(spec.caveat).classes("cx-boundary-body")

    # ---------------------------------------------------- Verification Actions

    def _verify_peer(self, username: str) -> None:
        client = self.client
        if client is None or self.status != "connected" or client.mode is not Mode.E2E:
            return
        try:
            verified = client.confirm_peer(username)
        except AttributeError as exc:
            if "fchmod" in str(exc):
                ui.notify(
                    "Saving trust pins requires POSIX file permissions (os.fchmod). Run on Linux/WSL.",
                    type="negative",
                    timeout=5500,
                )
            else:
                ui.notify(
                    "Could not save verification safely. Trust state unchanged.",
                    type="negative",
                )
            return
        except (OSError, ValueError):
            ui.notify(
                "Could not save this verification safely. No trust decision was changed.",
                type="negative",
            )
            return

        if not verified:
            ui.notify(
                "The peer or fingerprint changed. Compare the current fingerprint again.",
                type="warning",
            )
        else:
            self.peer_paste_values.pop(username, None)
            ui.notify(
                f"Verified {username}'s E2E fingerprint for room {client.room_code}.",
                type="positive",
            )
            self._append_system(
                f"Verified {username}'s E2E fingerprint out of band.",
                kind="verify",
            )
            self.render_messages.refresh()

        self._refresh_room_controls()

    def _verify_peer_with_paste(self, username: str) -> None:
        client = self.client
        if client is None or self.status != "connected" or client.mode is not Mode.E2E:
            return
        pasted = _normalize_pasted_fingerprint(
            self.peer_paste_values.get(username, "")
        )
        if not pasted:
            ui.notify("Paste the peer's out-of-band fingerprint first.", type="warning")
            return
        try:
            verified = client.verify_peer(username, pasted)
        except AttributeError as exc:
            if "fchmod" in str(exc):
                ui.notify(
                    "Saving trust pins requires POSIX file permissions (os.fchmod). Run on Linux/WSL.",
                    type="negative",
                    timeout=5500,
                )
            else:
                ui.notify(
                    "Could not save verification safely. Trust state unchanged.",
                    type="negative",
                )
            return
        except (OSError, ValueError):
            ui.notify(
                "Could not save verification safely. Trust state unchanged.",
                type="negative",
            )
            return

        if not verified:
            ui.notify(
                f"Fingerprint mismatch for {username}! Key was NOT approved.",
                type="negative",
                timeout=6000,
            )
        else:
            self.peer_paste_values.pop(username, None)
            ui.notify(
                f"Fingerprint matched and pinned for {username}.",
                type="positive",
            )
            self._append_system(
                f"Verified {username}'s E2E fingerprint via out-of-band match.",
                kind="verify",
            )
            self.render_messages.refresh()

        self._refresh_room_controls()

    def _revoke_peer(self, username: str) -> None:
        client = self.client
        if (
            client is None
            or self.status != "connected"
            or client.mode is not Mode.E2E
            or not client.room_code
        ):
            return
        try:
            client.trust_store.remove(client.room_code, username)
        except AttributeError as exc:
            if "fchmod" in str(exc):
                ui.notify(
                    "Updating trust pins requires POSIX file permissions (os.fchmod).",
                    type="negative",
                )
            else:
                ui.notify("Could not update trust store safely.", type="negative")
            return
        except (OSError, ValueError):
            ui.notify("Could not revoke trust pin safely.", type="negative")
            return

        self.verified_fp_expanded.discard(username)
        self._append_system(
            f"Revoked E2E trust pin for {username}. Re-verification required before sending.",
            kind="warn",
        )
        ui.notify(f"Revoked trust for {username}.", type="warning")
        self.render_messages.refresh()
        self._refresh_room_controls()

    # --------------------------------------------------------------- Messaging

    def _active_e2e_targets(self, peers: dict[str, Any]) -> list[str]:
        if self.selected_recipient and self.selected_recipient in peers:
            return [self.selected_recipient]
        return sorted(peers)

    async def _send_message(self) -> None:
        client = self.client
        if (
            client is None
            or self.status != "connected"
            or not client.connected
            or self.send_in_flight
            or self.message_input is None
        ):
            return

        text = self.message_input.value or ""
        if not text.strip():
            return
        if len(text.encode("utf-8")) > MAX_MESSAGE_BYTES:
            ui.notify(
                f"Message exceeds the {MAX_MESSAGE_BYTES:,}-byte protocol limit.",
                type="warning",
            )
            return

        peers = dict(client.peers)
        target_recipient = (
            self.selected_recipient
            if self.selected_recipient in peers
            else None
        )
        recipients: list[str] | None = (
            [target_recipient] if target_recipient is not None else None
        )

        if client.mode is Mode.E2E:
            targets = recipients if recipients is not None else sorted(peers)
            if not targets:
                ui.notify(
                    "Message not sent: no other members are in this room yet.",
                    type="warning",
                )
                return
            # Pre-check every recipient before calling send_text() so partial
            # multi-recipient delivery never happens when one peer is unverified.
            unverified = [
                name for name in targets if not client.is_peer_verified(name)
            ]
            if unverified:
                ui.notify(
                    "Message blocked. E2E requires explicit out-of-band fingerprint "
                    "verification first. Unverified: " + ", ".join(unverified),
                    type="warning",
                    timeout=6500,
                    multi_line=True,
                )
                return

        generation = self.generation
        self.send_in_flight = True
        self._sync_send_controls()
        try:
            await asyncio.to_thread(client.send_text, text, recipients)
        except TrustError:
            ui.notify(
                "Message blocked because an E2E recipient is not verified.",
                type="warning",
            )
        except (ChatClientError, OSError, ValueError):
            ui.notify(
                "Message could not be sent. Check the connection and try again.",
                type="negative",
            )
        except Exception:
            ui.notify("Message could not be sent safely.", type="negative")
        else:
            if generation == self.generation and self.client is client:
                self.message_input.value = ""
                self._update_byte_counter()
                self.messages.append(
                    DisplayMessage(
                        sender=client.username,
                        text=text,
                        time=_now(),
                        own=True,
                        recipient=target_recipient or "*",
                        mode=client.mode,
                    )
                )
                if len(self.messages) > MAX_DISPLAYED_MESSAGES:
                    self.messages = self.messages[-MAX_DISPLAYED_MESSAGES:]
                self.render_messages.refresh()
        finally:
            self.send_in_flight = False
            if generation == self.generation and self.client is client:
                self._sync_send_controls()

    def _sync_send_controls(self) -> None:
        client = self.client
        disabled = (
            self.send_in_flight
            or self.status != "connected"
            or client is None
        )
        for element in (self.message_input, self.send_button):
            if element is None:
                continue
            if disabled:
                element.disable()
            else:
                element.enable()

        if self.send_button is None or client is None:
            return

        spec = MODE_SPECS[client.mode]
        if self.send_in_flight:
            self.send_button.set_text("Sending")
            self.send_button.props(f"color={spec.button_color} text-color=dark")
            return

        if client.mode is Mode.E2E:
            peers = dict(client.peers)
            targets = self._active_e2e_targets(peers)
            if not targets:
                self.send_button.set_text("Wait")
                self.send_button.props("color=grey-7 text-color=white")
                return
            if any(not client.is_peer_verified(name) for name in targets):
                self.send_button.set_text("Blocked")
                self.send_button.props("color=warning text-color=dark")
                return

        self.send_button.set_text("Send")
        self.send_button.props(f"color={spec.button_color} text-color=dark")

    def _refresh_room_controls(self) -> None:
        self.render_status_ribbon.refresh()
        self.render_composer_bar.refresh()
        self.render_inspector.refresh()
        self._sync_send_controls()

    # ----------------------------------------------------------- Event Polling

    def _poll_events(self) -> None:
        while True:
            try:
                generation, event = self.events.get_nowait()
            except queue.Empty:
                break
            if generation != self.generation or self.client is None:
                continue
            kind = event.get("kind")
            if kind == "disconnected":
                self._remote_disconnected()
                break
            if self.status != "connected":
                continue
            if kind == "message":
                self._receive_message(event)
            elif kind == "roster":
                self._receive_roster(event)
            elif kind == "error":
                detail = str(event.get("message", "Relay error"))[:240]
                self._append_system(f"Relay error: {detail}", kind="error")
                self.render_messages.refresh()
                ui.notify(detail, type="negative", timeout=5000)

    def _receive_message(self, event: dict[str, Any]) -> None:
        payload = event.get("payload")
        sender = str(event.get("from", "Unknown"))
        recipient = event.get("to")
        if not isinstance(payload, bytes):
            self._append_system("Discarded a malformed incoming message.", kind="warn")
        else:
            try:
                text = payload.decode("utf-8")
            except UnicodeDecodeError:
                self._append_system(
                    f"Discarded a non-UTF-8 message from {sender}; this console displays UTF-8 text only.",
                    kind="warn",
                )
            else:
                self.messages.append(
                    DisplayMessage(
                        sender=sender,
                        text=text,
                        time=_now(),
                        own=sender == (self.client.username if self.client else None),
                        recipient=str(recipient) if recipient is not None else None,
                        mode=self.client.mode if self.client else None,
                    )
                )
        if len(self.messages) > MAX_DISPLAYED_MESSAGES:
            self.messages = self.messages[-MAX_DISPLAYED_MESSAGES:]
        self.render_messages.refresh()

    def _receive_roster(self, event: dict[str, Any]) -> None:
        client = self.client
        if client is None:
            return
        raw_peers = event.get("peers", {})
        current = set(raw_peers) if isinstance(raw_peers, dict) else set()
        is_e2e = client.mode is Mode.E2E

        for username in sorted(current - self.peer_names):
            if is_e2e:
                self._append_system(
                    f"{username} joined — compare and verify their SHA-256 fingerprint out of band.",
                    kind="join",
                )
            else:
                self._append_system(f"{username} joined the room.", kind="join")

        for username in sorted(self.peer_names - current):
            self.verified_fp_expanded.discard(username)
            self.peer_paste_values.pop(username, None)
            if self.selected_recipient == username:
                self.selected_recipient = None
            if is_e2e:
                self._append_system(
                    f"{username} left — room-scoped E2E trust pin removed.",
                    kind="leave",
                )
            else:
                self._append_system(f"{username} left the room.", kind="leave")

        self.peer_names = current
        self._refresh_room_controls()
        self.render_messages.refresh()

    def _remote_disconnected(self) -> None:
        if self.client is None or self.status != "connected":
            return
        self.status = "disconnected"
        self.generation += 1
        self.client.password = ""
        self.send_in_flight = False
        self._append_system(
            "Disconnected from the relay. Sending is disabled.", kind="error"
        )
        self.render_topbar.refresh()
        self.render_workspace.refresh()
        ui.notify(
            "Disconnected from the relay. Review the transcript or leave to reconnect.",
            type="negative",
            timeout=5500,
        )

    def _leave(self) -> None:
        client = self.client
        self.generation += 1
        self.client = None
        self.telemetry = None
        self.status = "idle"
        self.messages = []
        self.peer_names = set()
        self.selected_recipient = None
        self.verified_fp_expanded.clear()
        self.peer_paste_values.clear()
        self.send_in_flight = False
        self.message_input = None
        self.send_button = None
        self.byte_counter_label = None
        if client is not None:
            _close_client(client)
        self.render_topbar.refresh()
        self.render_workspace.refresh()
        ui.notify("Left the room. Room credentials were not saved.", type="info")

    def _page_disconnected(self) -> None:
        _ACTIVE_CONTROLLERS.discard(self)
        self.generation += 1
        client = self.client
        self.client = None
        self.telemetry = None
        self.status = "closed"
        if client is not None:
            _close_client(client)
    def _append_system(self, text: str, *, kind: str = "info") -> None:
        self.messages.append(
            DisplayMessage("SYSTEM", text, _now(), system=True, system_kind=kind)
        )
        if len(self.messages) > MAX_DISPLAYED_MESSAGES:
            self.messages = self.messages[-MAX_DISPLAYED_MESSAGES:]

    @staticmethod
    def _copy_text(text: str, label: str) -> None:
        if not text:
            return
        ui.clipboard.write(text)
        ui.notify(f"{label} copied to clipboard.", type="positive", timeout=2000)


_DEFAULT_RELAY_HOST = DEFAULT_RELAY_HOST
_ACTIVE_CONTROLLERS: weakref.WeakSet[DashboardController] = weakref.WeakSet()


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    stream = sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)())


def _supports_unicode() -> bool:
    encoding = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "utf" in encoding


def _print_startup_banner(host: str, port: int, relay_host: str) -> None:
    """Print a crisp startup banner once the web server is listening."""

    use_color = _supports_color()
    use_unicode = _supports_unicode()

    def style(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if use_color else text

    display_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    url = f"http://{display_host}:{port}"
    bind_note = f" (bound {host}:{port})" if host != display_host else ""
    ca_ok = CA_FILE.is_file()
    ca_mark = ("✓ " if use_unicode else "[OK] ") if ca_ok else ("✗ " if use_unicode else "[MISSING] ")
    ca_text = (
        style(f"{ca_mark}certs/ca.crt ready", "32")
        if ca_ok
        else style(f"{ca_mark}certs/ca.crt missing (TLS/E2E unavailable)", "31")
    )

    width = 64
    if use_unicode:
        tl, tr, bl, br, hl, vl, ml, mr, dot = "╭", "╮", "╰", "╯", "─", "│", "├", "┤", "·"
    else:
        tl, tr, bl, br, hl, vl, ml, mr, dot = "+", "+", "+", "+", "-", "|", "+", "+", "-"

    border = lambda s: style(s, "90")
    top = border(f"{tl}{hl * width}{tr}")
    mid = border(f"{ml}{hl * width}{mr}")
    bot = border(f"{bl}{hl * width}{br}")

    def row(label: str, raw_val: str, styled_val: str) -> str:
        prefix = f"  {label:<10} "
        pad = max(1, width - len(prefix) - len(raw_val))
        return (
            f"{border(vl)}  {style(f'{label:<10}', '90')} "
            f"{styled_val}{' ' * pad}{border(vl)}"
        )

    header_raw = f"  CHATREX  v{PROTOCOL_VERSION}  {dot}  Cryptographic Security Console"
    header_pad = max(1, width - len(header_raw))
    header_line = (
        f"{border(vl)}  {style('CHATREX', '1;97')}  "
        f"{style(f'v{PROTOCOL_VERSION}', '36')}  {style(dot, '90')}  "
        f"{style('Cryptographic Security Console', '37')}{' ' * header_pad}{border(vl)}"
    )

    url_raw = f"{url}{bind_note}"
    url_styled = style(url, "1;36") + (style(bind_note, "90") if bind_note else "")
    relay_raw = f"{relay_host}  (Plain :8080 | TLS/E2E :8443)"
    relay_styled = style(relay_host, "1;37") + style("  (Plain :8080 | TLS/E2E :8443)", "90")
    ca_raw = (
        f"{ca_mark}certs/ca.crt ready"
        if ca_ok
        else f"{ca_mark}certs/ca.crt missing (TLS/E2E unavailable)"
    )
    note_raw = "External relay only (start server.py separately)"
    note_styled = style(note_raw, "37")

    lines = [
        "",
        top,
        header_line,
        mid,
        row("Web UI", url_raw, url_styled),
        row("Relay", relay_raw, relay_styled),
        row("CA Cert", ca_raw, ca_text),
        row("Mode", note_raw, note_styled),
        bot,
        style("  Server opened and ready. Press Ctrl+C to stop.", "90"),
        "",
    ]
    print("\n".join(lines), flush=True)


def _install_windows_loop_guard() -> None:
    """Suppress benign WinError 10054 noise from Windows ProactorEventLoop on closed sockets."""

    if sys.platform != "win32":
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return

    previous_handler = loop.get_exception_handler()

    def _handler(
        active_loop: asyncio.AbstractEventLoop, context: dict[str, Any]
    ) -> None:
        exc = context.get("exception")
        if isinstance(exc, ConnectionResetError) and getattr(exc, "winerror", None) == 10054:
            return
        if previous_handler is not None:
            previous_handler(active_loop, context)
        else:
            active_loop.default_exception_handler(context)

    loop.set_exception_handler(_handler)


@ui.page("/")
def index() -> None:
    """Build isolated controller state for every browser page load."""

    DashboardController(_DEFAULT_RELAY_HOST).build()


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the ChatreX NiceGUI security console."
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Web UI bind address (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8081,
        help="Web UI port (default: 8081)",
    )
    parser.add_argument(
        "--relay-host",
        default=DEFAULT_RELAY_HOST,
        help=f"Default chat relay hostname or IPv4 address (default: {DEFAULT_RELAY_HOST})",
    )
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65_535:
        parser.error("--port must be between 1 and 65535")
    try:
        args.relay_host = _normalized_relay_host(
            args.relay_host, DEFAULT_RELAY_HOST
        )
    except ValueError:
        parser.error("--relay-host must be a valid IPv4 address or DNS hostname")
    return args


def main(argv: Sequence[str] | None = None) -> None:
    """Start only NiceGUI; never install packages or launch a relay."""

    global _DEFAULT_RELAY_HOST
    args = _parse_args(argv)
    _DEFAULT_RELAY_HOST = args.relay_host

    def _on_startup() -> None:
        _install_windows_loop_guard()
        _print_startup_banner(args.host, args.port, args.relay_host)

    def _on_shutdown() -> None:
        for controller in list(_ACTIVE_CONTROLLERS):
            controller._page_disconnected()
        print("\n  ChatreX console stopped.", flush=True)

    app.on_startup(_on_startup)
    app.on_shutdown(_on_shutdown)

    try:
        ui.run(
            host=args.host,
            port=args.port,
            title="CHATREX | Cryptographic Console",
            dark=True,
            reload=False,
            show=False,
            show_welcome_message=False,
            timeout_graceful_shutdown=2,
        )
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
