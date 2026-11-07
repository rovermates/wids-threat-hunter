# v4.1.0 — Live monitoring dashboard

This version adds passive live rogue-AP suspicion alerts alongside existing PCAP/CSV analysis.

- Collapsed Live Monitoring card with a top-right chevron and always-visible session status.
- Requirements checks for TShark, the model and Npcap; monitor-capable hardware is verified separately.
- Trusted AP registry, repeated-evidence confirmation, audit log and clearly labelled PCAP replay.
- Hexadecimal frame-field parsing and counted rejection of invalid live frames.
- Existing trained v7 model and upload workflow retained.

## Live capture requirements and limitation

Use a compatible monitor-mode Wi-Fi adapter/driver and TShark 4.4+. Windows also requires Npcap installed with raw 802.11 support.

**Use a separate capture adapter.** Monitoring with the adapter providing your internet connection can disconnect Wi-Fi and hide available networks. Stopping capture does not reliably restore normal mode on every driver. Reconnect through Windows Wi-Fi settings, or unplug/reconnect the USB adapter if needed. Automatic connection recovery is not implemented. Capture covers the current channel only.

No AP blocking, deauthentication or controller containment is included. Alerts are suspicions, not verified rogue identities.

## Validation

136 backend tests passed during finalization. Existing browser workflows and the updated live-panel tests passed; the production frontend built successfully. The earlier 30-second hardware test processed 1,017 frames and 145 advertisements across five BSSIDs, with zero alerts and eight invalid frames rejected. This verifies the capture/inference path, not detection accuracy or absence of threats.

Install/run instructions are in README.md; detailed limits are in docs/live-monitoring.md.
