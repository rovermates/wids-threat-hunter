# Live passive monitoring — first implementation

## Download and install requirements

Install these requirements before using live monitoring on Windows:

| Requirement | Official download | What to install |
| --- | --- | --- |
| Python 3.12 (64-bit) | [Python 3.12.10 for Windows](https://www.python.org/downloads/release/python-31210/) | Select the Windows 64-bit installer and include the Python launcher. |
| TShark (Wireshark 4.4 or newer) | [Download Wireshark](https://www.wireshark.org/download.html) | Install Wireshark with its **TShark** component enabled. |
| Npcap (Windows live capture) | [Download Npcap](https://npcap.com/#download) | Enable **Support raw 802.11 traffic (and monitor mode) for wireless adapters** during installation. If already installed, verify this option or rerun the installer. |
| Trained model | [Download the bundled v4.1.0 model](https://raw.githubusercontent.com/rovermates/wids-threat-hunter/v4.1.0/backend/models/v7_error_reduction_final/trained_ensemble.joblib) | **Already included in the project; no separate installation or training is needed.** Download only to restore a missing model in the matching v4.1.0 project. Save it as `backend/models/v7_error_reduction_final/trained_ensemble.joblib`. |

Download the [complete project release](https://github.com/rovermates/wids-threat-hunter/releases/tag/v4.1.0) first; the model file alone cannot run the application. After installing the requirements, run **setup.cmd**, then **start.cmd**. Open **Live monitoring** in the dashboard and select **Recheck requirements**.

A **monitor-mode-capable Wi-Fi adapter and compatible driver** are also required; installing TShark and Npcap does not make an unsupported adapter compatible. Use a separate adapter for capture: monitor mode can disconnect the adapter carrying your internet connection. Npcap is not needed for saved-PCAP uploads or sample replay.

The dashboard now has an independent live monitoring panel. Existing PCAP/CSV
uploads, packet tables, exports and benchmark panels retain their previous roles.
Live data is shown in the live panel, not mixed into an uploaded capture's results.

## Run

The live panel always displays prerequisites. On opening, a read-only system
check reports TShark/model availability and the Npcap library on Windows.
Use Recheck requirements after installing dependencies. Installed software is
not proof of adapter compatibility: monitor/radiotap capability is checked when
starting a selected interface. The automatic page-load check never enables
monitor mode or begins capture. Missing Npcap disables live start but does not
prevent saved-PCAP replay. Existing upload functionality is unchanged.

Start the local server as usual, bound to `127.0.0.1`. Open Live monitoring,
select Check interfaces, choose a local device, acknowledge authorization, and
select Start live. Stop ends the capture process; sessions automatically end
after 15 minutes in the UI (API range 10–3,600 seconds). No capture starts merely
by opening the dashboard. Closing the browser does not stop the bounded server
session; use Stop or terminate the server.

A dedicated monitor-capable wireless adapter is recommended. Monitor mode may
interrupt the selected adapter's normal connection. Windows requires Npcap with
compatible raw 802.11 support. Linux requires a configured wireless capture
interface and suitable capture permissions. The application does not install
drivers, alter privileges, configure interfaces, or reconnect Wi-Fi. It rejects
interfaces that do not advertise monitor-mode `IEEE802_11_RADIO` support. That
capability check does not guarantee that the driver will capture successfully.

Coverage is the adapter's **current channel only**. There is no automatic channel
hopping. Devices on unobserved channels cannot be assessed. Ethernet-only capture
does not contain the required AP advertisements. The development PC initially
lacked Npcap; after installation, an on-air test completed successfully. See the
hardware verification results below.

For software-only demonstration, Replay sample PCAP runs the bundled
`data/sample_wifi.pcap` through the same decoder and streaming inference. The UI
labels replay explicitly; it does not scan the current Wi-Fi and is not a timed
reproduction of the original radio traffic. Capture timestamps drive features;
replay batches are spaced by one second for display.

## Detection and trust

All decoded Wi-Fi frames supply model context. Beacons/probe responses receive
model scores using the existing artifact and stateful feature builders. Small
batches flush every two seconds or 256 decoded frames. Scores are not calibrated
probabilities. Throughput, buffering, capture loss and radio coverage can affect
results; the displayed batch time measures inference/aggregation, not total
over-the-air detection latency. Driver packet-loss statistics are not yet exposed.

Manually register administrator-verified SSID/BSSID combinations, optional channel,
and open/privacy-enabled expectations. This initial security comparison is the
privacy bit, not a WPA2/WPA3 or cipher fingerprint. Unknown BSSIDs copying a
registered SSID add evidence; legitimate multi-AP deployments must register each
authorized BSSID. Hidden SSIDs cannot support that comparison. A registered BSSID
does not bypass ML or configuration checks and can itself be spoofed.

An alert requires three suspicious advertisements in the last five observations,
within ten capture seconds, spanning at least two seconds. This policy reduces
single-frame noise but can delay or miss short attacks. It has not been assigned
a live accuracy/F1 score. Observations become stale after thirty seconds without
receipt. A confirmed suspicion is not a verified rogue identity. Missing RSSI is
counted in `/api/live/status`; model imputation handles missing values, with
reduced evidence. History resets between sessions. Registry changes require a
stopped session to avoid mixing policies within confirmation history.

## Limits and containment

At most 2,000 AP histories, 500 trusted AP records and 1,000 audit events are kept.
The UI shows the first 100 APs; the live status endpoint exposes the bounded full
set. Raw frames are not archived by this feature. Capture queues are bounded;
overload can cause upstream loss. A session is bounded to one million input
packets. Invalid decoded rows are rejected and counted in `capture_quality`;
they are not classified as safe. The UI warns when any rows are rejected.
Decoder process failures and timestamp reversals stop the session with an error.

**No AP-disconnection or containment action is implemented in this increment.**
The API and UI explicitly report containment unavailable. Disabling a controlled
AP needs its controller/router/hostapd management interface and verified mapping
from detected BSSID to owned device. It must not be confused with removing a
client or disconnecting this PC. No deauthentication frames are transmitted.

Registry and audit are in `data/dashboard/live.sqlite3`, excluded from the
distribution. Live routes reject remote clients, foreign Host headers, and
cross-origin browser requests. This remains a single-user local application,
not a remotely authenticated service; do not expose it publicly.

## API

- `GET /api/live/interfaces`: local interface inventory and driver warnings.
- `GET /api/live/status`: session, counters, per-AP evidence and capability limits.
- `POST /api/live/start`: `{mode:"live"|"replay", interface:"...", duration_seconds:900, authorized:true}`.
- `POST /api/live/stop`: request bounded worker/process shutdown.
- `GET/PUT /api/live/trusted`: list or save a validated registry entry.
- `DELETE /api/live/trusted/{bssid}`: remove an entry while stopped.
- `GET /api/live/audit`: latest 100 audit events.

Native command semantics: https://www.wireshark.org/docs/man-pages/tshark.html

## Validation on 2026-10-22

- 129 backend regression tests passed; one additional radiotap/context command
  test passed separately (130 tests total).
- All six Playwright browser tests passed, including actual replay, registry,
  audit, existing uploads/exports, failure recovery and mobile layout.
- Production frontend build passed. Streaming and offline feature values and
  predictions matched exactly on the native TShark parity fixture across batch
  boundaries. Silent-process stop and nonzero decoder exits were tested.
- These initial tests preceded the hardware verification below. Controller
  containment remains outside scope. The existing trained artifact is unchanged.

## Hardware verification after Npcap installation

On 2026-10-22, the Ralink/MediaTek USB adapter (VID 148F / PID 5370,
driver 5.1.38.0) exposed monitor-mode radiotap capture through Npcap 1.90.
The first live attempt exposed a parser assumption: some frame type/subtype
values use hexadecimal syntax. This is now supported without relaxing numeric
ranges. A subsequent attempt encountered out-of-range values; live ingestion
now rejects and counts invalid rows instead of stopping the entire session.
Offline upload validation remains strict.

The final 30-second live backend test completed with:

| Observation | Result |
|---|---:|
| Valid Wi-Fi frames processed | 1,017 |
| AP advertisements evaluated | 145 |
| Distinct AP BSSIDs observed | 5 |
| ML-flagged advertisements | 0 |
| Confirmed suspicions at end | 0 |
| Invalid frames rejected | 8 |
| Advertisements missing RSSI | 0 |

Managed mode and connection to the original Wi-Fi profile were verified after
the test. Earlier recovery attempts returned access-denied from WlanHelper;
reconnecting the saved Wi-Fi profile restored normal operation. If a monitor
session leaves the adapter disconnected, reconnect in Windows Wi-Fi settings.
A dedicated capture adapter remains preferable to sharing the PC's connection.

This verifies hardware ingestion and the live inference path on this adapter,
not detection accuracy or absence of rogue APs. There was no labelled rogue AP
injected into this test, and observations are limited to the monitored channel
and time window. Private SSIDs, BSSIDs and diagnostic metadata remain in ignored
local `tmp/` files and are not included in the shareable package.
