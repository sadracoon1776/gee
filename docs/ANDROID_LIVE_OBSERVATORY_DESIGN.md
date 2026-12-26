# Android Live Observatory — Design

**Status:** Proposed architecture; not yet implemented or field-verified.  
**Target:** Android phone. **Initial scope:** Multiple independent, receive-only adapters feeding one local evidence system.

## User goals

The project owner wants GEE to help people detect, assess, and respond to suspected hostile collection or interference while protecting their own devices and supporting authorized cybersecurity work. The intended product goals are:

1. Observe cellular, Wi-Fi, Bluetooth LE, and optional SDR metadata through supported receiver integrations.
2. Give users a clear, evidence-based view of suspicious patterns without presenting an anomaly as proof of an attack.
3. Provide a rapid **Protect My Phone** workflow that helps users isolate their own device, explains which radios remain active, and verifies the state the Android platform exposes.
4. Include an **Active Response / Transmit** capability for authenticated alerts and harmless diagnostics to receivers the user owns or is explicitly authorized to test.
5. Confirm receipt where the protocol supports acknowledgement, and keep a local audit record of each authorized transmission.
6. Keep evidence local by default, avoid automatic export or cloud upload, and provide user-controlled deletion.
7. Support defensive cybersecurity without retaliatory interference with third-party networks or devices.

These are product goals, not claims that the current app implements them. Each capability remains subject to platform, hardware, permission, and legal constraints.

## Product decisions

1. Android is the scanner host and supplies the scanner's location.
2. Cellular metadata, Wi-Fi, Bluetooth LE, and optional external SDR are separate adapters.
3. Every adapter emits the same normalized observation model.
4. Evidence stays in app-private local storage. No automatic export, cloud sync, or telemetry.
5. The user can clear retained evidence through a visible **Clear Records** action and a second explicit confirmation.
6. Scanner position, observation position, and estimated emitter position are distinct concepts.
7. Classifications and anomaly assessments are hypotheses with provenance and confidence, not claims of malicious intent.

## Receiver adapters

### Cellular metadata

Use Android TelephonyManager and supported cell-information APIs for serving/neighbor metadata exposed by the OS and modem. Request runtime permissions and location services as required. Retain only relevant network metadata (radio technology, PLMN, area/cell identifiers, PCI/PSC, channel, registration status, signal measurements). Never collect IMSI, phone numbers, call/message contents, or subscriber-linked identifiers.

Android and modem vendors limit field availability and refresh rates. This is not a general-purpose cellular spectrum scanner or protocol decoder. Missing fields remain unavailable; do not infer them.

### Wi-Fi

Use supported Android Wi-Fi scan/result APIs where available. Respect OS permissions, user restrictions, and scan throttling. Record AP metadata only (frequency/channel, security capabilities, signal level, and a locally pseudonymized BSSID if short-term correlation is necessary). Do not connect, probe, deauthenticate, inspect traffic, or collect client identities. A scan coordinate is the phone's position, not proof of the AP's physical location.

### Bluetooth LE

Use Android BLE scanning APIs to receive advertisements. Keep only the minimum passive metadata needed for technical classification. Pseudonymize rotating addresses at collection time; avoid retaining raw addresses, personal device names, or payloads. Do not pair, connect, solicit data, or track a person or handset. Address rotation must not automatically be treated as a new physical emitter.

### External SDR

Treat SDR as an optional USB-OTG receiver with model-specific driver/bridge support. Android does not guarantee compatibility with arbitrary SDR hardware. Keep it behind a documented adapter interface and validate each supported receiver. The first SDR milestone should be coarse spectrum/energy metadata only where supported. No cellular signaling interception, subscriber capture, payload decoding, transmission, jamming, or active probing.

## Shared pipeline

~~~text
Android location provider ───────────────┐
Cellular metadata adapter ───────────────┤
Wi-Fi observation adapter ──────────────┤
Bluetooth LE advertisement adapter ─────┼─> Normalizer
Optional USB SDR adapter ────────────────┘      |
                                                 v
                                    Validation + pseudonymization
                                                 |
                                                 v
                                     Classification + correlation
                                                 |
                                                 v
                                       Evidence/confidence engine
                                                 |
                                  ┌──────────────┴─────────────┐
                                  v                            v
                           Local Room DB               Live observatory UI
~~~

Adapters declare capabilities and limitations. Preserve source provenance. Distinguish unavailable values from zero, false, or empty values.

## Normalized observation model

Extend the existing schema with:

- observation ID, UTC observation timestamp, local sensor ID, adapter type, and technology.
- short-lived pseudonymous source key; never assume it is a permanent emitter identity.
- only metadata actually exposed by the adapter and allowed by the privacy boundary.
- scanner latitude/longitude, horizontal accuracy, location timestamp, and location provider.
- measured RSSI and optional measured bearing, with sensor/measurement provenance.
- classification and classification confidence, anomaly assessment and assessment confidence, kept separate.
- adapter version, device model, and Android API level for acquisition provenance.

Location is nullable. If no fresh fix exists, store the observation without coordinates and mark location unavailable/stale. Never silently reuse a stale fix as current.

## Location semantics

Use Android location services to tag each observation with the phone's position and horizontal accuracy. Request location while the user has enabled scanning, explain its purpose, and use a foreground service with a persistent notification for supported continuous scanning. Follow current Android foreground-service and background-location rules; do not request background location unless a documented feature requires it.

Keep four fields/concepts separate:

- **Scanner position:** where the Android receiver was.
- **Observation position:** normally the scanner position at the observation timestamp.
- **Emitter position estimate:** optional inference only when sufficient independent measurements support it.
- **Emitter-location confidence:** uncertainty and method behind that estimate.

A single GPS-tagged detection does not locate a tower, Wi-Fi AP, or Bluetooth emitter. Do not place a precise emitter pin from one observation. Multi-position correlation, independent sensors, directional measurements, or validated ranging may support estimates; show uncertainty and method. RSSI alone is not reliable ranging because propagation, obstructions, antenna orientation, and multipath vary. Account for movement of the phone before inferring emitter movement.

## Local evidence retention

Use Room/SQLite in app-private storage as the single store for all adapters. Suggested tables:

- observations: normalized acquisition facts.
- emitter hypotheses: confidence-bearing associations between observations.
- assessments: versioned classifications/anomaly results and supporting observation IDs.
- scan sessions: start/stop, enabled adapters, permission/receiver state, and errors.
- clear events: minimal timestamp/action record without deleted observation contents.

Do not create export files automatically. Do not add cloud sync or network upload. Disable Android backup for evidence-bearing data unless a future explicit backup design is reviewed. Where feasible, encrypt the database with a key held by Android Keystore. Never log raw radio identifiers or observation payloads to Logcat, crash reports, analytics, or notifications.

### Clear Records behavior

1. Tapping **Clear Records** opens a confirmation dialog explaining that all locally retained observations, emitter associations, assessments, and scan history will be permanently deleted.
2. The dialog offers **Cancel** and **Clear all records**. No deletion occurs before the second explicit tap.
3. On confirmation, stop active acquisition first, then delete transactionally across all evidence tables.
4. Keep only a minimal clear-event audit entry (timestamp and action type), not deleted content or identifiers.
5. Refresh counts, timelines, maps, and caches so deleted observations are no longer visible.
6. If deletion fails, report failure and do not claim success.

No automatic expiry is enabled initially. Manual confirmed clearing is the ordinary deletion path.

## Live observatory interface

- Scanner status: scanning/stopped, location permission/status, GPS accuracy, active adapters, receiver state, and last successful observation per adapter.
- Live feed: time, adapter, broad class, signal measurement, scanner accuracy, and confidence; never expose raw device identifiers.
- Map: scanner observation points by default. Estimated emitter locations appear only as a distinct overlay with uncertainty and method.
- Evidence timeline: linked observations, assessment history, and reasons supporting or weakening a hypothesis.
- Controls: Start, Stop, adapter enable/disable, and Clear Records with confirmation.
- No export control in the initial release.

## Safety, privacy, and inference constraints

- Receive-only operation: no transmission, jamming, impersonation, probing, flooding, deauthentication, pairing, or unauthorized connection.
- No subscriber identifiers, communications content, application payloads, or personal handset tracking.
- Pseudonymize radio addresses at the sensor edge; rotate keys and limit correlation windows where feasible.
- Do not identify a person or infer ownership from a radio observation.
- An anomaly score is an investigative lead, never proof of an IMSI catcher, jammer, or malicious operator.
- Keep classification confidence, anomaly confidence, and emitter-location confidence separate.
- Discount correlated samples; document sensor reliability, independent corroboration, observation age, and alternative explanations.

## Implementation sequence

1. Foundation: Room schema, normalized model, adapter interface, local repository, and null/stale-location tests.
2. Android location + cellular: permission flow, foreground scanning session, fresh GPS tagging, cellular metadata adapter.
3. Wi-Fi + BLE: passive metadata adapters, OS throttling/permission handling, address pseudonymization, rotating-identifier tests.
4. Live UI: scanner state, adapter health, observation feed, scanner-position map, local evidence timeline.
5. Clear Records: confirmation dialog, stop-before-delete, transactional deletion, minimal clear audit, and tests proving all evidence tables/caches are cleared.
6. External SDR: capability interface and one validated USB-OTG receiver integration; no assumption of universal compatibility.
7. Correlation and validation: multi-session/multi-position tests, confidence calibration, false-positive review, field validation with known benign sources.

## Verification checklist

- No adapter transmits or initiates a connection.
- Every observation has timestamp and adapter provenance.
- Location fixes include timestamp and accuracy; stale/missing fixes are never represented as current.
- Scanner coordinates are never displayed as emitter coordinates.
- Rotating radio addresses do not automatically create new emitter identities.
- Evidence survives process restart and is not uploaded or automatically exported.
- Clear Records requires confirmation and transactionally deletes all evidence-bearing records.
- Tests cover permission denial, location disabled, stale GPS, scan throttling, missing fields, adapter failure, and clear-operation failure.
- UI consistently describes anomalies and emitter locations as uncertain estimates.
