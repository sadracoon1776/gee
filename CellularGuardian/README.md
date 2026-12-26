# Cellular Guardian (Android) — v0.1

A standalone, passive cellular-information scanner prototype.

## What it does
- Requests a one-shot cell-information snapshot through Android `TelephonyManager`.
- Displays cell technology, registered/neighbor status, PLMN, cell identifiers, area codes, PCI/PSC, channel and signal measurements when exposed by the device.
- Adds cautious review notes for multiple PLMN identities and 2G/CDMA observations.
- Stores a rolling local CSV history (up to 1,000 cell rows) and exports the complete history, including one header row.
- Does not upload data or transmit radio signals.

## Important limitations
- A scan cannot reliably identify or prove an IMSI catcher or jammer.
- Android, modem firmware, carrier policy, permissions, SIM state and location settings determine which records and fields are available.
- Neighbor cells are not malicious merely because they are not the registered serving cell.
- Multiple PLMNs and 2G observations can be entirely legitimate.
- The prototype does not perform RF spectrum analysis, decode cellular signaling, or inspect baseband authentication.
- Existing history from older builds is migrated to a valid single-header CSV when the next scan is saved.
- This version does not implement a cellular disconnect control. Ordinary third-party Android apps cannot universally control modem attachment or force a persistent network detach.

## Build
1. Install Android Studio with Android SDK Platform 35.
2. Open this project directory.
3. Allow Gradle sync to complete.
4. Build > Build Bundle(s) / APK(s) > Build APK(s).

Minimum Android version: Android 10 (API 29). Target SDK: 35.

## Permissions
The app requests:
- `READ_PHONE_STATE`
- `ACCESS_FINE_LOCATION`

Android may require location permission and enabled location services before exposing cell information. Permission behavior varies by OS release and device.

## Data handling
Scan history is kept in the app's private SharedPreferences storage. Uninstalling the app removes this local history. The export action creates a CSV file chosen by the user. The exported file can be imported into GEE with `gee ingest cellular_guardian_history.csv --format android-csv --db observations.sqlite3`.
