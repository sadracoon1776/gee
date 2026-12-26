# Observation schema

GEE accepts newline-delimited JSON (JSONL). Each line is one observation from a receive-only scanner. Unknown fields are ignored.

## Common fields

| Field | Type | Meaning |
|---|---|---|
| `timestamp` | ISO-8601 string | UTC observation time; timezone is required |
| `sensor_id` | string | Local sensor label; do not put personal information here |
| `source_id` | string | Short-lived pseudonymous source key; rotate where practical |
| `technology` | string | `cellular`, `wifi`, `bluetooth`, or `unknown` |
| `rssi_dbm` | number | Received signal strength in dBm |
| `latitude`, `longitude` | number | Optional sensor position, not emitter position |
| `bearing_deg` | number | Optional measured bearing from a directional receive antenna |
| `metadata` | object | Protocol metadata; never include payloads or subscriber identifiers |

## Cellular metadata

Example keys: `rat` (2G/3G/4G/5G), `mcc`, `mnc`, `tac`, `lac`, `cell_id`, `arfcn`, `pci`, `operator_name`, `registered`, `encryption`, `neighbor_cell_ids`.

Only include fields actually exposed by a lawful receive-only scanner. Do not attempt to obtain IMSIs, TMSIs, phone numbers, call data, or message contents.

## Wi-Fi metadata

Example keys: `ssid` (optional), `bssid` (prefer a rotating pseudonym), `channel`, `security`. Avoid collecting client MAC addresses or traffic contents.

## Bluetooth metadata

Example keys: `address_pseudonym`, `name` (optional), `address_type`, `rssi`, `service_uuids` (only if passively advertised). Avoid active scanning, pairing, or connection attempts.

## Example

```json
{"timestamp":"2026-12-26T12:00:00Z","sensor_id":"field-unit-1","source_id":"cell-a7","technology":"cellular","rssi_dbm":-54,"latitude":44.30,"longitude":-78.32,"metadata":{"rat":"LTE","mcc":"302","mnc":"720","tac":"1234","cell_id":"987654","pci":211,"encryption":"LTE"}}
```
