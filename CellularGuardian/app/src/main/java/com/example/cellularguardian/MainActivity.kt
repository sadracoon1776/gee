package com.example.cellularguardian

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.telephony.*
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executor

class MainActivity : ComponentActivity() {
    private lateinit var output: TextView
    private lateinit var scanButton: Button
    private lateinit var exportButton: Button
    private lateinit var historyButton: Button
    private val prefs by lazy { getSharedPreferences("guardian_local", Context.MODE_PRIVATE) }

    private val permissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { grants ->
            val granted = grants[Manifest.permission.READ_PHONE_STATE] == true &&
                grants[Manifest.permission.ACCESS_FINE_LOCATION] == true
            if (granted) startScan() else showMessage(
                "Permission not granted.\n\nCell information requires Phone State and precise location permissions on many Android versions. No scan was performed."
            )
        }

    private val exportLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri ->
            if (uri != null) {
                val history = prefs.getString("history_csv", "") ?: ""
                val exportError = try {
                    val stream = contentResolver.openOutputStream(uri)
                        ?: throw java.io.IOException("Android could not open the selected export destination.")
                    stream.bufferedWriter(Charsets.UTF_8).use { it.write(history) }
                    null
                } catch (error: Exception) {
                    error.localizedMessage ?: "Unknown file-writing error."
                }
                showMessage(
                    output.text.toString() + if (exportError == null) {
                        "\n\nCSV export saved."
                    } else {
                        "\n\nCSV export failed: $exportError"
                    }
                )
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
        showMessage(
            "Ready for a passive scan.\n\nThis app reads cellular information exposed by Android. It does not transmit, jam, probe, or interfere with radio equipment.\n\nA cell identity or signal anomaly alone cannot establish that a tower is malicious."
        )
    }

    private fun buildUi() {
        val outer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 42, 36, 28)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        val title = TextView(this).apply {
            text = "CELLULAR GUARDIAN"
            textSize = 24f
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 8)
        }
        val subtitle = TextView(this).apply {
            text = "PASSIVE CELLULAR SCANNER · v0.1"
            textSize = 12f
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 24)
        }

        scanButton = Button(this).apply {
            text = "START ONE-SHOT SCAN"
            setOnClickListener { requestScanPermissions() }
        }
        exportButton = Button(this).apply {
            text = "EXPORT SCAN HISTORY CSV"
            isEnabled = !(prefs.getString("history_csv", "") ?: "").isBlank()
            setOnClickListener { exportLauncher.launch("cellular_guardian_history.csv") }
        }
        historyButton = Button(this).apply {
            text = "VIEW LOCAL HISTORY"
            setOnClickListener {
                val history = prefs.getString("history_csv", "") ?: ""
                showMessage(if (history.isBlank()) "No saved scans yet." else history)
            }
        }

        output = TextView(this).apply {
            textSize = 14f
            setTextIsSelectable(true)
            setPadding(8, 18, 8, 18)
        }

        val scroll = ScrollView(this).apply {
            addView(output)
        }

        outer.addView(title)
        outer.addView(subtitle)
        outer.addView(scanButton)
        outer.addView(exportButton)
        outer.addView(historyButton)
        outer.addView(scroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
        ))
        setContentView(outer)
    }

    private fun requestScanPermissions() {
        val needed = arrayOf(
            Manifest.permission.READ_PHONE_STATE,
            Manifest.permission.ACCESS_FINE_LOCATION
        )
        val missing = needed.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) startScan()
        else permissionLauncher.launch(missing.toTypedArray())
    }

    private fun startScan() {
        scanButton.isEnabled = false
        scanButton.text = "SCANNING…"
        showMessage("Requesting one passive cell-information snapshot…\n\nAndroid and the modem determine which fields are available.")

        val tm = getSystemService(TELEPHONY_SERVICE) as TelephonyManager
        try {
            val executor: Executor = mainExecutor
            tm.requestCellInfoUpdate(executor, object : TelephonyManager.CellInfoCallback() {
                override fun onCellInfo(cells: MutableList<CellInfo>) {
                    renderResults(cells)
                }

                override fun onError(errorCode: Int, detail: Throwable?) {
                    val fallback = try { tm.allCellInfo ?: emptyList() } catch (_: SecurityException) { emptyList() }
                    if (fallback.isNotEmpty()) renderResults(fallback, "cached fallback after refresh error")
                    else finishScan(
                        "Android could not provide a cell snapshot.\nError code: $errorCode\n" +
                            (detail?.localizedMessage ?: "No additional detail.") +
                            "\n\nCheck permission, location services, SIM state, device support, and carrier restrictions."
                    )
                }
            })
        } catch (e: SecurityException) {
            finishScan("Permission or platform restriction prevented the scan:\n${e.localizedMessage}")
        } catch (e: Exception) {
            finishScan("Scan failed:\n${e.localizedMessage}")
        }
    }

    private fun renderResults(cells: List<CellInfo>, scanSource: String = "refresh callback") {
        val time = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ", Locale.US).format(Date())
        val sb = StringBuilder()
        val csv = StringBuilder("scan_time,radio_type,registered,plmn,cell_id,area_code,pci,channel,signal_dbm,signal_level,signal_value,signal_measurement_type,observed_at,cell_age_ms,scan_source\n")
        val plmns = mutableSetOf<String>()
        var saw2g = false

        sb.append("SCAN COMPLETE\nTime: ").append(time)
            .append("\nSource: ").append(scanSource)
            .append("\nCells reported: ").append(cells.size).append("\n\n")

        if (cells.isEmpty()) {
            sb.append("No cell records were returned. This is not evidence of a jammer.")
        }

        cells.forEachIndexed { index, cell ->
            val record = describeCell(cell)
            if (record.plmn.isNotBlank()) plmns.add(record.plmn)
            if (record.radio == "GSM") saw2g = true

            sb.append("CELL ").append(index + 1).append("\n")
            sb.append("Radio: ").append(record.radio).append("\n")
            sb.append("Role: ").append(if (record.registered) "Registered serving cell" else "Neighbor / not registered").append("\n")
            sb.append("PLMN: ").append(record.plmn.ifBlank { "Not exposed" }).append("\n")
            sb.append("Cell ID: ").append(record.cellId).append("\n")
            sb.append("Area code: ").append(record.area).append("\n")
            sb.append("PCI / PSC: ").append(record.pci).append("\n")
            sb.append("Channel: ").append(record.channel).append("\n")
            sb.append("Signal: ").append(record.signalValue).append(" (").append(record.signalType).append(", level ").append(record.level).append(")\n")
            sb.append("Observation age: ").append(record.ageMs).append(" ms; source: ").append(scanSource).append("\n\n")

            csv.append(csvEscape(time)).append(",")
                .append(csvEscape(record.radio)).append(",")
                .append(record.registered).append(",")
                .append(csvEscape(record.plmn)).append(",")
                .append(csvEscape(record.cellId)).append(",")
                .append(csvEscape(record.area)).append(",")
                .append(csvEscape(record.pci)).append(",")
                .append(csvEscape(record.channel)).append(",")
                .append(if (record.signalType == "RSSI") record.signalValue else "").append(",")
                .append(record.level).append(",")
                .append(csvEscape(record.signalValue)).append(",")
                .append(csvEscape(record.signalType)).append(",")
                .append(csvEscape(record.observedAt)).append(",")
                .append(record.ageMs).append(",")
                .append(csvEscape(scanSource)).append("\n")
        }

        sb.append("REVIEW NOTES\n")
        if (plmns.size > 1) sb.append("• Multiple PLMN identities appeared in this snapshot. This can be normal (roaming, shared infrastructure, neighboring networks); verify against a trusted source.\n")
        if (saw2g) sb.append("• A GSM (2G) record was reported. Its presence alone does not prove a downgrade attack. CDMA technology is reported separately.\n")
        if (plmns.isEmpty()) sb.append("• Network identity was unavailable for the reported records.\n")
        sb.append("• Unknown or neighboring cells are not automatically suspicious.\n")
        sb.append("• This snapshot cannot confirm or rule out an IMSI catcher or jammer.\n")
        sb.append("\nPrivacy: records are stored locally on this device. No network upload is performed.")

        val old = prefs.getString("history_csv", "") ?: ""
        val malformedLegacyRows = ScanHistoryCsv.malformedRowCount(old)
        val combined = ScanHistoryCsv.append(old, csv.toString())
        if (malformedLegacyRows > 0) {
            sb.append("\n\nLEGACY HISTORY WARNING: ").append(malformedLegacyRows)
                .append(" row(s) have malformed CSV field counts. They were preserved unchanged for manual review; concatenated rows cannot be safely reconstructed.")
        }
        prefs.edit().putString("history_csv", combined).apply()
        exportButton.isEnabled = combined.isNotBlank()
        finishScan(sb.toString())
    }

    private data class CellRecord(
        val radio: String, val registered: Boolean, val plmn: String,
        val cellId: String, val area: String, val pci: String,
        val channel: String, val signalValue: String, val signalType: String,
        val level: Int, val observedAt: String, val ageMs: Long
    )

    private fun describeCell(cell: CellInfo): CellRecord {
        val signal = cell.cellSignalStrength
        var radio = "Unknown"
        var plmn = ""
        var cellId = "Unavailable"
        var area = "Unavailable"
        var pci = "Unavailable"
        var channel = "Unavailable"

        when (cell) {
            is CellInfoLte -> {
                radio = "LTE"
                val id = cell.cellIdentity
                plmn = joinPlmn(id.mccString, id.mncString)
                cellId = available(id.ci)
                area = available(id.tac)
                pci = available(id.pci)
                channel = available(id.earfcn)
            }
            is CellInfoNr -> {
                radio = "NR (5G)"
                val id = cell.cellIdentity as CellIdentityNr
                plmn = joinPlmn(id.mccString, id.mncString)
                cellId = available(id.nci)
                area = available(id.tac)
                pci = available(id.pci)
                channel = available(id.nrarfcn)
            }
            is CellInfoWcdma -> {
                radio = "WCDMA"
                val id = cell.cellIdentity
                plmn = joinPlmn(id.mccString, id.mncString)
                cellId = available(id.cid)
                area = available(id.lac)
                pci = available(id.psc)
                channel = available(id.uarfcn)
            }
            is CellInfoGsm -> {
                radio = "GSM"
                val id = cell.cellIdentity
                plmn = joinPlmn(id.mccString, id.mncString)
                cellId = available(id.cid)
                area = available(id.lac)
                pci = available(id.bsic)
                channel = available(id.arfcn)
            }
            is CellInfoCdma -> {
                radio = "CDMA"
                val id = cell.cellIdentity
                cellId = available(id.basestationId)
                area = "Network ${available(id.networkId)} / System ${available(id.systemId)}"
            }
        }

        val signalType = when (radio) {
            "GSM" -> "RSSI"
            "LTE" -> "RSRP"
            "NR (5G)" -> "SS-RSRP"
            "WCDMA" -> "RSCP"
            "CDMA" -> "CDMA_dBm"
            else -> "UNKNOWN"
        }
        val signalValue = if (signal.dbm == CellInfo.UNAVAILABLE) "Unavailable" else signal.dbm.toString()
        // getTimestampMillis() was added in API 30; this app supports API 29.
        // The older getTimeStamp() returns nanoseconds in the same boot-time base.
        val cellTimestampMs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            cell.timestampMillis
        } else {
            cell.timeStamp / 1_000_000L
        }
        val ageMs = (SystemClock.elapsedRealtime() - cellTimestampMs).coerceAtLeast(0L)
        val observedAt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ", Locale.US)
            .format(Date(System.currentTimeMillis() - ageMs))
        return CellRecord(
            radio, cell.isRegistered, plmn, cellId, area, pci, channel,
            signalValue, signalType, signal.level, observedAt, ageMs
        )
    }

    private fun available(value: Int): String =
        if (value == CellInfo.UNAVAILABLE) "Unavailable" else value.toString()

    private fun available(value: Long): String =
        if (value == CellInfo.UNAVAILABLE_LONG) "Unavailable" else value.toString()

    private fun joinPlmn(mcc: String?, mnc: String?): String {
        if (mcc.isNullOrBlank() || mnc.isNullOrBlank()) return ""
        return "$mcc-$mnc"
    }

    private fun csvEscape(value: String): String =
        "\"" + value.replace("\"", "\"\"") + "\""

    private fun finishScan(message: String) {
        scanButton.isEnabled = true
        scanButton.text = "START ONE-SHOT SCAN"
        showMessage(message)
    }

    private fun showMessage(message: String) {
        output.text = message
    }
}
