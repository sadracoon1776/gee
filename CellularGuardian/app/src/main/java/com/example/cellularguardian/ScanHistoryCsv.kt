package com.example.cellularguardian

/**
 * Keeps a bounded, well-formed CSV history with exactly one header row.
 * Each scan CSV is expected to contain its own header followed by zero or more rows.
 */
internal object ScanHistoryCsv {
    const val HEADER =
        "scan_time,radio_type,registered,plmn,cell_id,area_code,pci,channel,signal_dbm,signal_level,signal_value,signal_measurement_type,observed_at,cell_age_ms,scan_source"
    private const val LEGACY_HEADER =
        "scan_time,radio_type,registered,plmn,cell_id,area_code,pci,channel,signal_dbm,signal_level"

    fun malformedRowCount(history: String): Int {
        val lines = history.lineSequence().filter { it.isNotBlank() }.toList()
        val data = if (lines.firstOrNull() == HEADER || lines.firstOrNull() == LEGACY_HEADER) lines.drop(1) else lines
        return data.count { csvFieldCount(it) !in setOf(10, 15) }
    }

    private fun csvFieldCount(line: String): Int {
        var fields = 1
        var quoted = false
        var index = 0
        while (index < line.length) {
            when (line[index]) {
                '"' -> {
                    if (quoted && index + 1 < line.length && line[index + 1] == '"') index++
                    else quoted = !quoted
                }
                ',' -> if (!quoted) fields++
            }
            index++
        }
        return if (quoted) -1 else fields
    }

    fun append(history: String, scanCsv: String, maxRows: Int = 1000): String {
        require(maxRows > 0) { "maxRows must be positive" }

        val incoming = scanCsv.lineSequence().filter { it.isNotBlank() }.toList()
        val storedLines = history.lineSequence().filter { it.isNotBlank() }.toList()
        val firstLine = storedLines.firstOrNull()
        val hasHeader = firstLine == HEADER
        val hasLegacyHeader = firstLine == LEGACY_HEADER
        val header = HEADER
        // Earlier versions used a 10-column header. Drop that header while
        // preserving its data rows; unrecoverable concatenated rows remain local
        // for manual review rather than being silently rewritten.
        val existingRows = if (hasHeader || hasLegacyHeader) storedLines.drop(1) else storedLines
        // Upgrade valid 10-column legacy rows to the current 15-column schema.
        // Merely replacing the header would make every old row structurally invalid.
        val normalizedExistingRows = existingRows.map { row ->
            if (csvFieldCount(row) == 10) "$row,,,,," else row
        }
        val newRows = incoming.drop(1).filter { it != header }
        val retainedRows = (normalizedExistingRows + newRows).takeLast(maxRows)
        return (listOf(header) + retainedRows).joinToString(separator = "\n", postfix = "\n")
    }
}
