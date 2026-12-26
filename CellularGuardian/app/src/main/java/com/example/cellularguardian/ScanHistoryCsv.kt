package com.example.cellularguardian

/**
 * Keeps a bounded, well-formed CSV history with exactly one header row.
 * Each scan CSV is expected to contain its own header followed by zero or more rows.
 */
internal object ScanHistoryCsv {
    const val HEADER =
        "scan_time,radio_type,registered,plmn,cell_id,area_code,pci,channel,signal_dbm,signal_level"

    fun append(history: String, scanCsv: String, maxRows: Int = 1000): String {
        require(maxRows > 0) { "maxRows must be positive" }

        val incoming = scanCsv.lineSequence().filter { it.isNotBlank() }.toList()
        val header = history.lineSequence().firstOrNull { it.isNotBlank() }
            ?: incoming.firstOrNull()
            ?: HEADER
        val existingRows = history.lineSequence()
            .filter { it.isNotBlank() }
            .drop(1)
            .filter { it != header }
            .toList()
        val newRows = incoming.drop(1).filter { it != header }
        val retainedRows = (existingRows + newRows).takeLast(maxRows)
        return (listOf(header) + retainedRows).joinToString(separator = "\n", postfix = "\n")
    }
}
