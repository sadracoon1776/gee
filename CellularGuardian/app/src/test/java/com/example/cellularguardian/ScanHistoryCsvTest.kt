package com.example.cellularguardian

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanHistoryCsvTest {
    private val header = ScanHistoryCsv.HEADER

    @Test
    fun appendsRowsWithOneHeaderAndValidLineBoundaries() {
        val first = "$header\nrow-one\n"
        val second = "$header\nrow-two\nrow-three\n"
        val result = ScanHistoryCsv.append(first, second)
        assertEquals("$header\nrow-one\nrow-two\nrow-three\n", result)
    }

    @Test
    fun initializesHeaderWhenHistoryIsEmpty() {
        assertEquals("$header\nrow-one\n", ScanHistoryCsv.append("", "$header\nrow-one\n"))
    }

    @Test
    fun retainsOnlyNewestRowsWithoutDroppingHeader() {
        val history = "$header\nold-one\nold-two\n"
        val scan = "$header\nnew-one\nnew-two\n"
        assertEquals("$header\nnew-one\nnew-two\n", ScanHistoryCsv.append(history, scan, maxRows = 2))
    }

    @Test
    fun repairsLegacyHeaderlessHistoryWithoutDroppingRows() {
        assertEquals("$header\nlegacy-row\nnew-row\n", ScanHistoryCsv.append("legacy-row\n", "$header\nnew-row\n"))
    }

    @Test
    fun expandsValidLegacyRowsToCurrentColumnCount() {
        val legacyHeader = "scan_time,radio_type,registered,plmn,cell_id,area_code,pci,channel,signal_dbm,signal_level"
        val legacyRow = "2026-12-26T12:00:00Z,LTE,true,302-720,123,77,10,66586,,3"
        val repaired = ScanHistoryCsv.append("$legacyHeader\\n$legacyRow\\n", "$header\\nnew-row\\n")
        val rows = repaired.lineSequence().filter { it.isNotBlank() }.toList()
        assertEquals(header, rows.first())
        assertEquals(15, rows[1].count { it == ',' } + 1)
        assertTrue(rows[1].endsWith(",,,,,"))
    }

    @Test
    fun headerOnlyScanDoesNotCreateBlankDataRows() {
        assertEquals("$header\n", ScanHistoryCsv.append("", "$header\n"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsNonPositiveHistoryLimit() {
        ScanHistoryCsv.append("", "$header\n", maxRows = 0)
    }

    @Test
    fun flagsMalformedLegacyRowsWithoutDiscardingThem() {
        val legacyHeader = "scan_time,radio_type,registered,plmn,cell_id,area_code,pci,channel,signal_dbm,signal_level"
        val validLegacyRow = "2026-12-26T12:00:00Z,LTE,true,302-720,123,77,10,66586,,3"
        val malformed = "concatenated-row-with-no-reliable-boundary"
        val history = "$legacyHeader\n$validLegacyRow\n$malformed\n"

        assertEquals(1, ScanHistoryCsv.malformedRowCount(history))
        val repaired = ScanHistoryCsv.append(history, "$header\nnew-row\n")
        assertTrue(repaired.contains("$validLegacyRow,,,,,"))
        assertTrue(repaired.contains(malformed))
    }
}
