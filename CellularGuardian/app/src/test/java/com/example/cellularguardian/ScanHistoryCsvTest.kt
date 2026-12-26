package com.example.cellularguardian

import org.junit.Assert.assertEquals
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
        assertEquals(
            "$header\nrow-one\n",
            ScanHistoryCsv.append("", "$header\nrow-one\n")
        )
    }

    @Test
    fun retainsOnlyNewestRowsWithoutDroppingHeader() {
        val history = "$header\nold-one\nold-two\n"
        val scan = "$header\nnew-one\nnew-two\n"

        assertEquals(
            "$header\nnew-one\nnew-two\n",
            ScanHistoryCsv.append(history, scan, maxRows = 2)
        )
    }

    @Test
    fun repairsLegacyHeaderlessHistoryWithoutDroppingRows() {
        assertEquals(
            "$header\\nlegacy-row\\nnew-row\\n",
            ScanHistoryCsv.append("legacy-row\\n", "$header\\nnew-row\\n")
        )
    }

    @Test
    fun headerOnlyScanDoesNotCreateBlankDataRows() {
        assertEquals("$header\n", ScanHistoryCsv.append("", "$header\n"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsNonPositiveHistoryLimit() {
        ScanHistoryCsv.append("", "$header\n", maxRows = 0)
    }
}
