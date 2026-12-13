package com.soc.service;

import com.soc.model.AnalyticsSnapshot;
import com.soc.model.RiskLevel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertTrue;

class AlertExportServiceTest {
    @TempDir
    Path temporaryDirectory;

    @Test
    void exportsSpreadsheetSafeUtf8CsvFromReportData() throws Exception {
        AnalyticsSnapshot snapshot = new AnalyticsSnapshot(
                Optional.empty(),
                Optional.empty(),
                17,
                4,
                1,
                Map.of(RiskLevel.HIGH, 1L),
                Map.of("=HYPERLINK(\"bad\")", 1L),
                java.util.List.of(new AnalyticsSnapshot.SourceCount("+cmd", 1)),
                java.util.List.of());
        Path destination = temporaryDirectory.resolve("report.csv");

        new AlertExportService().exportAnalyticsCsv(snapshot, destination);

        String csv = Files.readString(destination);
        assertTrue(csv.contains("\"Offline parsed packets\",\"\",\"17\""));
        assertTrue(csv.contains("\"Alerts by rule\",\"'=HYPERLINK(\"\"bad\"\")\",\"1\""));
        assertTrue(csv.contains("\"Top alert source\",\"'+cmd\",\"1\""));
    }
}
