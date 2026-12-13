package com.soc.service;

import com.soc.model.AnalyticsSnapshot;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public class AlertExportService {
    public void exportAnalyticsCsv(AnalyticsSnapshot report, Path destination) throws IOException {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(destination, "destination");
        List<List<String>> rows = new ArrayList<>();
        rows.add(List.of("Metric", "Key", "Count"));
        rows.add(List.of("Offline parsed packets", "", Long.toString(report.offlineRecords())));
        rows.add(List.of("Live parsed packets", "", Long.toString(report.liveRecords())));
        rows.add(List.of("Total alerts", "", Long.toString(report.totalAlerts())));
        for (Map.Entry<?, Long> entry : report.alertsBySeverity().entrySet()) {
            rows.add(List.of("Alerts by severity", entry.getKey().toString(), Long.toString(entry.getValue())));
        }
        for (Map.Entry<String, Long> entry : report.alertsByRule().entrySet()) {
            rows.add(List.of("Alerts by rule", entry.getKey(), Long.toString(entry.getValue())));
        }
        for (AnalyticsSnapshot.SourceCount source : report.topSources()) {
            rows.add(List.of("Top alert source", source.sourceAddress(), Long.toString(source.alertCount())));
        }
        for (AnalyticsSnapshot.TimeBucketCount bucket : report.alertTrend()) {
            rows.add(List.of("Daily alert trend", bucket.bucketStart().toString(), Long.toString(bucket.alertCount())));
        }

        try (BufferedWriter writer = Files.newBufferedWriter(
                destination,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE)) {
            for (List<String> row : rows) {
                writer.write(row.stream().map(AlertExportService::csvField)
                        .collect(java.util.stream.Collectors.joining(",")));
                writer.newLine();
            }
        }
    }

    private static String csvField(String value) {
        String safe = Objects.requireNonNullElse(value, "");
        int firstNonWhitespace = 0;
        while (firstNonWhitespace < safe.length() && Character.isWhitespace(safe.charAt(firstNonWhitespace))) {
            firstNonWhitespace++;
        }
        if (firstNonWhitespace < safe.length()
                && "=+-@\t\r".indexOf(safe.charAt(firstNonWhitespace)) >= 0) {
            safe = "'" + safe;
        }
        return "\"" + safe.replace("\"", "\"\"") + "\"";
    }
}
