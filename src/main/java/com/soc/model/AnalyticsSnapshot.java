package com.soc.model;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

public record AnalyticsSnapshot(
        Optional<Instant> from,
        Optional<Instant> to,
        long offlineRecords,
        long liveRecords,
        long totalAlerts,
        Map<RiskLevel, Long> alertsBySeverity,
        Map<String, Long> alertsByRule,
        List<SourceCount> topSources,
        List<TimeBucketCount> alertTrend) {

    public AnalyticsSnapshot {
        from = Objects.requireNonNull(from, "from");
        to = Objects.requireNonNull(to, "to");
        alertsBySeverity = Map.copyOf(alertsBySeverity);
        alertsByRule = Map.copyOf(alertsByRule);
        topSources = List.copyOf(topSources);
        alertTrend = List.copyOf(alertTrend);
    }

    public record SourceCount(String sourceAddress, long alertCount) {
    }

    public record TimeBucketCount(Instant bucketStart, long alertCount) {
    }
}
