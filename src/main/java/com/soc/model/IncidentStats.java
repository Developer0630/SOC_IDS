package com.soc.model;

import java.util.EnumMap;
import java.util.Map;

public record IncidentStats(
        long total,
        Map<IncidentStatus, Long> byStatus,
        Map<RiskLevel, Long> bySeverity) {
    public IncidentStats {
        byStatus = new EnumMap<>(byStatus);
        bySeverity = new EnumMap<>(bySeverity);
    }
}
