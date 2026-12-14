package com.soc.topology;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

public record TopologyEndpoint(
        String ipAddress,
        List<String> macAddresses,
        int connectionCount,
        List<String> relatedIps,
        long packetCount,
        long byteCount,
        Instant firstSeen,
        Instant lastSeen,
        List<UUID> relatedAlertIds) {

    public TopologyEndpoint {
        if (ipAddress == null || ipAddress.isBlank()) {
            throw new IllegalArgumentException("Observed IP address cannot be blank.");
        }
        macAddresses = List.copyOf(Objects.requireNonNull(macAddresses, "macAddresses"));
        relatedIps = List.copyOf(Objects.requireNonNull(relatedIps, "relatedIps"));
        relatedAlertIds = List.copyOf(Objects.requireNonNull(relatedAlertIds, "relatedAlertIds"));
        Objects.requireNonNull(firstSeen, "firstSeen");
        Objects.requireNonNull(lastSeen, "lastSeen");
        if (connectionCount < 0 || packetCount < 0 || byteCount < 0
                || lastSeen.isBefore(firstSeen)) {
            throw new IllegalArgumentException("Invalid topology endpoint statistics.");
        }
    }
}
