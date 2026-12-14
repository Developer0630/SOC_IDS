package com.soc.topology;

import com.soc.model.Protocol;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.UUID;

public record TopologyFlow(
        String sourceIp,
        String destinationIp,
        Protocol protocol,
        OptionalInt sourcePort,
        OptionalInt destinationPort,
        long packetCount,
        long byteCount,
        Instant firstSeen,
        Instant lastSeen,
        List<UUID> relatedAlertIds) {

    public TopologyFlow {
        if (sourceIp == null || sourceIp.isBlank() || destinationIp == null || destinationIp.isBlank()) {
            throw new IllegalArgumentException("Topology flow endpoints cannot be blank.");
        }
        Objects.requireNonNull(protocol, "protocol");
        Objects.requireNonNull(sourcePort, "sourcePort");
        Objects.requireNonNull(destinationPort, "destinationPort");
        relatedAlertIds = List.copyOf(Objects.requireNonNull(relatedAlertIds, "relatedAlertIds"));
        Objects.requireNonNull(firstSeen, "firstSeen");
        Objects.requireNonNull(lastSeen, "lastSeen");
        if (packetCount < 1 || byteCount < 0 || lastSeen.isBefore(firstSeen)) {
            throw new IllegalArgumentException("Invalid topology flow counters or timestamps.");
        }
        validatePort(sourcePort);
        validatePort(destinationPort);
    }

    private static void validatePort(OptionalInt port) {
        if (port.isPresent() && (port.getAsInt() < 0 || port.getAsInt() > 65535)) {
            throw new IllegalArgumentException("Port must be between 0 and 65535.");
        }
    }
}
