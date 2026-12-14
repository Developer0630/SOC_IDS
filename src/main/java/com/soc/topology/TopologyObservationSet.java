package com.soc.topology;

import com.soc.model.IntrusionAlert;
import com.soc.model.NetworkPacket;

import java.util.List;
import java.util.Objects;

public record TopologyObservationSet(
        TopologySource source,
        String sourceDescription,
        long totalParsedPackets,
        List<NetworkPacket> packets,
        List<IntrusionAlert> alerts) {

    public TopologyObservationSet {
        Objects.requireNonNull(source, "source");
        if (sourceDescription == null || sourceDescription.isBlank()) {
            throw new IllegalArgumentException("Topology source description cannot be blank.");
        }
        if (totalParsedPackets < 0) {
            throw new IllegalArgumentException("Parsed packet count cannot be negative.");
        }
        packets = List.copyOf(Objects.requireNonNull(packets, "packets"));
        alerts = List.copyOf(Objects.requireNonNull(alerts, "alerts"));
    }
}
