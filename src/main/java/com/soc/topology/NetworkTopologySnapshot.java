package com.soc.topology;

import java.util.List;
import java.util.Objects;

public record NetworkTopologySnapshot(
        TopologySource source,
        String sourceDescription,
        long totalParsedPackets,
        int samplePacketCount,
        int matchedPacketCount,
        int observedEndpointCount,
        int observedFlowCount,
        List<TopologyEndpoint> endpoints,
        List<TopologyFlow> flows,
        boolean displayLimitReached) {

    public NetworkTopologySnapshot {
        Objects.requireNonNull(source, "source");
        if (sourceDescription == null || sourceDescription.isBlank()) {
            throw new IllegalArgumentException("Topology source description cannot be blank.");
        }
        if (totalParsedPackets < 0 || samplePacketCount < 0 || matchedPacketCount < 0
                || observedEndpointCount < 0 || observedFlowCount < 0) {
            throw new IllegalArgumentException("Topology counters cannot be negative.");
        }
        endpoints = List.copyOf(Objects.requireNonNull(endpoints, "endpoints"));
        flows = List.copyOf(Objects.requireNonNull(flows, "flows"));
    }
}
