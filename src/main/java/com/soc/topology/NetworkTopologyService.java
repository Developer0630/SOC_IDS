package com.soc.topology;

import com.soc.model.IntrusionAlert;
import com.soc.model.NetworkPacket;
import com.soc.model.Protocol;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.UUID;

public final class NetworkTopologyService {
    public static final int MAX_SAMPLE_PACKETS = 500;
    public static final int MAX_DISPLAY_ENDPOINTS = 60;
    public static final int MAX_DISPLAY_FLOWS = 120;

    public NetworkTopologySnapshot aggregate(
            TopologyObservationSet observations,
            TopologyFilters filters) {
        Objects.requireNonNull(observations, "observations");
        Objects.requireNonNull(filters, "filters");

        List<NetworkPacket> sample = latestSample(observations.packets());
        List<IntrusionAlert> alerts = observations.alerts().stream()
                .filter(alert -> within(alert.timestamp(), filters))
                .toList();
        Map<String, EndpointBuilder> endpoints = new LinkedHashMap<>();
        Map<FlowKey, FlowBuilder> flows = new LinkedHashMap<>();
        int matchedPackets = 0;

        for (NetworkPacket packet : sample) {
            if (!within(packet.timestamp(), filters)
                    || filters.protocol().filter(value -> value != packet.protocol()).isPresent()
                    || packet.sourceAddress().isEmpty()
                    || packet.destinationAddress().isEmpty()) {
                continue;
            }
            String source = packet.sourceAddress().orElseThrow();
            String destination = packet.destinationAddress().orElseThrow();
            if (!filters.ipQuery().isEmpty()
                    && !source.contains(filters.ipQuery())
                    && !destination.contains(filters.ipQuery())) {
                continue;
            }
            matchedPackets++;

            FlowKey key = new FlowKey(
                    source,
                    packet.sourcePort(),
                    destination,
                    packet.destinationPort(),
                    packet.protocol());
            flows.computeIfAbsent(key, FlowBuilder::new).record(packet);
            EndpointBuilder sourceEndpoint = endpoints.computeIfAbsent(source, EndpointBuilder::new);
            sourceEndpoint.record(packet, packet.sourceMac());
            if (source.equals(destination)) {
                sourceEndpoint.recordMac(packet.destinationMac());
            } else {
                endpoints.computeIfAbsent(destination, EndpointBuilder::new)
                        .record(packet, packet.destinationMac());
            }
        }

        associateAlerts(alerts, endpoints, flows);
        if (filters.endpointsWithAlertsOnly()) {
            flows.values().removeIf(flow ->
                    endpoints.get(flow.key.source()).alertIds.isEmpty()
                            || endpoints.get(flow.key.destination()).alertIds.isEmpty());
        }
        if (filters.connectionsWithAlertsOnly()) {
            flows.values().removeIf(flow -> flow.alertIds.isEmpty());
        }

        List<FlowBuilder> orderedFlows = flows.values().stream()
                .sorted(Comparator.comparingInt((FlowBuilder flow) -> flow.alertIds.size()).reversed()
                        .thenComparing(Comparator.comparingLong((FlowBuilder flow) -> flow.packetCount).reversed())
                        .thenComparing(flow -> flow.key.source())
                        .thenComparing(flow -> flow.key.destination())
                        .thenComparing(flow -> flow.key.protocol().name())
                        .thenComparingInt(flow -> flow.key.sourcePort().orElse(-1))
                        .thenComparingInt(flow -> flow.key.destinationPort().orElse(-1)))
                .toList();

        Set<String> displayedIps = new LinkedHashSet<>();
        List<TopologyFlow> displayedFlows = new ArrayList<>();
        for (FlowBuilder flow : orderedFlows) {
            if (displayedFlows.size() >= MAX_DISPLAY_FLOWS) {
                break;
            }
            boolean addsSource = !displayedIps.contains(flow.key.source());
            boolean addsDestination = !displayedIps.contains(flow.key.destination());
            int newEndpoints = (addsSource ? 1 : 0) + (addsDestination ? 1 : 0);
            if (displayedIps.size() + newEndpoints > MAX_DISPLAY_ENDPOINTS) {
                continue;
            }
            displayedIps.add(flow.key.source());
            displayedIps.add(flow.key.destination());
            displayedFlows.add(flow.snapshot());
        }

        Map<String, Set<String>> relatedIps = new HashMap<>();
        Map<String, Set<FlowKey>> endpointFlows = new HashMap<>();
        for (TopologyFlow flow : displayedFlows) {
            if (!flow.sourceIp().equals(flow.destinationIp())) {
                relatedIps.computeIfAbsent(flow.sourceIp(), ignored -> new HashSet<>()).add(flow.destinationIp());
                relatedIps.computeIfAbsent(flow.destinationIp(), ignored -> new HashSet<>()).add(flow.sourceIp());
            }
            FlowKey key = new FlowKey(
                    flow.sourceIp(), flow.sourcePort(), flow.destinationIp(), flow.destinationPort(), flow.protocol());
            endpointFlows.computeIfAbsent(flow.sourceIp(), ignored -> new HashSet<>()).add(key);
            endpointFlows.computeIfAbsent(flow.destinationIp(), ignored -> new HashSet<>()).add(key);
        }
        List<TopologyEndpoint> displayedEndpoints = displayedIps.stream()
                .map(ip -> endpoints.get(ip).snapshot(
                        endpointFlows.getOrDefault(ip, Set.of()).size(),
                        relatedIps.getOrDefault(ip, Set.of())))
                .sorted(Comparator.comparingInt((TopologyEndpoint endpoint) -> endpoint.relatedAlertIds().size())
                        .reversed()
                        .thenComparing(Comparator.comparingLong(TopologyEndpoint::packetCount).reversed())
                        .thenComparing(TopologyEndpoint::ipAddress))
                .toList();

        int filteredEndpointCount = (int) flows.values().stream()
                .flatMap(flow -> java.util.stream.Stream.of(flow.key.source(), flow.key.destination()))
                .distinct()
                .count();
        return new NetworkTopologySnapshot(
                observations.source(),
                observations.sourceDescription(),
                observations.totalParsedPackets(),
                sample.size(),
                matchedPackets,
                filteredEndpointCount,
                flows.size(),
                displayedEndpoints,
                displayedFlows,
                displayedEndpoints.size() < filteredEndpointCount || displayedFlows.size() < flows.size(),
                alerts);
    }

    private static List<NetworkPacket> latestSample(List<NetworkPacket> packets) {
        if (packets.size() <= MAX_SAMPLE_PACKETS) {
            return packets;
        }
        return packets.stream()
                .sorted(Comparator.comparing(NetworkPacket::timestamp))
                .skip(packets.size() - MAX_SAMPLE_PACKETS)
                .toList();
    }

    private static boolean within(Instant timestamp, TopologyFilters filters) {
        return filters.from().map(from -> !timestamp.isBefore(from)).orElse(true)
                && filters.to().map(to -> !timestamp.isAfter(to)).orElse(true);
    }

    private static boolean within(Instant timestamp, Instant start, Instant end) {
        return !timestamp.isBefore(start) && !timestamp.isAfter(end);
    }

    private static void associateAlerts(
            List<IntrusionAlert> alerts,
            Map<String, EndpointBuilder> endpoints,
            Map<FlowKey, FlowBuilder> flows) {
        for (IntrusionAlert alert : alerts) {
            alert.sourceAddress().map(endpoints::get)
                    .filter(endpoint -> within(alert.timestamp(), endpoint.firstSeen, endpoint.lastSeen))
                    .ifPresent(endpoint -> endpoint.alertIds.add(alert.id()));
            alert.destinationAddress().map(endpoints::get)
                    .filter(endpoint -> within(alert.timestamp(), endpoint.firstSeen, endpoint.lastSeen))
                    .ifPresent(endpoint -> endpoint.alertIds.add(alert.id()));
            Optional<String> source = alert.sourceAddress();
            Optional<String> destination = alert.destinationAddress();
            if (source.isEmpty() || destination.isEmpty()) {
                continue;
            }
            List<FlowBuilder> matches = flows.values().stream()
                    .filter(flow -> flow.key.source().equals(source.orElseThrow())
                            && flow.key.destination().equals(destination.orElseThrow())
                            && within(alert.timestamp(), flow.firstSeen, flow.lastSeen))
                    .toList();
            for (FlowBuilder match : matches) {
                match.alertIds.add(alert.id());
            }
        }
    }

    private record FlowKey(
            String source,
            OptionalInt sourcePort,
            String destination,
            OptionalInt destinationPort,
            Protocol protocol) {
    }

    private static final class FlowBuilder {
        private final FlowKey key;
        private final Set<UUID> alertIds = new LinkedHashSet<>();
        private long packetCount;
        private long byteCount;
        private Instant firstSeen;
        private Instant lastSeen;

        private FlowBuilder(FlowKey key) {
            this.key = key;
        }

        private void record(NetworkPacket packet) {
            packetCount++;
            byteCount = Math.addExact(byteCount, packet.packetLength());
            if (firstSeen == null || packet.timestamp().isBefore(firstSeen)) {
                firstSeen = packet.timestamp();
            }
            if (lastSeen == null || packet.timestamp().isAfter(lastSeen)) {
                lastSeen = packet.timestamp();
            }
        }

        private TopologyFlow snapshot() {
            return new TopologyFlow(
                    key.source(), key.destination(), key.protocol(), key.sourcePort(), key.destinationPort(),
                    packetCount, byteCount, firstSeen, lastSeen, List.copyOf(alertIds));
        }
    }

    private static final class EndpointBuilder {
        private final String ip;
        private final Set<String> macAddresses = new LinkedHashSet<>();
        private final Set<UUID> alertIds = new LinkedHashSet<>();
        private Instant firstSeen;
        private Instant lastSeen;
        private long packetCount;
        private long byteCount;

        private EndpointBuilder(String ip) {
            this.ip = ip;
        }

        private void record(NetworkPacket packet, Optional<String> macAddress) {
            packetCount++;
            byteCount = Math.addExact(byteCount, packet.packetLength());
            recordMac(macAddress);
            if (firstSeen == null || packet.timestamp().isBefore(firstSeen)) {
                firstSeen = packet.timestamp();
            }
            if (lastSeen == null || packet.timestamp().isAfter(lastSeen)) {
                lastSeen = packet.timestamp();
            }
        }

        private void recordMac(Optional<String> macAddress) {
            macAddress.filter(value -> !value.isBlank()).ifPresent(macAddresses::add);
        }

        private TopologyEndpoint snapshot(int connectionCount, Set<String> relatedIps) {
            return new TopologyEndpoint(
                    ip, macAddresses.stream().sorted().toList(), connectionCount,
                    relatedIps.stream().sorted().toList(),
                    packetCount, byteCount, firstSeen, lastSeen, List.copyOf(alertIds));
        }
    }
}
