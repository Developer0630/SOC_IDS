package com.soc.topology;

import com.soc.model.AlertStatus;
import com.soc.model.IntrusionAlert;
import com.soc.model.NetworkPacket;
import com.soc.model.Protocol;
import com.soc.model.RiskLevel;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.UUID;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkTopologyServiceTest {
    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");
    private static final String CLIENT = "198.51.100.10";
    private static final String SERVER = "203.0.113.20";

    private final NetworkTopologyService service = new NetworkTopologyService();

    @Test
    void aggregatesDirectedFiveTuplesWithoutMergingProtocolsOrReverseTraffic() {
        TopologyObservationSet observations = observation(
                List.of(
                        packet(0, CLIENT, 50000, SERVER, 443, Protocol.TCP, 60,
                                Optional.of("00:11:22:33:44:55"), Optional.of("AA:BB:CC:DD:EE:FF")),
                        packet(1, CLIENT, 50000, SERVER, 443, Protocol.TCP, 70,
                                Optional.of("00:11:22:33:44:55"), Optional.of("AA:BB:CC:DD:EE:FF")),
                        packet(2, SERVER, 443, CLIENT, 50000, Protocol.TCP, 40,
                                Optional.of("AA:BB:CC:DD:EE:FF"), Optional.of("00:11:22:33:44:55")),
                        packet(3, CLIENT, 53000, SERVER, 53, Protocol.UDP, 30,
                                Optional.empty(), Optional.empty()),
                        packet(4, CLIENT, -1, "192.0.2.30", -1, Protocol.ICMP, 50,
                                Optional.empty(), Optional.empty())),
                List.of());

        NetworkTopologySnapshot snapshot = service.aggregate(observations, TopologyFilters.all());

        assertEquals(3, snapshot.endpoints().size());
        assertEquals(4, snapshot.flows().size());
        TopologyFlow forwardTcp = flow(snapshot, CLIENT, SERVER, Protocol.TCP);
        assertEquals(2, forwardTcp.packetCount());
        assertEquals(130, forwardTcp.byteCount());
        assertEquals(OptionalInt.of(50000), forwardTcp.sourcePort());
        assertEquals(START, forwardTcp.firstSeen());
        assertEquals(START.plusSeconds(1), forwardTcp.lastSeen());
        assertTrue(snapshot.flows().stream().anyMatch(flow ->
                flow.sourceIp().equals(SERVER) && flow.destinationIp().equals(CLIENT)));
        assertTrue(snapshot.flows().stream().anyMatch(flow -> flow.protocol() == Protocol.UDP));

        TopologyEndpoint client = endpoint(snapshot, CLIENT);
        assertEquals(5, client.packetCount());
        assertEquals(250, client.byteCount());
        assertEquals(List.of("192.0.2.30", SERVER), client.relatedIps());
        assertEquals(List.of("00:11:22:33:44:55"), client.macAddresses());
    }

    @Test
    void filtersByIpProtocolTimeAndAlertAssociation() {
        UUID alertId = UUID.randomUUID();
        TopologyObservationSet observations = observation(
                List.of(
                        packet(0, CLIENT, 50000, SERVER, 443, Protocol.TCP, 60,
                                Optional.empty(), Optional.empty()),
                        packet(1, CLIENT, 50000, SERVER, 443, Protocol.TCP, 70,
                                Optional.empty(), Optional.empty()),
                        packet(2, SERVER, 443, CLIENT, 50000, Protocol.TCP, 40,
                                Optional.empty(), Optional.empty()),
                        packet(3, CLIENT, 53000, SERVER, 53, Protocol.UDP, 30,
                                Optional.empty(), Optional.empty()),
                        packet(4, CLIENT, -1, "192.0.2.30", -1, Protocol.ICMP, 50,
                                Optional.empty(), Optional.empty())),
                List.of(alert(alertId, 1, CLIENT, SERVER)));

        NetworkTopologySnapshot ipFiltered = service.aggregate(observations,
                new TopologyFilters(Optional.empty(), Optional.empty(), "192.0.2.30",
                        Optional.empty(), false, false));
        assertEquals(1, ipFiltered.flows().size());
        assertEquals("192.0.2.30", ipFiltered.flows().get(0).destinationIp());

        NetworkTopologySnapshot protocolFiltered = service.aggregate(observations,
                new TopologyFilters(Optional.empty(), Optional.empty(), "",
                        Optional.of(Protocol.TCP), false, false));
        assertEquals(2, protocolFiltered.flows().size());
        assertTrue(protocolFiltered.flows().stream().allMatch(flow -> flow.protocol() == Protocol.TCP));

        NetworkTopologySnapshot timeFiltered = service.aggregate(observations,
                new TopologyFilters(Optional.of(START.plusSeconds(1)), Optional.of(START.plusSeconds(2)),
                        "", Optional.empty(), false, false));
        assertEquals(2, timeFiltered.matchedPacketCount());
        assertEquals(2, timeFiltered.flows().size());

        NetworkTopologySnapshot alertFlows = service.aggregate(observations,
                new TopologyFilters(Optional.empty(), Optional.empty(), "",
                        Optional.empty(), false, true));
        assertEquals(1, alertFlows.flows().size());
        assertEquals(List.of(alertId), alertFlows.flows().get(0).relatedAlertIds());

        NetworkTopologySnapshot alertEndpoints = service.aggregate(observations,
                new TopologyFilters(Optional.empty(), Optional.empty(), "",
                        Optional.empty(), true, false));
        assertEquals(3, alertEndpoints.flows().size());
        assertFalse(alertEndpoints.endpoints().stream()
                .anyMatch(endpoint -> endpoint.ipAddress().equals("192.0.2.30")));
    }

    @Test
    void emptyOrUnaddressedObservationsDoNotInventEndpoints() {
        NetworkPacket missingEndpoints = new NetworkPacket(
                START, Optional.empty(), Optional.empty(), OptionalInt.empty(), OptionalInt.empty(),
                Protocol.OTHER, Optional.empty(), 90, Optional.empty(), Optional.empty(), Optional.empty());
        TopologyObservationSet observations = observation(List.of(missingEndpoints), List.of());

        NetworkTopologySnapshot snapshot = service.aggregate(observations, TopologyFilters.all());

        assertTrue(snapshot.endpoints().isEmpty());
        assertTrue(snapshot.flows().isEmpty());
        assertEquals(0, snapshot.matchedPacketCount());
    }

    @Test
    void capsSampleAndDisplayedGraphWithoutInventingObservations() {
        List<NetworkPacket> packets = new ArrayList<>();
        for (int index = 0; index < NetworkTopologyService.MAX_SAMPLE_PACKETS + 10; index++) {
            packets.add(packet(index, "198.51.100.10", 50000 + index % 100,
                    "203.0.113.20", 443, Protocol.TCP, 64, Optional.empty(), Optional.empty()));
        }
        TopologyObservationSet observations = observation(packets, List.of());

        NetworkTopologySnapshot sample = service.aggregate(observations, TopologyFilters.all());
        assertEquals(NetworkTopologyService.MAX_SAMPLE_PACKETS, sample.samplePacketCount());
        assertEquals(NetworkTopologyService.MAX_SAMPLE_PACKETS, sample.matchedPacketCount());
        assertEquals(100, sample.flows().size());

        List<NetworkPacket> manyEndpoints = new ArrayList<>();
        for (int index = 1; index <= 70; index++) {
            manyEndpoints.add(packet(index,
                    "198.51.100." + index, 1000,
                    "203.0.113." + index, 443,
                    Protocol.TCP, 64, Optional.empty(), Optional.empty()));
        }
        NetworkTopologySnapshot bounded = service.aggregate(
                observation(manyEndpoints, List.of()), TopologyFilters.all());
        assertEquals(60, bounded.endpoints().size());
        assertEquals(30, bounded.flows().size());
        assertTrue(bounded.displayLimitReached());
    }

    @Test
    void keepsObservedIpWhenMacIsUnavailable() {
        NetworkPacket packet = packet(0, CLIENT, 12345, SERVER, 443, Protocol.TCP, 100,
                Optional.empty(), Optional.empty());

        NetworkTopologySnapshot snapshot = service.aggregate(
                observation(List.of(packet), List.of()), TopologyFilters.all());

        assertEquals(CLIENT, endpoint(snapshot, CLIENT).ipAddress());
        assertTrue(endpoint(snapshot, CLIENT).macAddresses().isEmpty());
    }

    @Test
    void correlatesAlertWithAllMatchingForwardFlowsButNotReverseOrOutsideTime() {
        UUID alertId = UUID.randomUUID();
        TopologyObservationSet observations = observation(
                List.of(
                        packet(0, CLIENT, 50000, SERVER, 443, Protocol.TCP, 60,
                                Optional.empty(), Optional.empty()),
                        packet(1, CLIENT, 50000, SERVER, 443, Protocol.TCP, 65,
                                Optional.empty(), Optional.empty()),
                        packet(1, CLIENT, 50001, SERVER, 8443, Protocol.TCP, 70,
                                Optional.empty(), Optional.empty()),
                        packet(1, CLIENT, 53000, SERVER, 53, Protocol.UDP, 30,
                                Optional.empty(), Optional.empty()),
                        packet(3, SERVER, 443, CLIENT, 50000, Protocol.TCP, 40,
                                Optional.empty(), Optional.empty())),
                List.of(alert(alertId, 1, CLIENT, SERVER)));

        NetworkTopologySnapshot snapshot = service.aggregate(observations, TopologyFilters.all());

        assertEquals(3, snapshot.flows().stream()
                .filter(flow -> flow.sourceIp().equals(CLIENT)
                        && flow.destinationIp().equals(SERVER)
                        && flow.relatedAlertIds().contains(alertId))
                .count());
        assertFalse(snapshot.flows().stream()
                .filter(flow -> flow.sourceIp().equals(SERVER)
                        && flow.destinationIp().equals(CLIENT))
                .anyMatch(flow -> flow.relatedAlertIds().contains(alertId)));
        assertTrue(snapshot.alerts().contains(observations.alerts().get(0)));
    }

    @Test
    void doesNotCreateAttackPathForIncompleteAlertAddresses() {
        UUID alertId = UUID.randomUUID();
        IntrusionAlert incomplete = new IntrusionAlert(
                alertId, START, Optional.empty(), Optional.of(SERVER),
                "RULE", "Incomplete alert", RiskLevel.HIGH, "Missing source",
                "Observed record", AlertStatus.NEW, UUID.randomUUID());
        TopologyObservationSet observations = observation(
                List.of(packet(0, CLIENT, 50000, SERVER, 443, Protocol.TCP, 60,
                        Optional.empty(), Optional.empty())),
                List.of(incomplete));

        NetworkTopologySnapshot snapshot = service.aggregate(observations, TopologyFilters.all());

        assertEquals(1, snapshot.flows().size());
        assertTrue(snapshot.flows().get(0).relatedAlertIds().isEmpty());
        assertEquals(List.of(incomplete), snapshot.alerts());
    }

    private static TopologyObservationSet observation(
            List<NetworkPacket> packets,
            List<IntrusionAlert> alerts) {
        return new TopologyObservationSet(TopologySource.PCAP_IMPORT,
                "Test sample label", packets.size(), packets, alerts);
    }

    private static NetworkPacket packet(
            long seconds,
            String source,
            int sourcePort,
            String destination,
            int destinationPort,
            Protocol protocol,
            long length,
            Optional<String> sourceMac,
            Optional<String> destinationMac) {
        return new NetworkPacket(
                START.plusSeconds(seconds),
                Optional.of(source),
                Optional.of(destination),
                sourcePort < 0 ? OptionalInt.empty() : OptionalInt.of(sourcePort),
                destinationPort < 0 ? OptionalInt.empty() : OptionalInt.of(destinationPort),
                protocol,
                Optional.empty(),
                length,
                Optional.empty(),
                sourceMac,
                destinationMac);
    }

    private static IntrusionAlert alert(UUID id, long seconds, String source, String destination) {
        return new IntrusionAlert(
                id,
                START.plusSeconds(seconds),
                Optional.of(source),
                Optional.of(destination),
                "PORT_SCAN",
                "Port scan heuristic",
                RiskLevel.HIGH,
                "Observed alert",
                "Test evidence",
                AlertStatus.NEW,
                UUID.randomUUID());
    }

    private static TopologyFlow flow(NetworkTopologySnapshot snapshot, String source, String destination, Protocol protocol) {
        return snapshot.flows().stream()
                .filter(value -> value.sourceIp().equals(source)
                        && value.destinationIp().equals(destination)
                        && value.protocol() == protocol)
                .findFirst()
                .orElseThrow();
    }

    private static TopologyEndpoint endpoint(NetworkTopologySnapshot snapshot, String ip) {
        return snapshot.endpoints().stream()
                .filter(value -> value.ipAddress().equals(ip))
                .findFirst()
                .orElseThrow();
    }
}
