package com.soc.topology;

import com.soc.model.Protocol;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ForceDirectedTopologyLayoutTest {
    private static final Instant SEEN = Instant.parse("2026-12-14T00:00:00Z");

    @Test
    void clustersObservedAddressClassesAndProducesStableSeparatedPositions() {
        List<TopologyEndpoint> endpoints = List.of(
                endpoint("10.20.1.1"),
                endpoint("192.168.10.2"),
                endpoint("192.1.1.1"),
                endpoint("2001:4860:4860::8888"),
                endpoint("ff02::1"),
                endpoint("192.0.2.10"));
        List<TopologyFlow> flows = List.of(
                flow("10.20.1.1", "192.168.10.2"),
                flow("192.1.1.1", "2001:4860:4860::8888"));
        NetworkTopologySnapshot snapshot = new NetworkTopologySnapshot(
                TopologySource.LIVE_CAPTURE, "current sample", 6, 6, 6,
                endpoints.size(), flows.size(), endpoints, flows, false);
        ForceDirectedTopologyLayout engine = new ForceDirectedTopologyLayout();

        ForceDirectedTopologyLayout.Layout result = engine.calculate(snapshot);

        assertEquals(result, engine.calculate(snapshot));
        assertEquals(4, result.groups().size());
        assertTrue(result.groups().stream().anyMatch(group -> group.label().equals("Private IPv4")
                && group.endpointCount() == 2));
        assertTrue(result.groups().stream().anyMatch(group -> group.label().equals("Public IPv4")
                && group.endpointCount() == 1));
        assertTrue(result.groups().stream().anyMatch(group -> group.label().equals("IPv6")
                && group.endpointCount() == 1));
        assertTrue(result.groups().stream().anyMatch(group -> group.label().equals("Multicast / special")
                && group.endpointCount() == 2));
        assertEquals(endpoints.size(), result.positions().size());

        List<ForceDirectedTopologyLayout.Point> sameGroup = result.groups().stream()
                .filter(group -> group.label().equals("Private IPv4"))
                .findFirst().orElseThrow().positions().values().stream().toList();
        assertTrue(Math.hypot(sameGroup.get(0).x() - sameGroup.get(1).x(),
                sameGroup.get(0).y() - sameGroup.get(1).y()) > 24);
    }

    @Test
    void handlesEmptyAndSingleEndpointSnapshots() {
        ForceDirectedTopologyLayout engine = new ForceDirectedTopologyLayout();
        NetworkTopologySnapshot empty = new NetworkTopologySnapshot(
                TopologySource.LIVE_CAPTURE, "current sample", 0, 0, 0, 0, 0,
                List.of(), List.of(), false);
        NetworkTopologySnapshot single = new NetworkTopologySnapshot(
                TopologySource.LIVE_CAPTURE, "current sample", 1, 1, 1, 1, 0,
                List.of(endpoint("10.0.0.5")), List.of(), false);

        assertTrue(engine.calculate(empty).positions().isEmpty());
        assertEquals(1, engine.calculate(single).positions().size());
    }

    private static TopologyEndpoint endpoint(String ip) {
        return new TopologyEndpoint(ip, List.of(), 0, List.of(), 1, 64, SEEN, SEEN, List.of());
    }

    private static TopologyFlow flow(String source, String destination) {
        return new TopologyFlow(source, destination, Protocol.TCP,
                OptionalInt.empty(), OptionalInt.empty(), 1, 64, SEEN, SEEN, List.of());
    }
}
