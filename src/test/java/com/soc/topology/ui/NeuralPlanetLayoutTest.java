package com.soc.topology.ui;

import com.soc.model.AlertStatus;
import com.soc.model.IntrusionAlert;
import com.soc.model.Protocol;
import com.soc.model.RiskLevel;
import com.soc.topology.NetworkTopologySnapshot;
import com.soc.topology.TopologyEndpoint;
import com.soc.topology.TopologyFlow;
import com.soc.topology.TopologySource;
import javafx.geometry.Point3D;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NeuralPlanetLayoutTest {
    private static final Instant T0 = Instant.parse("2026-12-14T00:00:00Z");

    @Test
    void distributesEndpointsIn3DShellsOutsidePlanetCoreWithoutOverlap() {
        List<TopologyEndpoint> endpoints = new ArrayList<>();
        for (int i = 1; i <= 30; i++) {
            endpoints.add(endpoint("192.168.1." + i, 10 + i, 2, List.of()));
        }
        for (int i = 1; i <= 20; i++) {
            endpoints.add(endpoint("203.0.113." + i, 5 + i, 1, List.of()));
        }
        for (int i = 1; i <= 10; i++) {
            endpoints.add(endpoint("198.51.100." + i, 8 + i, 1, List.of()));
        }
        NetworkTopologySnapshot snapshot = new NetworkTopologySnapshot(
                TopologySource.PCAP_IMPORT, "max-scale sample", 500, 500, 500,
                endpoints.size(), 0, endpoints, List.of(), false, List.of());

        NeuralPlanetLayout engine = new NeuralPlanetLayout();
        NeuralPlanetLayout.PlanetLayout layout = engine.calculate(snapshot);

        assertEquals(layout, engine.calculate(snapshot));
        assertEquals(60, layout.nodePositions().size());

        List<Point3D> placed = new ArrayList<>(layout.nodePositions().values());
        for (Point3D point : placed) {
            assertTrue(point.magnitude() > NeuralPlanetLayout.PLANET_CORE_RADIUS + 40.0,
                    "Node must remain outside the planet core");
        }
        for (int i = 0; i < placed.size(); i++) {
            for (int j = i + 1; j < placed.size(); j++) {
                assertTrue(placed.get(i).distance(placed.get(j)) > 22.0,
                        "Nodes should maintain spatial separation");
            }
        }
    }

    @Test
    void separatesParallelReverseAndSelfLoopSynapseCurvesOutsideCore() {
        TopologyEndpoint a = endpoint("10.0.0.1", 50, 4, List.of());
        TopologyEndpoint b = endpoint("198.18.0.5", 40, 3, List.of());

        TopologyFlow flowTcp1 = new TopologyFlow("10.0.0.1", "198.18.0.5", Protocol.TCP,
                OptionalInt.of(50000), OptionalInt.of(443), 10, 1200, T0, T0.plusSeconds(2), List.of());
        TopologyFlow flowTcp2 = new TopologyFlow("10.0.0.1", "198.18.0.5", Protocol.TCP,
                OptionalInt.of(50001), OptionalInt.of(80), 8, 900, T0, T0.plusSeconds(2), List.of());
        TopologyFlow flowReverse = new TopologyFlow("198.18.0.5", "10.0.0.1", Protocol.TCP,
                OptionalInt.of(443), OptionalInt.of(50000), 6, 700, T0, T0.plusSeconds(2), List.of());
        TopologyFlow selfLoop = new TopologyFlow("10.0.0.1", "10.0.0.1", Protocol.UDP,
                OptionalInt.of(5353), OptionalInt.of(5353), 4, 256, T0, T0.plusSeconds(1), List.of());

        NetworkTopologySnapshot snapshot = new NetworkTopologySnapshot(
                TopologySource.LIVE_CAPTURE, "curve test", 28, 28, 28,
                2, 4, List.of(a, b), List.of(flowTcp1, flowTcp2, flowReverse, selfLoop), false, List.of());

        NeuralPlanetLayout.PlanetLayout layout = new NeuralPlanetLayout().calculate(snapshot);

        Point3D mid1 = layout.flowCurves().get(flowTcp1).evaluate(0.5);
        Point3D mid2 = layout.flowCurves().get(flowTcp2).evaluate(0.5);
        Point3D midRev = layout.flowCurves().get(flowReverse).evaluate(0.5);
        Point3D midLoop = layout.flowCurves().get(selfLoop).evaluate(0.5);

        assertTrue(mid1.distance(mid2) > 8.0, "Parallel flows must have offset separation");
        assertTrue(mid1.distance(midRev) > 8.0, "Reverse flow must separate from forward flow");
        assertTrue(mid1.magnitude() > NeuralPlanetLayout.PLANET_CORE_RADIUS + 10.0);
        assertTrue(midLoop.magnitude() > layout.nodePositions().get("10.0.0.1").magnitude() + 20.0);
    }

    @Test
    void resolvesAttackPathStrictlyWithoutFabricatingMissingNodesOrFlows() {
        UUID correlatedId = UUID.randomUUID();
        UUID missingPeerId = UUID.randomUUID();
        UUID missingFlowId = UUID.randomUUID();
        UUID incompleteAlertId = UUID.randomUUID();

        TopologyEndpoint src = endpoint("198.51.100.25", 30, 1, List.of(correlatedId));
        TopologyEndpoint dst = endpoint("10.10.1.8", 30, 1, List.of(correlatedId));
        TopologyFlow correlatedFlow = new TopologyFlow("198.51.100.25", "10.10.1.8", Protocol.TCP,
                OptionalInt.of(44110), OptionalInt.of(22), 15, 1500, T0, T0.plusSeconds(3), List.of(correlatedId));

        IntrusionAlert completeAlert = alert(correlatedId, Optional.of("198.51.100.25"), Optional.of("10.10.1.8"));
        IntrusionAlert missingPeerAlert = alert(missingPeerId, Optional.of("198.51.100.25"), Optional.of("10.10.9.99"));
        IntrusionAlert missingFlowAlert = alert(missingFlowId, Optional.of("10.10.1.8"), Optional.of("198.51.100.25"));
        IntrusionAlert incompleteAlert = alert(incompleteAlertId, Optional.empty(), Optional.of("10.10.1.8"));

        NetworkTopologySnapshot snapshot = new NetworkTopologySnapshot(
                TopologySource.PCAP_IMPORT, "attack path test", 30, 30, 30,
                2, 1, List.of(src, dst), List.of(correlatedFlow), false,
                List.of(completeAlert, missingPeerAlert, missingFlowAlert, incompleteAlert));

        NeuralPlanetLayout.AttackPathAssessment complete =
                NeuralPlanetLayout.resolveAttackPath(snapshot, completeAlert);
        assertTrue(complete.hasCompletePath());
        assertEquals(1, complete.correlatedFlows().size());

        NeuralPlanetLayout.AttackPathAssessment partial =
                NeuralPlanetLayout.resolveAttackPath(snapshot, missingPeerAlert);
        assertFalse(partial.hasCompletePath());
        assertTrue(partial.sourceObserved());
        assertFalse(partial.destinationObserved());
        assertTrue(partial.correlatedFlows().isEmpty());

        NeuralPlanetLayout.AttackPathAssessment noFlow =
                NeuralPlanetLayout.resolveAttackPath(snapshot, missingFlowAlert);
        assertFalse(noFlow.hasCompletePath());
        assertTrue(noFlow.sourceObserved());
        assertTrue(noFlow.destinationObserved());
        assertTrue(noFlow.correlatedFlows().isEmpty());

        NeuralPlanetLayout.AttackPathAssessment incomplete =
                NeuralPlanetLayout.resolveAttackPath(snapshot, incompleteAlert);
        assertFalse(incomplete.hasCompletePath());
        assertTrue(incomplete.correlatedFlows().isEmpty());

        assertEquals(NeuralPlanetLayout.EndpointRole.ALERT_SOURCE,
                NeuralPlanetLayout.classifyEndpointRole(src, snapshot, completeAlert));
        assertEquals(NeuralPlanetLayout.EndpointRole.ALERT_DESTINATION,
                NeuralPlanetLayout.classifyEndpointRole(dst, snapshot, completeAlert));
    }

    @Test
    void classifiesProtectedActiveAndNormalEndpointsFromObservedData() {
        TopologyEndpoint internal = endpoint("192.168.50.10", 5, 1, List.of());
        TopologyEndpoint busyExternal = endpoint("93.184.216.34", 40, 4, List.of());
        TopologyEndpoint quietExternal = endpoint("1.1.1.1", 2, 1, List.of());

        NetworkTopologySnapshot snapshot = new NetworkTopologySnapshot(
                TopologySource.PCAP_IMPORT, "roles test", 47, 47, 47,
                3, 0, List.of(internal, busyExternal, quietExternal), List.of(), false, List.of());

        assertEquals(NeuralPlanetLayout.EndpointRole.PROTECTED_ASSET,
                NeuralPlanetLayout.classifyEndpointRole(internal, snapshot, null));
        assertEquals(NeuralPlanetLayout.EndpointRole.ACTIVE,
                NeuralPlanetLayout.classifyEndpointRole(busyExternal, snapshot, null));
        assertEquals(NeuralPlanetLayout.EndpointRole.NORMAL,
                NeuralPlanetLayout.classifyEndpointRole(quietExternal, snapshot, null));
    }

    private static TopologyEndpoint endpoint(String ip, long packets, int connections, List<UUID> alerts) {
        return new TopologyEndpoint(ip, List.of(), connections, List.of(), packets, packets * 64, T0, T0.plusSeconds(1), alerts);
    }

    private static IntrusionAlert alert(UUID id, Optional<String> src, Optional<String> dst) {
        return new IntrusionAlert(id, T0.plusSeconds(1), src, dst,
                "TEST_RULE", "Test Alert", RiskLevel.HIGH,
                "Observed alert", "Test evidence", AlertStatus.NEW, UUID.randomUUID());
    }
}
