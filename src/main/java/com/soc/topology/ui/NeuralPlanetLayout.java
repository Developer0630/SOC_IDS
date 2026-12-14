package com.soc.topology.ui;

import com.soc.model.IntrusionAlert;
import com.soc.topology.NetworkTopologySnapshot;
import com.soc.topology.TopologyEndpoint;
import com.soc.topology.TopologyFlow;
import javafx.geometry.Point3D;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Computes deterministic 3D spherical Neural Planet coordinates, curved Bezier synapse paths,
 * endpoint visual classifications, and strict observed-only Attack Path assessments.
 */
public final class NeuralPlanetLayout {
    public static final double PLANET_CORE_RADIUS = 112.0;
    public static final double MIN_NODE_RADIUS = 7.5;
    public static final double MAX_NODE_RADIUS = 17.5;

    private static final double INNER_SHELL_RADIUS = 174.0;
    private static final double MID_SHELL_RADIUS = 224.0;
    private static final double OUTER_SHELL_RADIUS = 274.0;
    private static final double MIN_NODE_SEPARATION = 64.0;
    private static final int RELAXATION_ITERATIONS = 48;

    public enum EndpointRole {
        NORMAL,
        ACTIVE,
        PROTECTED_ASSET,
        ALERT_SOURCE,
        ALERT_DESTINATION
    }

    public enum Realm {
        INTERNAL_PRIVATE("Protected / Internal", INNER_SHELL_RADIUS),
        BOUNDARY_SPECIAL("Boundary / Special", MID_SHELL_RADIUS),
        IPV6_REALM("IPv6 Space", MID_SHELL_RADIUS),
        EXTERNAL_PUBLIC("External IPv4", OUTER_SHELL_RADIUS);

        private final String label;
        private final double shellRadius;

        Realm(String label, double shellRadius) {
            this.label = label;
            this.shellRadius = shellRadius;
        }

        public String label() {
            return label;
        }

        public double shellRadius() {
            return shellRadius;
        }
    }

    public record CubicBezier3D(Point3D p0, Point3D p1, Point3D p2, Point3D p3) {
        public Point3D evaluate(double t) {
            double u = 1.0 - t;
            double uu = u * u;
            double tt = t * t;
            double uuu = uu * u;
            double ttt = tt * t;
            return p0.multiply(uuu)
                    .add(p1.multiply(3.0 * uu * t))
                    .add(p2.multiply(3.0 * u * tt))
                    .add(p3.multiply(ttt));
        }

        public Point3D tangent(double t) {
            double u = 1.0 - t;
            Point3D d1 = p1.subtract(p0).multiply(3.0 * u * u);
            Point3D d2 = p2.subtract(p1).multiply(6.0 * u * t);
            Point3D d3 = p3.subtract(p2).multiply(3.0 * t * t);
            Point3D sum = d1.add(d2).add(d3);
            return sum.magnitude() < 1e-6 ? p3.subtract(p0) : sum;
        }
    }

    public record PlanetLayout(
            Map<String, Point3D> nodePositions,
            Map<String, Double> nodeRadii,
            Map<String, Realm> nodeRealms,
            Map<TopologyFlow, CubicBezier3D> flowCurves,
            double boundingRadius) {
    }

    public record AttackPathAssessment(
            IntrusionAlert alert,
            Optional<String> sourceIp,
            Optional<String> destinationIp,
            boolean sourceObserved,
            boolean destinationObserved,
            List<TopologyFlow> correlatedFlows,
            String statusMessage) {

        public boolean hasCompletePath() {
            return sourceObserved && destinationObserved && !correlatedFlows.isEmpty();
        }

        public boolean hasAnyObservedElement() {
            return sourceObserved || destinationObserved || !correlatedFlows.isEmpty();
        }
    }

    public PlanetLayout calculate(NetworkTopologySnapshot snapshot) {
        Objects.requireNonNull(snapshot, "snapshot");
        List<TopologyEndpoint> endpoints = snapshot.endpoints();
        if (endpoints.isEmpty()) {
            return new PlanetLayout(Map.of(), Map.of(), Map.of(), Map.of(), PLANET_CORE_RADIUS + 40);
        }

        List<TopologyEndpoint> ordered = new ArrayList<>(endpoints);
        ordered.sort(Comparator.comparing((TopologyEndpoint e) -> classifyRealm(e.ipAddress()).ordinal())
                .thenComparing(e -> clusterKey(e.ipAddress()))
                .thenComparing(TopologyEndpoint::ipAddress));

        int count = ordered.size();
        Map<String, Integer> indexByIp = new HashMap<>(count * 2);
        Map<String, Realm> realms = new LinkedHashMap<>(count * 2);
        Map<String, Double> radii = new LinkedHashMap<>(count * 2);
        double[] shellRadii = new double[count];
        Point3D[] points = new Point3D[count];

        double goldenAngle = Math.PI * (3.0 - Math.sqrt(5.0));
        for (int i = 0; i < count; i++) {
            TopologyEndpoint endpoint = ordered.get(i);
            indexByIp.put(endpoint.ipAddress(), i);
            Realm realm = classifyRealm(endpoint.ipAddress());
            realms.put(endpoint.ipAddress(), realm);
            radii.put(endpoint.ipAddress(), computeNodeRadius(endpoint));
            shellRadii[i] = realm.shellRadius();

            double y = count == 1 ? 0.15 : 1.0 - (2.0 * (i + 0.5) / count);
            double r = Math.sqrt(Math.max(0.0, 1.0 - y * y));
            double theta = goldenAngle * i;
            Point3D unit = new Point3D(Math.cos(theta) * r, y, Math.sin(theta) * r).normalize();
            points[i] = unit.multiply(shellRadii[i]);
        }

        List<int[]> edges = new ArrayList<>();
        for (TopologyFlow flow : snapshot.flows()) {
            Integer srcIdx = indexByIp.get(flow.sourceIp());
            Integer dstIdx = indexByIp.get(flow.destinationIp());
            if (srcIdx != null && dstIdx != null && !srcIdx.equals(dstIdx)) {
                edges.add(new int[]{srcIdx, dstIdx});
            }
        }

        if (count > 1) {
            relaxOnShells(points, shellRadii, edges);
        }

        Map<String, Point3D> nodePositions = new LinkedHashMap<>(count * 2);
        double maxRadius = PLANET_CORE_RADIUS + 60.0;
        for (int i = 0; i < count; i++) {
            String ip = ordered.get(i).ipAddress();
            nodePositions.put(ip, points[i]);
            maxRadius = Math.max(maxRadius, points[i].magnitude() + radii.get(ip) + 30.0);
        }

        Map<TopologyFlow, CubicBezier3D> flowCurves = buildFlowCurves(snapshot.flows(), nodePositions, radii);
        for (CubicBezier3D curve : flowCurves.values()) {
            maxRadius = Math.max(maxRadius, curve.p1().magnitude());
            maxRadius = Math.max(maxRadius, curve.p2().magnitude());
        }

        return new PlanetLayout(
                Map.copyOf(nodePositions),
                Map.copyOf(radii),
                Map.copyOf(realms),
                Map.copyOf(flowCurves),
                maxRadius);
    }

    public static EndpointRole classifyEndpointRole(
            TopologyEndpoint endpoint,
            NetworkTopologySnapshot snapshot,
            IntrusionAlert focusedAlert) {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(snapshot, "snapshot");
        String ip = endpoint.ipAddress();

        if (focusedAlert != null) {
            if (focusedAlert.destinationAddress().map(ip::equals).orElse(false)) {
                return EndpointRole.ALERT_DESTINATION;
            }
            if (focusedAlert.sourceAddress().map(ip::equals).orElse(false)) {
                return EndpointRole.ALERT_SOURCE;
            }
        }

        if (!endpoint.relatedAlertIds().isEmpty()) {
            Set<UUID> related = new HashSet<>(endpoint.relatedAlertIds());
            boolean isDestination = false;
            boolean isSource = false;
            for (IntrusionAlert alert : snapshot.alerts()) {
                if (!related.contains(alert.id())) {
                    continue;
                }
                if (alert.destinationAddress().map(ip::equals).orElse(false)) {
                    isDestination = true;
                }
                if (alert.sourceAddress().map(ip::equals).orElse(false)) {
                    isSource = true;
                }
            }
            if (isDestination) {
                return EndpointRole.ALERT_DESTINATION;
            }
            if (isSource || !related.isEmpty()) {
                return EndpointRole.ALERT_SOURCE;
            }
        }

        if (classifyRealm(ip) == Realm.INTERNAL_PRIVATE) {
            return EndpointRole.PROTECTED_ASSET;
        }

        long maxPackets = snapshot.endpoints().stream()
                .mapToLong(TopologyEndpoint::packetCount)
                .max()
                .orElse(1L);
        if (endpoint.connectionCount() >= 3 || (maxPackets >= 4 && endpoint.packetCount() >= Math.max(4L, maxPackets / 3))) {
            return EndpointRole.ACTIVE;
        }
        return EndpointRole.NORMAL;
    }

    public static AttackPathAssessment resolveAttackPath(
            NetworkTopologySnapshot snapshot,
            IntrusionAlert alert) {
        Objects.requireNonNull(snapshot, "snapshot");
        Objects.requireNonNull(alert, "alert");

        Optional<String> sourceIp = alert.sourceAddress();
        Optional<String> destinationIp = alert.destinationAddress();
        Set<String> observedIps = new HashSet<>();
        for (TopologyEndpoint endpoint : snapshot.endpoints()) {
            observedIps.add(endpoint.ipAddress());
        }

        boolean sourceObserved = sourceIp.map(observedIps::contains).orElse(false);
        boolean destinationObserved = destinationIp.map(observedIps::contains).orElse(false);

        List<TopologyFlow> correlatedFlows = snapshot.flows().stream()
                .filter(flow -> flow.relatedAlertIds().contains(alert.id()))
                .toList();

        String status;
        if (sourceIp.isEmpty() || destinationIp.isEmpty()) {
            status = "Alert record lacks both source and destination IP addresses; no synthetic attack path was generated.";
        } else if (!sourceObserved && !destinationObserved) {
            status = "Observed sample has neither alert source (" + sourceIp.get()
                    + ") nor destination (" + destinationIp.get() + ") under current filters.";
        } else if (!sourceObserved || !destinationObserved) {
            String present = sourceObserved ? "source " + sourceIp.get() : "destination " + destinationIp.get();
            String missing = sourceObserved ? "destination " + destinationIp.get() : "source " + sourceIp.get();
            status = "Partial observation: " + present + " is present, while " + missing
                    + " is not in the current filtered sample.";
        } else if (correlatedFlows.isEmpty()) {
            status = "Endpoints " + sourceIp.get() + " and " + destinationIp.get()
                    + " are observed, but no directed flow correlates with this alert's direction and timestamp.";
        } else {
            status = "Attack path correlated: " + sourceIp.get() + " → " + destinationIp.get()
                    + " (" + correlatedFlows.size() + " directed flow"
                    + (correlatedFlows.size() == 1 ? "" : "s") + ").";
        }

        return new AttackPathAssessment(
                alert,
                sourceIp,
                destinationIp,
                sourceObserved,
                destinationObserved,
                correlatedFlows,
                status);
    }

    public static Realm classifyRealm(String address) {
        if (address == null || address.isBlank()) {
            return Realm.BOUNDARY_SPECIAL;
        }
        if (address.indexOf(':') >= 0) {
            try {
                byte[] bytes = InetAddress.getByName(address).getAddress();
                if (bytes.length == 16 && isIpv6Special(bytes)) {
                    return Realm.BOUNDARY_SPECIAL;
                }
                return Realm.IPV6_REALM;
            } catch (UnknownHostException exception) {
                return Realm.BOUNDARY_SPECIAL;
            }
        }
        String[] parts = address.split("\\.", -1);
        if (parts.length != 4) {
            return Realm.BOUNDARY_SPECIAL;
        }
        try {
            int first = Integer.parseInt(parts[0]);
            int second = Integer.parseInt(parts[1]);
            int third = Integer.parseInt(parts[2]);
            int fourth = Integer.parseInt(parts[3]);
            if (first < 0 || first > 255 || second < 0 || second > 255
                    || third < 0 || third > 255 || fourth < 0 || fourth > 255) {
                return Realm.BOUNDARY_SPECIAL;
            }
            if (first == 10 || (first == 172 && second >= 16 && second <= 31)
                    || (first == 192 && second == 168)) {
                return Realm.INTERNAL_PRIVATE;
            }
            if (first >= 224 || first == 0 || first == 127
                    || (first == 169 && second == 254)
                    || (first == 100 && second >= 64 && second <= 127)
                    || (first == 192 && (second == 0 && (third == 0 || third == 2)
                            || second == 88 && third == 99))
                    || (first == 198 && (second == 18 || second == 19 || second == 51 && third == 100))
                    || (first == 203 && second == 0 && third == 113)) {
                return Realm.BOUNDARY_SPECIAL;
            }
            return Realm.EXTERNAL_PUBLIC;
        } catch (NumberFormatException exception) {
            return Realm.BOUNDARY_SPECIAL;
        }
    }

    static double computeNodeRadius(TopologyEndpoint endpoint) {
        double activity = Math.log1p(endpoint.packetCount()) * 1.45 + Math.min(3.5, endpoint.connectionCount() * 0.55);
        return Math.max(MIN_NODE_RADIUS, Math.min(MAX_NODE_RADIUS, 7.2 + activity));
    }

    private static void relaxOnShells(Point3D[] points, double[] shellRadii, List<int[]> edges) {
        int count = points.length;
        for (int iter = 0; iter < RELAXATION_ITERATIONS; iter++) {
            Point3D[] forces = new Point3D[count];
            for (int i = 0; i < count; i++) {
                forces[i] = Point3D.ZERO;
            }

            double stepScale = 0.24 * (1.0 - iter / (double) (RELAXATION_ITERATIONS + 8));

            for (int i = 0; i < count; i++) {
                for (int j = i + 1; j < count; j++) {
                    Point3D diff = points[i].subtract(points[j]);
                    double dist = diff.magnitude();
                    if (dist < 1e-3) {
                        diff = new Point3D(0.7, 0.5, -0.3);
                        dist = diff.magnitude();
                    }
                    double target = MIN_NODE_SEPARATION + Math.abs(shellRadii[i] - shellRadii[j]) * 0.2;
                    if (dist < target) {
                        double push = (target - dist) * 0.55;
                        Point3D dir = diff.normalize().multiply(push);
                        forces[i] = forces[i].add(dir);
                        forces[j] = forces[j].subtract(dir);
                    } else {
                        // Gentle global repulsion keeps nodes distributed around the whole sphere
                        double soft = (MIN_NODE_SEPARATION * MIN_NODE_SEPARATION) / (dist * dist * 4.5);
                        Point3D dir = diff.normalize().multiply(soft);
                        forces[i] = forces[i].add(dir);
                        forces[j] = forces[j].subtract(dir);
                    }
                }
            }

            for (int[] edge : edges) {
                int a = edge[0];
                int b = edge[1];
                Point3D diff = points[b].subtract(points[a]);
                double dist = diff.magnitude();
                if (dist > 140.0) {
                    double pull = (dist - 140.0) * 0.04;
                    Point3D dir = diff.normalize().multiply(pull);
                    forces[a] = forces[a].add(dir);
                    forces[b] = forces[b].subtract(dir);
                }
            }

            for (int i = 0; i < count; i++) {
                Point3D updated = points[i].add(forces[i].multiply(stepScale));
                if (updated.magnitude() < 1e-3) {
                    updated = new Point3D(0, 1, 0);
                }
                points[i] = updated.normalize().multiply(shellRadii[i]);
            }
        }
    }

    private static Map<TopologyFlow, CubicBezier3D> buildFlowCurves(
            List<TopologyFlow> flows,
            Map<String, Point3D> positions,
            Map<String, Double> radii) {
        Map<TopologyFlow, CubicBezier3D> curves = new LinkedHashMap<>(flows.size() * 2);
        Map<String, Integer> pairCounts = new HashMap<>();
        Map<String, Integer> pairIndexes = new HashMap<>();

        for (TopologyFlow flow : flows) {
            pairCounts.merge(pairKey(flow.sourceIp(), flow.destinationIp()), 1, Integer::sum);
        }

        for (TopologyFlow flow : flows) {
            Point3D src = positions.get(flow.sourceIp());
            Point3D dst = positions.get(flow.destinationIp());
            if (src == null || dst == null) {
                continue;
            }
            double srcRadius = radii.getOrDefault(flow.sourceIp(), 10.0);
            double dstRadius = radii.getOrDefault(flow.destinationIp(), 10.0);

            if (flow.sourceIp().equals(flow.destinationIp())) {
                String pair = pairKey(flow.sourceIp(), flow.destinationIp());
                int idx = pairIndexes.merge(pair, 1, Integer::sum) - 1;
                curves.put(flow, createSelfLoopCurve(src, srcRadius, idx));
                continue;
            }

            String pair = pairKey(flow.sourceIp(), flow.destinationIp());
            int totalParallel = pairCounts.getOrDefault(pair, 1);
            int idx = pairIndexes.merge(pair, 1, Integer::sum) - 1;
            double centeredOffset = idx - (totalParallel - 1) / 2.0;

            Point3D chord = dst.subtract(src);
            double chordLength = Math.max(1.0, chord.magnitude());
            Point3D dir = chord.normalize();

            // Canonical perpendicular frame so reverse/parallel flows stay cleanly separated
            boolean canonicalOrder = flow.sourceIp().compareTo(flow.destinationIp()) <= 0;
            Point3D canonicalDir = canonicalOrder ? dir : dir.multiply(-1.0);
            Point3D mid = src.midpoint(dst);
            Point3D outward = mid.magnitude() > 1e-3
                    ? mid.normalize()
                    : fallbackPerpendicular(canonicalDir);
            Point3D side = canonicalDir.crossProduct(outward);
            if (side.magnitude() < 1e-3) {
                side = fallbackPerpendicular(canonicalDir);
            } else {
                side = side.normalize();
            }

            // Ensure curve clears the planet core cleanly even for antipodal nodes
            double coreClearance = PLANET_CORE_RADIUS + 34.0;
            double minDistToOrigin = segmentDistanceToOrigin(src, dst);
            double corePush = minDistToOrigin < coreClearance
                    ? (coreClearance - minDistToOrigin) * 1.45
                    : 0.0;
            double archLift = Math.max(24.0, chordLength * 0.20) + corePush + Math.abs(centeredOffset) * 7.0;
            double lateralShift = centeredOffset * Math.min(24.0, Math.max(11.0, chordLength * 0.09));

            Point3D p0 = src.add(dir.multiply(srcRadius + 1.5));
            Point3D p3 = dst.subtract(dir.multiply(dstRadius + 2.5));
            Point3D offsetVec = outward.multiply(archLift).add(side.multiply(lateralShift));
            Point3D p1 = src.add(chord.multiply(0.30)).add(offsetVec);
            Point3D p2 = src.add(chord.multiply(0.70)).add(offsetVec);

            curves.put(flow, new CubicBezier3D(p0, p1, p2, p3));
        }
        return curves;
    }

    private static CubicBezier3D createSelfLoopCurve(Point3D anchor, double nodeRadius, int loopIndex) {
        Point3D radial = anchor.magnitude() > 1e-3 ? anchor.normalize() : new Point3D(0, 1, 0);
        Point3D tangentA = fallbackPerpendicular(radial);
        Point3D tangentB = radial.crossProduct(tangentA).normalize();
        double angle = loopIndex * 0.85;
        Point3D planeDir = tangentA.multiply(Math.cos(angle)).add(tangentB.multiply(Math.sin(angle))).normalize();

        Point3D p0 = anchor.add(radial.multiply(nodeRadius * 0.7)).add(planeDir.multiply(nodeRadius * 0.65));
        Point3D p3 = anchor.add(radial.multiply(nodeRadius * 0.7)).subtract(planeDir.multiply(nodeRadius * 0.65));
        Point3D apex = anchor.add(radial.multiply(nodeRadius + 56.0 + loopIndex * 10.0));
        Point3D p1 = apex.add(planeDir.multiply(34.0));
        Point3D p2 = apex.subtract(planeDir.multiply(34.0));
        return new CubicBezier3D(p0, p1, p2, p3);
    }

    private static Point3D fallbackPerpendicular(Point3D vector) {
        Point3D ref = Math.abs(vector.getY()) < 0.85 ? new Point3D(0, 1, 0) : new Point3D(1, 0, 0);
        return vector.crossProduct(ref).normalize();
    }

    private static double segmentDistanceToOrigin(Point3D a, Point3D b) {
        Point3D ab = b.subtract(a);
        double lenSq = ab.dotProduct(ab);
        if (lenSq < 1e-6) {
            return a.magnitude();
        }
        double t = Math.max(0.0, Math.min(1.0, -a.dotProduct(ab) / lenSq));
        return a.add(ab.multiply(t)).magnitude();
    }

    private static String clusterKey(String ip) {
        if (ip.indexOf(':') >= 0) {
            int colon = ip.indexOf(':');
            int secondColon = ip.indexOf(':', colon + 1);
            return secondColon > 0 ? ip.substring(0, secondColon) : ip;
        }
        int lastDot = ip.lastIndexOf('.');
        return lastDot > 0 ? ip.substring(0, lastDot) : ip;
    }

    private static boolean isIpv6Special(byte[] address) {
        boolean unspecified = true;
        for (byte value : address) {
            unspecified &= value == 0;
        }
        if (unspecified) {
            return true;
        }
        boolean loopback = true;
        for (int i = 0; i < address.length - 1; i++) {
            loopback &= address[i] == 0;
        }
        loopback &= address[address.length - 1] == 1;
        return loopback
                || (address[0] & 0xff) == 0xff
                || ((address[0] & 0xff) == 0xfe && ((address[1] & 0xc0) == 0x80));
    }

    private static String pairKey(String first, String second) {
        return first.compareTo(second) <= 0 ? first + "\u0000" + second : second + "\u0000" + first;
    }
}
