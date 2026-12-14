package com.soc.topology;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

public final class ForceDirectedTopologyLayout {
    private static final double GROUP_WIDTH = 470;
    private static final double GROUP_GAP_X = 32;
    private static final double GROUP_GAP_Y = 28;
    private static final double NODE_GAP_Y = 74;
    private static final double GROUP_HEADER_HEIGHT = 48;
    private static final int FORCE_ITERATIONS = 72;

    public Layout calculate(NetworkTopologySnapshot snapshot) {
        Objects.requireNonNull(snapshot, "snapshot");

        Map<AddressGroup, List<TopologyEndpoint>> grouped = new EnumMap<>(AddressGroup.class);
        for (TopologyEndpoint endpoint : snapshot.endpoints()) {
            grouped.computeIfAbsent(classify(endpoint.ipAddress()), ignored -> new ArrayList<>()).add(endpoint);
        }
        grouped.values().forEach(endpoints -> endpoints.sort(Comparator.comparing(TopologyEndpoint::ipAddress)));

        List<AddressGroup> activeGroups = List.of(AddressGroup.values()).stream()
                .filter(group -> !grouped.getOrDefault(group, List.of()).isEmpty())
                .toList();
        if (activeGroups.isEmpty()) {
            return new Layout(900, 520, List.of(), Map.of());
        }

        int groupColumns = Math.min(2, activeGroups.size());
        int groupRows = (int) Math.ceil(activeGroups.size() / (double) groupColumns);
        List<Group> groups = new ArrayList<>();
        Map<String, Point> positions = new LinkedHashMap<>();
        double[] rowHeights = new double[groupRows];

        for (int index = 0; index < activeGroups.size(); index++) {
            AddressGroup addressGroup = activeGroups.get(index);
            List<TopologyEndpoint> endpoints = grouped.get(addressGroup);
            int columns = Math.min(6, Math.max(1, (int) Math.ceil(Math.sqrt(endpoints.size() * 1.4))));
            int rows = (int) Math.ceil(endpoints.size() / (double) columns);
            double height = Math.max(250, GROUP_HEADER_HEIGHT + rows * NODE_GAP_Y + 38);
            int row = index / groupColumns;
            int column = index % groupColumns;
            rowHeights[row] = Math.max(rowHeights[row], height);
            groups.add(new Group(addressGroup.id, addressGroup.label, endpoints.size(),
                    countRelatedFlows(endpoints, snapshot.flows()),
                    column, row, GROUP_WIDTH, height,
                    forceLayout(endpoints, snapshot.flows(), GROUP_WIDTH - 36, height - GROUP_HEADER_HEIGHT - 20)));
        }

        double[] rowOffsets = new double[groupRows];
        for (int row = 1; row < groupRows; row++) {
            rowOffsets[row] = rowOffsets[row - 1] + rowHeights[row - 1] + GROUP_GAP_Y;
        }
        for (Group group : groups) {
            double groupX = 28 + group.column * (GROUP_WIDTH + GROUP_GAP_X);
            double groupY = 28 + rowOffsets[group.row];
            group.positions.forEach((ip, point) -> positions.put(ip, new Point(
                    groupX + 18 + point.x,
                    groupY + GROUP_HEADER_HEIGHT + point.y)));
        }

        double width = Math.max(900, 56 + groupColumns * GROUP_WIDTH + (groupColumns - 1) * GROUP_GAP_X);
        double height = Math.max(520, 56 + rowOffsets[groupRows - 1] + rowHeights[groupRows - 1]);
        return new Layout(width, height, groups, positions);
    }

    private static int countRelatedFlows(
            List<TopologyEndpoint> endpoints,
            List<TopologyFlow> flows) {
        Set<String> ips = new HashSet<>();
        endpoints.forEach(endpoint -> ips.add(endpoint.ipAddress()));
        return (int) flows.stream()
                .filter(flow -> ips.contains(flow.sourceIp()) || ips.contains(flow.destinationIp()))
                .count();
    }

    private static Map<String, Point> forceLayout(
            List<TopologyEndpoint> endpoints,
            List<TopologyFlow> flows,
            double width,
            double height) {
        int count = endpoints.size();
        int columns = Math.min(6, Math.max(1, (int) Math.ceil(Math.sqrt(count * 1.4))));
        int rows = (int) Math.ceil(count / (double) columns);
        double left = 18;
        double top = 14;
        double innerWidth = Math.max(1, width - left * 2);
        double innerHeight = Math.max(1, height - top * 2);
        double cellWidth = innerWidth / columns;
        double cellHeight = innerHeight / rows;
        double[][] points = new double[count][2];
        Map<String, Integer> indexes = new HashMap<>();
        for (int index = 0; index < count; index++) {
            indexes.put(endpoints.get(index).ipAddress(), index);
            int row = index / columns;
            int column = index % columns;
            points[index][0] = left + (column + 0.5) * cellWidth;
            points[index][1] = top + (row + 0.5) * cellHeight;
        }

        Set<Long> adjacency = new HashSet<>();
        for (TopologyFlow flow : flows) {
            Integer source = indexes.get(flow.sourceIp());
            Integer destination = indexes.get(flow.destinationIp());
            if (source == null || destination == null || source.equals(destination)) {
                continue;
            }
            int first = Math.min(source, destination);
            int second = Math.max(source, destination);
            adjacency.add((((long) first) << 32) | (second & 0xffffffffL));
        }

        double idealDistance = Math.sqrt((innerWidth * innerHeight) / count) * 0.72;
        double temperature = Math.min(innerWidth, innerHeight) * 0.12;
        for (int iteration = 0; iteration < FORCE_ITERATIONS; iteration++) {
            double[][] displacement = new double[count][2];
            for (int first = 0; first < count; first++) {
                for (int second = first + 1; second < count; second++) {
                    double dx = points[first][0] - points[second][0];
                    double dy = points[first][1] - points[second][1];
                    double distance = Math.max(0.01, Math.hypot(dx, dy));
                    double force = idealDistance * idealDistance / distance;
                    double fx = dx / distance * force;
                    double fy = dy / distance * force;
                    displacement[first][0] += fx;
                    displacement[first][1] += fy;
                    displacement[second][0] -= fx;
                    displacement[second][1] -= fy;
                }
            }
            for (long link : adjacency) {
                int first = (int) (link >>> 32);
                int second = (int) link;
                double dx = points[second][0] - points[first][0];
                double dy = points[second][1] - points[first][1];
                double distance = Math.max(0.01, Math.hypot(dx, dy));
                double force = distance * distance / idealDistance;
                double fx = dx / distance * force;
                double fy = dy / distance * force;
                displacement[first][0] += fx;
                displacement[first][1] += fy;
                displacement[second][0] -= fx;
                displacement[second][1] -= fy;
            }

            for (int index = 0; index < count; index++) {
                double centerX = innerWidth / 2;
                double centerY = innerHeight / 2;
                displacement[index][0] += (centerX - points[index][0]) * 0.025;
                displacement[index][1] += (centerY - points[index][1]) * 0.025;
                double distance = Math.max(0.01,
                        Math.hypot(displacement[index][0], displacement[index][1]));
                double step = Math.min(distance, temperature);
                points[index][0] = clamp(
                        points[index][0] + displacement[index][0] / distance * step, 14, innerWidth - 14);
                points[index][1] = clamp(
                        points[index][1] + displacement[index][1] / distance * step, 14, innerHeight - 14);
            }
            temperature *= 0.94;
        }

        Map<String, Point> result = new LinkedHashMap<>();
        for (int index = 0; index < count; index++) {
            result.put(endpoints.get(index).ipAddress(),
                    new Point(left + points[index][0], top + points[index][1]));
        }
        return Map.copyOf(result);
    }

    private static double clamp(double value, double minimum, double maximum) {
        return Math.max(minimum, Math.min(maximum, value));
    }

    private static AddressGroup classify(String address) {
        if (address.indexOf(':') >= 0) {
            try {
                byte[] bytes = InetAddress.getByName(address).getAddress();
                if (bytes.length == 16 && isIpv6Special(bytes)) {
                    return AddressGroup.SPECIAL;
                }
                return AddressGroup.IPV6;
            } catch (UnknownHostException exception) {
                return AddressGroup.UNCLASSIFIED;
            }
        }

        String[] parts = address.split("\\.", -1);
        if (parts.length != 4) {
            return AddressGroup.UNCLASSIFIED;
        }
        int[] octets = new int[4];
        try {
            for (int index = 0; index < octets.length; index++) {
                octets[index] = Integer.parseInt(parts[index]);
                if (octets[index] < 0 || octets[index] > 255) {
                    return AddressGroup.UNCLASSIFIED;
                }
            }
        } catch (NumberFormatException exception) {
            return AddressGroup.UNCLASSIFIED;
        }

        int first = octets[0];
        int second = octets[1];
        int third = octets[2];
        if (first >= 224 || first == 0 || first == 127
                || first == 169 && second == 254
                || first == 100 && second >= 64 && second <= 127
                || first == 192 && (second == 0 && (third == 0 || third == 2)
                        || second == 88 && third == 99)
                || first == 198 && (second == 18 || second == 19 || second == 51 && third == 100)
                || first == 203 && second == 0 && third == 113) {
            return AddressGroup.SPECIAL;
        }
        if (first == 10 || first == 172 && second >= 16 && second <= 31
                || first == 192 && second == 168) {
            return AddressGroup.PRIVATE_IPV4;
        }
        return AddressGroup.PUBLIC_IPV4;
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
        for (int index = 0; index < address.length - 1; index++) {
            loopback &= address[index] == 0;
        }
        loopback &= address[address.length - 1] == 1;
        return loopback
                || (address[0] & 0xff) == 0xff
                || (address[0] & 0xff) == 0xfe && ((address[1] & 0xc0) == 0x80);
    }

    public enum AddressGroup {
        PRIVATE_IPV4("private-ipv4", "Private IPv4"),
        PUBLIC_IPV4("public-ipv4", "Public IPv4"),
        IPV6("ipv6", "IPv6"),
        SPECIAL("special", "Multicast / special"),
        UNCLASSIFIED("unclassified", "Unclassified");

        private final String id;
        private final String label;

        AddressGroup(String id, String label) {
            this.id = id;
            this.label = label;
        }
    }

    public record Point(double x, double y) {
    }

    public record Group(
            String id,
            String label,
            int endpointCount,
            int flowCount,
            int column,
            int row,
            double width,
            double height,
            Map<String, Point> positions) {
        public Group {
            positions = Map.copyOf(positions);
        }
    }

    public record Layout(double width, double height, List<Group> groups, Map<String, Point> positions) {
        public Layout {
            groups = List.copyOf(groups);
            positions = Map.copyOf(positions);
        }
    }
}
