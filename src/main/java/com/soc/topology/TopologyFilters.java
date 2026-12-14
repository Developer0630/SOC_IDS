package com.soc.topology;

import com.soc.model.Protocol;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

public record TopologyFilters(
        Optional<Instant> from,
        Optional<Instant> to,
        String ipQuery,
        Optional<Protocol> protocol,
        boolean endpointsWithAlertsOnly,
        boolean connectionsWithAlertsOnly) {

    public TopologyFilters {
        from = Objects.requireNonNull(from, "from");
        to = Objects.requireNonNull(to, "to");
        ipQuery = Objects.requireNonNullElse(ipQuery, "").trim();
        protocol = Objects.requireNonNull(protocol, "protocol");
        if (from.isPresent() && to.isPresent() && from.orElseThrow().isAfter(to.orElseThrow())) {
            throw new IllegalArgumentException("Start time must not be after end time.");
        }
    }

    public static TopologyFilters all() {
        return new TopologyFilters(Optional.empty(), Optional.empty(), "", Optional.empty(), false, false);
    }
}
