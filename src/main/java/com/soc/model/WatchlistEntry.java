package com.soc.model;

import java.time.Instant;
import java.util.Objects;

public record WatchlistEntry(
        long id,
        String networkCidr,
        String note,
        String createdBy,
        Instant createdAt) {

    public WatchlistEntry {
        if (id <= 0) {
            throw new IllegalArgumentException("Watchlist ID must be positive.");
        }
        if (networkCidr == null || networkCidr.isBlank()) {
            throw new IllegalArgumentException("Watchlist network cannot be blank.");
        }
        note = Objects.requireNonNullElse(note, "");
        if (createdBy == null || createdBy.isBlank()) {
            throw new IllegalArgumentException("Creator username cannot be blank.");
        }
        Objects.requireNonNull(createdAt, "createdAt");
    }
}
