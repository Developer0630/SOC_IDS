package com.soc.persistence;

import com.soc.model.AnalyticsSnapshot;

import java.time.Instant;
import java.util.Optional;

public interface AnalyticsRepository {
    AnalyticsSnapshot query(Optional<Instant> from, Optional<Instant> to, int limit);
}
