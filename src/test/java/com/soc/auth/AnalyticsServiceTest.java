package com.soc.auth;

import com.soc.model.AnalyticsSnapshot;
import com.soc.persistence.AnalyticsRepository;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnalyticsServiceTest {
    @Test
    void restrictsQueriesToAuthenticatedSessionsAndValidRanges() {
        AtomicBoolean queried = new AtomicBoolean();
        AnalyticsRepository repository = (from, to, limit) -> {
            queried.set(true);
            return new AnalyticsSnapshot(from, to, 0, 0, 0, Map.of(), Map.of(), java.util.List.of(), java.util.List.of());
        };
        AnalyticsService service = new AnalyticsService(repository);

        AuthSession viewer = session(UserRole.VIEWER);
        AnalyticsSnapshot report = service.query(viewer, Optional.empty(), Optional.empty(), 50);
        assertEquals(0, report.totalAlerts());
        assertTrue(queried.get());
        assertThrows(IllegalArgumentException.class, () -> service.query(
                viewer, Optional.of(Instant.parse("2025-01-02T00:00:00Z")),
                Optional.of(Instant.parse("2025-01-01T00:00:00Z")), 50));
        assertThrows(IllegalArgumentException.class, () ->
                service.query(viewer, Optional.empty(), Optional.empty(), 501));

        viewer.logout();
        assertThrows(AuthorizationException.class, () ->
                service.query(viewer, Optional.empty(), Optional.empty(), 50));
    }

    private static AuthSession session(UserRole role) {
        return new AuthSession(new AuthenticatedUser(1, "operator", "operator@example.test", role));
    }
}
