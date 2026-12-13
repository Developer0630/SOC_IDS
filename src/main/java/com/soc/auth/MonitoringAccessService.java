package com.soc.auth;

import java.util.Objects;

public final class MonitoringAccessService {
    private final AuthSession session;

    public MonitoringAccessService(AuthSession session) {
        this.session = Objects.requireNonNull(session, "session");
    }

    public void requireMonitoringAccess() {
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
    }

    public void requireReadAccess() {
        session.currentUser();
    }
}
