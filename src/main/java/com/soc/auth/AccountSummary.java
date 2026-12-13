package com.soc.auth;

import java.time.Instant;
import java.util.Objects;

public record AccountSummary(
        long id,
        String username,
        String email,
        UserRole role,
        boolean enabled,
        Instant createdAt) {

    public AccountSummary {
        if (id <= 0) {
            throw new IllegalArgumentException("Account ID must be positive.");
        }
        if (username == null || username.isBlank() || email == null || email.isBlank()) {
            throw new IllegalArgumentException("Account identity fields cannot be blank.");
        }
        Objects.requireNonNull(role, "role");
        Objects.requireNonNull(createdAt, "createdAt");
    }
}
