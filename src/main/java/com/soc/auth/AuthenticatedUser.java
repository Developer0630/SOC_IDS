package com.soc.auth;

import java.util.Objects;

public record AuthenticatedUser(long id, String username, String email, UserRole role) {
    public AuthenticatedUser {
        if (id <= 0) {
            throw new IllegalArgumentException("Account ID must be positive");
        }
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be blank");
        }
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("Email cannot be blank");
        }
        Objects.requireNonNull(role, "role");
    }
}
