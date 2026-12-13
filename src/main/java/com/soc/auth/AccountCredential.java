package com.soc.auth;

import java.util.Objects;

public record AccountCredential(AuthenticatedUser user, String passwordHash, boolean enabled) {
    public AccountCredential {
        Objects.requireNonNull(user, "user");
        if (passwordHash == null || passwordHash.isBlank()) {
            throw new IllegalArgumentException("Password hash cannot be blank");
        }
    }
}
