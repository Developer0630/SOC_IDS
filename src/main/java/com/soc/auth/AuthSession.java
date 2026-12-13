package com.soc.auth;

import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

public final class AuthSession {
    private final AtomicReference<AuthenticatedUser> currentUser;

    public AuthSession(AuthenticatedUser user) {
        currentUser = new AtomicReference<>(Objects.requireNonNull(user, "user"));
    }

    public AuthenticatedUser currentUser() {
        AuthenticatedUser user = currentUser.get();
        if (user == null) {
            throw new AuthorizationException("A signed-in session is required.");
        }
        return user;
    }

    public void requireRole(UserRole... allowedRoles) {
        Objects.requireNonNull(allowedRoles, "allowedRoles");
        AuthenticatedUser user = currentUser();
        if (Arrays.stream(allowedRoles).noneMatch(role -> role == user.role())) {
            throw new AuthorizationException("Your account does not have permission for this action.");
        }
    }

    public void logout() {
        currentUser.set(null);
    }

    public boolean isAuthenticated() {
        return currentUser.get() != null;
    }
}
