package com.soc.auth;

import java.util.List;
import java.util.Optional;

public interface AccountRepository {
    Optional<AccountCredential> findCredential(String usernameOrEmail);

    default AuthenticatedUser create(
            String username,
            String email,
            String passwordHash,
            UserRole role) {
        return create(username, email, passwordHash, role, true);
    }

    AuthenticatedUser create(
            String username,
            String email,
            String passwordHash,
            UserRole role,
            boolean enabled);

    AuthenticatedUser createFirstAdministrator(String username, String email, String passwordHash);

    Optional<AuthenticatedUser> createFirstAdministratorIfAbsent(
            String username, String email, String passwordHash);

    boolean hasAdministrator();

    boolean hasAnyAdministrator();

    List<AccountSummary> findAccounts(String search, int limit);

    List<AccountSummary> findAssignableAnalysts(int limit);

    void changeRole(long accountId, UserRole role);

    void setEnabled(long accountId, boolean enabled);
}
