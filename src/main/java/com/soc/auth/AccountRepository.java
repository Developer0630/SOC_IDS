package com.soc.auth;

import java.util.List;
import java.util.Optional;

public interface AccountRepository {
    Optional<AccountCredential> findCredential(String usernameOrEmail);

    AuthenticatedUser create(
            String username,
            String email,
            String passwordHash,
            UserRole role);

    AuthenticatedUser createFirstAdministrator(String username, String email, String passwordHash);

    boolean hasAdministrator();

    List<AccountSummary> findAccounts(String search, int limit);

    void changeRole(long accountId, UserRole role);

    void setEnabled(long accountId, boolean enabled);
}
