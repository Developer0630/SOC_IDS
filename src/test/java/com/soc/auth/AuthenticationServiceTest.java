package com.soc.auth;

import org.junit.jupiter.api.Test;
import org.mindrot.jbcrypt.BCrypt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthenticationServiceTest {
    private static final char[] VALID_PASSWORD = "Strong-password-2026".toCharArray();

    @Test
    void registrationHashesPasswordAndNeverGrantsAdministratorRole() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);

        AuthenticatedUser account = service.register(
                "new.analyst", "Analyst@Example.com",
                VALID_PASSWORD, VALID_PASSWORD.clone());

        assertEquals(UserRole.ANALYST, account.role());
        AccountCredential stored = repository.findCredential(account.username()).orElseThrow();
        assertTrue(stored.passwordHash().startsWith("$2a$12$"));
        assertTrue(BCrypt.checkpw(new String(VALID_PASSWORD), stored.passwordHash()));
        assertFalse(stored.passwordHash().contains(new String(VALID_PASSWORD)));
    }

    @Test
    void loginAcceptsUsernameOrEmailButRejectsWrongAndDisabledCredentials() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        AuthenticatedUser account = repository.create(
                "analyst", "analyst@example.com",
                BCrypt.hashpw(new String(VALID_PASSWORD), BCrypt.gensalt(4)), UserRole.ANALYST);

        AuthSession session = service.login("ANALYST@EXAMPLE.COM", VALID_PASSWORD);
        assertEquals(account, session.currentUser());
        assertThrows(AuthenticationException.class,
                () -> service.login("missing@example.com", VALID_PASSWORD));
        assertThrows(AuthenticationException.class,
                () -> service.login("analyst", "wrong-password".toCharArray()));

        repository.setEnabled(account.id(), false);
        assertThrows(AuthenticationException.class,
                () -> service.login("analyst", VALID_PASSWORD));
    }

    @Test
    void registrationValidatesFieldsAndDuplicateIdentity() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        service.register("analyst", "analyst@example.com", VALID_PASSWORD, VALID_PASSWORD.clone());

        assertThrows(AuthenticationException.class, () -> service.register(
                "other", "other@example.com", VALID_PASSWORD, "different-password".toCharArray()));
        assertThrows(AuthenticationException.class, () -> service.register(
                "bad name", "bad@example.com", VALID_PASSWORD, VALID_PASSWORD.clone()));
        assertThrows(AuthenticationException.class, () -> service.register(
                "other", "analyst@example.com", VALID_PASSWORD, VALID_PASSWORD.clone()));
        assertThrows(AuthenticationException.class, () -> service.register(
                "other", "other@example.com", "short".toCharArray(), "short".toCharArray()));
    }

    @Test
    void bootstrapCreatesOnlyFirstAdminAndRegistrationCannotElevateRole() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);

        AuthenticatedUser admin = service.bootstrapAdministrator(
                "admin", "admin@example.com", VALID_PASSWORD);
        assertEquals(UserRole.ADMIN, admin.role());
        assertThrows(AuthenticationException.class, () -> service.bootstrapAdministrator(
                "second", "second@example.com", VALID_PASSWORD));
        assertEquals(UserRole.ANALYST, service.register(
                "viewer1", "viewer@example.com", VALID_PASSWORD, VALID_PASSWORD.clone()).role());
    }

    @Test
    void roleChecksRejectViewerAndPreventSelfDemotionOrSelfDisable() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        AuthenticatedUser admin = service.bootstrapAdministrator(
                "admin", "admin@example.com", VALID_PASSWORD);
        AuthSession adminSession = new AuthSession(admin);
        service.changeRole(adminSession, admin.id(), UserRole.ADMIN);
        assertThrows(AuthorizationException.class,
                () -> service.changeRole(adminSession, admin.id(), UserRole.VIEWER));
        assertThrows(AuthorizationException.class,
                () -> service.setAccountEnabled(adminSession, admin.id(), false));

        AuthenticatedUser viewer = repository.create(
                "viewer", "viewer@example.com",
                BCrypt.hashpw(new String(VALID_PASSWORD), BCrypt.gensalt(4)), UserRole.VIEWER);
        AuthSession viewerSession = new AuthSession(viewer);
        assertThrows(AuthorizationException.class,
                () -> service.listAccounts(viewerSession, "", 100));
        assertThrows(AuthorizationException.class,
                () -> service.changeRole(viewerSession, viewer.id(), UserRole.ADMIN));
        viewerSession.logout();
        assertFalse(viewerSession.isAuthenticated());
        assertThrows(AuthorizationException.class, viewerSession::currentUser);
    }

    private static final class MemoryAccountRepository implements AccountRepository {
        private final Map<Long, AccountCredential> accounts = new HashMap<>();
        private long nextId = 1;

        @Override
        public Optional<AccountCredential> findCredential(String usernameOrEmail) {
            String normalized = usernameOrEmail.toLowerCase(Locale.ROOT);
            return accounts.values().stream()
                    .filter(value -> value.user().username().equalsIgnoreCase(normalized)
                            || value.user().email().equalsIgnoreCase(normalized))
                    .findFirst();
        }

        @Override
        public AuthenticatedUser create(
                String username, String email, String passwordHash, UserRole role) {
            if (findCredential(username).isPresent() || findCredential(email).isPresent()) {
                throw new AuthenticationException("Username or email is already registered.");
            }
            AuthenticatedUser user = new AuthenticatedUser(nextId++, username, email, role);
            accounts.put(user.id(), new AccountCredential(user, passwordHash, true));
            return user;
        }

        @Override
        public AuthenticatedUser createFirstAdministrator(String username, String email, String passwordHash) {
            if (hasAdministrator()) {
                throw new AuthenticationException("An administrator already exists.");
            }
            return create(username, email, passwordHash, UserRole.ADMIN);
        }

        @Override
        public boolean hasAdministrator() {
            return accounts.values().stream()
                    .anyMatch(value -> value.user().role() == UserRole.ADMIN && value.enabled());
        }

        @Override
        public List<AccountSummary> findAccounts(String search, int limit) {
            return List.of();
        }

        @Override
        public void changeRole(long accountId, UserRole role) {
            AccountCredential existing = accounts.get(accountId);
            if (existing == null) {
                throw new AuthenticationException("Account does not exist.");
            }
            accounts.put(accountId, new AccountCredential(
                    new AuthenticatedUser(accountId, existing.user().username(), existing.user().email(), role),
                    existing.passwordHash(),
                    existing.enabled()));
        }

        @Override
        public void setEnabled(long accountId, boolean enabled) {
            AccountCredential existing = accounts.get(accountId);
            if (existing == null) {
                throw new AuthenticationException("Account does not exist.");
            }
            accounts.put(accountId, new AccountCredential(existing.user(), existing.passwordHash(), enabled));
        }
    }
}
