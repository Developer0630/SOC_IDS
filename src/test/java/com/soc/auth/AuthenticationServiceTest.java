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
    void bootstrapIfAbsentIsIdempotentAndHashesPassword() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);

        AuthenticatedUser first = service.bootstrapAdministratorIfAbsent(
                "admin", "admin@example.com", VALID_PASSWORD).orElseThrow();
        assertTrue(service.bootstrapAdministratorIfAbsent(
                "another", "another@example.com", VALID_PASSWORD).isEmpty());
        AccountCredential stored = repository.findCredential("admin").orElseThrow();
        assertEquals(UserRole.ADMIN, first.role());
        assertTrue(BCrypt.checkpw(new String(VALID_PASSWORD), stored.passwordHash()));
        assertEquals(1, repository.accounts.size());
    }

    @Test
    void bootstrappedAdministratorCanSignInWithUsernameOrEmail() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        service.bootstrapAdministratorIfAbsent("firstadmin", "firstadmin@example.com", VALID_PASSWORD)
                .orElseThrow();

        assertEquals(UserRole.ADMIN, service.login("firstadmin", VALID_PASSWORD).currentUser().role());
        assertEquals(UserRole.ADMIN,
                service.login("firstadmin@example.com", VALID_PASSWORD).currentUser().role());
    }

    @Test
    void adminCanCreateAccountsOfEveryRoleButAnalystAndViewerCannot() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        AuthenticatedUser admin = service.bootstrapAdministrator(
                "admin", "admin@example.com", VALID_PASSWORD);
        AuthSession adminSession = new AuthSession(admin);

        for (UserRole role : UserRole.values()) {
            AuthenticatedUser created = service.createAccount(
                    adminSession, "account" + role.name().toLowerCase(Locale.ROOT),
                    "account-" + role.name().toLowerCase(Locale.ROOT) + "@example.net",
                    VALID_PASSWORD, VALID_PASSWORD.clone(), role);
            assertEquals(role, created.role());
        }

        AuthenticatedUser analyst = repository.create("analyst", "analyst@example.com",
                BCrypt.hashpw(new String(VALID_PASSWORD), BCrypt.gensalt(4)), UserRole.ANALYST);
        AuthenticatedUser viewer = repository.create("viewer", "viewer@example.com",
                BCrypt.hashpw(new String(VALID_PASSWORD), BCrypt.gensalt(4)), UserRole.VIEWER);
        assertThrows(AuthorizationException.class, () -> service.createAccount(
                new AuthSession(analyst), "blocked1", "blocked1@example.com",
                VALID_PASSWORD, VALID_PASSWORD.clone(), UserRole.ADMIN));
        assertThrows(AuthorizationException.class, () -> service.createAccount(
                new AuthSession(viewer), "blocked2", "blocked2@example.com",
                VALID_PASSWORD, VALID_PASSWORD.clone(), UserRole.ANALYST));
    }

    @Test
    void adminAccountCreationValidatesConfirmationAndUniqueIdentity() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        AuthSession admin = new AuthSession(service.bootstrapAdministrator(
                "admin", "admin@example.com", VALID_PASSWORD));

        assertThrows(AuthenticationException.class, () -> service.createAccount(
                admin, "newuser", "newuser@example.com", VALID_PASSWORD,
                "different-password".toCharArray(), UserRole.VIEWER));
        service.createAccount(admin, "newuser", "newuser@example.com",
                VALID_PASSWORD, VALID_PASSWORD.clone(), UserRole.VIEWER);
        assertThrows(AuthenticationException.class, () -> service.createAccount(
                admin, "newuser", "another@example.com", VALID_PASSWORD,
                VALID_PASSWORD.clone(), UserRole.VIEWER));
        assertThrows(AuthenticationException.class, () -> service.createAccount(
                admin, "otheruser", "newuser@example.com", VALID_PASSWORD,
                VALID_PASSWORD.clone(), UserRole.VIEWER));
        assertTrue(BCrypt.checkpw(new String(VALID_PASSWORD),
                repository.findCredential("newuser").orElseThrow().passwordHash()));
    }

    @Test
    void bootstrapSkipsWhenConfigurationIsMissing() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);

        assertTrue(AdminBootstrap.bootstrap(Map.of(), service).isEmpty());
        assertTrue(repository.accounts.isEmpty());
    }

    @Test
    void bootstrapRejectsInvalidConfigurationUnlessAnAdministratorAlreadyExists() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        Map<String, String> invalid = Map.of(
                "SENTINEL_ADMIN_USERNAME", "bad username",
                "SENTINEL_ADMIN_EMAIL", "not-an-email",
                "SENTINEL_ADMIN_PASSWORD", "short");

        assertThrows(AuthenticationException.class, () -> AdminBootstrap.bootstrap(invalid, service));
        service.bootstrapAdministrator("admin", "admin@example.com", VALID_PASSWORD);
        assertTrue(AdminBootstrap.bootstrap(invalid, service).isEmpty());
    }

    @Test
    void bootstrapSkipsEvenWhenTheExistingAdministratorIsDisabled() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        AuthenticatedUser admin = service.bootstrapAdministrator(
                "admin", "admin@example.com", VALID_PASSWORD);
        repository.setEnabled(admin.id(), false);

        assertTrue(service.bootstrapAdministratorIfAbsent(
                "replacement", "replacement@example.com", VALID_PASSWORD).isEmpty());
        assertEquals(1, repository.accounts.size());
    }

    @Test
    void adminAccountRosterContainsSummariesWithoutCredentialHashes() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        AuthenticatedUser admin = service.bootstrapAdministrator(
                "admin", "admin@example.com", VALID_PASSWORD);
        AuthenticatedUser created = service.createAccount(
                new AuthSession(admin), "managed", "managed@example.com",
                VALID_PASSWORD, VALID_PASSWORD.clone(), UserRole.VIEWER);

        AccountSummary summary = service.listAccounts(new AuthSession(admin), "managed", 20)
                .stream().filter(account -> account.id() == created.id()).findFirst().orElseThrow();
        assertEquals("managed", summary.username());
        assertFalse(summary.toString().contains(repository.findCredential("managed")
                .orElseThrow().passwordHash()));
    }

    @Test
    void adminCanCreateDisabledAccountThatCannotSignIn() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        AuthSession admin = new AuthSession(service.bootstrapAdministrator(
                "admin", "admin@example.com", VALID_PASSWORD));

        AuthenticatedUser disabled = service.createAccount(
                admin,
                "disabled",
                "disabled@example.com",
                VALID_PASSWORD,
                VALID_PASSWORD.clone(),
                UserRole.ANALYST,
                false);

        assertFalse(repository.findCredential("disabled").orElseThrow().enabled());
        assertThrows(AuthenticationException.class, () -> service.login("disabled", VALID_PASSWORD));
        assertEquals(UserRole.ANALYST, disabled.role());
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

    @Test
    void analystAndAdminCanLoadAssignableAccountsButViewerCannot() {
        MemoryAccountRepository repository = new MemoryAccountRepository();
        AuthenticationService service = new AuthenticationService(repository);
        AuthenticatedUser analyst = repository.create(
                "analyst", "analyst@example.com",
                BCrypt.hashpw(new String(VALID_PASSWORD), BCrypt.gensalt(4)), UserRole.ANALYST);
        AuthenticatedUser admin = service.bootstrapAdministrator(
                "admin", "admin@example.com", VALID_PASSWORD);
        AuthenticatedUser viewer = repository.create(
                "viewer", "viewer@example.com",
                BCrypt.hashpw(new String(VALID_PASSWORD), BCrypt.gensalt(4)), UserRole.VIEWER);

        assertEquals(2,
                service.findAssignableAnalysts(new AuthSession(analyst), 100).size());
        assertEquals(2,
                service.findAssignableAnalysts(new AuthSession(admin), 100).size());
        assertThrows(AuthorizationException.class,
                () -> service.findAssignableAnalysts(new AuthSession(viewer), 100));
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
            return create(username, email, passwordHash, role, true);
        }

        @Override
        public AuthenticatedUser create(
                String username, String email, String passwordHash, UserRole role, boolean enabled) {
            if (findCredential(username).isPresent() || findCredential(email).isPresent()) {
                throw new AuthenticationException("Username or email is already registered.");
            }
            AuthenticatedUser user = new AuthenticatedUser(nextId++, username, email, role);
            accounts.put(user.id(), new AccountCredential(user, passwordHash, enabled));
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
        public Optional<AuthenticatedUser> createFirstAdministratorIfAbsent(
                String username, String email, String passwordHash) {
            if (accounts.values().stream().anyMatch(value -> value.user().role() == UserRole.ADMIN)) {
                return Optional.empty();
            }
            return Optional.of(create(username, email, passwordHash, UserRole.ADMIN));
        }

        @Override
        public boolean hasAdministrator() {
            return accounts.values().stream()
                    .anyMatch(value -> value.user().role() == UserRole.ADMIN && value.enabled());
        }

        @Override
        public boolean hasAnyAdministrator() {
            return accounts.values().stream()
                    .anyMatch(value -> value.user().role() == UserRole.ADMIN);
        }

        @Override
        public List<AccountSummary> findAccounts(String search, int limit) {
            return accounts.values().stream()
                    .filter(value -> value.user().username().contains(search)
                            || value.user().email().contains(search))
                    .limit(limit)
                    .map(value -> new AccountSummary(
                            value.user().id(),
                            value.user().username(),
                            value.user().email(),
                            value.user().role(),
                            value.enabled(),
                            java.time.Instant.now()))
                    .toList();
        }

        @Override
        public List<AccountSummary> findAssignableAnalysts(int limit) {
            return accounts.values().stream()
                    .filter(value -> value.enabled()
                            && (value.user().role() == UserRole.ANALYST || value.user().role() == UserRole.ADMIN))
                    .limit(limit)
                    .map(value -> new AccountSummary(
                            value.user().id(),
                            value.user().username(),
                            value.user().email(),
                            value.user().role(),
                            value.enabled(),
                            java.time.Instant.now()))
                    .toList();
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
