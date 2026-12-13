package com.soc.auth;

import org.mindrot.jbcrypt.BCrypt;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

public final class AuthenticationService {
    private static final int BCRYPT_WORK_FACTOR = 12;
    private static final Pattern USERNAME_PATTERN = Pattern.compile("[A-Za-z0-9._-]{3,32}");
    private static final Pattern EMAIL_PATTERN =
            Pattern.compile("^[^\\s@]{1,64}@[^\\s@.]+(?:\\.[^\\s@.]+)+$");
    private static final String DUMMY_HASH =
            "$2a$12$C6UzMDM.H6dfI/f/IKcEe.0G5tQ9iWwZ8F4g0jFsCz1pVv7g2Lx2K";

    private final AccountRepository repository;

    public AuthenticationService(AccountRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository");
    }

    public AuthSession login(String usernameOrEmail, char[] password) {
        String identity = Objects.requireNonNullElse(usernameOrEmail, "").trim();
        validatePasswordBytes(password, false);
        Optional<AccountCredential> credential = repository.findCredential(identity);
        String candidateHash = credential.map(AccountCredential::passwordHash).orElse(DUMMY_HASH);
        boolean matches = BCrypt.checkpw(new String(password), candidateHash);
        if (credential.isEmpty() || !credential.orElseThrow().enabled() || !matches) {
            throw new AuthenticationException("Invalid username/email or password.");
        }
        return new AuthSession(credential.orElseThrow().user());
    }

    public boolean hasAdministrator() {
        return repository.hasAdministrator();
    }

    public AuthenticatedUser register(
            String username,
            String email,
            char[] password,
            char[] confirmation) {
        String validUsername = validateUsername(username);
        String validEmail = validateEmail(email);
        validatePasswordBytes(password, true);
        if (!java.util.Arrays.equals(password, confirmation)) {
            throw new AuthenticationException("Password and confirmation do not match.");
        }
        String hash = BCrypt.hashpw(new String(password), BCrypt.gensalt(BCRYPT_WORK_FACTOR));
        return repository.create(
                validUsername,
                validEmail,
                hash,
                UserRole.ANALYST);
    }

    public AuthenticatedUser bootstrapAdministrator(
            String username,
            String email,
            char[] password) {
        String validUsername = validateUsername(username);
        String validEmail = validateEmail(email);
        validatePasswordBytes(password, true);
        String hash = BCrypt.hashpw(new String(password), BCrypt.gensalt(BCRYPT_WORK_FACTOR));
        return repository.createFirstAdministrator(validUsername, validEmail, hash);
    }

    public Optional<AuthenticatedUser> bootstrapAdministratorIfAbsent(
            String username,
            String email,
            char[] password) {
        if (repository.hasAnyAdministrator()) {
            return Optional.empty();
        }
        String validUsername = validateUsername(username);
        String validEmail = validateEmail(email);
        validatePasswordBytes(password, true);
        String hash = BCrypt.hashpw(new String(password), BCrypt.gensalt(BCRYPT_WORK_FACTOR));
        return repository.createFirstAdministratorIfAbsent(validUsername, validEmail, hash);
    }

    public AuthenticatedUser createAccount(
            AuthSession session,
            String username,
            String email,
            char[] password,
            char[] confirmation,
            UserRole role) {
        return createAccount(session, username, email, password, confirmation, role, true);
    }

    public AuthenticatedUser createAccount(
            AuthSession session,
            String username,
            String email,
            char[] password,
            char[] confirmation,
            UserRole role,
            boolean enabled) {
        Objects.requireNonNull(session, "session").requireRole(UserRole.ADMIN);
        String validUsername = validateUsername(username);
        String validEmail = validateEmail(email);
        validatePasswordBytes(password, true);
        if (!java.util.Arrays.equals(password, confirmation)) {
            throw new AuthenticationException("Password and confirmation do not match.");
        }
        if (role == null) {
            throw new AuthenticationException("A role must be selected for the new account.");
        }
        UserRole requestedRole = role;
        String hash = BCrypt.hashpw(new String(password), BCrypt.gensalt(BCRYPT_WORK_FACTOR));
        return repository.create(validUsername, validEmail, hash, requestedRole, enabled);
    }

    public List<AccountSummary> listAccounts(AuthSession session, String search, int limit) {
        Objects.requireNonNull(session, "session").requireRole(UserRole.ADMIN);
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException("Account query limit must be between 1 and 500.");
        }
        return repository.findAccounts(Objects.requireNonNullElse(search, "").trim(), limit);
    }

    public List<AccountSummary> findAssignableAnalysts(AuthSession session, int limit) {
        Objects.requireNonNull(session, "session").requireRole(UserRole.ADMIN, UserRole.ANALYST);
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException("Assignee query limit must be between 1 and 500.");
        }
        return repository.findAssignableAnalysts(limit);
    }

    public void changeRole(AuthSession session, long accountId, UserRole role) {
        Objects.requireNonNull(session, "session").requireRole(UserRole.ADMIN);
        if (accountId == session.currentUser().id() && role != UserRole.ADMIN) {
            throw new AuthorizationException("An administrator cannot lower their own role.");
        }
        repository.changeRole(accountId, Objects.requireNonNull(role, "role"));
    }

    public void setAccountEnabled(AuthSession session, long accountId, boolean enabled) {
        Objects.requireNonNull(session, "session").requireRole(UserRole.ADMIN);
        if (accountId == session.currentUser().id() && !enabled) {
            throw new AuthorizationException("An administrator cannot disable their own account.");
        }
        repository.setEnabled(accountId, enabled);
    }

    private static String validateUsername(String value) {
        String username = Objects.requireNonNullElse(value, "").trim();
        if (!USERNAME_PATTERN.matcher(username).matches()) {
            throw new AuthenticationException(
                    "Username must be 3–32 characters using letters, numbers, dot, underscore, or hyphen.");
        }
        return username;
    }

    private static String validateEmail(String value) {
        String email = Objects.requireNonNullElse(value, "").trim().toLowerCase(Locale.ROOT);
        if (email.length() > 254 || !EMAIL_PATTERN.matcher(email).matches()) {
            throw new AuthenticationException("Enter a valid email address.");
        }
        return email;
    }

    private static void validatePasswordBytes(char[] password, boolean registration) {
        if (password == null) {
            throw new AuthenticationException("Password is required.");
        }
        int byteLength = new String(password).getBytes(StandardCharsets.UTF_8).length;
        if (byteLength > 72) {
            throw new AuthenticationException("Password must not exceed 72 UTF-8 bytes.");
        }
        if (registration && (password.length < 12 || byteLength < 12)) {
            throw new AuthenticationException("Password must contain at least 12 characters.");
        }
        if (!registration && password.length == 0) {
            throw new AuthenticationException("Password is required.");
        }
    }
}
