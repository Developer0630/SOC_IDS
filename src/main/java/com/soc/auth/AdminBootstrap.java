package com.soc.auth;

import com.soc.persistence.MySqlAccountRepository;
import com.soc.persistence.MySqlDatabase;
import com.soc.persistence.PersistenceException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public final class AdminBootstrap {
    private static final Logger LOGGER = LoggerFactory.getLogger(AdminBootstrap.class);

    private AdminBootstrap() {
    }

    public static void main(String[] args) {
        Map<String, String> environment = System.getenv();
        LOGGER.info("Standalone initial administrator bootstrap command started.");
        if (!hasRequiredConfiguration(environment)) {
            logMissingConfiguration(environment);
            return;
        }
        try {
            MySqlDatabase database = MySqlDatabase.fromEnvironment();
            database.initialize();
            LOGGER.info("Bootstrap database is ready (schema version {}).", database.schemaVersion());
            AuthenticationService authentication = new AuthenticationService(
                    new MySqlAccountRepository(database));
            bootstrapConfigured(environment, authentication);
        } catch (PersistenceException exception) {
            LOGGER.error("Initial administrator bootstrap could not initialize or query MySQL.", exception);
            throw exception;
        }
    }

    public static Optional<AuthenticatedUser> bootstrapFromEnvironment(AuthenticationService authentication) {
        return bootstrapConfigured(System.getenv(), authentication);
    }

    private static Optional<AuthenticatedUser> bootstrapConfigured(
            Map<String, String> environment,
            AuthenticationService authentication) {
        LOGGER.info("Initial administrator bootstrap started.");
        List<String> missingVariables = missingConfiguration(environment);
        if (!missingVariables.isEmpty()) {
            LOGGER.warn("Initial administrator bootstrap skipped; missing or blank environment variables: {}. "
                    + "Values are not logged.", String.join(", ", missingVariables));
            return Optional.empty();
        }
        LOGGER.info("Bootstrap environment configuration is present; secret values are redacted.");
        try {
            Optional<AuthenticatedUser> created = bootstrap(environment, authentication);
            if (created.isPresent()) {
                LOGGER.info("Initial ADMIN account created successfully (account id {}).",
                        created.orElseThrow().id());
            } else {
                LOGGER.info("Bootstrap skipped because an ADMIN record already exists; "
                        + "at least one enabled ADMIN exists: {}.", authentication.hasAdministrator());
            }
            return created;
        } catch (AuthenticationException exception) {
            LOGGER.error("Administrator bootstrap configuration was rejected: {}", exception.getMessage());
        } catch (RuntimeException exception) {
            LOGGER.error("Administrator bootstrap failed; see exception details.", exception);
        }
        return Optional.empty();
    }

    static Optional<AuthenticatedUser> bootstrap(
            Map<String, String> environment,
            AuthenticationService authentication) {
        if (!hasRequiredConfiguration(environment)) {
            return Optional.empty();
        }
        char[] password = environment.get("SENTINEL_ADMIN_PASSWORD").toCharArray();
        try {
            return authentication.bootstrapAdministratorIfAbsent(
                    environment.get("SENTINEL_ADMIN_USERNAME"),
                    environment.get("SENTINEL_ADMIN_EMAIL"),
                    password);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static boolean hasRequiredConfiguration(Map<String, String> environment) {
        return missingConfiguration(environment).isEmpty();
    }

    private static List<String> missingConfiguration(Map<String, String> environment) {
        List<String> missing = new ArrayList<>();
        for (String name : List.of(
                "SENTINEL_ADMIN_USERNAME",
                "SENTINEL_ADMIN_EMAIL",
                "SENTINEL_ADMIN_PASSWORD")) {
            if (!isConfigured(environment.get(name))) {
                missing.add(name);
            }
        }
        return missing;
    }

    private static void logMissingConfiguration(Map<String, String> environment) {
        LOGGER.warn("Initial administrator bootstrap skipped; missing or blank environment variables: {}. "
                + "Values are not logged.", String.join(", ", missingConfiguration(environment)));
    }

    private static boolean isConfigured(String value) {
        return value != null && !value.isBlank();
    }
}
