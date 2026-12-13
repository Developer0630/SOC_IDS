package com.soc.auth;

import com.soc.persistence.MySqlAccountRepository;
import com.soc.persistence.MySqlDatabase;
import com.soc.persistence.PersistenceException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.Map;
import java.util.Optional;

public final class AdminBootstrap {
    private static final Logger LOGGER = LoggerFactory.getLogger(AdminBootstrap.class);

    private AdminBootstrap() {
    }

    public static void main(String[] args) {
        Map<String, String> environment = System.getenv();
        if (!hasRequiredConfiguration(environment)) {
            LOGGER.warn("Initial administrator was not created; configure SENTINEL_ADMIN_USERNAME, "
                    + "SENTINEL_ADMIN_EMAIL, and SENTINEL_ADMIN_PASSWORD to bootstrap it.");
            return;
        }
        try {
            MySqlDatabase database = MySqlDatabase.fromEnvironment();
            database.initialize();
            AuthenticationService authentication = new AuthenticationService(
                    new MySqlAccountRepository(database));
            Optional<AuthenticatedUser> administrator = bootstrap(environment, authentication);
            if (administrator.isPresent()) {
                LOGGER.info("Initial administrator account '{}' created.", administrator.orElseThrow().username());
            } else {
                LOGGER.info("Administrator bootstrap skipped because an ADMIN account already exists.");
            }
        } catch (PersistenceException | AuthenticationException exception) {
            LOGGER.error("Administrator bootstrap failed: {}", exception.getMessage());
            throw exception;
        }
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
        return isConfigured(environment.get("SENTINEL_ADMIN_USERNAME"))
                && isConfigured(environment.get("SENTINEL_ADMIN_EMAIL"))
                && isConfigured(environment.get("SENTINEL_ADMIN_PASSWORD"));
    }

    private static boolean isConfigured(String value) {
        return value != null && !value.isBlank();
    }
}
