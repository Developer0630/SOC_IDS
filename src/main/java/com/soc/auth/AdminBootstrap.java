package com.soc.auth;

import com.soc.persistence.MySqlAccountRepository;
import com.soc.persistence.MySqlDatabase;
import com.soc.persistence.PersistenceException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;

public final class AdminBootstrap {
    private static final Logger LOGGER = LoggerFactory.getLogger(AdminBootstrap.class);

    private AdminBootstrap() {
    }

    public static void main(String[] args) {
        String username = requiredEnvironment("SENTINEL_ADMIN_USERNAME");
        String email = requiredEnvironment("SENTINEL_ADMIN_EMAIL");
        char[] password = requiredEnvironment("SENTINEL_ADMIN_PASSWORD").toCharArray();
        try {
            MySqlDatabase database = MySqlDatabase.fromEnvironment();
            database.initialize();
            AuthenticationService authentication = new AuthenticationService(
                    new MySqlAccountRepository(database));
            AuthenticatedUser administrator = authentication.bootstrapAdministrator(
                    username, email, password);
            LOGGER.info("Initial administrator account '{}' created. Configure its password securely.",
                    administrator.username());
        } catch (PersistenceException | AuthenticationException exception) {
            LOGGER.error("Administrator bootstrap failed: {}", exception.getMessage());
            throw exception;
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static String requiredEnvironment(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " must be set for the one-time administrator bootstrap.");
        }
        return value;
    }
}
