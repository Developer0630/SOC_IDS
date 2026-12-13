package com.soc.ui.controller;

import com.soc.auth.AuthSession;
import com.soc.auth.AuthenticationException;
import com.soc.auth.AuthenticationService;
import com.soc.auth.AuthenticatedUser;
import com.soc.auth.SystemLogService;
import com.soc.model.SystemLogSeverity;
import com.soc.persistence.PersistenceException;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

public final class LoginController {
    private static final Logger LOGGER = LoggerFactory.getLogger(LoginController.class);
    private final AuthenticationService authenticationService;
    private final String databaseFailure;
    private final Consumer<AuthSession> onAuthenticated;
    private final SystemLogService systemLogService;
    private final ExecutorService authenticationExecutor = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "sentinel-authentication");
        thread.setDaemon(true);
        return thread;
    });

    @FXML
    private VBox loginForm;
    @FXML
    private VBox registerForm;
    @FXML
    private TextField loginIdentityField;
    @FXML
    private PasswordField loginPasswordField;
    @FXML
    private TextField registerUsernameField;
    @FXML
    private TextField registerEmailField;
    @FXML
    private PasswordField registerPasswordField;
    @FXML
    private PasswordField registerConfirmField;
    @FXML
    private Button loginButton;
    @FXML
    private Button registerButton;
    @FXML
    private Label statusLabel;

    public LoginController(
            AuthenticationService authenticationService,
            String databaseFailure,
            SystemLogService systemLogService,
            Consumer<AuthSession> onAuthenticated) {
        this.authenticationService = authenticationService;
        this.databaseFailure = databaseFailure;
        this.systemLogService = systemLogService;
        this.onAuthenticated = Objects.requireNonNull(onAuthenticated, "onAuthenticated");
    }

    @FXML
    private void initialize() {
        if (authenticationService == null) {
            statusLabel.setText("MySQL is unavailable: "
                    + Objects.requireNonNullElse(databaseFailure, "database was not initialized"));
            loginButton.setDisable(true);
            registerButton.setDisable(true);
        } else {
            statusLabel.setText("Sign in to continue. New registrations receive the ANALYST role.");
            Task<Boolean> administratorStatus = new Task<>() {
                @Override
                protected Boolean call() {
                    return authenticationService.hasAdministrator();
                }
            };
            administratorStatus.setOnSucceeded(event -> {
                if (!administratorStatus.getValue()) {
                    statusLabel.setText(
                            "No administrator is configured. Run com.soc.auth.AdminBootstrap with private "
                                    + "SENTINEL_ADMIN_* environment variables; registrations are ANALYST only.");
                }
            });
            administratorStatus.setOnFailed(event ->
                    LOGGER.warn("Unable to determine whether an administrator account is configured"));
            authenticationExecutor.execute(administratorStatus);
        }
        showLogin();
    }

    @FXML
    private void handleLogin() {
        if (authenticationService == null) {
            return;
        }
        String identity = loginIdentityField.getText();
        char[] password = loginPasswordField.getText().toCharArray();
        Task<AuthSession> task = new Task<>() {
            @Override
            protected AuthSession call() {
                try {
                    AuthSession session = authenticationService.login(identity, password);
                    recordLog(Optional.of(session.currentUser().username()),
                            "AUTH_LOGIN", SystemLogSeverity.INFO, "Authentication succeeded", true);
                    return session;
                } catch (AuthenticationException exception) {
                    recordLog(Optional.empty(), "AUTH_LOGIN", SystemLogSeverity.WARNING,
                            "Authentication was rejected", false);
                    throw exception;
                } finally {
                    Arrays.fill(password, '\0');
                }
            }
        };
        setBusy(true);
        task.setOnSucceeded(event -> {
            setBusy(false);
            loginPasswordField.clear();
            onAuthenticated.accept(task.getValue());
        });
        task.setOnFailed(event -> {
            setBusy(false);
            loginPasswordField.clear();
            Throwable failure = task.getException();
            showFailure(failure, "Sign-in failed.");
        });
        authenticationExecutor.execute(task);
    }

    @FXML
    private void handleRegister() {
        if (authenticationService == null) {
            return;
        }
        String username = registerUsernameField.getText();
        String email = registerEmailField.getText();
        char[] password = registerPasswordField.getText().toCharArray();
        char[] confirmation = registerConfirmField.getText().toCharArray();
        Task<AuthenticatedUser> task = new Task<>() {
            @Override
            protected AuthenticatedUser call() {
                try {
                    AuthenticatedUser user = authenticationService.register(username, email, password, confirmation);
                    recordLog(Optional.of(user.username()), "USER_REGISTERED",
                            SystemLogSeverity.INFO, "Account registered with the default analyst role", true);
                    return user;
                } catch (AuthenticationException exception) {
                    recordLog(Optional.empty(), "USER_REGISTRATION", SystemLogSeverity.WARNING,
                            "Account registration was rejected", false);
                    throw exception;
                } finally {
                    Arrays.fill(password, '\0');
                    Arrays.fill(confirmation, '\0');
                }
            }
        };
        setBusy(true);
        task.setOnSucceeded(event -> {
            setBusy(false);
            clearRegistrationFields();
            statusLabel.setText("Account created for " + task.getValue().username()
                    + ". Sign in with the new credentials.");
            showLogin();
            loginIdentityField.setText(task.getValue().username());
        });
        task.setOnFailed(event -> {
            setBusy(false);
            clearRegistrationFields();
            showFailure(task.getException(), "Registration failed.");
        });
        authenticationExecutor.execute(task);
    }

    @FXML
    private void showRegister() {
        registerForm.setVisible(true);
        registerForm.setManaged(true);
        loginForm.setVisible(false);
        loginForm.setManaged(false);
    }

    @FXML
    private void showLogin() {
        loginForm.setVisible(true);
        loginForm.setManaged(true);
        registerForm.setVisible(false);
        registerForm.setManaged(false);
    }

    public void shutdown() {
        authenticationExecutor.shutdownNow();
    }

    private void showFailure(Throwable failure, String fallback) {
        if (failure instanceof AuthenticationException) {
            statusLabel.setText(failure.getMessage());
            return;
        }
        if (failure instanceof PersistenceException) {
            statusLabel.setText("MySQL authentication is unavailable. Check the database connection.");
        } else {
            statusLabel.setText(fallback);
        }
        LOGGER.error("Authentication request failed", failure);
    }

    private void setBusy(boolean busy) {
        loginButton.setDisable(busy || authenticationService == null);
        registerButton.setDisable(busy || authenticationService == null);
        statusLabel.setText(busy ? "Please wait..." : statusLabel.getText());
    }

    private void clearRegistrationFields() {
        registerPasswordField.clear();
        registerConfirmField.clear();
    }

    private void recordLog(
            Optional<String> username,
            String eventType,
            SystemLogSeverity severity,
            String description,
            boolean succeeded) {
        if (systemLogService == null) {
            return;
        }
        try {
            systemLogService.record(username, eventType, severity, description, succeeded);
        } catch (PersistenceException exception) {
            LOGGER.warn("Unable to persist authentication system log event", exception);
        }
    }
}
