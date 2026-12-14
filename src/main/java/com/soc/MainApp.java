package com.soc;

import javafx.fxml.FXMLLoader;
import javafx.application.Application;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.stage.Stage;
import com.soc.auth.AuthSession;
import com.soc.auth.AdminBootstrap;
import com.soc.auth.AuthenticationService;
import com.soc.ui.controller.MainDashboardController;
import com.soc.ui.controller.LoginController;
import com.soc.detection.DetectionRuleSettings;
import com.soc.persistence.ImportPersistence;
import com.soc.persistence.MySqlDatabase;
import com.soc.persistence.MySqlAccountRepository;
import com.soc.persistence.MySqlImportPersistence;
import com.soc.persistence.MySqlSystemLogRepository;
import com.soc.persistence.PersistenceException;
import com.soc.auth.SystemLogService;
import com.soc.model.SystemLogSeverity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainApp extends Application {
    private static final Logger LOGGER = LoggerFactory.getLogger(MainApp.class);
    private MainDashboardController dashboardController;
    private LoginController loginController;
    private Stage primaryStage;
    private ImportPersistence persistence;
    private MySqlDatabase database;
    private AuthenticationService authenticationService;
    private SystemLogService systemLogService;
    private DetectionRuleSettings ruleSettings = DetectionRuleSettings.defaults();
    private String persistenceFailure;
    private final ExecutorService systemLogExecutor = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "sentinel-system-log");
        thread.setDaemon(true);
        return thread;
    });

    @Override
    public void init() {
        try {
            MySqlDatabase database = MySqlDatabase.fromEnvironment();
            database.initialize();
            this.database = database;
            authenticationService = new AuthenticationService(new MySqlAccountRepository(database));
            AdminBootstrap.bootstrapFromEnvironment(authenticationService);
            MySqlImportPersistence mysqlPersistence = new MySqlImportPersistence(database);
            mysqlPersistence.markRunningImportsInterrupted();
            ruleSettings = mysqlPersistence.loadOrCreateRuleSettings();
            persistence = mysqlPersistence;
            systemLogService = new SystemLogService(new MySqlSystemLogRepository(database));
            try {
                systemLogService.record(Optional.empty(), "APPLICATION_STARTED",
                        SystemLogSeverity.INFO, "Sentinel NOC initialized", true);
            } catch (PersistenceException exception) {
                LOGGER.warn("MySQL is available, but the application-start event could not be recorded", exception);
            }
        } catch (PersistenceException exception) {
            persistenceFailure = exception.getMessage();
            LOGGER.error("MySQL persistence is unavailable; imports will be disabled", exception);
        }
    }

    @Override
    public void start(Stage primaryStage) {
        this.primaryStage = primaryStage;
        showLogin();
        primaryStage.setTitle("Sentinel NOC - Network Intrusion Detection System");
        primaryStage.setMinWidth(520);
        primaryStage.setMinHeight(560);
        primaryStage.show();
        LOGGER.info("Sentinel NOC login screen started");
    }

    private void showLogin() {
        Parent root;
        try {
            FXMLLoader loader = new FXMLLoader(MainApp.class.getResource("/com/soc/ui/view/Login.fxml"));
            loader.setControllerFactory(controllerType -> {
                if (controllerType == LoginController.class) {
                    return new LoginController(
                            authenticationService,
                            persistenceFailure,
                            systemLogService,
                            this::showDashboard);
                }
                throw new IllegalStateException("Unsupported FXML controller: " + controllerType.getName());
            });
            root = loader.load();
            loginController = loader.getController();
        } catch (IOException | RuntimeException exception) {
            LOGGER.error("Unable to load the login view", exception);
            throw new IllegalStateException("Unable to load the login view", exception);
        }
        primaryStage.setScene(createScene(root, "light.css"));
    }

    private void showDashboard(AuthSession session) {
        if (loginController != null) {
            loginController.shutdown();
            loginController = null;
        }
        Parent root;
        try {
            FXMLLoader loader = new FXMLLoader(MainApp.class.getResource("/com/soc/ui/view/MainDashboard.fxml"));
            loader.setControllerFactory(controllerType -> {
                if (controllerType == MainDashboardController.class) {
                    return new MainDashboardController(
                            persistence, ruleSettings, persistenceFailure, session, this::logout,
                            database, authenticationService);
                }
                throw new IllegalStateException("Unsupported FXML controller: " + controllerType.getName());
            });
            root = loader.load();
            dashboardController = loader.getController();
        } catch (IOException | RuntimeException exception) {
            LOGGER.error("Unable to load the main application view", exception);
            Alert alert = new Alert(Alert.AlertType.ERROR);
            alert.setTitle("Startup error");
            alert.setHeaderText("Sentinel NOC could not start");
            alert.setContentText("The application interface could not be loaded. See the application log for details.");
            alert.showAndWait();
            throw new IllegalStateException("Unable to load the main application view", exception);
        }

        primaryStage.setScene(createScene(root, "light.css"));
        primaryStage.setTitle("Sentinel NOC - Network Intrusion Detection System");
        primaryStage.setMinWidth(1000);
        primaryStage.setMinHeight(650);
        LOGGER.info("Sentinel NOC application started");
    }

    private javafx.scene.Scene createScene(Parent root, String stylesheet) {
        javafx.scene.Scene scene = new javafx.scene.Scene(root, 1280, 800);
        scene.getStylesheets().add(
                MainApp.class.getResource("/com/soc/ui/css/" + stylesheet).toExternalForm());
        return scene;
    }

    private void logout(AuthSession session) {
        String username = session.currentUser().username();
        recordSystemLogAsync(Optional.of(username), "AUTH_LOGOUT",
                SystemLogSeverity.INFO, "User signed out", true);
        session.logout();
        if (dashboardController != null) {
            dashboardController.shutdown();
            dashboardController = null;
        }
        showLogin();
        primaryStage.setTitle("Sentinel NOC - Login");
        primaryStage.setMinWidth(520);
        primaryStage.setMinHeight(560);
        LOGGER.info("User logged out");
    }

    @Override
    public void stop() {
        if (dashboardController != null) {
            dashboardController.shutdown();
        }
        if (loginController != null) {
            loginController.shutdown();
        }
        if (systemLogService != null) {
            recordSystemLogAsync(Optional.empty(), "APPLICATION_STOPPED",
                    SystemLogSeverity.INFO, "Sentinel NOC stopped", true);
        }
        systemLogExecutor.shutdown();
        LOGGER.info("Sentinel NOC application stopped");
    }

    private void recordSystemLogAsync(
            Optional<String> username,
            String eventType,
            SystemLogSeverity severity,
            String description,
            boolean succeeded) {
        if (systemLogService == null || systemLogExecutor.isShutdown()) {
            return;
        }
        systemLogExecutor.execute(() -> {
            try {
                systemLogService.record(username, eventType, severity, description, succeeded);
            } catch (PersistenceException exception) {
                LOGGER.warn("Unable to persist system log event '{}'", eventType);
            }
        });
    }

    public static void main(String[] args) {
        launch(args);
    }
}