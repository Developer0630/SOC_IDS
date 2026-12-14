package com.soc.ui.controller;

import com.soc.auth.AuthSession;
import com.soc.auth.AnalyticsService;
import com.soc.auth.AlertInvestigationService;
import com.soc.auth.AuthenticationService;
import com.soc.auth.AuthorizationException;
import com.soc.auth.DetectionRuleService;
import com.soc.auth.MonitoringAccessService;
import com.soc.auth.IpWatchlistService;
import com.soc.auth.IncidentService;
import com.soc.auth.SystemLogService;
import com.soc.auth.UserRole;
import com.soc.detection.DetectionRuleSettings;
import com.soc.model.AlertStatus;
import com.soc.model.IntrusionAlert;
import com.soc.model.NetworkPacket;
import com.soc.model.ObservedEndpoint;
import com.soc.model.Protocol;
import com.soc.model.RiskLevel;
import com.soc.model.SystemLogSeverity;
import com.soc.network.capture.ImportSummary;
import com.soc.network.capture.AuthorizedPcapImportService;
import com.soc.network.capture.LiveCaptureInterface;
import com.soc.network.capture.LiveCaptureService;
import com.soc.network.capture.LiveCaptureSnapshot;
import com.soc.network.capture.LiveCaptureState;
import com.soc.network.capture.LivePacketSource;
import com.soc.network.capture.Pcap4jLivePacketSource;
import com.soc.network.capture.PcapFileReader;
import com.soc.network.capture.PcapImportService;
import com.soc.network.capture.PcapReadConfig;
import com.soc.persistence.ImportPersistence;
import com.soc.persistence.ImportSession;
import com.soc.persistence.MySqlAnalyticsRepository;
import com.soc.persistence.MySqlAlertInvestigationRepository;
import com.soc.persistence.MySqlDatabase;
import com.soc.persistence.MySqlSystemLogRepository;
import com.soc.persistence.MySqlWatchlistRepository;
import com.soc.persistence.MySqlIncidentRepository;
import com.soc.persistence.PersistenceException;
import com.soc.topology.TopologyObservationSet;
import com.soc.topology.TopologySource;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.concurrent.Task;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ChoiceBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.DatePicker;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.control.Dialog;
import javafx.scene.control.DialogPane;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.input.MouseEvent;
import javafx.scene.Parent;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneId;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.stream.Collectors;

public class MainDashboardController {
    private static final Logger LOGGER = LoggerFactory.getLogger(MainDashboardController.class);
    private static final DateTimeFormatter TIMESTAMP_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS").withZone(ZoneId.systemDefault());
    private static final PcapReadConfig PCAP_LIMITS = PcapReadConfig.defaults();

    @FXML
    private BorderPane root;
    @FXML
    private StackPane centerHost;
    @FXML
    private ScrollPane contentScrollPane;
    @FXML
    private VBox dashboardView;
    @FXML
    private javafx.scene.control.TabPane dashboardTabs;
    @FXML
    private Label pageTitleLabel;
    @FXML
    private Label pageSubtitleLabel;
    @FXML
    private CheckBox darkThemeToggle;
    @FXML
    private TableView<IntrusionAlert> alertTable;
    @FXML
    private TableColumn<IntrusionAlert, String> alertTimeColumn;
    @FXML
    private TableColumn<IntrusionAlert, String> alertSourceColumn;
    @FXML
    private TableColumn<IntrusionAlert, String> alertTypeColumn;
    @FXML
    private TableColumn<IntrusionAlert, RiskLevel> severityColumn;
    @FXML
    private TextField alertSearchField;
    @FXML
    private ComboBox<RiskLevel> alertSeverityFilter;
    @FXML
    private ComboBox<String> alertRuleFilter;
    @FXML
    private DatePicker alertFromDate;
    @FXML
    private DatePicker alertToDate;
    @FXML
    private TextField trafficSearchField;
    @FXML
    private ComboBox<Protocol> trafficProtocolFilter;
    @FXML
    private TextField trafficPortFilter;
    @FXML
    private Button trafficPauseButton;
    @FXML
    private CheckBox trafficAutoScroll;
    @FXML
    private Label trafficFilterStatusLabel;
    @FXML
    private TableView<ImportSession> importHistoryTable;
    @FXML
    private TableColumn<ImportSession, String> historyStartedColumn;
    @FXML
    private TableColumn<ImportSession, String> historyFileColumn;
    @FXML
    private TableColumn<ImportSession, String> historyStatusColumn;
    @FXML
    private TableColumn<ImportSession, Number> historyRecordsColumn;
    @FXML
    private TableColumn<ImportSession, Number> historyAlertsColumn;
    @FXML
    private TableView<NetworkPacket> trafficTable;
    @FXML
    private TableColumn<NetworkPacket, String> trafficTimeColumn;
    @FXML
    private TableColumn<NetworkPacket, String> trafficSourceColumn;
    @FXML
    private TableColumn<NetworkPacket, String> trafficDestinationColumn;
    @FXML
    private TableColumn<NetworkPacket, String> trafficProtocolColumn;
    @FXML
    private TableColumn<NetworkPacket, Number> trafficLengthColumn;
    @FXML
    private TableColumn<NetworkPacket, String> trafficFlagsColumn;
    @FXML
    private TableColumn<NetworkPacket, String> trafficDnsColumn;
    @FXML
    private TableView<ObservedEndpoint> endpointTable;
    @FXML
    private TableColumn<ObservedEndpoint, String> endpointIpColumn;
    @FXML
    private TableColumn<ObservedEndpoint, String> endpointMacColumn;
    @FXML
    private TableColumn<ObservedEndpoint, Number> endpointPacketsColumn;
    @FXML
    private TableColumn<ObservedEndpoint, String> endpointFirstSeenColumn;
    @FXML
    private TableColumn<ObservedEndpoint, String> endpointLastSeenColumn;
    @FXML
    private Label selectedFileLabel;
    @FXML
    private Label importInfoLabel;
    @FXML
    private Label importStatusLabel;
    @FXML
    private Label sourceStatusLabel;
    @FXML
    private Label engineStatusLabel;
    @FXML
    private Label captureStatusLabel;
    @FXML
    private Label captureStatusBarLabel;
    @FXML
    private Label captureMetricsLabel;
    @FXML
    private Label interfaceHelpLabel;
    @FXML
    private Label currentUserLabel;
    @FXML private Button dashboardNavButton;
    @FXML private Button networkNavButton;
    @FXML private Button trafficNavButton;
    @FXML private Button topologyNavButton;
    @FXML private Button alertsNavButton;
    @FXML private Button rulesNavButton;
    @FXML private Button packetNavButton;
    @FXML private Button watchlistNavButton;
    @FXML private Button incidentNavButton;
    @FXML private Button reportsNavButton;
    @FXML private Button logsNavButton;
    @FXML private Button accountsNavButton;
    @FXML private Button settingsNavButton;
    @FXML
    private Label databaseStatusLabel;
    @FXML
    private Label packetsValue;
    @FXML
    private Label alertsValue;
    @FXML
    private Label criticalAlertsValue;
    @FXML
    private Label sourceIpsValue;
    @FXML
    private ProgressBar importProgressBar;
    @FXML
    private Button startImportButton;
    @FXML
    private Button cancelImportButton;
    @FXML
    private Button chooseFileButton;
    @FXML
    private Button saveRulesButton;
    @FXML
    private ComboBox<LiveCaptureInterface> captureInterfaceCombo;
    @FXML
    private Button refreshInterfacesButton;
    @FXML
    private Button startCaptureButton;
    @FXML
    private Button stopCaptureButton;
    @FXML
    private Button logoutButton;
    @FXML
    private CheckBox portScanEnabled;
    @FXML
    private CheckBox synEnabled;
    @FXML
    private CheckBox icmpEnabled;
    @FXML
    private TextField portScanThreshold;
    @FXML
    private TextField synThreshold;
    @FXML
    private TextField icmpThreshold;
    @FXML
    private TextField observationWindow;

    private final ObservableList<IntrusionAlert> alerts = FXCollections.observableArrayList();
    private FilteredList<IntrusionAlert> visibleAlerts;
    private FilteredList<NetworkPacket> visibleTraffic;
    private final Set<NetworkPacket> suppressedLiveTraffic =
            Collections.newSetFromMap(new IdentityHashMap<>());
    private final ObservableList<NetworkPacket> traffic = FXCollections.observableArrayList();
    private final ObservableList<ImportSession> importHistory = FXCollections.observableArrayList();
    private final ObservableList<ObservedEndpoint> observedEndpoints = FXCollections.observableArrayList();
    private final ImportPersistence persistence;
    private final AuthSession session;
    private final Consumer<AuthSession> logoutHandler;
    private final MySqlDatabase database;
    private final AuthenticationService authenticationService;
    private final SystemLogService systemLogService;
    private final AlertInvestigationService alertInvestigationService;
    private final MonitoringAccessService monitoringAccess;
    private final DetectionRuleService detectionRuleService;
    private final String persistenceFailure;
    private final PcapImportService importService;
    private final AuthorizedPcapImportService authorizedImportService;
    private final LivePacketSource livePacketSource;
    private final LiveCaptureService liveCaptureService;
    private final ExecutorService captureControlExecutor = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "sentinel-capture-control");
        thread.setDaemon(true);
        return thread;
    });
    private final ExecutorService importExecutor = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "sentinel-pcap-import");
        thread.setDaemon(true);
        return thread;
    });
    private final ExecutorService systemLogExecutor = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "sentinel-dashboard-system-log");
        thread.setDaemon(true);
        return thread;
    });
    private Path selectedFile;
    private Task<ImportTaskResult> activeImport;
    private AtomicBoolean importCancellation;
    private boolean closed;
    private boolean persistenceReady;
    private boolean trafficUpdatesPaused;
    private volatile ImportedTopologySample latestImportedTopologySample;
    private LiveCaptureState lastCaptureState = LiveCaptureState.IDLE;
    private Parent operationalModulesRoot;
    private OperationalModulesController operationalModulesController;

    public MainDashboardController(
            ImportPersistence persistence,
            DetectionRuleSettings initialRuleSettings,
            String persistenceFailure,
            AuthSession session,
            Consumer<AuthSession> logoutHandler,
            MySqlDatabase database,
            AuthenticationService authenticationService) {
        this.persistence = persistence;
        this.session = session;
        this.logoutHandler = logoutHandler;
        this.database = database;
        this.authenticationService = authenticationService;
        this.systemLogService = database == null ? null
                : new SystemLogService(new MySqlSystemLogRepository(database));
        this.alertInvestigationService = database == null ? null
                : new AlertInvestigationService(new MySqlAlertInvestigationRepository(database));
        this.monitoringAccess = new MonitoringAccessService(session);
        this.detectionRuleService = persistence == null
                ? null : new DetectionRuleService(persistence, session);
        this.persistenceFailure = persistenceFailure;
        this.importService = persistence == null ? null : new PcapImportService(PCAP_LIMITS, persistence);
        this.authorizedImportService = importService == null
                ? null : new AuthorizedPcapImportService(importService, session);
        this.livePacketSource = new Pcap4jLivePacketSource();
        this.liveCaptureService = persistence == null ? null : new LiveCaptureService(
                persistence,
                livePacketSource,
                session,
                snapshot -> {
                    try {
                        Platform.runLater(() -> {
                            if (!closed) {
                                applyLiveCaptureSnapshot(snapshot);
                            }
                        });
                    } catch (IllegalStateException exception) {
                        LOGGER.debug("JavaFX toolkit stopped before the final capture status update");
                    }
                });
        this.initialRuleSettings = initialRuleSettings;
    }

    private final DetectionRuleSettings initialRuleSettings;

    @FXML
    private void initialize() {
        alertTimeColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(TIMESTAMP_FORMAT.format(cell.getValue().timestamp())));
        alertSourceColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().sourceAddress().orElse("—")));
        alertTypeColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        cell.getValue().ruleId() + " · " + cell.getValue().ruleName()));
        severityColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleObjectProperty<>(cell.getValue().severity()));
        severityColumn.setCellFactory(column -> new TableCell<>() {
            @Override
            protected void updateItem(RiskLevel severity, boolean empty) {
                super.updateItem(severity, empty);
                if (empty || severity == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(severity.name());
                    setStyle("-fx-text-fill: " + severity.getColorHex() + "; -fx-font-weight: bold;");
                }
            }
        });
        visibleAlerts = new FilteredList<>(alerts, alert -> true);
        alertTable.setItems(visibleAlerts);
        alertSeverityFilter.setItems(FXCollections.observableArrayList(RiskLevel.values()));
        alertRuleFilter.setItems(FXCollections.observableArrayList("PORT_SCAN", "SYN_RATE", "ICMP_RATE"));
        alertSearchField.textProperty().addListener((observable, oldValue, newValue) -> filterAlerts());
        alertSeverityFilter.valueProperty().addListener((observable, oldValue, newValue) -> filterAlerts());
        alertRuleFilter.valueProperty().addListener((observable, oldValue, newValue) -> filterAlerts());
        alertFromDate.valueProperty().addListener((observable, oldValue, newValue) -> filterAlerts());
        alertToDate.valueProperty().addListener((observable, oldValue, newValue) -> filterAlerts());
        historyStartedColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        TIMESTAMP_FORMAT.format(cell.getValue().startedAt())));
        historyFileColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().fileName()));
        historyStatusColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().status().name()));
        historyRecordsColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleLongProperty(cell.getValue().totalRecords()));
        historyAlertsColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleLongProperty(cell.getValue().alertsCreated()));
        importHistoryTable.setItems(importHistory);
        importHistoryTable.getSelectionModel().selectedItemProperty().addListener(
                (observable, previous, selected) -> {
                    if (selected != null) {
                        showImportAlerts(selected.id());
                    }
                });
        trafficTimeColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(TIMESTAMP_FORMAT.format(cell.getValue().timestamp())));
        trafficSourceColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        cell.getValue().sourceAddress().orElse("—") + portText(cell.getValue().sourcePort())));
        trafficDestinationColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        cell.getValue().destinationAddress().orElse("—")
                                + portText(cell.getValue().destinationPort())));
        trafficProtocolColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().protocol().name()));
        trafficLengthColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleLongProperty(cell.getValue().packetLength()));
        trafficFlagsColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        cell.getValue().tcpFlags().map(Object::toString).orElse("—")));
        trafficDnsColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().dnsQueryName().orElse("—")));
        visibleTraffic = new FilteredList<>(traffic, packet -> true);
        trafficTable.setItems(visibleTraffic);
        trafficProtocolFilter.setItems(FXCollections.observableArrayList(Protocol.values()));
        trafficSearchField.textProperty().addListener((observable, oldValue, newValue) -> filterTraffic());
        trafficProtocolFilter.valueProperty().addListener((observable, oldValue, newValue) -> filterTraffic());
        trafficPortFilter.textProperty().addListener((observable, oldValue, newValue) -> filterTraffic());
        endpointIpColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().ipAddress()));
        endpointMacColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().macAddress().orElse("—")));
        endpointPacketsColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleLongProperty(cell.getValue().packetsSeen()));
        endpointFirstSeenColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        TIMESTAMP_FORMAT.format(cell.getValue().firstSeen())));
        endpointLastSeenColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        TIMESTAMP_FORMAT.format(cell.getValue().lastSeen())));
        endpointTable.setItems(observedEndpoints);
        cancelImportButton.setDisable(true);
        chooseFileButton.setDisable(true);
        saveRulesButton.setDisable(true);
        stopCaptureButton.setDisable(true);
        importProgressBar.setProgress(0);
        applyRuleSettings(initialRuleSettings);
        currentUserLabel.setText(session.currentUser().username() + " · " + session.currentUser().role());
        currentUserLabel.getStyleClass().removeAll("role-viewer", "role-analyst", "role-admin");
        currentUserLabel.getStyleClass().add("role-" + session.currentUser().role().name().toLowerCase());
        configureNavigationForRole();
        boolean canMonitor = session.currentUser().role() != UserRole.VIEWER;
        chooseFileButton.setDisable(!canMonitor);
        startImportButton.setDisable(!canMonitor);
        saveRulesButton.setDisable(session.currentUser().role() != UserRole.ADMIN);
        portScanEnabled.setDisable(session.currentUser().role() != UserRole.ADMIN);
        synEnabled.setDisable(session.currentUser().role() != UserRole.ADMIN);
        icmpEnabled.setDisable(session.currentUser().role() != UserRole.ADMIN);
        portScanThreshold.setDisable(session.currentUser().role() != UserRole.ADMIN);
        synThreshold.setDisable(session.currentUser().role() != UserRole.ADMIN);
        icmpThreshold.setDisable(session.currentUser().role() != UserRole.ADMIN);
        observationWindow.setDisable(session.currentUser().role() != UserRole.ADMIN);
        refreshInterfacesAsync();
        if (persistence == null) {
            databaseStatusLabel.setText("DATABASE UNAVAILABLE");
            databaseStatusLabel.setTooltip(new Tooltip(
                    Optional.ofNullable(persistenceFailure).orElse("Persistent storage could not be initialized.")));
            importStatusLabel.setText("Database unavailable; PCAP imports are disabled to prevent data loss.");
            interfaceHelpLabel.setText("Capture requires persistent storage; configure MySQL before monitoring.");
            updateCaptureControls();
            return;
        }
        databaseStatusLabel.setText("DATABASE READY");
        databaseStatusLabel.setTooltip(new Tooltip(persistence.storageDescription()));
        loadDashboardAsync();
    }

    @FXML
    private void handleRefreshInterfaces() {
        refreshInterfacesAsync();
    }

    private void refreshInterfacesAsync() {
        if (closed) {
            return;
        }
        refreshInterfacesButton.setDisable(true);
        captureInterfaceCombo.getItems().clear();
        interfaceHelpLabel.setText("Looking for available capture interfaces...");
        Task<List<LiveCaptureInterface>> task = new Task<>() {
            @Override
            protected List<LiveCaptureInterface> call() throws Exception {
                return livePacketSource.listInterfaces();
            }
        };
        task.setOnSucceeded(event -> {
            if (closed) {
                return;
            }
            captureInterfaceCombo.setItems(FXCollections.observableArrayList(task.getValue()));
            if (task.getValue().isEmpty()) {
                interfaceHelpLabel.setText(
                        "No capture interfaces were reported. Verify Npcap installation and interface availability.");
            } else {
                captureInterfaceCombo.getSelectionModel().selectFirst();
                interfaceHelpLabel.setText(
                        "Passive, non-promiscuous capture sees only traffic delivered to this adapter.");
            }
            updateCaptureControls();
        });
        task.setOnFailed(event -> {
            if (closed) {
                return;
            }
            Throwable failure = task.getException();
            String message = failure == null ? "Unknown interface enumeration error" : failure.getMessage();
            interfaceHelpLabel.setText("Unable to enumerate interfaces: " + message);
            LOGGER.error("Unable to enumerate live capture interfaces", failure);
            updateCaptureControls();
        });
        task.setOnCancelled(event -> {
            if (!closed) {
                interfaceHelpLabel.setText("Interface enumeration was cancelled.");
                updateCaptureControls();
            }
        });
        captureControlExecutor.execute(task);
    }

    @FXML
    private void handleStartCapture() {
        if (closed || !persistenceReady || liveCaptureService == null
                || activeImport != null || captureInterfaceCombo.getValue() == null) {
            return;
        }
        DetectionRuleSettings ruleSettings = readRuleSettings();
        if (ruleSettings == null) {
            return;
        }
        String interfaceName = captureInterfaceCombo.getValue().name();
        if (!liveCaptureService.start(interfaceName, ruleSettings)) {
            return;
        }
        importHistoryTable.getSelectionModel().clearSelection();
        traffic.clear();
        suppressedLiveTraffic.clear();
        observedEndpoints.clear();
        importStatusLabel.setText("Starting passive live capture on " + interfaceName + "...");
        setControlsBusy(false);
    }

    @FXML
    private void handleStopCapture() {
        if (liveCaptureService != null) {
            liveCaptureService.stop();
            captureStatusLabel.setText("CAPTURE STOPPING");
            setControlsBusy(activeImport != null);
        }
    }

    private void applyLiveCaptureSnapshot(LiveCaptureSnapshot snapshot) {
        LiveCaptureState previousState = lastCaptureState;
        lastCaptureState = snapshot.state();
        String interfaceText = snapshot.interfaceName().orElse("no interface");
        captureStatusLabel.setText("CAPTURE " + snapshot.state().name());
        captureStatusBarLabel.setText(snapshot.state().name());
        captureMetricsLabel.setText(String.format(
                "%,d packets · %s · %.1f pkt/s · %s/s · %,d tracked flow tuples",
                snapshot.packetsCaptured(),
                formatBytes(snapshot.bytesCaptured()),
                snapshot.packetsPerSecond(),
                formatBytes((long) snapshot.bytesPerSecond()),
                snapshot.trackedFlowTuples()));
        sourceStatusLabel.setText(switch (snapshot.state()) {
            case STARTING -> "CAPTURE STARTING";
            case RUNNING -> "CAPTURE RUNNING";
            case STOPPING -> "CAPTURE STOPPING";
            case STOPPED -> "CAPTURE STOPPED";
            case FAILED -> "CAPTURE FAILED";
            case IDLE -> "SOURCE NOT CONNECTED";
        });
        engineStatusLabel.setText(snapshot.state() == LiveCaptureState.RUNNING
                ? "ENGINE RUNNING" : "ENGINE IDLE");

        if (snapshot.state() == LiveCaptureState.RUNNING
                || snapshot.state() == LiveCaptureState.STOPPING) {
            if (!trafficUpdatesPaused) {
                applyLiveTraffic(snapshot.recentTraffic());
            }
            alerts.setAll(snapshot.recentAlerts());
            observedEndpoints.setAll(snapshot.observedEndpoints());
            packetsValue.setText(Long.toString(snapshot.packetsCaptured()));
            sourceIpsValue.setText(Integer.toString(snapshot.observedEndpoints().size()));
            alertsValue.setText(Long.toString(snapshot.alertsGenerated()));
            importStatusLabel.setText(
                    "Monitoring " + interfaceText + " · parsed " + snapshot.packetsParsed()
                            + " · unsupported " + snapshot.unsupportedPackets()
                            + " · malformed " + snapshot.malformedPackets()
                            + " · alerts retained " + snapshot.recentAlerts().size());
        } else if (snapshot.state() == LiveCaptureState.STOPPED) {
            importStatusLabel.setText(
                    "Live capture stopped and persisted: " + snapshot.packetsCaptured() + " packets, "
                            + snapshot.packetsParsed() + " parsed, " + snapshot.alertsGenerated()
                            + " findings generated for " + interfaceText + ".");
        }
        if (previousState != snapshot.state()) {
            switch (snapshot.state()) {
                case RUNNING -> recordSystemLogAsync(
                        "CAPTURE_STARTED", SystemLogSeverity.INFO, "Live capture started", true);
                case STOPPED -> recordSystemLogAsync(
                        "CAPTURE_STOPPED", SystemLogSeverity.INFO, "Live capture stopped", true);
                case FAILED -> recordSystemLogAsync(
                        "CAPTURE_FAILED", SystemLogSeverity.ERROR, "Live capture failed", false);
                default -> {
                }
            }
        }
        if (snapshot.failureMessage().isPresent()) {
            String failure = snapshot.failureMessage().orElseThrow();
            importStatusLabel.setText("Live monitoring failed: " + failure);
            if (failure.startsWith("Persistent storage failed:")) {
                databaseStatusLabel.setText("DATABASE ERROR");
                persistenceReady = false;
            }
        }
        if (snapshot.alertsOmitted() > 0) {
            importStatusLabel.setText(importStatusLabel.getText()
                    + " " + snapshot.alertsOmitted() + " alerts were omitted by the 2,000-alert session limit.");
        }
        setControlsBusy(activeImport != null);
        if ((snapshot.state() == LiveCaptureState.STOPPED
                || snapshot.state() == LiveCaptureState.FAILED)
                && previousState != snapshot.state()) {
            refreshDashboardAsync();
        }
    }

    @FXML
    private void handleChooseFile() {
        if (!persistenceReady || closed
                || liveCaptureService != null && isCaptureActive(liveCaptureService.snapshot().state())) {
            return;
        }
        try {
            monitoringAccess.requireMonitoringAccess();
        } catch (AuthorizationException exception) {
            showAccessDenied(exception);
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Select classic PCAP capture");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Classic PCAP (*.pcap)", "*.pcap"));
        Window owner = root.getScene() == null ? null : root.getScene().getWindow();
        File chosen = chooser.showOpenDialog(owner);
        if (chosen == null) {
            return;
        }

        Path candidate = chosen.toPath();
        try {
            if (!Files.isRegularFile(candidate) || !Files.isReadable(candidate)) {
                throw new IOException("Selected file does not exist or cannot be read.");
            }
            long size = Files.size(candidate);
            if (size > PCAP_LIMITS.maxFileBytes()) {
                throw new IOException("File exceeds the 512 MiB import limit.");
            }
            selectedFile = candidate;
            selectedFileLabel.setText(candidate.getFileName().toString());
            importInfoLabel.setText(formatBytes(size) + " · Classic PCAP / Ethernet");
            importStatusLabel.setText("Ready to import");
            startImportButton.setDisable(false);
        } catch (IOException exception) {
            selectedFile = null;
            startImportButton.setDisable(true);
            importStatusLabel.setText("File validation failed: " + exception.getMessage());
        }
    }

    @FXML
    private void handleStartImport() {
        if (closed || !persistenceReady || selectedFile == null || activeImport != null
                || liveCaptureService != null && isCaptureActive(liveCaptureService.snapshot().state())) {
            return;
        }
        try {
            monitoringAccess.requireMonitoringAccess();
        } catch (AuthorizationException exception) {
            showAccessDenied(exception);
            return;
        }
        DetectionRuleSettings ruleSettings = session.currentUser().role() == UserRole.ADMIN
                ? readRuleSettings() : detectionRuleService.load();
        if (ruleSettings == null) {
            return;
        }
        Path importPath = selectedFile;
        UUID importId = UUID.randomUUID();
        importCancellation = new AtomicBoolean();
        Task<ImportTaskResult> task = new Task<>() {
            @Override
            protected ImportTaskResult call() throws Exception {
                if (session.currentUser().role() == UserRole.ADMIN) {
                    detectionRuleService.update(ruleSettings);
                }
                updateMessage("Creating import history and validating PCAP header...");
                ImportSummary summary = authorizedImportService.importFile(
                        importPath,
                        importId,
                        ruleSettings,
                        importCancellation::get,
                        (bytesRead, fileSize, packetCount) -> {
                            updateProgress(bytesRead, fileSize);
                            updateMessage("Reading packet " + packetCount + " · " + formatBytes(bytesRead)
                                    + " of " + formatBytes(fileSize));
                        });
                return new ImportTaskResult(summary);
            }
        };
        activeImport = task;
        setControlsBusy(true);
        importStatusLabel.textProperty().unbind();
        importStatusLabel.textProperty().bind(task.messageProperty());

        task.setOnSucceeded(event -> {
            if (closed) {
                return;
            }
            importStatusLabel.textProperty().unbind();
            importProgressBar.progressProperty().unbind();
            ImportSummary result = task.getValue().summary();
            latestImportedTopologySample = new ImportedTopologySample(
                    importId, importPath.getFileName().toString(), result);
            recordSystemLogAsync("PCAP_IMPORT_COMPLETED", SystemLogSeverity.INFO,
                    "PCAP import completed and persisted", true);
            importHistoryTable.getSelectionModel().clearSelection();
            traffic.setAll(result.trafficSample());
            suppressedLiveTraffic.clear();
            packetsValue.setText(Long.toString(result.packetsParsed()));
            sourceIpsValue.setText(Integer.toString(result.trackedSources()));
            sourceStatusLabel.setText("SOURCE IMPORTED");
            engineStatusLabel.setText("ENGINE READY");
            importStatusLabel.setText("Completed and persisted: " + result.packetsRead() + " records, "
                    + result.packetsParsed() + " parsed, " + result.unsupportedPackets()
                    + " unsupported, " + result.malformedPackets() + " malformed, "
                    + result.alertsGenerated() + " alerts generated, "
                    + result.latePacketsDropped() + " late packets excluded.");
            if (result.aggregationCapacityDroppedPackets() > 0) {
                importStatusLabel.setText(importStatusLabel.getText()
                        + " " + result.aggregationCapacityDroppedPackets()
                        + " packets excluded by aggregation capacity ("
                        + result.aggregationEvictedSources() + " sources, "
                        + result.aggregationEvictedBuckets() + " time buckets evicted).");
            }
            if (result.alertsOmittedByImportLimit() > 0) {
                importStatusLabel.setText(importStatusLabel.getText()
                        + " " + result.alertsOmittedByImportLimit()
                        + " alerts omitted by the per-import alert limit.");
            }
            importProgressBar.setProgress(1);
            activeImport = null;
            importCancellation = null;
            setControlsBusy(false);
            refreshDashboardAsync();
        });
        task.setOnCancelled(event -> {
            if (closed) {
                return;
            }
            importStatusLabel.textProperty().unbind();
            importProgressBar.progressProperty().unbind();
            importProgressBar.setProgress(0);
            importStatusLabel.setText("Import cancelled. Partial alerts were not persisted.");
            activeImport = null;
            importCancellation = null;
            setControlsBusy(false);
            refreshDashboardAsync();
        });
        task.setOnFailed(event -> {
            if (closed) {
                return;
            }
            importStatusLabel.textProperty().unbind();
            importProgressBar.progressProperty().unbind();
            importProgressBar.setProgress(0);
            Throwable failure = task.getException();
            String message = failure == null ? "Unknown import error" : failure.getMessage();
            if (failure instanceof CancellationException) {
                importStatusLabel.setText("Import cancelled; processed records and cancellation status were saved.");
            } else {
                importStatusLabel.setText("Import failed; persistence was not confirmed: " + message);
            }
            if (failure instanceof CancellationException) {
                LOGGER.info("PCAP import cancelled for '{}'", importPath.getFileName());
                recordSystemLogAsync("PCAP_IMPORT_CANCELLED", SystemLogSeverity.WARNING,
                        "PCAP import was cancelled", false);
            } else {
                LOGGER.error("PCAP import task failed for '{}': {}",
                        importPath.getFileName(), message, failure);
                recordSystemLogAsync("PCAP_IMPORT_FAILED", SystemLogSeverity.ERROR,
                        "PCAP import failed", false);
            }
            activeImport = null;
            importCancellation = null;
            setControlsBusy(false);
            if (failure instanceof PersistenceException) {
                handleDatabaseUnavailable(failure);
                return;
            }
            refreshDashboardAsync();
        });
        importProgressBar.progressProperty().unbind();
        importProgressBar.progressProperty().bind(task.progressProperty());
        importExecutor.execute(task);
    }

    @FXML
    private void handleSaveRules() {
        if (closed || !persistenceReady
                || liveCaptureService != null && isCaptureActive(liveCaptureService.snapshot().state())) {
            return;
        }
        DetectionRuleSettings ruleSettings = readRuleSettings();
        if (ruleSettings == null) {
            return;
        }
        Task<Void> task = new Task<>() {
            @Override
            protected Void call() {
                detectionRuleService.update(ruleSettings);
                return null;
            }
        };
        setControlsBusy(true);
        task.setOnSucceeded(event -> {
            if (closed) {
                return;
            }
            importStatusLabel.setText("Detection rule configuration saved.");
            recordSystemLogAsync("DETECTION_RULES_UPDATED", SystemLogSeverity.INFO,
                    "Detection rule settings updated", true);
            setControlsBusy(false);
        });
        task.setOnFailed(event -> {
            if (closed) {
                return;
            }
            Throwable failure = task.getException();
            importStatusLabel.setText("Unable to save detection rules: "
                    + (failure == null ? "Unknown persistence error" : failure.getMessage()));
            LOGGER.error("Unable to persist detection rule configuration", failure);
            setControlsBusy(false);
            if (failure instanceof PersistenceException) {
                handleDatabaseUnavailable(failure);
            }
        });
        importExecutor.execute(task);
    }

    @FXML
    private void handleShowRecentAlerts() {
        if (closed || !persistenceReady) {
            return;
        }
        importHistoryTable.getSelectionModel().clearSelection();
        loadLatestAlertsAsync();
    }

    private DetectionRuleSettings readRuleSettings() {
        try {
            return new DetectionRuleSettings(
                    parseThreshold(portScanThreshold, "Port scan"),
                    parseThreshold(synThreshold, "SYN"),
                    parseThreshold(icmpThreshold, "ICMP"),
                    parseThreshold(observationWindow, "Observation window"),
                    portScanEnabled.isSelected(),
                    synEnabled.isSelected(),
                    icmpEnabled.isSelected());
        } catch (IllegalArgumentException exception) {
            importStatusLabel.setText("Rule configuration error: " + exception.getMessage());
            return null;
        }
    }

    @FXML
    private void handleCancelImport() {
        if (activeImport != null && importCancellation != null) {
            importCancellation.set(true);
            cancelImportButton.setDisable(true);
            importStatusLabel.textProperty().unbind();
            importStatusLabel.setText("Cancelling import...");
        }
    }

    @FXML
    private void handleLogout() {
        shutdown();
        logoutHandler.accept(session);
        session.logout();
    }

    private void configureNavigationForRole() {
        UserRole role = session.currentUser().role();
        rulesNavButton.setDisable(role != UserRole.ADMIN);
        logsNavButton.setDisable(role != UserRole.ADMIN);
        accountsNavButton.setDisable(role != UserRole.ADMIN);
        if (role == UserRole.VIEWER) {
            watchlistNavButton.setDisable(false);
            incidentNavButton.setDisable(false);
            reportsNavButton.setDisable(false);
        }
    }

    static boolean isNavigationAllowed(String module, UserRole role) {
        Objects.requireNonNull(role, "role");
        return switch (module) {
            case "Account Management", "System Logs", "Detection Rules" -> role == UserRole.ADMIN;
            default -> true;
        };
    }

    @FXML
    private void handleNavigation(ActionEvent event) {
        String module = ((Button) event.getSource()).getText();
        UserRole role = session.currentUser().role();
        if (!isNavigationAllowed(module, role)) {
            showAccessDenied(new AuthorizationException(
                    "This module requires the ADMIN role."));
            return;
        }
        switch (module) {
            case "Dashboard" -> showDashboardPage("Dashboard", "Security monitoring overview", -1);
            case "Network Monitoring" ->
                    showDashboardPage("Network Monitoring", "Live capture and interface status", -1);
            case "Live Traffic" ->
                    showDashboardPage("Live Traffic", "Recent parsed packet metadata", 2);
            case "Network Topology" ->
                    showOperationalPage("Network Topology");
            case "Intrusion Alerts" ->
                    showDashboardPage("Intrusion Alerts", "Detection findings from stored imports and live sessions", 0);
            case "Detection Rules" ->
                    showDashboardPage("Detection Rules", "Configure the existing detection engine", -1);
            case "Packet Analysis" ->
                    showDashboardPage("Packet Analysis", "Inspect parsed packet metadata only", 2);
            case "IP Watchlist", "Incident Management", "Reports & Analytics", "System Logs", "Account Management", "Settings" ->
                    showOperationalPage(module);
            default -> LOGGER.warn("No navigation route is configured for '{}'", module);
        }
    }

    private void showDashboardPage(String title, String subtitle, int selectedTab) {
        centerHost.getChildren().setAll(dashboardView);
        contentScrollPane.setVvalue(0);
        if (selectedTab >= 0) {
            dashboardTabs.getSelectionModel().select(selectedTab);
        }
        pageTitleLabel.setText(title);
        pageSubtitleLabel.setText(subtitle);
    }

    private void showOperationalPage(String module) {
        if (operationalModulesRoot == null) {
            try {
                FXMLLoader loader = new FXMLLoader(
                        MainDashboardController.class.getResource("/com/soc/ui/view/OperationalModules.fxml"));
                loader.setControllerFactory(controllerType -> {
                    if (controllerType == OperationalModulesController.class) {
                        IpWatchlistService watchlist = database == null ? null
                                : new IpWatchlistService(new MySqlWatchlistRepository(database));
                        AnalyticsService analytics = database == null ? null
                                : new AnalyticsService(new MySqlAnalyticsRepository(database));
                        SystemLogService logs = database == null ? null
                                : new SystemLogService(new MySqlSystemLogRepository(database));
                        IncidentService incidents = database == null ? null
                                : new IncidentService(new MySqlIncidentRepository(database));
                        return new OperationalModulesController(
                                session, watchlist, analytics, logs, incidents, authenticationService,
                                persistenceFailure, this::topologyObservations);
                    }
                    throw new IllegalStateException("Unsupported operational controller: " + controllerType.getName());
                });
                operationalModulesRoot = loader.load();
                operationalModulesController = loader.getController();
            } catch (IOException | RuntimeException exception) {
                LOGGER.error("Unable to load operational modules", exception);
                pageSubtitleLabel.setText("Unable to load this module. See the application log for details.");
                return;
            }
        }
        centerHost.getChildren().setAll(operationalModulesRoot);
        contentScrollPane.setVvalue(0);
        pageTitleLabel.setText(module);
        pageSubtitleLabel.setText("Network Topology".equals(module)
                ? "Observed in-memory packet samples from the current application session; no packet-flow history is persisted."
                : "Operational data is read from the configured MySQL database.");
        operationalModulesController.selectModule(module);
        operationalModulesController.setDarkTheme(darkThemeToggle.isSelected());
    }

    private TopologyObservationSet topologyObservations(TopologySource source) {
        if (source == TopologySource.LIVE_CAPTURE) {
            LiveCaptureSnapshot snapshot = liveCaptureService == null
                    ? LiveCaptureSnapshot.idle()
                    : liveCaptureService.snapshot();
            String description = snapshot.interfaceName()
                    .map(name -> "Live capture on '" + name + "'")
                    .orElse("Live capture has not started in this application session")
                    + " · current in-memory sample, max 500 of " + snapshot.packetsParsed()
                    + " parsed packets · state " + snapshot.state() + ".";
            return new TopologyObservationSet(
                    source,
                    description,
                    snapshot.packetsParsed(),
                    snapshot.recentTraffic(),
                    snapshot.recentAlerts());
        }

        ImportedTopologySample imported = latestImportedTopologySample;
        if (imported == null) {
            return new TopologyObservationSet(
                    source,
                    "No successful PCAP import sample is available in this application session.",
                    0,
                    List.of(),
                    List.of());
        }
        return new TopologyObservationSet(
                source,
                "PCAP import '" + imported.fileName() + "' (" + imported.importId()
                        + ") · current in-memory sample, max 500 of "
                        + imported.summary().packetsParsed() + " parsed packets.",
                imported.summary().packetsParsed(),
                imported.summary().trafficSample(),
                imported.summary().alerts());
    }

    private record ImportedTopologySample(UUID importId, String fileName, ImportSummary summary) {
    }

    private void showAccessDenied(AuthorizationException exception) {
        importStatusLabel.setText(exception.getMessage());
        LOGGER.warn("Authorization denied for user '{}': {}",
                session.isAuthenticated() ? session.currentUser().username() : "signed-out",
                exception.getMessage());
    }

    @FXML
    private void handleShowAlertDetails(MouseEvent event) {
        if (event.getClickCount() < 2) {
            return;
        }

        IntrusionAlert selected = alertTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            return;
        }
        Task<Optional<String>> task = new Task<>() {
            @Override
            protected Optional<String> call() {
                return alertInvestigationService == null
                        ? Optional.empty()
                        : alertInvestigationService.findNote(session, selected.id());
            }
        };
        task.setOnSucceeded(done -> {
            if (!closed) {
                showAlertDetailsDialog(selected, task.getValue().orElse(""));
            }
        });
        task.setOnFailed(failed -> {
            if (!closed) {
                importStatusLabel.setText("Unable to load alert investigation details.");
                LOGGER.error("Unable to load investigation details for alert {}", selected.id(), task.getException());
            }
        });
        importExecutor.execute(task);
    }

    private void showAlertDetailsDialog(IntrusionAlert selected, String savedNote) {
        Dialog<ButtonType> detail = new Dialog<>();
        detail.setTitle("Detection evidence and investigation");
        detail.setHeaderText(selected.ruleName() + " (" + selected.ruleId() + ") · " + selected.severity());
        DialogPane pane = detail.getDialogPane();
        TextArea evidence = new TextArea(selected.description() + "\n\n" + selected.evidence()
                + "\n\nStatus: " + selected.status()
                + "\nDetected: " + TIMESTAMP_FORMAT.format(selected.timestamp())
                + "\nSource: " + selected.sourceAddress().orElse("—")
                + "\nDestination: " + selected.destinationAddress().orElse("—")
                + "\nImport ID: " + selected.importId());
        evidence.setEditable(false);
        evidence.setWrapText(true);
        evidence.setPrefRowCount(8);
        TextArea note = new TextArea(savedNote);
        note.setPromptText("Analyst investigation note");
        note.setWrapText(true);
        note.setPrefRowCount(4);
        ChoiceBox<AlertStatus> status = new ChoiceBox<>(FXCollections.observableArrayList(AlertStatus.values()));
        status.setValue(selected.status());
        boolean canInvestigate = alertInvestigationService != null
                && session.currentUser().role() != UserRole.VIEWER;
        note.setEditable(canInvestigate);
        status.setDisable(!canInvestigate);
        pane.setContent(new VBox(10,
                new Label("Observed detection evidence"), evidence,
                new Label("Investigation status"), status,
                new Label("Investigation note"), note));
        ButtonType save = new ButtonType("Save investigation", ButtonBar.ButtonData.OK_DONE);
        pane.getButtonTypes().setAll(canInvestigate
                ? List.of(save, ButtonType.CANCEL)
                : List.of(ButtonType.CLOSE));
        detail.showAndWait().filter(button -> button == save).ifPresent(button ->
                updateAlertInvestigation(selected, status.getValue(), note.getText()));
    }

    private void updateAlertInvestigation(IntrusionAlert alert, AlertStatus status, String note) {
        Task<Void> task = new Task<>() {
            @Override
            protected Void call() {
                alertInvestigationService.update(session, alert.id(), status, note);
                return null;
            }
        };
        task.setOnSucceeded(event -> {
            if (!closed) {
                importStatusLabel.setText("Alert investigation updated.");
                recordSystemLogAsync("ALERT_INVESTIGATION_UPDATED", SystemLogSeverity.INFO,
                        "Alert investigation status or note updated", true);
                loadLatestAlertsAsync();
            }
        });
        task.setOnFailed(event -> {
            if (!closed) {
                Throwable failure = task.getException();
                importStatusLabel.setText("Unable to update alert investigation: "
                        + (failure == null ? "Unknown error" : failure.getMessage()));
                LOGGER.error("Unable to update alert investigation for {}", alert.id(), failure);
            }
        });
        importExecutor.execute(task);
    }

    @FXML
    private void handleTrafficPause() {
        trafficUpdatesPaused = !trafficUpdatesPaused;
        trafficPauseButton.setText(trafficUpdatesPaused ? "Resume updates" : "Pause updates");
        if (!trafficUpdatesPaused && liveCaptureService != null) {
            applyLiveTraffic(liveCaptureService.snapshot().recentTraffic());
        }
        trafficFilterStatusLabel.setText(trafficUpdatesPaused
                ? "Live traffic updates paused; capture and detection continue in the background."
                : "Traffic display is bounded to recent packet metadata.");
    }

    @FXML
    private void handleClearTraffic() {
        if (liveCaptureService != null && isCaptureActive(liveCaptureService.snapshot().state())) {
            suppressedLiveTraffic.addAll(liveCaptureService.snapshot().recentTraffic());
        }
        traffic.clear();
        trafficFilterStatusLabel.setText(
                "Displayed traffic cleared. Stored import/capture history is unchanged.");
    }

    @FXML
    private void handlePacketDetails(MouseEvent event) {
        if (event.getClickCount() < 2) {
            return;
        }
        NetworkPacket packet = trafficTable.getSelectionModel().getSelectedItem();
        if (packet == null) {
            return;
        }
        String packetSource = packet.sourceAddress().orElse("");
        String packetDestination = packet.destinationAddress().orElse("");
        List<String> relatedAlerts = alerts.stream()
                .filter(alert -> alert.sourceAddress().filter(address ->
                                address.equals(packetSource) || address.equals(packetDestination)).isPresent()
                        || alert.destinationAddress().filter(address ->
                                address.equals(packetSource) || address.equals(packetDestination)).isPresent())
                .map(alert -> alert.ruleId() + " · " + alert.severity() + " · " + alert.timestamp())
                .limit(10)
                .toList();
        String details = "Timestamp: " + TIMESTAMP_FORMAT.format(packet.timestamp())
                + "\nSource: " + packetSource + portText(packet.sourcePort())
                + "\nDestination: " + packetDestination + portText(packet.destinationPort())
                + "\nProtocol: " + packet.protocol()
                + "\nPacket length: " + packet.packetLength()
                + "\nTCP flags: " + packet.tcpFlags().map(Object::toString).orElse("—")
                + "\nDNS query: " + packet.dnsQueryName().orElse("—")
                + "\nSource MAC: " + packet.sourceMac().orElse("—")
                + "\nDestination MAC: " + packet.destinationMac().orElse("—")
                + "\nAlerts sharing an endpoint: "
                + (relatedAlerts.isEmpty() ? "None in the currently loaded alert set." : String.join("\n", relatedAlerts));
        Alert detail = new Alert(Alert.AlertType.INFORMATION);
        detail.setTitle("Parsed packet metadata");
        detail.setHeaderText(packet.protocol() + " packet");
        detail.setContentText(details);
        detail.showAndWait();
    }

    public void shutdown() {
        if (closed) {
            return;
        }
        closed = true;
        if (importCancellation != null) {
            importCancellation.set(true);
        }
        importStatusLabel.textProperty().unbind();
        importProgressBar.progressProperty().unbind();
        if (liveCaptureService != null) {
            liveCaptureService.close();
        }
        captureControlExecutor.shutdownNow();
        importExecutor.shutdownNow();
        systemLogExecutor.shutdown();
        if (operationalModulesController != null) {
            operationalModulesController.shutdown();
        }
    }

    @FXML
    private void handleThemeChanged() {
        if (root.getScene() == null) {
            return;
        }

        String stylesheet = darkThemeToggle.isSelected() ? "dark.css" : "light.css";
        URL resource = MainDashboardController.class.getResource("/com/soc/ui/css/" + stylesheet);
        if (resource == null) {
            LOGGER.error("Theme stylesheet '{}' was not found", stylesheet);
            return;
        }
        root.getScene().getStylesheets().setAll(resource.toExternalForm());
        if (operationalModulesController != null) {
            operationalModulesController.setDarkTheme(darkThemeToggle.isSelected());
        }
        LOGGER.info("Application theme changed to {}", darkThemeToggle.isSelected() ? "dark" : "light");
    }

    private void setControlsBusy(boolean busy) {
        boolean captureActive = liveCaptureService != null
                && isCaptureActive(liveCaptureService.snapshot().state());
        boolean canEditRules = session.currentUser().role() == UserRole.ADMIN;
        chooseFileButton.setDisable(busy || captureActive || !persistenceReady);
        startImportButton.setDisable(
                busy || captureActive || !persistenceReady || selectedFile == null);
        saveRulesButton.setDisable(busy || captureActive || !persistenceReady);
        cancelImportButton.setDisable(activeImport == null
                || importCancellation != null && importCancellation.get());
        boolean ruleControlsDisabled = busy || captureActive || !canEditRules;
        portScanEnabled.setDisable(ruleControlsDisabled);
        synEnabled.setDisable(ruleControlsDisabled);
        icmpEnabled.setDisable(ruleControlsDisabled);
        portScanThreshold.setDisable(ruleControlsDisabled);
        synThreshold.setDisable(ruleControlsDisabled);
        icmpThreshold.setDisable(ruleControlsDisabled);
        observationWindow.setDisable(ruleControlsDisabled);
        updateCaptureControls();
    }

    private void updateCaptureControls() {
        if (captureInterfaceCombo == null || startCaptureButton == null) {
            return;
        }
        LiveCaptureState state = liveCaptureService == null
                ? LiveCaptureState.IDLE : liveCaptureService.snapshot().state();
        boolean active = isCaptureActive(state);
        boolean busy = activeImport != null;
        boolean noInterface = captureInterfaceCombo.getValue() == null;
        captureInterfaceCombo.setDisable(active || busy);
        refreshInterfacesButton.setDisable(active || busy);
        startCaptureButton.setDisable(
                closed || !persistenceReady || busy || active || noInterface);
        stopCaptureButton.setDisable(
                closed || session.currentUser().role() == UserRole.VIEWER
                        || state != LiveCaptureState.RUNNING && state != LiveCaptureState.STARTING);
    }

    private static boolean isCaptureActive(LiveCaptureState state) {
        return state == LiveCaptureState.STARTING
                || state == LiveCaptureState.RUNNING
                || state == LiveCaptureState.STOPPING;
    }

    private void applyRuleSettings(DetectionRuleSettings settings) {
        portScanThreshold.setText(Long.toString(settings.portScanThreshold()));
        synThreshold.setText(Long.toString(settings.synThreshold()));
        icmpThreshold.setText(Long.toString(settings.icmpThreshold()));
        observationWindow.setText(Long.toString(settings.observationWindowSeconds()));
        portScanEnabled.setSelected(settings.portScanEnabled());
        synEnabled.setSelected(settings.synEnabled());
        icmpEnabled.setSelected(settings.icmpEnabled());
    }

    private void loadDashboardAsync() {
        Task<DashboardSnapshot> task = new Task<>() {
            @Override
            protected DashboardSnapshot call() {
                return loadDashboardState();
            }
        };
        task.setOnSucceeded(event -> {
            if (closed) {
                return;
            }
            applyDashboardState(task.getValue());
            persistenceReady = true;
            databaseStatusLabel.setText("DATABASE READY");
            importStatusLabel.setText("Persistent alert and import history loaded.");
            setControlsBusy(false);
        });
        task.setOnFailed(event -> handleDatabaseUnavailable(task.getException()));
        importExecutor.execute(task);
    }

    private void refreshDashboardAsync() {
        if (closed || persistence == null) {
            return;
        }
        Task<DashboardSnapshot> task = new Task<>() {
            @Override
            protected DashboardSnapshot call() {
                return loadDashboardState();
            }
        };
        task.setOnSucceeded(event -> {
            if (!closed) {
                applyDashboardState(task.getValue());
            }
        });
        task.setOnFailed(event -> {
            if (!closed) {
                handleDatabaseUnavailable(task.getException());
            }
        });
        importExecutor.execute(task);
    }

    private DashboardSnapshot loadDashboardState() {
        return new DashboardSnapshot(
                persistence.findRecent(500),
                persistence.recentImports(100),
                persistence.countAlerts(),
                persistence.countCriticalAlerts());
    }

    private void applyDashboardState(DashboardSnapshot state) {
        alerts.setAll(state.alerts());
        importHistory.setAll(state.imports());
        alertsValue.setText(Long.toString(state.alertCount()));
        criticalAlertsValue.setText(Long.toString(state.criticalAlertCount()));
    }

    private void showImportAlerts(UUID importId) {
        if (closed || !persistenceReady) {
            return;
        }
        Task<List<IntrusionAlert>> task = new Task<>() {
            @Override
            protected List<IntrusionAlert> call() {
                return persistence.findByImport(importId, 500);
            }
        };
        task.setOnSucceeded(event -> {
            if (closed) {
                return;
            }
            ImportSession selected = importHistoryTable.getSelectionModel().getSelectedItem();
            if (selected != null && selected.id().equals(importId)) {
                alerts.setAll(task.getValue());
            }
        });
        task.setOnFailed(event -> {
            if (!closed) {
                Throwable failure = task.getException();
                importStatusLabel.setText("Unable to load alerts for this import: "
                        + (failure == null ? "Unknown database error" : failure.getMessage()));
                LOGGER.error("Unable to load alerts for import {}", importId, failure);
            }
        });
        importExecutor.execute(task);
    }

    private void filterAlerts() {
        if (visibleAlerts == null) {
            return;
        }
        String query = Optional.ofNullable(alertSearchField.getText()).orElse("").trim().toLowerCase();
        RiskLevel severity = alertSeverityFilter.getValue();
        String rule = alertRuleFilter.getValue();
        Optional<java.time.Instant> from = dateStart(alertFromDate.getValue());
        Optional<java.time.Instant> to = dateEnd(alertToDate.getValue());
        visibleAlerts.setPredicate(alert ->
                (query.isEmpty()
                        || alert.sourceAddress().orElse("").toLowerCase().contains(query)
                        || alert.destinationAddress().orElse("").toLowerCase().contains(query))
                        && (severity == null || alert.severity() == severity)
                        && (rule == null || alert.ruleId().equals(rule))
                        && (from.isEmpty() || !alert.timestamp().isBefore(from.orElseThrow()))
                        && (to.isEmpty() || !alert.timestamp().isAfter(to.orElseThrow())));
    }

    private void filterTraffic() {
        if (visibleTraffic == null) {
            return;
        }
        String query = Optional.ofNullable(trafficSearchField.getText()).orElse("").trim().toLowerCase();
        Protocol protocol = trafficProtocolFilter.getValue();
        String portText = Optional.ofNullable(trafficPortFilter.getText()).orElse("").trim();
        OptionalInt port = OptionalInt.empty();
        if (!portText.isEmpty()) {
            try {
                int parsed = Integer.parseInt(portText);
                if (parsed < 0 || parsed > 65535) {
                    throw new NumberFormatException("Port is out of range");
                }
                port = OptionalInt.of(parsed);
                trafficFilterStatusLabel.setText("Filtering current packet metadata.");
            } catch (NumberFormatException exception) {
                trafficFilterStatusLabel.setText("Port filter must be a whole number from 0 to 65535.");
                visibleTraffic.setPredicate(packet -> false);
                return;
            }
        } else {
            trafficFilterStatusLabel.setText(trafficUpdatesPaused
                    ? "Live traffic updates paused; capture and detection continue in the background."
                    : "Traffic display is bounded to recent packet metadata.");
        }
        OptionalInt selectedPort = port;
        visibleTraffic.setPredicate(packet ->
                (query.isEmpty()
                        || packet.sourceAddress().orElse("").toLowerCase().contains(query)
                        || packet.destinationAddress().orElse("").toLowerCase().contains(query))
                        && (protocol == null || packet.protocol() == protocol)
                        && (selectedPort.isEmpty()
                        || packet.sourcePort().equals(selectedPort)
                        || packet.destinationPort().equals(selectedPort)));
    }

    private void applyLiveTraffic(List<NetworkPacket> packets) {
        suppressedLiveTraffic.removeIf(hidden ->
                packets.stream().noneMatch(packet -> packet == hidden));
        List<NetworkPacket> displayed = packets.stream()
                .filter(packet -> !suppressedLiveTraffic.contains(packet))
                .collect(Collectors.toList());
        traffic.setAll(displayed);
        if (trafficAutoScroll.isSelected() && !visibleTraffic.isEmpty()) {
            trafficTable.scrollTo(visibleTraffic.size() - 1);
        }
    }

    private static String portText(OptionalInt port) {
        return port.isPresent() ? ":" + port.getAsInt() : "";
    }

    private static Optional<java.time.Instant> dateStart(LocalDate date) {
        return Optional.ofNullable(date).map(value ->
                value.atStartOfDay(ZoneId.systemDefault()).toInstant());
    }

    private static Optional<java.time.Instant> dateEnd(LocalDate date) {
        return Optional.ofNullable(date).map(value ->
                value.plusDays(1).atStartOfDay(ZoneId.systemDefault()).toInstant().minusNanos(1));
    }

    private void loadLatestAlertsAsync() {
        Task<List<IntrusionAlert>> task = new Task<>() {
            @Override
            protected List<IntrusionAlert> call() {
                return persistence.findRecent(500);
            }
        };
        task.setOnSucceeded(event -> {
            if (!closed) {
                alerts.setAll(task.getValue());
            }
        });
        task.setOnFailed(event -> {
            if (!closed) {
                Throwable failure = task.getException();
                importStatusLabel.setText("Unable to load recent alerts: "
                        + (failure == null ? "Unknown database error" : failure.getMessage()));
                LOGGER.error("Unable to load recent persisted alerts", failure);
            }
        });
        importExecutor.execute(task);
    }

    private void handleDatabaseUnavailable(Throwable failure) {
        if (closed) {
            return;
        }
        persistenceReady = false;
        String message = failure == null ? "Unknown database error" : failure.getMessage();
        databaseStatusLabel.setText("DATABASE ERROR");
        importStatusLabel.setText("Persistent storage unavailable; imports are disabled: " + message);
        LOGGER.error("Persistent storage became unavailable", failure);
        setControlsBusy(false);
    }

    private record DashboardSnapshot(
            List<IntrusionAlert> alerts,
            List<ImportSession> imports,
            long alertCount,
            long criticalAlertCount) {
    }

    private record ImportTaskResult(ImportSummary summary) {
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        if (bytes < 1024 * 1024) {
            return String.format("%.1f KB", bytes / 1024.0);
        }
        return String.format("%.1f MB", bytes / (1024.0 * 1024.0));
    }

    private static long parseThreshold(TextField field, String ruleName) {
        try {
            long threshold = Long.parseLong(field.getText().trim());
            if (threshold <= 0) {
                throw new IllegalArgumentException(ruleName + " threshold must be greater than zero.");
            }
            return threshold;
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException(ruleName + " threshold must be a whole number.", exception);
        }
    }

    private void recordSystemLogAsync(
            String eventType,
            SystemLogSeverity severity,
            String description,
            boolean succeeded) {
        if (systemLogService == null || systemLogExecutor.isShutdown()) {
            return;
        }
        try {
            systemLogExecutor.execute(() -> {
                try {
                    systemLogService.record(
                            Optional.of(session.currentUser().username()),
                            eventType,
                            severity,
                            description,
                            succeeded);
                } catch (AuthorizationException exception) {
                    LOGGER.debug("Session ended before system event '{}' was persisted", eventType);
                } catch (PersistenceException exception) {
                    LOGGER.warn("Unable to persist system event '{}'", eventType, exception);
                }
            });
        } catch (RejectedExecutionException exception) {
            LOGGER.debug("System log executor is closing; event '{}' was not persisted", eventType);
        }
    }
}
