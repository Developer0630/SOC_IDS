package com.soc.ui.controller;

import com.soc.auth.AnalyticsService;
import com.soc.auth.AccountSummary;
import com.soc.auth.AuthSession;
import com.soc.auth.AuthenticationService;
import com.soc.auth.AuthorizationException;
import com.soc.auth.IpWatchlistService;
import com.soc.auth.IncidentService;
import com.soc.auth.SystemLogService;
import com.soc.auth.UserRole;
import com.soc.model.AnalyticsSnapshot;
import com.soc.model.Incident;
import com.soc.model.IncidentStatus;
import com.soc.model.IncidentStats;
import com.soc.model.RiskLevel;
import com.soc.model.IntrusionAlert;
import com.soc.model.SystemLogEntry;
import com.soc.model.SystemLogSeverity;
import com.soc.model.WatchlistEntry;
import com.soc.persistence.PersistenceException;
import com.soc.persistence.IncidentRepository;
import com.soc.topology.NetworkTopologyService;
import com.soc.topology.NetworkTopologySnapshot;
import com.soc.topology.ForceDirectedTopologyLayout;
import com.soc.topology.TopologyEndpoint;
import com.soc.topology.TopologyFilters;
import com.soc.topology.TopologyFlow;
import com.soc.topology.TopologyObservationSet;
import com.soc.topology.TopologySource;
import com.soc.topology.ui.NetworkTopologyGraph;
import com.soc.topology.ui.NetworkTopology3DGraph;
import com.soc.topology.ui.NeuralPlanetLayout;
import com.soc.service.AlertExportService;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.DatePicker;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.TextArea;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.StackPane;
import javafx.animation.PauseTransition;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import javafx.util.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.function.Function;

public final class OperationalModulesController {
    private static final Logger LOGGER = LoggerFactory.getLogger(OperationalModulesController.class);
    private static final int QUERY_LIMIT = 300;
    private static final DateTimeFormatter TIMESTAMP_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());
    private final AuthSession session;
    private final IpWatchlistService watchlistService;
    private final AnalyticsService analyticsService;
    private final SystemLogService systemLogService;
    private final IncidentService incidentService;
    private final AuthenticationService authenticationService;
    private final String persistenceFailure;
    private final Function<TopologySource, TopologyObservationSet> topologySourceProvider;
    private final NetworkTopologyService topologyService = new NetworkTopologyService();
    private final ForceDirectedTopologyLayout topologyLayout = new ForceDirectedTopologyLayout();
    private final NeuralPlanetLayout neuralPlanetLayout = new NeuralPlanetLayout();
    private final ExecutorService queryExecutor = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "sentinel-operational-modules");
        thread.setDaemon(true);
        return thread;
    });
    private final ObservableList<WatchlistEntry> watchlistEntries = FXCollections.observableArrayList();
    private final ObservableList<AnalyticsRow> reportRows = FXCollections.observableArrayList();
    private final ObservableList<SystemLogEntry> systemLogs = FXCollections.observableArrayList();
    private final ObservableList<AccountSummary> accounts = FXCollections.observableArrayList();
    private final ObservableList<Incident> incidents = FXCollections.observableArrayList();
    private final AlertExportService exportService = new AlertExportService();
    private AnalyticsSnapshot lastReport;
    private boolean closed;
    private boolean focusTopologySearchAfterRefresh;
    private long topologyRequestSequence;
    private final PauseTransition topologyFilterDebounce = new PauseTransition(Duration.millis(350));
    private volatile TopologyViewState lastTopologyViewState;
    private TopologyViewState renderedTopologyViewState;
    private NetworkTopologyGraph topology2DGraph;
    private NetworkTopology3DGraph topology3DGraph;

    @FXML private Label moduleStatusLabel;
    @FXML private TabPane moduleTabs;
    @FXML private Tab watchlistTab;
    @FXML private Tab reportsTab;
    @FXML private Tab logsTab;
    @FXML private Tab incidentsTab;
    @FXML private Tab accountsTab;
    @FXML private Tab topologyTab;
    @FXML private Tab settingsTab;
    @FXML private TextField watchlistSearchField;
    @FXML private TextField watchlistNetworkField;
    @FXML private TextField watchlistNoteField;
    @FXML private TableView<WatchlistEntry> watchlistTable;
    @FXML private TableColumn<WatchlistEntry, String> watchlistNetworkColumn;
    @FXML private TableColumn<WatchlistEntry, String> watchlistNoteColumn;
    @FXML private TableColumn<WatchlistEntry, String> watchlistCreatorColumn;
    @FXML private TableColumn<WatchlistEntry, String> watchlistCreatedColumn;
    @FXML private DatePicker reportFromDate;
    @FXML private DatePicker reportToDate;
    @FXML private Label reportTotalsLabel;
    @FXML private PieChart severityChart;
    @FXML private BarChart<String, Number> alertTrendChart;
    @FXML private TableView<AnalyticsRow> reportTable;
    @FXML private TableColumn<AnalyticsRow, String> reportCategoryColumn;
    @FXML private TableColumn<AnalyticsRow, String> reportKeyColumn;
    @FXML private TableColumn<AnalyticsRow, String> reportCountColumn;
    @FXML private TextField logSearchField;
    @FXML private TextField logTypeField;
    @FXML private ComboBox<SystemLogSeverity> logSeverityCombo;
    @FXML private DatePicker logFromDate;
    @FXML private DatePicker logToDate;
    @FXML private TableView<SystemLogEntry> logsTable;
    @FXML private TableColumn<SystemLogEntry, String> logTimeColumn;
    @FXML private TableColumn<SystemLogEntry, String> logUserColumn;
    @FXML private TableColumn<SystemLogEntry, String> logTypeColumn;
    @FXML private TableColumn<SystemLogEntry, String> logSeverityColumn;
    @FXML private TableColumn<SystemLogEntry, String> logDescriptionColumn;
    @FXML private TableColumn<SystemLogEntry, String> logResultColumn;
    @FXML private Label settingsDatabaseLabel;
    @FXML private TextField accountSearchField;
    @FXML private ComboBox<UserRole> accountRoleCombo;
    @FXML private javafx.scene.control.Button toggleAccountButton;
    @FXML private ComboBox<TopologySource> topologySourceCombo;
    @FXML private DatePicker topologyFromDate;
    @FXML private DatePicker topologyToDate;
    @FXML private TextField topologyIpField;
    @FXML private ComboBox<String> topologyProtocolCombo;
    @FXML private javafx.scene.control.CheckBox topologyEndpointAlertsOnly;
    @FXML private javafx.scene.control.CheckBox topologyConnectionAlertsOnly;
    @FXML private Label topologyDataStatusLabel;
    @FXML private Label topologySourceStateLabel;
    @FXML private Label topologyUpdatedLabel;
    @FXML private Label topologyEndpointCountLabel;
    @FXML private Label topologyFlowCountLabel;
    @FXML private Label topologyPacketCountLabel;
    @FXML private Label topologyAlertEndpointCountLabel;
    @FXML private Label topologyAlertFlowCountLabel;
    @FXML private ComboBox<IntrusionAlert> topologyAlertCombo;
    @FXML private ToggleButton topology3DButton;
    @FXML private ToggleButton topology2DButton;
    @FXML private ToggleButton topologyDetailsToggleButton;
    @FXML private SplitPane topologyMainSplit;
    @FXML private ScrollPane topologyDetailsPane;
    @FXML private TextArea topologyAlertDetails;
    @FXML private ScrollPane topologyGraphScrollPane;
    @FXML private StackPane topologyGraphHost;
    @FXML private TextArea topologyEndpointDetails;
    @FXML private TextArea topologyFlowDetails;
    @FXML private TableView<AccountSummary> accountsTable;
    @FXML private TableColumn<AccountSummary, String> accountUsernameColumn;
    @FXML private TableColumn<AccountSummary, String> accountEmailColumn;
    @FXML private TableColumn<AccountSummary, String> accountRoleColumn;
    @FXML private TableColumn<AccountSummary, String> accountEnabledColumn;
    @FXML private TableColumn<AccountSummary, String> accountCreatedColumn;
    @FXML private TextField incidentSearchField;
    @FXML private ComboBox<IncidentStatus> incidentStatusFilter;
    @FXML private ComboBox<RiskLevel> incidentSeverityFilter;
    @FXML private DatePicker incidentFromDate;
    @FXML private DatePicker incidentToDate;
    @FXML private Label incidentStatsLabel;
    @FXML private Label incidentPageLabel;
    @FXML private javafx.scene.control.Button createIncidentButton;
    @FXML private TableView<Incident> incidentsTable;
    @FXML private TableColumn<Incident, String> incidentCodeColumn;
    @FXML private TableColumn<Incident, String> incidentTitleColumn;
    @FXML private TableColumn<Incident, String> incidentSeverityColumn;
    @FXML private TableColumn<Incident, String> incidentStatusColumn;
    @FXML private TableColumn<Incident, String> incidentAnalystColumn;
    @FXML private TableColumn<Incident, String> incidentUpdatedColumn;
    private int incidentOffset;
    private static final int INCIDENT_PAGE_SIZE = 50;

    public OperationalModulesController(
            AuthSession session,
            IpWatchlistService watchlistService,
            AnalyticsService analyticsService,
            SystemLogService systemLogService,
            IncidentService incidentService,
            AuthenticationService authenticationService,
            String persistenceFailure,
            Function<TopologySource, TopologyObservationSet> topologySourceProvider) {
        this.session = Objects.requireNonNull(session, "session");
        this.watchlistService = watchlistService;
        this.analyticsService = analyticsService;
        this.systemLogService = systemLogService;
        this.incidentService = incidentService;
        this.authenticationService = authenticationService;
        this.persistenceFailure = persistenceFailure;
        this.topologySourceProvider = Objects.requireNonNull(topologySourceProvider, "topologySourceProvider");
    }

    @FXML
    private void initialize() {
        topology2DGraph = new NetworkTopologyGraph(
                this::showTopologyEndpointDetails,
                this::showTopologyFlowDetails,
                this::showTopologyGroupSelection,
                this::showTopologyAlertDetails);
        topology3DGraph = new NetworkTopology3DGraph(
                this::showTopologyEndpointDetails,
                this::showTopologyFlowDetails,
                this::showTopologyAlertDetails);
        topology3DGraph.setStatusMessageConsumer(message -> topologyDataStatusLabel.setText(message));
        topologyGraphScrollPane.setFitToWidth(true);
        topologyGraphScrollPane.setFitToHeight(true);
        topologyGraphHost.getChildren().setAll(topology3DGraph);
        topology3DGraph.setDarkTheme(false);
        topologyGraphHost.sceneProperty().addListener((observable, oldScene, newScene) -> {
            if (newScene != null) {
                boolean dark = newScene.getStylesheets().stream()
                        .anyMatch(stylesheet -> stylesheet.endsWith("dark.css"));
                topology2DGraph.setDarkTheme(dark);
                topology3DGraph.setDarkTheme(dark);
            }
        });
        moduleTabs.getSelectionModel().selectedItemProperty().addListener((observable, oldTab, newTab) -> {
            if (topology3DGraph != null) {
                topology3DGraph.setActive(newTab == topologyTab && topology3DButton.isSelected());
            }
        });
        topologySourceCombo.setItems(FXCollections.observableArrayList(
                TopologySource.PCAP_IMPORT, TopologySource.LIVE_CAPTURE));
        topologySourceCombo.setValue(TopologySource.PCAP_IMPORT);
        topologySourceCombo.setConverter(new javafx.util.StringConverter<>() {
            @Override
            public String toString(TopologySource source) {
                return source == TopologySource.LIVE_CAPTURE ? "Live capture sample" : "Latest PCAP import";
            }

            @Override
            public TopologySource fromString(String value) {
                return "Live capture sample".equals(value)
                        ? TopologySource.LIVE_CAPTURE : TopologySource.PCAP_IMPORT;
            }
        });
        List<String> topologyProtocols = new ArrayList<>();
        topologyProtocols.add("All protocols");
        topologyProtocols.addAll(java.util.Arrays.stream(com.soc.model.Protocol.values()).map(Enum::name).toList());
        topologyProtocolCombo.setItems(FXCollections.observableArrayList(topologyProtocols));
        topologyProtocolCombo.setValue("All protocols");
        topologyAlertCombo.setConverter(new javafx.util.StringConverter<>() {
            @Override
            public String toString(IntrusionAlert alert) {
                if (alert == null) {
                    return "No alert selected";
                }
                String source = alert.sourceAddress().map(value -> value).orElse("N/A");
                String destination = alert.destinationAddress().map(value -> value).orElse("N/A");
                return alert.severity() + " · " + source + " → " + destination;
            }

            @Override
            public IntrusionAlert fromString(String value) {
                return topologyAlertCombo.getItems().stream()
                        .filter(alert -> toString(alert).equals(value)).findFirst().orElse(null);
            }
        });
        topologyAlertCombo.valueProperty().addListener((observable, oldValue, alert) -> {
            if (alert != null) {
                handleTopologyAlertFocus(alert);
            }
        });
        topology3DButton.selectedProperty().addListener((observable, oldValue, selected) -> {
            if (selected) {
                topology2DButton.setSelected(false);
            } else if (!topology2DButton.isSelected()) {
                topology3DButton.setSelected(true);
            }
        });
        topology2DButton.selectedProperty().addListener((observable, oldValue, selected) -> {
            if (selected) {
                topology3DButton.setSelected(false);
            } else if (!topology3DButton.isSelected()) {
                topology2DButton.setSelected(true);
            }
        });
        topologyFilterDebounce.setOnFinished(event -> handleRefreshTopology());
        topologySourceCombo.valueProperty().addListener((observable, oldValue, newValue) -> scheduleTopologyRefresh());
        topologyFromDate.valueProperty().addListener((observable, oldValue, newValue) -> scheduleTopologyRefresh());
        topologyToDate.valueProperty().addListener((observable, oldValue, newValue) -> scheduleTopologyRefresh());
        topologyIpField.textProperty().addListener((observable, oldValue, newValue) -> scheduleTopologyRefresh());
        topologyProtocolCombo.valueProperty().addListener((observable, oldValue, newValue) -> scheduleTopologyRefresh());
        topologyEndpointAlertsOnly.selectedProperty()
                .addListener((observable, oldValue, newValue) -> scheduleTopologyRefresh());
        topologyConnectionAlertsOnly.selectedProperty()
                .addListener((observable, oldValue, newValue) -> scheduleTopologyRefresh());

        watchlistNetworkColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().networkCidr()));
        watchlistNoteColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().note()));
        watchlistCreatorColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().createdBy()));
        watchlistCreatedColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        TIMESTAMP_FORMAT.format(cell.getValue().createdAt())));
        watchlistTable.setItems(watchlistEntries);

        reportCategoryColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().category()));
        reportKeyColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().key()));
        reportCountColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(Long.toString(cell.getValue().count())));
        reportTable.setItems(reportRows);

        logTimeColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        TIMESTAMP_FORMAT.format(cell.getValue().occurredAt())));
        logUserColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().username().orElse("—")));
        logTypeColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().eventType()));
        logSeverityColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().severity().name()));
        logDescriptionColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().description()));
        logResultColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().succeeded() ? "SUCCESS" : "FAILED"));
        logsTable.setItems(systemLogs);
        logSeverityCombo.setItems(FXCollections.observableArrayList(SystemLogSeverity.values()));
        accountUsernameColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().username()));
        accountEmailColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().email()));
        accountRoleColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().role().name()));
        accountEnabledColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().enabled() ? "Enabled" : "Disabled"));
        accountCreatedColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        TIMESTAMP_FORMAT.format(cell.getValue().createdAt())));
        accountsTable.setItems(accounts);
        accountRoleCombo.setItems(FXCollections.observableArrayList(UserRole.values()));
        accountsTable.getSelectionModel().selectedItemProperty().addListener((observable, oldValue, selected) -> {
            if (selected != null) {
                accountRoleCombo.setValue(selected.role());
                toggleAccountButton.setText(selected.enabled() ? "Disable selected" : "Enable selected");
            } else {
                toggleAccountButton.setText("Enable / disable");
            }
        });
        incidentCodeColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().incidentCode()));
        incidentTitleColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().title()));
        incidentSeverityColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().severity().name()));
        incidentStatusColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(cell.getValue().status().name()));
        incidentAnalystColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        cell.getValue().assignedAnalystName() == null ? "Unassigned" : cell.getValue().assignedAnalystName()));
        incidentUpdatedColumn.setCellValueFactory(cell ->
                new javafx.beans.property.SimpleStringProperty(
                        TIMESTAMP_FORMAT.format(cell.getValue().updatedAt())));
        incidentsTable.setItems(incidents);
        incidentStatusFilter.setItems(FXCollections.observableArrayList(IncidentStatus.values()));
        incidentSeverityFilter.setItems(FXCollections.observableArrayList(RiskLevel.values()));
        createIncidentButton.setDisable(
                incidentService == null || session.currentUser().role() == UserRole.VIEWER);

        boolean canModify = session.currentUser().role() != UserRole.VIEWER;
        watchlistNetworkField.setDisable(!canModify || watchlistService == null);
        watchlistNoteField.setDisable(!canModify || watchlistService == null);
        if (!canModify || watchlistService == null) {
            watchlistTable.setEditable(false);
        }
        logsTab.setDisable(session.currentUser().role() != UserRole.ADMIN || systemLogService == null);
        accountsTab.setDisable(session.currentUser().role() != UserRole.ADMIN || authenticationService == null);
        settingsDatabaseLabel.setText(persistenceFailure == null
                ? "MySQL persistence initialized. Database credentials are not displayed."
                : "MySQL unavailable: " + persistenceFailure);
        moduleStatusLabel.setText("Data is loaded from MySQL on a background worker; no demo records are generated.");
    }

    public void selectModule(String moduleName) {
        Tab selected = switch (moduleName) {
            case "Network Topology" -> topologyTab;
            case "IP Watchlist" -> watchlistTab;
            case "Incident Management" -> incidentsTab;
            case "Reports & Analytics" -> reportsTab;
            case "System Logs" -> logsTab;
            case "Account Management" -> accountsTab;
            case "Settings" -> settingsTab;
            default -> null;
        };
        if (selected == null) {
            return;
        }
        if (selected == logsTab && session.currentUser().role() != UserRole.ADMIN) {
            setStatus("System log access requires the ADMIN role.");
            return;
        }
        if (selected == accountsTab && session.currentUser().role() != UserRole.ADMIN) {
            setStatus("Account management requires the ADMIN role.");
            return;
        }
        moduleTabs.getSelectionModel().select(selected);
        if (selected == watchlistTab) {
            handleRefreshWatchlist();
        } else if (selected == incidentsTab) {
            handleRefreshIncidents();
        } else if (selected == reportsTab) {
            handleRunReport();
        } else if (selected == logsTab) {
            handleRefreshLogs();
        } else if (selected == accountsTab) {
            handleRefreshAccounts();
        } else if (selected == topologyTab) {
            handleRefreshTopology();
        }
    }

    @FXML
    private void handleRefreshIncidents() {
        incidentOffset = 0;
        refreshIncidentPage();
    }

    @FXML
    private void handleIncidentNextPage() {
        incidentOffset += INCIDENT_PAGE_SIZE;
        refreshIncidentPage();
    }

    @FXML
    private void handleIncidentPreviousPage() {
        incidentOffset = Math.max(0, incidentOffset - INCIDENT_PAGE_SIZE);
        refreshIncidentPage();
    }

    private void refreshIncidentPage() {
        if (incidentService == null) {
            setStatus("Incident management is unavailable because MySQL persistence is not initialized.");
            return;
        }
        Optional<Instant> from = incidentFromDate.getValue() == null ? Optional.empty()
                : Optional.of(incidentFromDate.getValue().atStartOfDay(ZoneId.systemDefault()).toInstant());
        Optional<Instant> to = incidentToDate.getValue() == null ? Optional.empty()
                : Optional.of(incidentToDate.getValue().plusDays(1).atStartOfDay(ZoneId.systemDefault()).toInstant());
        Task<IncidentRepository.IncidentPage> task = new Task<>() {
            @Override
            protected IncidentRepository.IncidentPage call() {
                return incidentService.find(
                        session,
                        Objects.requireNonNullElse(incidentSearchField.getText(), ""),
                        incidentStatusFilter.getValue(),
                        incidentSeverityFilter.getValue(),
                        from, to, incidentOffset, INCIDENT_PAGE_SIZE);
            }
        };
        task.setOnSucceeded(event -> {
            IncidentRepository.IncidentPage page = task.getValue();
            incidents.setAll(page.items());
            incidentPageLabel.setText("Showing " + (page.total() == 0 ? 0 : incidentOffset + 1)
                    + "-" + Math.min(incidentOffset + page.items().size(), page.total())
                    + " of " + page.total());
            moduleStatusLabel.setText("Incident records loaded from MySQL.");
        });
        task.setOnFailed(event -> showIncidentError(task.getException()));
        queryExecutor.execute(task);
        Task<IncidentStats> statsTask = new Task<>() {
            @Override
            protected IncidentStats call() {
                return incidentService.stats(session);
            }
        };
        statsTask.setOnSucceeded(event -> {
            IncidentStats stats = statsTask.getValue();
            incidentStatsLabel.setText("Total " + stats.total()
                    + " · NEW " + stats.byStatus().getOrDefault(IncidentStatus.NEW, 0L)
                    + " · Investigating " + stats.byStatus().getOrDefault(IncidentStatus.INVESTIGATING, 0L)
                    + " · Resolved " + stats.byStatus().getOrDefault(IncidentStatus.RESOLVED, 0L)
                    + " · False positive " + stats.byStatus().getOrDefault(IncidentStatus.FALSE_POSITIVE, 0L));
        });
        statsTask.setOnFailed(event -> LOGGER.warn("Unable to load incident statistics", statsTask.getException()));
        queryExecutor.execute(statsTask);
    }

    private void showIncidentError(Throwable failure) {
        String message = failure == null ? "Unknown incident query error." : failure.getMessage();
        LOGGER.error("Incident operation failed", failure);
        moduleStatusLabel.setText("Incident error: " + message);
    }

    @FXML
    private void handleCreateIncident() {
        if (incidentService == null || session.currentUser().role() == UserRole.VIEWER) {
            showIncidentError(new AuthorizationException("Only Admin or Analyst accounts can create incidents."));
            return;
        }
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("Create Incident");
        dialog.setHeaderText("Create a manual security incident");
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        TextField title = new TextField();
        title.setPromptText("Title");
        TextArea description = new TextArea();
        description.setPromptText("Description");
        description.setPrefRowCount(4);
        TextField incidentType = new TextField();
        incidentType.setPromptText("Incident type");
        ComboBox<RiskLevel> severity = new ComboBox<>();
        severity.getItems().setAll(RiskLevel.values());
        severity.setValue(RiskLevel.MEDIUM);
        TextField sourceIp = new TextField();
        sourceIp.setPromptText("Source IP (optional)");
        TextField destinationIp = new TextField();
        destinationIp.setPromptText("Destination IP (optional)");
        TextField alertId = new TextField();
        alertId.setPromptText("Related alert ID UUID (optional)");
        javafx.scene.layout.VBox fields = new javafx.scene.layout.VBox(8,
                title, description, incidentType, severity, sourceIp, destinationIp, alertId);
        dialog.getDialogPane().setContent(fields);
        dialog.showAndWait().ifPresent(button -> {
            if (button != ButtonType.OK) return;
            Task<Incident> task = new Task<>() {
                @Override
                protected Incident call() {
                    if (!alertId.getText().trim().isEmpty()) {
                        return incidentService.createFromAlert(session, UUID.fromString(alertId.getText().trim()));
                    }
                    return incidentService.createManual(
                            session, title.getText(), description.getText(), incidentType.getText(),
                            severity.getValue(), sourceIp.getText(), destinationIp.getText(), null);
                }
            };
            task.setOnSucceeded(event -> {
                handleRefreshIncidents();
                showInfo("Incident created", "Incident " + task.getValue().incidentCode() + " was created.");
            });
            task.setOnFailed(event -> showIncidentError(task.getException()));
            queryExecutor.execute(task);
        });
    }

    @FXML
    private void handleViewIncidentDetails() {
        Incident selected = incidentsTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            showIncidentError(new IllegalArgumentException("Select an incident first."));
            return;
        }
        Task<IncidentDetails> task = new Task<>() {
            @Override
            protected IncidentDetails call() {
                return new IncidentDetails(
                        incidentService.findById(session, selected.id()).orElse(selected),
                        incidentService.findNotes(session, selected.id()),
                        incidentService.findHistory(session, selected.id()),
                        authenticationService == null
                                ? List.of()
                                : session.currentUser().role() == UserRole.VIEWER
                                        ? List.of()
                                        : authenticationService.findAssignableAnalysts(session, 500));
            }
        };
        task.setOnSucceeded(event -> showIncidentDetailsDialog(task.getValue()));
        task.setOnFailed(event -> showIncidentError(task.getException()));
        queryExecutor.execute(task);
    }

    private void showIncidentDetailsDialog(IncidentDetails details) {
        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("Incident " + details.incident().incidentCode());
        dialog.setHeaderText(details.incident().title());
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        TextField title = new TextField(details.incident().title());
        TextArea description = new TextArea(details.incident().description());
        description.setPrefRowCount(4);
        ComboBox<RiskLevel> severity = new ComboBox<>();
        severity.getItems().setAll(RiskLevel.values());
        severity.setValue(details.incident().severity());
        ComboBox<IncidentStatus> status = new ComboBox<>();
        status.getItems().setAll(IncidentStatus.values());
        status.setValue(details.incident().status());
        ComboBox<AccountSummary> assignee = new ComboBox<>();
        assignee.getItems().setAll(details.accounts().stream()
                .filter(account -> account.enabled()
                        && (account.role() == UserRole.ADMIN || account.role() == UserRole.ANALYST))
                .toList());
        assignee.setPromptText("Assign analyst");
        assignee.setConverter(new javafx.util.StringConverter<>() {
            @Override public String toString(AccountSummary account) {
                return account == null ? "Unassigned" : account.username() + " (" + account.role() + ")";
            }
            @Override public AccountSummary fromString(String value) { return null; }
        });
        details.accounts().stream()
                .filter(account -> details.incident().assignedAnalystId()
                        .orElse(-1L).equals(account.id()))
                .findFirst()
                .ifPresent(assignee::setValue);
        TextArea note = new TextArea();
        note.setPromptText("Add investigation note");
        note.setPrefRowCount(3);
        if (session.currentUser().role() == UserRole.VIEWER) {
            title.setDisable(true);
            description.setDisable(true);
            severity.setDisable(true);
            status.setDisable(true);
            assignee.setDisable(true);
            note.setDisable(true);
        }
        StringBuilder notes = new StringBuilder("NOTES\n");
        details.notes().forEach(row -> notes.append(TIMESTAMP_FORMAT.format(row.createdAt()))
                .append(" | ").append(row.username()).append(" | ").append(row.content()).append('\n'));
        notes.append("\nHISTORY\n");
        details.history().forEach(row -> notes.append(TIMESTAMP_FORMAT.format(row.createdAt()))
                .append(" | ").append(row.action()).append(" | ")
                .append(row.oldValue().orElse("")).append(" -> ").append(row.newValue().orElse("")).append('\n'));
        TextArea auditView = new TextArea(notes.toString());
        auditView.setEditable(false);
        auditView.setPrefRowCount(12);
        javafx.scene.layout.VBox fields = new javafx.scene.layout.VBox(
                8, title, description, severity, status, assignee, note, auditView);
        ScrollPane scroll = new ScrollPane(fields);
        scroll.setFitToWidth(true);
        dialog.getDialogPane().setContent(scroll);
        dialog.setResizable(true);
        dialog.showAndWait().ifPresent(button -> {
            if (button != ButtonType.OK) return;
            if (session.currentUser().role() == UserRole.VIEWER) return;
            Task<Void> task = new Task<>() {
                @Override
                protected Void call() {
                    incidentService.updateDetails(session, details.incident().id(),
                            title.getText(), description.getText(), severity.getValue());
                    incidentService.changeStatus(session, details.incident().id(), status.getValue());
                    incidentService.assignAnalyst(
                            session,
                            details.incident().id(),
                            assignee.getValue() == null ? null : assignee.getValue().id());
                    if (!note.getText().trim().isEmpty()) {
                        incidentService.addNote(session, details.incident().id(), note.getText());
                    }
                    return null;
                }
            };
            task.setOnSucceeded(event -> handleRefreshIncidents());
            task.setOnFailed(event -> showIncidentError(task.getException()));
            queryExecutor.execute(task);
        });
    }

    private record IncidentDetails(
            Incident incident,
            java.util.List<com.soc.model.IncidentNote> notes,
            java.util.List<com.soc.model.IncidentHistory> history,
            java.util.List<AccountSummary> accounts) {}

    private void showInfo(String title, String message) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.show();
    }

    @FXML
    private void handleRefreshWatchlist() {
        if (watchlistService == null) {
            showFailure("Watchlist unavailable: " + Objects.requireNonNullElse(
                    persistenceFailure, "MySQL is not configured."));
            return;
        }
        String search = watchlistSearchField.getText();
        execute("Loading IP watchlist...", () -> watchlistService.find(session, search, QUERY_LIMIT),
                entries -> {
                    watchlistEntries.setAll(entries);
                    setStatus(entries.size() + " watchlist records loaded.");
                }, "Unable to load IP watchlist");
    }

    @FXML
    private void handleAddWatchlist() {
        if (watchlistService == null) {
            showFailure("Watchlist unavailable: MySQL is not configured.");
            return;
        }
        String network = watchlistNetworkField.getText();
        String note = watchlistNoteField.getText();
        execute("Adding watchlist entry...", () -> watchlistService.add(session, network, note), entry -> {
            watchlistNetworkField.clear();
            watchlistNoteField.clear();
            watchlistEntries.add(0, entry);
            recordSystemEvent("IP_WATCHLIST_ADDED", "IP or network added to watchlist");
            setStatus("Added " + entry.networkCidr() + " to the investigation watchlist.");
        }, "Unable to add watchlist entry");
    }

    @FXML
    private void handleRemoveWatchlist() {
        if (watchlistService == null) {
            showFailure("Watchlist unavailable: MySQL is not configured.");
            return;
        }
        WatchlistEntry selected = watchlistTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            setStatus("Select a watchlist entry before removing it.");
            return;
        }
        Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION);
        confirmation.setTitle("Remove watchlist entry");
        confirmation.setHeaderText("Remove " + selected.networkCidr() + "?");
        confirmation.setContentText("This only removes the investigation marker; it does not change network traffic.");
        if (confirmation.showAndWait().filter(button -> button == javafx.scene.control.ButtonType.OK).isEmpty()) {
            return;
        }
        execute("Removing watchlist entry...", () -> {
            watchlistService.remove(session, selected.id());
            return selected.id();
        }, removedId -> {
            watchlistEntries.removeIf(entry -> entry.id() == removedId);
            recordSystemEvent("IP_WATCHLIST_REMOVED", "IP or network removed from watchlist");
            setStatus("Watchlist entry removed.");
        }, "Unable to remove watchlist entry");
    }

    @FXML
    private void handleRunReport() {
        if (analyticsService == null) {
            showFailure("Analytics unavailable: " + Objects.requireNonNullElse(
                    persistenceFailure, "MySQL is not configured."));
            return;
        }
        Optional<Instant> from = dateStart(reportFromDate.getValue());
        Optional<Instant> to = dateEnd(reportToDate.getValue());
        execute("Querying persisted traffic and alert metrics...", () ->
                analyticsService.query(session, from, to, QUERY_LIMIT), this::applyReport,
                "Unable to query report data");
    }

    @FXML
    private void handleExportReport() {
        if (lastReport == null) {
            setStatus("Run a report before exporting CSV.");
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Export Sentinel NOC report");
        chooser.setInitialFileName("sentinel-noc-report.csv");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV (*.csv)", "*.csv"));
        Window owner = reportTable.getScene() == null ? null : reportTable.getScene().getWindow();
        File destination = chooser.showSaveDialog(owner);
        if (destination == null) {
            return;
        }
        AnalyticsSnapshot report = lastReport;
        execute("Exporting report...", () -> {
            exportService.exportAnalyticsCsv(report, destination.toPath());
            return destination.getAbsolutePath();
        }, path -> setStatus("CSV report exported to " + path), "Unable to export CSV report");
    }

    @FXML
    private void handleRefreshLogs() {
        if (systemLogService == null) {
            showFailure("System logs unavailable: MySQL is not configured.");
            return;
        }
        String search = logSearchField.getText();
        Optional<String> type = Optional.ofNullable(logTypeField.getText())
                .map(String::trim).filter(value -> !value.isEmpty());
        Optional<SystemLogSeverity> severity = Optional.ofNullable(logSeverityCombo.getValue());
        Optional<Instant> from = dateStart(logFromDate.getValue());
        Optional<Instant> to = dateEnd(logToDate.getValue());
        execute("Loading system log records...", () -> systemLogService.findRecent(
                session, search, type, severity, from, to, QUERY_LIMIT), entries -> {
            systemLogs.setAll(entries);
            setStatus(entries.size() + " system log records loaded.");
        }, "Unable to load system logs");
    }

    @FXML
    private void handleRefreshAccounts() {
        if (authenticationService == null) {
            showFailure("Account management unavailable: MySQL authentication is not configured.");
            return;
        }
        String search = accountSearchField.getText();
        execute("Loading account roster...", () -> authenticationService.listAccounts(session, search, QUERY_LIMIT),
                results -> {
                    accounts.setAll(results);
                    setStatus(results.size() + " account records loaded.");
                }, "Unable to load account roster");
    }

    @FXML
    private void handleCreateAccount() {
        if (authenticationService == null) {
            showFailure("Account management unavailable: MySQL authentication is not configured.");
            return;
        }

        Dialog<ButtonType> dialog = new Dialog<>();
        dialog.setTitle("Create account");
        dialog.setHeaderText("Create an account with administrative privileges");
        if (accountsTable.getScene() != null) {
            dialog.initOwner(accountsTable.getScene().getWindow());
        }

        TextField usernameField = new TextField();
        TextField emailField = new TextField();
        PasswordField passwordField = new PasswordField();
        PasswordField confirmationField = new PasswordField();
        ComboBox<UserRole> roleField = new ComboBox<>(FXCollections.observableArrayList(UserRole.values()));
        roleField.setValue(UserRole.ANALYST);
        CheckBox enabledField = new CheckBox("Enabled");
        enabledField.setSelected(true);
        passwordField.setPromptText("At least 12 characters");

        GridPane form = new GridPane();
        form.setHgap(10);
        form.setVgap(10);
        form.addRow(0, new Label("Username"), usernameField);
        form.addRow(1, new Label("Email"), emailField);
        form.addRow(2, new Label("Password"), passwordField);
        form.addRow(3, new Label("Confirm password"), confirmationField);
        form.addRow(4, new Label("Role"), roleField);
        form.addRow(5, new Label("Status"), enabledField);
        dialog.getDialogPane().setContent(form);

        ButtonType createType = new ButtonType("Create account", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(createType, ButtonType.CANCEL);
        Optional<ButtonType> result = dialog.showAndWait();
        if (result.isEmpty() || result.orElseThrow() != createType) {
            return;
        }

        String username = usernameField.getText();
        String email = emailField.getText();
        char[] password = passwordField.getText().toCharArray();
        char[] confirmation = confirmationField.getText().toCharArray();
        UserRole role = roleField.getValue();
        boolean enabled = enabledField.isSelected();
        passwordField.clear();
        confirmationField.clear();
        execute("Creating account...", () -> {
            try {
                return authenticationService.createAccount(
                        session, username, email, password, confirmation, role, enabled);
            } finally {
                Arrays.fill(password, '\0');
                Arrays.fill(confirmation, '\0');
            }
        }, created -> {
            recordSystemEvent("ACCOUNT_CREATED", "An account was created by an administrator");
            setStatus("Account '" + created.username() + "' created with role " + created.role() + ".");
            handleRefreshAccounts();
        }, "Unable to create account");
    }

    @FXML
    private void handleRefreshTopology() {
        topologyFilterDebounce.stop();
        TopologySource source = topologySourceCombo.getValue();
        if (source == null) {
            topologyDataStatusLabel.setText("Choose an observation source.");
            return;
        }
        Optional<Instant> from = dateStart(topologyFromDate.getValue());
        Optional<Instant> to = dateEnd(topologyToDate.getValue());
        TopologyFilters filters;
        try {
            String protocolName = topologyProtocolCombo.getValue();
            filters = new TopologyFilters(
                    from,
                    to,
                    topologyIpField.getText(),
                    protocolName == null || "All protocols".equals(protocolName)
                            ? Optional.empty()
                            : Optional.of(com.soc.model.Protocol.valueOf(protocolName)),
                    topologyEndpointAlertsOnly.isSelected(),
                    topologyConnectionAlertsOnly.isSelected());
        } catch (IllegalArgumentException exception) {
            topologyDataStatusLabel.setText(exception.getMessage());
            return;
        }

        topologyDataStatusLabel.setText("Loading observed packet sample and computing Neural Planet & 2D layouts...");
        topologySourceStateLabel.setText(source == TopologySource.LIVE_CAPTURE
                ? "Live capture · current in-memory sample"
                : "PCAP import · latest successful in-memory sample");
        moduleStatusLabel.setText("Building topology from the selected in-memory packet sample...");
        long requestSequence = ++topologyRequestSequence;
        Task<TopologyViewState> task = new Task<>() {
            @Override
            protected TopologyViewState call() {
                TopologyObservationSet observations = topologySourceProvider.apply(source);
                NetworkTopologySnapshot snapshot = topologyService.aggregate(observations, filters);
                TopologyViewState previous = lastTopologyViewState;
                if (previous != null && previous.snapshot().equals(snapshot)) {
                    return previous;
                }
                TopologyViewState calculated = new TopologyViewState(
                        snapshot,
                        topologyLayout.calculate(snapshot),
                        neuralPlanetLayout.calculate(snapshot));
                lastTopologyViewState = calculated;
                return calculated;
            }
        };
        task.setOnSucceeded(event -> {
            if (closed || requestSequence != topologyRequestSequence) {
                return;
            }
            TopologyViewState viewState = task.getValue();
            NetworkTopologySnapshot snapshot = viewState.snapshot();
            if (renderedTopologyViewState != viewState) {
                topology2DGraph.setSnapshot(snapshot, viewState.layout());
                topology3DGraph.setSnapshot(snapshot, viewState.planetLayout());
                renderedTopologyViewState = viewState;
            }
            IntrusionAlert previousAlert = topologyAlertCombo.getValue();
            topologyAlertCombo.setItems(FXCollections.observableArrayList(snapshot.alerts()));
            if (previousAlert != null) {
                Optional<IntrusionAlert> matchingAlert = snapshot.alerts().stream()
                        .filter(alert -> alert.id().equals(previousAlert.id()))
                        .findFirst();
                matchingAlert.ifPresent(alert -> topologyAlertCombo.setValue(alert));
                if (matchingAlert.isEmpty()) {
                    topologyAlertDetails.clear();
                }
            }
            topologyEndpointDetails.clear();
            topologyFlowDetails.clear();
            topologyEndpointCountLabel.setText(Integer.toString(snapshot.endpoints().size()));
            topologyFlowCountLabel.setText(Integer.toString(snapshot.flows().size()));
            topologyPacketCountLabel.setText(Integer.toString(snapshot.matchedPacketCount()));
            long alertEndpoints = snapshot.endpoints().stream()
                    .filter(endpoint -> !endpoint.relatedAlertIds().isEmpty()).count();
            long alertFlows = snapshot.flows().stream()
                    .filter(flow -> !flow.relatedAlertIds().isEmpty()).count();
            topologyAlertEndpointCountLabel.setText(Long.toString(alertEndpoints));
            topologyAlertFlowCountLabel.setText(Long.toString(alertFlows));
            topologyUpdatedLabel.setText("Updated " + TIMESTAMP_FORMAT.format(Instant.now()));
            String summary = "Source: " + snapshot.sourceDescription()
                    + " | Parsed total: " + snapshot.totalParsedPackets()
                    + " | Sample: " + snapshot.samplePacketCount()
                    + " | Matching packets: " + snapshot.matchedPacketCount()
                    + " | Endpoints: " + snapshot.endpoints().size() + "/" + snapshot.observedEndpointCount()
                    + " | Directed flows: " + snapshot.flows().size() + "/" + snapshot.observedFlowCount();
            if (snapshot.displayLimitReached()) {
                summary += " | Display capped at " + NetworkTopologyService.MAX_DISPLAY_ENDPOINTS
                        + " endpoints / " + NetworkTopologyService.MAX_DISPLAY_FLOWS + " flows";
            }
            topologyDataStatusLabel.setText(summary);
            moduleStatusLabel.setText(snapshot.matchedPacketCount() == 0
                    ? "No observed packet flows match the current source and filters."
                    : "Topology refreshed from observed packet metadata.");
            if (focusTopologySearchAfterRefresh) {
                if (topology3DButton.isSelected()) {
                    topology3DGraph.focusEndpoint(topologyIpField.getText());
                } else {
                    topology2DGraph.focusEndpoint(
                            topologyIpField.getText(),
                            topologyGraphScrollPane.getViewportBounds().getWidth(),
                            topologyGraphScrollPane.getViewportBounds().getHeight());
                }
                focusTopologySearchAfterRefresh = false;
            }
        });
        task.setOnFailed(event -> {
            if (!closed && requestSequence == topologyRequestSequence) {
                Throwable failure = task.getException();
                String message = failure == null ? "Unknown error" : failure.getMessage();
                topologyDataStatusLabel.setText("Unable to load topology: "
                        + Objects.requireNonNullElse(message, "Unknown error"));
                moduleStatusLabel.setText("Network topology could not be loaded.");
                LOGGER.error("Unable to build network topology for source {}", source, failure);
            }
        });
        queryExecutor.execute(task);
    }

    private void scheduleTopologyRefresh() {
        if (topologySourceCombo.getValue() != null) {
            topologyFilterDebounce.playFromStart();
        }
    }

    @FXML
    private void handleTopologySearch() {
        focusTopologySearchAfterRefresh = true;
        handleRefreshTopology();
    }

    @FXML
    private void handleTopologyResetFilters() {
        topologyFilterDebounce.stop();
        topologyIpField.clear();
        topologyFromDate.setValue(null);
        topologyToDate.setValue(null);
        topologyProtocolCombo.setValue("All protocols");
        topologyEndpointAlertsOnly.setSelected(false);
        topologyConnectionAlertsOnly.setSelected(false);
        topologyAlertCombo.setValue(null);
        topology3DGraph.clearSelection();
        topology2DGraph.clearSelection();
        topologyEndpointDetails.clear();
        topologyFlowDetails.clear();
        topologyAlertDetails.clear();
        focusTopologySearchAfterRefresh = false;
        handleRefreshTopology();
    }

    @FXML
    private void handleToggleTopologyDetails() {
        boolean show = topologyDetailsToggleButton.isSelected();
        if (show) {
            if (!topologyMainSplit.getItems().contains(topologyDetailsPane)) {
                topologyMainSplit.getItems().add(topologyDetailsPane);
                topologyMainSplit.setDividerPositions(0.72);
            }
        } else {
            topologyMainSplit.getItems().remove(topologyDetailsPane);
        }
    }

    @FXML
    private void handleTopologyZoomIn() {
        if (topology3DButton.isSelected()) {
            topology3DGraph.zoomIn();
        } else {
            topology2DGraph.zoomIn();
        }
    }

    @FXML
    private void handleTopologyZoomOut() {
        if (topology3DButton.isSelected()) {
            topology3DGraph.zoomOut();
        } else {
            topology2DGraph.zoomOut();
        }
    }

    @FXML
    private void handleTopologyResetView() {
        if (topology3DButton.isSelected()) {
            topology3DGraph.resetCamera();
        } else {
            topology2DGraph.resetView();
        }
    }

    @FXML
    private void handleTopologyFit() {
        if (topology3DButton.isSelected()) {
            topology3DGraph.fitToView();
        } else {
            topology2DGraph.fitToScreen(
                    topologyGraphScrollPane.getViewportBounds().getWidth(),
                    topologyGraphScrollPane.getViewportBounds().getHeight());
        }
    }

    private Optional<NetworkTopologyGraph> topologyGraph() {
        return topologyGraphHost.getChildren().stream()
                .filter(NetworkTopologyGraph.class::isInstance)
                .map(NetworkTopologyGraph.class::cast)
                .findFirst();
    }

    @FXML
    private void handleTopologyMode2D() {
        if (!topology2DButton.isSelected()) {
            topology2DButton.setSelected(true);
        }
        topology3DButton.setSelected(false);
        String selectedIp = topology3DGraph.getSelectedIp();
        TopologyFlow selectedFlow = topology3DGraph.getSelectedFlow();
        IntrusionAlert selectedAlert = topology3DGraph.getSelectedAlert();
        topology3DGraph.setActive(false);
        topologyGraphScrollPane.setFitToWidth(false);
        topologyGraphScrollPane.setFitToHeight(false);
        topologyGraphHost.getChildren().setAll(topology2DGraph);
        topology2DGraph.restoreSelection(selectedIp, selectedFlow, selectedAlert);
        moduleStatusLabel.setText("Network Topology 2D view selected (filters and selection preserved).");
    }

    @FXML
    private void handleTopologyMode3D() {
        if (!topology3DButton.isSelected()) {
            topology3DButton.setSelected(true);
        }
        topology2DButton.setSelected(false);
        String selectedIp = topology2DGraph.getSelectedIp();
        TopologyFlow selectedFlow = topology2DGraph.getSelectedFlow();
        IntrusionAlert selectedAlert = topology2DGraph.getSelectedAlert();
        topologyGraphScrollPane.setFitToWidth(true);
        topologyGraphScrollPane.setFitToHeight(true);
        topologyGraphHost.getChildren().setAll(topology3DGraph);
        topology3DGraph.setActive(moduleTabs.getSelectionModel().getSelectedItem() == topologyTab);
        topology3DGraph.restoreSelection(selectedIp, selectedFlow, selectedAlert);
        moduleStatusLabel.setText("Sentinel Neural Planet 3D view selected (filters and selection preserved).");
    }

    private void handleTopologyAlertFocus(IntrusionAlert alert) {
        NeuralPlanetLayout.AttackPathAssessment assessment = null;
        if (topology3DButton.isSelected()) {
            assessment = topology3DGraph.assessAndFocusAlert(alert);
        } else {
            if (renderedTopologyViewState != null) {
                assessment = NeuralPlanetLayout.resolveAttackPath(renderedTopologyViewState.snapshot(), alert);
                topologyDataStatusLabel.setText(assessment.statusMessage());
            }
            topology2DGraph.focusAlert(alert);
        }
        showTopologyAlertDetails(alert, assessment);
    }

    private void showTopologyEndpointDetails(TopologyEndpoint endpoint) {
        topologyEndpointDetails.setText("IP Address: " + endpoint.ipAddress()
                + "\nMAC Address(es): " + (endpoint.macAddresses().isEmpty()
                        ? "N/A" : String.join(", ", endpoint.macAddresses()))
                + "\nPacket Count: " + endpoint.packetCount()
                + "\nByte Count: " + endpoint.byteCount()
                + "\nFirst Seen: " + TIMESTAMP_FORMAT.format(endpoint.firstSeen())
                + "\nLast Seen: " + TIMESTAMP_FORMAT.format(endpoint.lastSeen())
                + "\nDirected Flows: " + endpoint.connectionCount()
                + "\nRelated IPs: " + (endpoint.relatedIps().isEmpty()
                        ? "None" : String.join(", ", endpoint.relatedIps()))
                + "\nRelated Alerts: " + formatIds(endpoint.relatedAlertIds()));
        topologyFlowDetails.clear();
    }

    private void showTopologyGroupSelection(String group) {
        topologyEndpointDetails.clear();
        topologyFlowDetails.clear();
        if (group.isEmpty()) {
            moduleStatusLabel.setText("Select an endpoint or directed flow to inspect observed details.");
        } else {
            moduleStatusLabel.setText("Selected address group: " + group);
        }
    }

    private void showTopologyFlowDetails(TopologyFlow flow) {
        topologyFlowDetails.setText("Source IP: " + flow.sourceIp()
                + "\nDestination IP: " + flow.destinationIp()
                + "\nProtocol: " + flow.protocol()
                + "\nSource Port: " + optionalPort(flow.sourcePort())
                + "\nDestination Port: " + optionalPort(flow.destinationPort())
                + "\nPacket Count: " + flow.packetCount()
                + "\nByte Count: " + flow.byteCount()
                + "\nFirst Seen: " + TIMESTAMP_FORMAT.format(flow.firstSeen())
                + "\nLast Seen: " + TIMESTAMP_FORMAT.format(flow.lastSeen())
                + "\nRelated Alerts: " + formatIds(flow.relatedAlertIds()));
        topologyEndpointDetails.clear();
    }

    private void showTopologyAlertDetails(IntrusionAlert alert) {
        NeuralPlanetLayout.AttackPathAssessment assessment = renderedTopologyViewState == null
                ? null
                : NeuralPlanetLayout.resolveAttackPath(renderedTopologyViewState.snapshot(), alert);
        showTopologyAlertDetails(alert, assessment);
    }

    private void showTopologyAlertDetails(
            IntrusionAlert alert,
            NeuralPlanetLayout.AttackPathAssessment assessment) {
        String source = alert.sourceAddress().orElse("N/A");
        String destination = alert.destinationAddress().orElse("N/A");
        StringBuilder details = new StringBuilder();
        details.append("Rule Name: ").append(alert.ruleName()).append(" (").append(alert.ruleId()).append(")")
                .append("\nSeverity: ").append(alert.severity())
                .append("\nTimestamp: ").append(TIMESTAMP_FORMAT.format(alert.timestamp()))
                .append("\nStatus: ").append(alert.status())
                .append("\nRecorded Source IP: ").append(source)
                .append("\nRecorded Destination IP: ").append(destination)
                .append("\nDescription: ").append(alert.description())
                .append("\nEvidence: ").append(alert.evidence());
        if (assessment != null) {
            details.append("\nObserved Path: ").append(assessment.statusMessage());
        }
        topologyAlertDetails.setText(details.toString());
    }

    private static String formatIds(List<UUID> ids) {
        return ids.isEmpty() ? "None"
                : ids.stream().map(UUID::toString).collect(java.util.stream.Collectors.joining(", "));
    }

    private static String optionalPort(java.util.OptionalInt port) {
        return port.isPresent() ? Integer.toString(port.getAsInt()) : "N/A";
    }

    private static String portText(java.util.OptionalInt port) {
        return port.isPresent() ? ":" + port.getAsInt() : "";
    }

    private record TopologyViewState(
            NetworkTopologySnapshot snapshot,
            ForceDirectedTopologyLayout.Layout layout,
            NeuralPlanetLayout.PlanetLayout planetLayout) {
    }

    @FXML
    private void handleChangeAccountRole() {
        if (authenticationService == null) {
            showFailure("Account management unavailable: MySQL authentication is not configured.");
            return;
        }
        AccountSummary selected = accountsTable.getSelectionModel().getSelectedItem();
        UserRole role = accountRoleCombo.getValue();
        if (selected == null || role == null) {
            setStatus("Select an account and a role before applying a change.");
            return;
        }
        if (selected.role() == role) {
            setStatus("The selected account already has that role.");
            return;
        }
        Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION);
        confirmation.setTitle("Change account role");
        confirmation.setHeaderText("Assign " + role + " to " + selected.username() + "?");
        confirmation.setContentText("This changes access to protected operational functions.");
        if (confirmation.showAndWait().filter(button -> button == javafx.scene.control.ButtonType.OK).isEmpty()) {
            return;
        }
        execute("Updating account role...", () -> {
            authenticationService.changeRole(session, selected.id(), role);
            return selected.id();
        }, ignored -> {
            recordSystemEvent("ACCOUNT_ROLE_CHANGED", "Account role updated by an administrator");
            handleRefreshAccounts();
        }, "Unable to change account role");
    }

    @FXML
    private void handleToggleAccount() {
        if (authenticationService == null) {
            showFailure("Account management unavailable: MySQL authentication is not configured.");
            return;
        }
        AccountSummary selected = accountsTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            setStatus("Select an account before changing its enabled state.");
            return;
        }
        boolean enable = !selected.enabled();
        Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION);
        confirmation.setTitle(enable ? "Enable account" : "Disable account");
        confirmation.setHeaderText((enable ? "Enable " : "Disable ") + selected.username() + "?");
        confirmation.setContentText("Account access changes take effect on the next sign-in.");
        if (confirmation.showAndWait().filter(button -> button == javafx.scene.control.ButtonType.OK).isEmpty()) {
            return;
        }
        execute("Updating account state...", () -> {
            authenticationService.setAccountEnabled(session, selected.id(), enable);
            return selected.id();
        }, ignored -> {
            recordSystemEvent("ACCOUNT_STATE_CHANGED", "Account enabled state updated by an administrator");
            handleRefreshAccounts();
        }, "Unable to change account state");
    }

    public void shutdown() {
        closed = true;
        topologyFilterDebounce.stop();
        if (topology3DGraph != null) {
            topology3DGraph.shutdown();
        }
        queryExecutor.shutdownNow();
    }

    public void setDarkTheme(boolean darkTheme) {
        if (topology2DGraph != null) {
            topology2DGraph.setDarkTheme(darkTheme);
        }
        if (topology3DGraph != null) {
            topology3DGraph.setDarkTheme(darkTheme);
        }
    }

    private void applyReport(AnalyticsSnapshot report) {
        lastReport = report;
        ObservableList<PieChart.Data> severitySlices = FXCollections.observableArrayList();
        for (RiskLevel level : RiskLevel.values()) {
            long count = report.alertsBySeverity().getOrDefault(level, 0L);
            if (count > 0) {
                severitySlices.add(new PieChart.Data(level.name() + " (" + count + ")", count));
            }
        }
        severityChart.setData(severitySlices);

        XYChart.Series<String, Number> dailyTrend = new XYChart.Series<>();
        report.alertTrend().stream()
                .sorted(java.util.Comparator.comparing(AnalyticsSnapshot.TimeBucketCount::bucketStart))
                .forEach(bucket -> dailyTrend.getData().add(new XYChart.Data<>(
                        bucket.bucketStart().atZone(ZoneId.systemDefault()).toLocalDate().toString(),
                        bucket.alertCount())));
        alertTrendChart.getData().setAll(dailyTrend);

        List<AnalyticsRow> rows = new ArrayList<>();
        rows.add(new AnalyticsRow("Parsed packets · offline", "All matching PCAP imports", report.offlineRecords()));
        rows.add(new AnalyticsRow("Parsed packets · live", "All matching live sessions", report.liveRecords()));
        rows.add(new AnalyticsRow("Total alerts", "All matching persisted alerts", report.totalAlerts()));
        for (RiskLevel level : RiskLevel.values()) {
            rows.add(new AnalyticsRow("Alerts by severity", level.name(),
                    report.alertsBySeverity().getOrDefault(level, 0L)));
        }
        for (Map.Entry<String, Long> entry : report.alertsByRule().entrySet()) {
            rows.add(new AnalyticsRow("Alerts by detection rule", entry.getKey(), entry.getValue()));
        }
        for (AnalyticsSnapshot.SourceCount source : report.topSources()) {
            rows.add(new AnalyticsRow("Top alert source IP", source.sourceAddress(), source.alertCount()));
        }
        for (AnalyticsSnapshot.TimeBucketCount bucket : report.alertTrend()) {
            rows.add(new AnalyticsRow("Daily alert trend",
                    TIMESTAMP_FORMAT.format(bucket.bucketStart()), bucket.alertCount()));
        }
        reportRows.setAll(rows);
        reportTotalsLabel.setText(report.totalAlerts() + " alerts · "
                + (report.offlineRecords() + report.liveRecords()) + " parsed packets");
        setStatus("Report loaded from stored records.");
    }

    private <T> void execute(
            String loadingMessage,
            CheckedSupplier<T> operation,
            Consumer<T> onSuccess,
            String failurePrefix) {
        if (closed) {
            return;
        }
        setStatus(loadingMessage);
        Task<T> task = new Task<>() {
            @Override
            protected T call() throws Exception {
                return operation.get();
            }
        };
        task.setOnSucceeded(event -> {
            if (!closed) {
                onSuccess.accept(task.getValue());
            }
        });
        task.setOnFailed(event -> {
            if (!closed) {
                Throwable failure = task.getException();
                String message = failure == null ? "Unknown error" : failure.getMessage();
                setStatus(failurePrefix + ": " + Objects.requireNonNullElse(message, "Unknown error"));
                LOGGER.error("{} for user '{}'", failurePrefix, session.isAuthenticated()
                        ? session.currentUser().username() : "signed-out", failure);
            }
        });
        queryExecutor.execute(task);
    }

    private void setStatus(String message) {
        moduleStatusLabel.setText(message);
    }

    private void showFailure(String message) {
        setStatus(message);
        LOGGER.warn("Operational module request could not be started: {}", message);
    }

    private void recordSystemEvent(String eventType, String description) {
        if (systemLogService == null || closed) {
            return;
        }
        queryExecutor.execute(() -> {
            try {
                systemLogService.record(
                        Optional.of(session.currentUser().username()),
                        eventType,
                        SystemLogSeverity.INFO,
                        description,
                        true);
            } catch (PersistenceException | AuthorizationException exception) {
                LOGGER.warn("Unable to persist operational event '{}'", eventType, exception);
            }
        });
    }

    private static Optional<Instant> dateStart(LocalDate date) {
        return Optional.ofNullable(date).map(value -> value.atStartOfDay(ZoneId.systemDefault()).toInstant());
    }

    private static Optional<Instant> dateEnd(LocalDate date) {
        return Optional.ofNullable(date).map(value ->
                value.plusDays(1).atStartOfDay(ZoneId.systemDefault()).toInstant().minusNanos(1));
    }

    @FunctionalInterface
    private interface CheckedSupplier<T> {
        T get() throws Exception;
    }

    private record AnalyticsRow(String category, String key, long count) {
    }
}
