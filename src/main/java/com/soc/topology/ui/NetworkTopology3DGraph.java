package com.soc.topology.ui;

import com.soc.model.IntrusionAlert;
import com.soc.topology.ForceDirectedTopologyLayout;
import com.soc.topology.NetworkTopologySnapshot;
import com.soc.topology.TopologyEndpoint;
import com.soc.topology.TopologyFlow;
import javafx.animation.AnimationTimer;
import javafx.animation.Interpolator;
import javafx.animation.KeyFrame;
import javafx.animation.KeyValue;
import javafx.animation.Timeline;
import javafx.geometry.Insets;
import javafx.geometry.Point2D;
import javafx.geometry.Point3D;
import javafx.geometry.Pos;
import javafx.scene.AmbientLight;
import javafx.scene.Cursor;
import javafx.scene.Group;
import javafx.scene.Node;
import javafx.scene.PerspectiveCamera;
import javafx.scene.PointLight;
import javafx.scene.SceneAntialiasing;
import javafx.scene.SubScene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.Tooltip;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.scene.input.ScrollEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Pane;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.paint.PhongMaterial;
import javafx.scene.shape.Circle;
import javafx.scene.shape.CullFace;
import javafx.scene.shape.MeshView;
import javafx.scene.shape.Rectangle;
import javafx.scene.shape.Sphere;
import javafx.scene.shape.TriangleMesh;
import javafx.scene.transform.Rotate;
import javafx.scene.transform.Translate;
import javafx.util.Duration;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Sentinel Neural Planet 3D topology visualization rendered with JavaFX 3D and an upright 2D HUD overlay.
 */
public final class NetworkTopology3DGraph extends StackPane {
    private static final double DEFAULT_ROTATE_X = -18.0;
    private static final double DEFAULT_ROTATE_Y = -28.0;
    private static final double DEFAULT_CAMERA_DISTANCE = -820.0;
    private static final double MIN_CAMERA_DISTANCE = -1480.0;
    private static final double MAX_CAMERA_DISTANCE = -360.0;
    private static final int MAX_ANIMATED_NORMAL_PULSES = 28;
    private static final int MAX_VISIBLE_HUD_LABELS = 20;

    private static final Color NORMAL_COLOR = Color.web("#3B82F6");
    private static final Color ACTIVE_COLOR = Color.web("#22D3EE");
    private static final Color PROTECTED_COLOR = Color.web("#8B5CF6");
    private static final Color ALERT_SOURCE_COLOR = Color.web("#F97316");
    private static final Color ALERT_DEST_COLOR = Color.web("#EF4444");
    private static final Color SELECTED_COLOR = Color.web("#E0F2FE");
    private static final Color NORMAL_EDGE_COLOR = Color.web("#38BDF8");
    private static final Color ALERT_EDGE_COLOR = Color.web("#F43F5E");
    private static final Color SELECTED_EDGE_COLOR = Color.web("#60A5FA");
    private static final Color DIMMED_COLOR = Color.web("#334155");

    private final Group world = new Group();
    private final Group planetRig = new Group();
    private final Group flowsGroup = new Group();
    private final Group nodesGroup = new Group();
    private final Group pulsesGroup = new Group();
    private final Group markersGroup = new Group();

    private final PerspectiveCamera camera = new PerspectiveCamera(true);
    private final Rotate rotateX = new Rotate(DEFAULT_ROTATE_X, Rotate.X_AXIS);
    private final Rotate rotateY = new Rotate(DEFAULT_ROTATE_Y, Rotate.Y_AXIS);
    private final Translate cameraPan = new Translate(0, 0, 0);
    private final Translate cameraZoom = new Translate(0, 0, DEFAULT_CAMERA_DISTANCE);
    private final SubScene subScene;
    private final Pane labelOverlay = new Pane();
    private final VBox legendCard = new VBox(5);
    private final VBox legendBody = new VBox(4);
    private final Label attackPathBanner = new Label();
    private final Label emptyStateLabel = new Label();
    private final ToggleButton autoOrbitButton = new ToggleButton("Auto-orbit");

    private final Consumer<TopologyEndpoint> endpointSelection;
    private final Consumer<TopologyFlow> flowSelection;
    private final Consumer<IntrusionAlert> alertSelection;
    private Consumer<String> statusMessageConsumer = message -> {};

    private final Map<String, NodeVisual> endpointVisuals = new LinkedHashMap<>();
    private final Map<TopologyFlow, FlowVisual> flowVisuals = new LinkedHashMap<>();
    private final List<FlowPulse> activePulses = new ArrayList<>();
    private final List<Label> labelPool = new ArrayList<>();

    private final TriangleMesh coneMesh = NeuralMeshFactory.createConeMesh(3.6, 10.5, 8);
    private final TriangleMesh ringMesh = NeuralMeshFactory.createTorusMesh(1.0, 0.14, 32, 6);

    // Reusable PhongMaterials to minimize GPU state churn
    private final PhongMaterial normalNodeMat = createGlowMaterial(NORMAL_COLOR, Color.web("#93C5FD"));
    private final PhongMaterial activeNodeMat = createGlowMaterial(ACTIVE_COLOR, Color.web("#A5F3FC"));
    private final PhongMaterial protectedNodeMat = createGlowMaterial(PROTECTED_COLOR, Color.web("#DDD6FE"));
    private final PhongMaterial alertSourceMat = createGlowMaterial(ALERT_SOURCE_COLOR, Color.web("#FED7AA"));
    private final PhongMaterial alertDestMat = createGlowMaterial(ALERT_DEST_COLOR, Color.web("#FECACA"));
    private final PhongMaterial selectedNodeMat = createGlowMaterial(Color.web("#38BDF8"), Color.WHITE);
    private final PhongMaterial dimmedNodeMat = createFlatMaterial(Color.web("#1E293B"));

    private final PhongMaterial normalAuraMat = createTranslucentMaterial(Color.web("#38BDF8", 0.22));
    private final PhongMaterial protectedAuraMat = createTranslucentMaterial(Color.web("#A78BFA", 0.22));
    private final PhongMaterial alertSourceAuraMat = createTranslucentMaterial(Color.web("#F97316", 0.34));
    private final PhongMaterial alertDestAuraMat = createTranslucentMaterial(Color.web("#EF4444", 0.38));
    private final PhongMaterial selectedAuraMat = createTranslucentMaterial(Color.web("#E0F2FE", 0.40));

    private final PhongMaterial normalEdgeMat = createFlatMaterial(NORMAL_EDGE_COLOR);
    private final PhongMaterial alertEdgeMat = createGlowMaterial(ALERT_EDGE_COLOR, Color.web("#FDA4AF"));
    private final PhongMaterial selectedEdgeMat = createGlowMaterial(SELECTED_EDGE_COLOR, Color.WHITE);
    private final PhongMaterial dimmedEdgeMat = createFlatMaterial(DIMMED_COLOR);

    private final PhongMaterial normalPulseMat = createGlowMaterial(Color.web("#67E8F9"), Color.WHITE);
    private final PhongMaterial alertPulseMat = createGlowMaterial(Color.web("#FB7185"), Color.web("#FEF08A"));
    private final PhongMaterial selectionRingMat = createGlowMaterial(SELECTED_COLOR, Color.WHITE);
    private final PhongMaterial alertSourceRingMat = createGlowMaterial(ALERT_SOURCE_COLOR, Color.web("#FDE68A"));
    private final PhongMaterial alertDestRingMat = createGlowMaterial(ALERT_DEST_COLOR, Color.WHITE);

    private final MeshView primarySelectionRing = new MeshView(ringMesh);
    private final MeshView alertSourceRing = new MeshView(ringMesh);
    private final MeshView alertDestRing = new MeshView(ringMesh);

    private final NeuralPlanetLayout planetLayoutEngine = new NeuralPlanetLayout();
    private NetworkTopologySnapshot snapshot;
    private NeuralPlanetLayout.PlanetLayout planetLayout;
    private NeuralPlanetLayout.AttackPathAssessment currentAttackPath;

    private String selectedIp;
    private String hoveredIp;
    private TopologyFlow selectedFlow;
    private IntrusionAlert selectedAlert;
    private boolean darkTheme;
    private boolean active = true;
    private boolean dragging;
    private boolean dragMoved;
    private double dragX;
    private double dragY;
    private double cameraDistance = DEFAULT_CAMERA_DISTANCE;
    private Timeline cameraAnimation;
    private long lastFrameNanos;
    private long lastHudRefreshNanos;

    private final AnimationTimer animationTimer = new AnimationTimer() {
        @Override
        public void handle(long now) {
            if (!active || getScene() == null || !isVisible()) {
                return;
            }
            if (lastFrameNanos == 0L) {
                lastFrameNanos = now;
                return;
            }
            double dt = Math.min(0.05, (now - lastFrameNanos) / 1_000_000_000.0);
            lastFrameNanos = now;

            boolean idleOrbitAllowed = autoOrbitButton.isSelected()
                    && !dragging
                    && hoveredIp == null
                    && selectedIp == null
                    && selectedFlow == null
                    && selectedAlert == null
                    && (cameraAnimation == null || cameraAnimation.getStatus() != Timeline.Status.RUNNING);
            if (idleOrbitAllowed) {
                rotateY.setAngle(normalizeAngle(rotateY.getAngle() + dt * 4.5));
            }

            // Animate signal pulses along Bezier curves
            for (FlowPulse pulse : activePulses) {
                if (!pulse.sphere.isVisible()) {
                    continue;
                }
                pulse.progress += dt * pulse.speed;
                if (pulse.progress > 1.0) {
                    pulse.progress -= 1.0;
                }
                Point3D pos = pulse.curve.evaluate(pulse.progress);
                pulse.sphere.setTranslateX(pos.getX());
                pulse.sphere.setTranslateY(pos.getY());
                pulse.sphere.setTranslateZ(pos.getZ());
            }

            // Subtle breathing pulse on alert rings
            double pulseWave = 1.0 + 0.14 * Math.sin(now / 160_000_000.0);
            if (alertSourceRing.isVisible()) {
                double base = alertSourceRing.getUserData() instanceof Double d ? d : 16.0;
                alertSourceRing.setScaleX(base * pulseWave);
                alertSourceRing.setScaleY(base * pulseWave);
                alertSourceRing.setScaleZ(base * pulseWave);
            }
            if (alertDestRing.isVisible()) {
                double base = alertDestRing.getUserData() instanceof Double d ? d : 16.0;
                alertDestRing.setScaleX(base * pulseWave);
                alertDestRing.setScaleY(base * pulseWave);
                alertDestRing.setScaleZ(base * pulseWave);
            }
            for (NodeVisual visual : endpointVisuals.values()) {
                if (visual.alertBeacon && visual.aura != null) {
                    double s = 1.0 + 0.16 * Math.sin(now / 210_000_000.0);
                    visual.aura.setScaleX(s);
                    visual.aura.setScaleY(s);
                    visual.aura.setScaleZ(s);
                }
            }

            if (now - lastHudRefreshNanos > 32_000_000L) {
                lastHudRefreshNanos = now;
                updateHudLabels();
            }
        }
    };

    public NetworkTopology3DGraph(
            Consumer<TopologyEndpoint> endpointSelection,
            Consumer<TopologyFlow> flowSelection,
            Consumer<IntrusionAlert> alertSelection) {
        this.endpointSelection = Objects.requireNonNull(endpointSelection, "endpointSelection");
        this.flowSelection = Objects.requireNonNull(flowSelection, "flowSelection");
        this.alertSelection = Objects.requireNonNull(alertSelection, "alertSelection");

        subScene = new SubScene(world, 960, 540, true, SceneAntialiasing.BALANCED);
        subScene.setFill(Color.TRANSPARENT);
        subScene.widthProperty().bind(widthProperty());
        subScene.heightProperty().bind(heightProperty());

        setMinSize(520, 420);
        setPrefSize(960, 560);
        applyCanvasStyle();

        buildWorld();
        configureCamera();
        configureOverlayHud();
        getChildren().addAll(subScene, labelOverlay, legendCard, attackPathBanner, emptyStateLabel, buildBottomRightControls());
        StackPane.setAlignment(legendCard, Pos.BOTTOM_LEFT);
        StackPane.setMargin(legendCard, new Insets(12));
        StackPane.setAlignment(attackPathBanner, Pos.TOP_CENTER);
        StackPane.setMargin(attackPathBanner, new Insets(12, 16, 0, 16));
        StackPane.setAlignment(emptyStateLabel, Pos.CENTER);

        installMouseInteraction();
        sceneProperty().addListener((obs, oldScene, newScene) -> updateAnimationState());
        visibleProperty().addListener((obs, oldVisible, newVisible) -> updateAnimationState());
        widthProperty().addListener((obs, oldW, newW) -> updateHudLabels());
        heightProperty().addListener((obs, oldH, newH) -> updateHudLabels());
    }

    public void setStatusMessageConsumer(Consumer<String> consumer) {
        this.statusMessageConsumer = consumer == null ? message -> {} : consumer;
    }

    public void setSnapshot(
            NetworkTopologySnapshot snapshot,
            ForceDirectedTopologyLayout.Layout ignoredLegacyLayout) {
        Objects.requireNonNull(snapshot, "snapshot");
        setSnapshot(snapshot, planetLayoutEngine.calculate(snapshot));
    }

    public void setSnapshot(
            NetworkTopologySnapshot snapshot,
            NeuralPlanetLayout.PlanetLayout planetLayout) {
        this.snapshot = Objects.requireNonNull(snapshot, "snapshot");
        this.planetLayout = Objects.requireNonNull(planetLayout, "planetLayout");

        if (selectedIp != null && snapshot.endpoints().stream()
                .noneMatch(endpoint -> endpoint.ipAddress().equals(selectedIp))) {
            selectedIp = null;
        }
        if (selectedFlow != null && !snapshot.flows().contains(selectedFlow)) {
            selectedFlow = null;
        }
        if (selectedAlert != null) {
            IntrusionAlert matched = snapshot.alerts().stream()
                    .filter(alert -> alert.id().equals(selectedAlert.id()))
                    .findFirst()
                    .orElse(null);
            selectedAlert = matched;
        }
        currentAttackPath = selectedAlert == null
                ? null
                : NeuralPlanetLayout.resolveAttackPath(snapshot, selectedAlert);

        renderPlanetGraph();
        updateHudLabels();
    }

    public void setDarkTheme(boolean darkTheme) {
        this.darkTheme = darkTheme;
        applyCanvasStyle();
        updateHudLabels();
    }

    public void setActive(boolean active) {
        this.active = active;
        updateAnimationState();
    }

    public void shutdown() {
        active = false;
        animationTimer.stop();
        if (cameraAnimation != null) {
            cameraAnimation.stop();
        }
    }

    public void resetCamera() {
        animateCamera(DEFAULT_ROTATE_X, DEFAULT_ROTATE_Y, 0, 0, DEFAULT_CAMERA_DISTANCE);
    }

    public void fitToView() {
        double radius = planetLayout == null ? 300.0 : Math.max(240.0, planetLayout.boundingRadius());
        double fitDistance = -Math.max(540.0, Math.min(1260.0, radius * 2.55));
        animateCamera(DEFAULT_ROTATE_X, rotateY.getAngle(), 0, 0, fitDistance);
    }

    public void zoomIn() {
        setCameraDistance(Math.min(MAX_CAMERA_DISTANCE, cameraDistance + 95));
    }

    public void zoomOut() {
        setCameraDistance(Math.max(MIN_CAMERA_DISTANCE, cameraDistance - 95));
    }

    public void focusAlert(IntrusionAlert alert) {
        assessAndFocusAlert(alert);
    }

    public NeuralPlanetLayout.AttackPathAssessment assessAndFocusAlert(IntrusionAlert alert) {
        if (snapshot == null || alert == null) {
            return null;
        }
        selectedAlert = alert;
        selectedIp = null;
        selectedFlow = null;
        NeuralPlanetLayout.AttackPathAssessment assessment = NeuralPlanetLayout.resolveAttackPath(snapshot, alert);
        currentAttackPath = assessment;
        if (assessment.correlatedFlows().size() == 1) {
            selectedFlow = assessment.correlatedFlows().get(0);
        }

        updateSelectionStyles();
        updateAttackPathBanner();
        statusMessageConsumer.accept(assessment.statusMessage());

        if (planetLayout != null) {
            Point3D srcPos = assessment.sourceIp().map(planetLayout.nodePositions()::get).orElse(null);
            Point3D dstPos = assessment.destinationIp().map(planetLayout.nodePositions()::get).orElse(null);
            if (srcPos != null && dstPos != null) {
                Point3D focusDir = srcPos.midpoint(dstPos);
                if (focusDir.magnitude() < 1e-3) {
                    focusDir = srcPos;
                }
                double span = srcPos.distance(dstPos);
                double targetDist = -Math.max(500.0, Math.min(960.0, 440.0 + span * 1.15));
                focusCameraTowardPoint(focusDir, targetDist);
            } else if (srcPos != null) {
                focusCameraTowardPoint(srcPos, -560.0);
            } else if (dstPos != null) {
                focusCameraTowardPoint(dstPos, -560.0);
            }
        }
        updateHudLabels();
        return assessment;
    }

    public void focusEndpoint(String ipAddress) {
        if (snapshot == null || planetLayout == null || ipAddress == null || ipAddress.isBlank()) {
            return;
        }
        String trimmed = ipAddress.trim();
        TopologyEndpoint endpoint = snapshot.endpoints().stream()
                .filter(value -> value.ipAddress().equalsIgnoreCase(trimmed))
                .findFirst()
                .orElse(null);
        if (endpoint == null) {
            statusMessageConsumer.accept("Endpoint '" + trimmed + "' was not found in the current filtered sample.");
            return;
        }
        selectedIp = endpoint.ipAddress();
        selectedAlert = null;
        selectedFlow = null;
        currentAttackPath = null;
        updateSelectionStyles();
        updateAttackPathBanner();
        endpointSelection.accept(endpoint);

        Point3D point = planetLayout.nodePositions().get(endpoint.ipAddress());
        if (point != null) {
            focusCameraTowardPoint(point, -540.0);
        }
        updateHudLabels();
    }

    public void clearSelection() {
        selectedIp = null;
        selectedFlow = null;
        selectedAlert = null;
        currentAttackPath = null;
        updateSelectionStyles();
        updateAttackPathBanner();
        updateHudLabels();
    }

    public String getSelectedIp() {
        return selectedIp;
    }

    public TopologyFlow getSelectedFlow() {
        return selectedFlow;
    }

    public IntrusionAlert getSelectedAlert() {
        return selectedAlert;
    }

    public void restoreSelection(String ip, TopologyFlow flow, IntrusionAlert alert) {
        selectedIp = ip;
        selectedFlow = flow;
        selectedAlert = alert;
        currentAttackPath = (snapshot != null && alert != null)
                ? NeuralPlanetLayout.resolveAttackPath(snapshot, alert)
                : null;
        if (snapshot != null) {
            updateSelectionStyles();
            updateAttackPathBanner();
            updateHudLabels();
        }
    }

    private void buildWorld() {
        world.getChildren().addAll(planetRig, flowsGroup, nodesGroup, pulsesGroup, markersGroup);
        world.getTransforms().addAll(rotateX, rotateY);

        // Deep-space subtle starfield (1 draw call)
        MeshView stars = new MeshView(NeuralMeshFactory.createStarfieldMesh(110, 680, 1080));
        stars.setMaterial(createGlowMaterial(Color.web("#93C5FD", 0.55), Color.web("#E0F2FE", 0.55)));
        stars.setCullFace(CullFace.NONE);
        stars.setMouseTransparent(true);

        // Central digital planet core sphere
        Sphere planetCore = new Sphere(NeuralPlanetLayout.PLANET_CORE_RADIUS, 36);
        PhongMaterial coreMat = new PhongMaterial(Color.web("#071426"));
        coreMat.setSpecularColor(Color.web("#1D4ED8"));
        coreMat.setSpecularPower(22);
        planetCore.setMaterial(coreMat);
        planetCore.setMouseTransparent(true);

        // Planet latitude/longitude wireframe lattice (1 draw call)
        MeshView wireframe = new MeshView(
                NeuralMeshFactory.createPlanetWireframeMesh(
                        NeuralPlanetLayout.PLANET_CORE_RADIUS + 4.5, 9, 14, 44, 0.55));
        PhongMaterial wireMat = createGlowMaterial(Color.web("#1E40AF", 0.65), Color.web("#38BDF8", 0.85));
        wireframe.setMaterial(wireMat);
        wireframe.setCullFace(CullFace.NONE);
        wireframe.setMouseTransparent(true);

        // Three subtle tilted orbital rings
        MeshView orbit1 = createOrbitRing(198, 0.65, 96, Color.web("#0EA5E9", 0.42), 16, 0, 24);
        MeshView orbit2 = createOrbitRing(252, 0.65, 108, Color.web("#6366F1", 0.36), -22, 18, -14);
        MeshView orbit3 = createOrbitRing(304, 0.55, 116, Color.web("#38BDF8", 0.30), 10, -28, 36);

        // Balanced SOC lighting
        AmbientLight ambient = new AmbientLight(Color.rgb(110, 145, 200, 0.52));
        PointLight keyLight = new PointLight(Color.web("#E0F2FE"));
        keyLight.setTranslateX(420);
        keyLight.setTranslateY(-360);
        keyLight.setTranslateZ(-680);

        PointLight rimLight = new PointLight(Color.web("#6366F1"));
        rimLight.setTranslateX(-520);
        rimLight.setTranslateY(300);
        rimLight.setTranslateZ(460);

        PointLight coreLight = new PointLight(Color.web("#38BDF8"));
        coreLight.setTranslateX(0);
        coreLight.setTranslateY(0);
        coreLight.setTranslateZ(0);

        planetRig.getChildren().addAll(stars, planetCore, wireframe, orbit1, orbit2, orbit3);
        world.getChildren().addAll(ambient, keyLight, rimLight, coreLight);

        configureMarkerRing(primarySelectionRing, selectionRingMat);
        configureMarkerRing(alertSourceRing, alertSourceRingMat);
        configureMarkerRing(alertDestRing, alertDestRingMat);
        markersGroup.getChildren().addAll(primarySelectionRing, alertSourceRing, alertDestRing);
    }

    private MeshView createOrbitRing(
            double radius,
            double thickness,
            int segments,
            Color color,
            double rx,
            double ry,
            double rz) {
        MeshView ring = new MeshView(NeuralMeshFactory.createTorusMesh(radius, thickness, segments, 6));
        ring.setMaterial(createGlowMaterial(color, Color.web("#BAE6FD", 0.45)));
        ring.setCullFace(CullFace.NONE);
        ring.setMouseTransparent(true);
        ring.getTransforms().addAll(
                new Rotate(rx, Rotate.X_AXIS),
                new Rotate(ry, Rotate.Y_AXIS),
                new Rotate(rz, Rotate.Z_AXIS));
        return ring;
    }

    private void configureMarkerRing(MeshView ring, PhongMaterial material) {
        ring.setMaterial(material);
        ring.setCullFace(CullFace.NONE);
        ring.setMouseTransparent(true);
        ring.setVisible(false);
        ring.getTransforms().add(new Rotate(65, Rotate.X_AXIS));
    }

    private void configureCamera() {
        camera.setFieldOfView(38);
        camera.setNearClip(1.0);
        camera.setFarClip(5000.0);
        camera.getTransforms().addAll(cameraPan, cameraZoom);
        subScene.setCamera(camera);
    }

    private void configureOverlayHud() {
        labelOverlay.setMouseTransparent(true);
        labelOverlay.setPickOnBounds(false);

        // Legend card
        legendCard.setMaxSize(USE_PREF_SIZE, USE_PREF_SIZE);
        legendCard.setStyle("-fx-background-color: rgba(10, 19, 38, 0.84);"
                + "-fx-border-color: rgba(56, 189, 248, 0.28);"
                + "-fx-border-radius: 8; -fx-background-radius: 8; -fx-padding: 8 10;");

        Button legendToggle = new Button("Legend ▾");
        legendToggle.setStyle("-fx-background-color: transparent; -fx-text-fill: #E2E8F0;"
                + "-fx-font-size: 11px; -fx-font-weight: bold; -fx-padding: 0 2; -fx-cursor: hand;");
        legendToggle.setOnAction(event -> {
            boolean show = !legendBody.isVisible();
            legendBody.setVisible(show);
            legendBody.setManaged(show);
            legendToggle.setText(show ? "Legend ▾" : "Legend ▸");
        });

        legendBody.getChildren().addAll(
                legendDotRow(NORMAL_COLOR, "Normal Endpoint"),
                legendDotRow(ACTIVE_COLOR, "Active Endpoint"),
                legendDotRow(PROTECTED_COLOR, "Protected Asset (Private)"),
                legendDotRow(ALERT_SOURCE_COLOR, "Alert Source"),
                legendDotRow(ALERT_DEST_COLOR, "Alert Destination"),
                legendDotRow(SELECTED_COLOR, "Selected Ring"),
                legendLineRow(NORMAL_EDGE_COLOR, "Normal Directed Flow"),
                legendLineRow(ALERT_EDGE_COLOR, "Alert / Attack Path Flow"));
        legendCard.getChildren().addAll(legendToggle, legendBody);

        // Attack Path notice banner
        attackPathBanner.setVisible(false);
        attackPathBanner.setManaged(false);
        attackPathBanner.setMouseTransparent(true);
        attackPathBanner.setWrapText(true);
        attackPathBanner.setMaxWidth(620);

        // Empty state message
        emptyStateLabel.setVisible(false);
        emptyStateLabel.setManaged(false);
        emptyStateLabel.setMouseTransparent(true);
        emptyStateLabel.setStyle("-fx-background-color: rgba(10, 19, 38, 0.82);"
                + "-fx-text-fill: #CBD5E1; -fx-font-size: 13px; -fx-font-weight: bold;"
                + "-fx-padding: 10 16; -fx-background-radius: 8;"
                + "-fx-border-color: rgba(56, 189, 248, 0.3); -fx-border-radius: 8;");
    }

    private HBox buildBottomRightControls() {
        autoOrbitButton.setSelected(true);
        autoOrbitButton.setStyle("-fx-background-color: rgba(15, 28, 54, 0.85);"
                + "-fx-text-fill: #BAE6FD; -fx-font-size: 10.5px; -fx-font-weight: bold;"
                + "-fx-border-color: rgba(56, 189, 248, 0.35); -fx-border-radius: 6;"
                + "-fx-background-radius: 6; -fx-padding: 4 9; -fx-cursor: hand;");
        autoOrbitButton.selectedProperty().addListener((obs, o, selected) ->
                autoOrbitButton.setText(selected ? "Auto-orbit: ON" : "Auto-orbit: OFF"));
        autoOrbitButton.setText("Auto-orbit: ON");

        Label hint = new Label("Drag: Orbit · Right-Drag: Pan · Scroll: Zoom · Double-click: Reset");
        hint.setStyle("-fx-text-fill: rgba(203, 213, 225, 0.78); -fx-font-size: 10.5px;");
        hint.setMouseTransparent(true);

        HBox box = new HBox(8, hint, autoOrbitButton);
        box.setAlignment(Pos.CENTER_RIGHT);
        box.setMaxSize(USE_PREF_SIZE, USE_PREF_SIZE);
        box.setPickOnBounds(false);
        StackPane.setAlignment(box, Pos.BOTTOM_RIGHT);
        StackPane.setMargin(box, new Insets(12));
        return box;
    }

    private HBox legendDotRow(Color color, String text) {
        Circle dot = new Circle(4.5, color);
        dot.setStroke(Color.rgb(255, 255, 255, 0.45));
        dot.setStrokeWidth(0.7);
        Label label = new Label(text);
        label.setStyle("-fx-text-fill: #CBD5E1; -fx-font-size: 10.5px;");
        HBox row = new HBox(7, dot, label);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    private HBox legendLineRow(Color color, String text) {
        Rectangle line = new Rectangle(12, 2.5, color);
        line.setArcWidth(2);
        line.setArcHeight(2);
        Label label = new Label(text);
        label.setStyle("-fx-text-fill: #CBD5E1; -fx-font-size: 10.5px;");
        HBox row = new HBox(7, line, label);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    private void installMouseInteraction() {
        subScene.setOnMousePressed(event -> {
            dragging = true;
            dragMoved = false;
            dragX = event.getSceneX();
            dragY = event.getSceneY();
            stopCameraAnimation();
        });

        subScene.setOnMouseDragged(event -> {
            double dx = event.getSceneX() - dragX;
            double dy = event.getSceneY() - dragY;
            if (Math.hypot(dx, dy) > 2.0) {
                dragMoved = true;
            }
            if (event.isPrimaryButtonDown() && !event.isShiftDown()) {
                rotateY.setAngle(normalizeAngle(rotateY.getAngle() + dx * 0.35));
                rotateX.setAngle(clamp(rotateX.getAngle() - dy * 0.35, -85.0, 85.0));
                setCursor(Cursor.CLOSED_HAND);
            } else if (event.isSecondaryButtonDown()
                    || event.isMiddleButtonDown()
                    || (event.isPrimaryButtonDown() && event.isShiftDown())) {
                double panScale = Math.abs(cameraDistance) / 780.0;
                cameraPan.setX(cameraPan.getX() - dx * panScale);
                cameraPan.setY(cameraPan.getY() - dy * panScale);
                setCursor(Cursor.MOVE);
            }
            dragX = event.getSceneX();
            dragY = event.getSceneY();
            updateHudLabels();
        });

        subScene.setOnMouseReleased(event -> {
            dragging = false;
            setCursor(Cursor.DEFAULT);
        });

        subScene.setOnMouseClicked(event -> {
            if (dragMoved) {
                return;
            }
            if (event.getButton() == MouseButton.PRIMARY && event.getClickCount() == 2
                    && event.getTarget() == subScene) {
                resetCamera();
                return;
            }
            if (event.getTarget() == subScene && event.getButton() == MouseButton.PRIMARY) {
                clearSelection();
            }
        });

        subScene.setOnScroll(this::handleScrollZoom);
    }

    private void handleScrollZoom(ScrollEvent event) {
        stopCameraAnimation();
        double delta = event.getDeltaY() > 0 ? 75.0 : -75.0;
        setCameraDistance(clamp(cameraDistance + delta, MIN_CAMERA_DISTANCE, MAX_CAMERA_DISTANCE));
        event.consume();
    }

    private void renderPlanetGraph() {
        flowsGroup.getChildren().clear();
        nodesGroup.getChildren().clear();
        pulsesGroup.getChildren().clear();
        endpointVisuals.clear();
        flowVisuals.clear();
        activePulses.clear();
        primarySelectionRing.setVisible(false);
        alertSourceRing.setVisible(false);
        alertDestRing.setVisible(false);

        if (snapshot == null || snapshot.endpoints().isEmpty() || planetLayout == null) {
            emptyStateLabel.setText("No observed IP-to-IP traffic matches these filters.");
            emptyStateLabel.setVisible(true);
            emptyStateLabel.setManaged(true);
            updateAttackPathBanner();
            return;
        }
        emptyStateLabel.setVisible(false);
        emptyStateLabel.setManaged(false);

        // Render flows first (behind/between nodes)
        int normalPulseBudget = 0;
        List<TopologyFlow> orderedFlows = new ArrayList<>(snapshot.flows());
        orderedFlows.sort(Comparator.comparing((TopologyFlow flow) -> flow.relatedAlertIds().isEmpty()));

        for (TopologyFlow flow : orderedFlows) {
            NeuralPlanetLayout.CubicBezier3D curve = planetLayout.flowCurves().get(flow);
            if (curve == null) {
                continue;
            }
            boolean hasAlert = !flow.relatedAlertIds().isEmpty();
            double tubeRadius = hasAlert ? 1.85 : Math.min(2.1, 0.95 + Math.log1p(flow.packetCount()) * 0.22);
            MeshView tube = new MeshView(NeuralMeshFactory.createBezierTubeMesh(curve, tubeRadius, 16, 6));
            tube.setCullFace(CullFace.NONE);
            tube.setMaterial(hasAlert ? alertEdgeMat : normalEdgeMat);
            tube.setCursor(Cursor.HAND);
            tube.setOnMouseClicked(event -> selectFlow(flow, event));

            // Directional arrowhead cone near destination end
            MeshView cone = new MeshView(coneMesh);
            cone.setMaterial(hasAlert ? alertEdgeMat : normalEdgeMat);
            cone.setMouseTransparent(true);
            Point3D tipBase = curve.evaluate(0.92);
            Point3D tangent = curve.tangent(0.92);
            cone.setTranslateX(tipBase.getX());
            cone.setTranslateY(tipBase.getY());
            cone.setTranslateZ(tipBase.getZ());
            alignYNodeToVector(cone, tangent);

            Tooltip.install(tube, new Tooltip(flow.sourceIp() + portText(flow.sourcePort())
                    + " → " + flow.destinationIp() + portText(flow.destinationPort())
                    + "\n" + flow.protocol() + " · " + flow.packetCount() + " packets · " + flow.byteCount() + " bytes"
                    + "\n" + flow.relatedAlertIds().size() + " related alert(s)"));

            Group flowGroup = new Group(tube, cone);
            flowsGroup.getChildren().add(flowGroup);

            FlowPulse pulse = null;
            if (hasAlert || normalPulseBudget < MAX_ANIMATED_NORMAL_PULSES) {
                if (!hasAlert) {
                    normalPulseBudget++;
                }
                Sphere pulseDot = new Sphere(hasAlert ? 3.2 : 2.1, 10);
                pulseDot.setMaterial(hasAlert ? alertPulseMat : normalPulseMat);
                pulseDot.setMouseTransparent(true);
                Point3D initial = curve.evaluate(0.15);
                pulseDot.setTranslateX(initial.getX());
                pulseDot.setTranslateY(initial.getY());
                pulseDot.setTranslateZ(initial.getZ());
                pulsesGroup.getChildren().add(pulseDot);
                double speed = hasAlert ? 0.68 : 0.28 + (Math.abs(flow.hashCode()) % 5) * 0.035;
                pulse = new FlowPulse(pulseDot, curve, (Math.abs(flow.hashCode()) % 100) / 100.0, speed);
                activePulses.add(pulse);
            }

            flowVisuals.put(flow, new FlowVisual(flowGroup, tube, cone, pulse));
        }

        // Render endpoint neurons
        for (TopologyEndpoint endpoint : snapshot.endpoints()) {
            Point3D point = planetLayout.nodePositions().get(endpoint.ipAddress());
            if (point == null) {
                continue;
            }
            double radius = planetLayout.nodeRadii().getOrDefault(endpoint.ipAddress(), 10.0);
            Sphere core = new Sphere(radius, 22);
            core.setTranslateX(point.getX());
            core.setTranslateY(point.getY());
            core.setTranslateZ(point.getZ());
            core.setCursor(Cursor.HAND);

            Sphere aura = new Sphere(radius * 1.48, 16);
            aura.setTranslateX(point.getX());
            aura.setTranslateY(point.getY());
            aura.setTranslateZ(point.getZ());
            aura.setMouseTransparent(true);

            Tooltip.install(core, new Tooltip(endpoint.ipAddress()
                    + "\nRealm: " + planetLayout.nodeRealms().getOrDefault(endpoint.ipAddress(),
                            NeuralPlanetLayout.Realm.EXTERNAL_PUBLIC).label()
                    + "\n" + endpoint.packetCount() + " sampled packets · " + endpoint.connectionCount() + " flows"
                    + "\n" + endpoint.relatedAlertIds().size() + " related alert(s)"));

            core.setOnMouseEntered(event -> {
                hoveredIp = endpoint.ipAddress();
                updateHudLabels();
            });
            core.setOnMouseExited(event -> {
                if (endpoint.ipAddress().equals(hoveredIp)) {
                    hoveredIp = null;
                    updateHudLabels();
                }
            });
            core.setOnMouseClicked(event -> {
                if (dragMoved) {
                    return;
                }
                selectedIp = endpoint.ipAddress();
                selectedFlow = null;
                selectedAlert = null;
                currentAttackPath = null;
                updateSelectionStyles();
                updateAttackPathBanner();
                endpointSelection.accept(endpoint);
                updateHudLabels();
                event.consume();
            });

            nodesGroup.getChildren().addAll(aura, core);
            endpointVisuals.put(endpoint.ipAddress(), new NodeVisual(endpoint, core, aura, point, radius));
        }

        updateSelectionStyles();
        updateAttackPathBanner();
    }

    private void selectFlow(TopologyFlow flow, MouseEvent event) {
        if (dragMoved) {
            return;
        }
        selectedIp = null;
        selectedAlert = null;
        currentAttackPath = null;
        selectedFlow = flow;
        updateSelectionStyles();
        updateAttackPathBanner();
        flowSelection.accept(flow);
        updateHudLabels();
        event.consume();
    }

    private void updateSelectionStyles() {
        if (snapshot == null) {
            return;
        }

        Set<String> emphasizedIps = new HashSet<>();
        if (selectedIp != null) {
            emphasizedIps.add(selectedIp);
            for (TopologyFlow flow : snapshot.flows()) {
                if (flow.sourceIp().equals(selectedIp) || flow.destinationIp().equals(selectedIp)) {
                    emphasizedIps.add(flow.sourceIp());
                    emphasizedIps.add(flow.destinationIp());
                }
            }
        }
        if (selectedFlow != null) {
            emphasizedIps.add(selectedFlow.sourceIp());
            emphasizedIps.add(selectedFlow.destinationIp());
        }
        if (selectedAlert != null) {
            selectedAlert.sourceAddress().ifPresent(emphasizedIps::add);
            selectedAlert.destinationAddress().ifPresent(emphasizedIps::add);
        }

        boolean hasFocus = selectedIp != null || selectedFlow != null || selectedAlert != null;

        primarySelectionRing.setVisible(false);
        alertSourceRing.setVisible(false);
        alertDestRing.setVisible(false);

        for (NodeVisual visual : endpointVisuals.values()) {
            String ip = visual.endpoint.ipAddress();
            NeuralPlanetLayout.EndpointRole role = NeuralPlanetLayout.classifyEndpointRole(
                    visual.endpoint, snapshot, selectedAlert);

            boolean isSelected = ip.equals(selectedIp)
                    || (selectedFlow != null && (ip.equals(selectedFlow.sourceIp()) || ip.equals(selectedFlow.destinationIp())));
            boolean isAlertFocusSource = selectedAlert != null
                    && selectedAlert.sourceAddress().map(ip::equals).orElse(false);
            boolean isAlertFocusDest = selectedAlert != null
                    && selectedAlert.destinationAddress().map(ip::equals).orElse(false);
            boolean dimmed = hasFocus && !emphasizedIps.contains(ip);

            visual.alertBeacon = role == NeuralPlanetLayout.EndpointRole.ALERT_SOURCE
                    || role == NeuralPlanetLayout.EndpointRole.ALERT_DESTINATION;

            if (dimmed) {
                visual.core.setMaterial(dimmedNodeMat);
                visual.core.setOpacity(0.32);
                visual.aura.setVisible(false);
            } else {
                visual.core.setOpacity(1.0);
                if (isAlertFocusDest || role == NeuralPlanetLayout.EndpointRole.ALERT_DESTINATION) {
                    visual.core.setMaterial(alertDestMat);
                    visual.aura.setMaterial(alertDestAuraMat);
                    visual.aura.setVisible(true);
                } else if (isAlertFocusSource || role == NeuralPlanetLayout.EndpointRole.ALERT_SOURCE) {
                    visual.core.setMaterial(alertSourceMat);
                    visual.aura.setMaterial(alertSourceAuraMat);
                    visual.aura.setVisible(true);
                } else if (isSelected) {
                    visual.core.setMaterial(selectedNodeMat);
                    visual.aura.setMaterial(selectedAuraMat);
                    visual.aura.setVisible(true);
                } else {
                    switch (role) {
                        case PROTECTED_ASSET -> {
                            visual.core.setMaterial(protectedNodeMat);
                            visual.aura.setMaterial(protectedAuraMat);
                            visual.aura.setVisible(true);
                        }
                        case ACTIVE -> {
                            visual.core.setMaterial(activeNodeMat);
                            visual.aura.setMaterial(normalAuraMat);
                            visual.aura.setVisible(true);
                        }
                        default -> {
                            visual.core.setMaterial(normalNodeMat);
                            visual.aura.setVisible(false);
                        }
                    }
                }
            }

            if (ip.equals(selectedIp)) {
                placeRing(primarySelectionRing, visual.position, visual.radius * 1.65);
            }
            if (isAlertFocusSource) {
                placeRing(alertSourceRing, visual.position, visual.radius * 1.75);
            }
            if (isAlertFocusDest) {
                placeRing(alertDestRing, visual.position, visual.radius * 1.85);
            }
        }

        for (Map.Entry<TopologyFlow, FlowVisual> entry : flowVisuals.entrySet()) {
            TopologyFlow flow = entry.getKey();
            FlowVisual visual = entry.getValue();

            boolean isSelectedFlow = flow.equals(selectedFlow);
            boolean isAlertPathFlow = selectedAlert != null && flow.relatedAlertIds().contains(selectedAlert.id());
            boolean isRelatedToSelectedIp = selectedIp != null
                    && (flow.sourceIp().equals(selectedIp) || flow.destinationIp().equals(selectedIp));
            boolean hasAlert = !flow.relatedAlertIds().isEmpty();
            boolean dimmed = hasFocus && !isSelectedFlow && !isAlertPathFlow && !isRelatedToSelectedIp;

            if (dimmed) {
                visual.tube.setMaterial(dimmedEdgeMat);
                visual.cone.setMaterial(dimmedEdgeMat);
                visual.group.setOpacity(0.16);
                if (visual.pulse != null) {
                    visual.pulse.sphere.setVisible(false);
                }
            } else {
                visual.group.setOpacity(1.0);
                PhongMaterial edgeMaterial = (isAlertPathFlow || hasAlert)
                        ? alertEdgeMat
                        : (isSelectedFlow ? selectedEdgeMat : normalEdgeMat);
                visual.tube.setMaterial(edgeMaterial);
                visual.cone.setMaterial(edgeMaterial);
                if (visual.pulse != null) {
                    visual.pulse.sphere.setVisible(true);
                    visual.pulse.sphere.setMaterial((isAlertPathFlow || hasAlert) ? alertPulseMat : normalPulseMat);
                    visual.pulse.speed = isAlertPathFlow ? 0.92 : (hasAlert ? 0.68 : 0.30);
                }
            }
        }
    }

    private void placeRing(MeshView ring, Point3D pos, double scale) {
        ring.setTranslateX(pos.getX());
        ring.setTranslateY(pos.getY());
        ring.setTranslateZ(pos.getZ());
        ring.setScaleX(scale);
        ring.setScaleY(scale);
        ring.setScaleZ(scale);
        ring.setUserData(scale);
        ring.setVisible(true);
    }

    private void updateAttackPathBanner() {
        if (selectedAlert == null || currentAttackPath == null) {
            attackPathBanner.setVisible(false);
            attackPathBanner.setManaged(false);
            return;
        }
        boolean complete = currentAttackPath.hasCompletePath();
        String borderColor = complete ? "rgba(239, 68, 68, 0.85)" : "rgba(245, 158, 11, 0.85)";
        String badgePrefix = complete ? "ATTACK PATH CORRELATED  ·  " : "ALERT FOCUS  ·  ";
        attackPathBanner.setText(badgePrefix + selectedAlert.ruleName() + " (" + selectedAlert.severity() + ") — "
                + currentAttackPath.statusMessage());
        attackPathBanner.setStyle("-fx-background-color: rgba(12, 18, 34, 0.90);"
                + "-fx-text-fill: #F8FAFC; -fx-font-size: 11.5px; -fx-font-weight: bold;"
                + "-fx-padding: 7 13; -fx-background-radius: 7;"
                + "-fx-border-color: " + borderColor + "; -fx-border-width: 1.4; -fx-border-radius: 7;");
        attackPathBanner.setVisible(true);
        attackPathBanner.setManaged(true);
    }

    private void updateHudLabels() {
        if (snapshot == null || endpointVisuals.isEmpty() || getWidth() <= 0 || getHeight() <= 0) {
            for (Label label : labelPool) {
                label.setVisible(false);
            }
            return;
        }

        boolean zoomedIn = cameraDistance > -660.0;
        List<LabelCandidate> candidates = new ArrayList<>();

        for (NodeVisual visual : endpointVisuals.values()) {
            String ip = visual.endpoint.ipAddress();
            boolean isSelected = ip.equals(selectedIp);
            boolean isHovered = ip.equals(hoveredIp);
            boolean isFlowEndpoint = selectedFlow != null
                    && (ip.equals(selectedFlow.sourceIp()) || ip.equals(selectedFlow.destinationIp()));
            boolean isAlertSrc = selectedAlert != null && selectedAlert.sourceAddress().map(ip::equals).orElse(false);
            boolean isAlertDst = selectedAlert != null && selectedAlert.destinationAddress().map(ip::equals).orElse(false);
            boolean hasAlerts = !visual.endpoint.relatedAlertIds().isEmpty();

            boolean show = isSelected || isHovered || isFlowEndpoint || isAlertSrc || isAlertDst
                    || (zoomedIn && (hasAlerts || visual.endpoint.connectionCount() >= 2));
            if (!show) {
                continue;
            }

            Point3D scenePt = visual.core.localToScene(Point3D.ZERO, true);
            if (scenePt == null) {
                continue;
            }
            Point2D localPt = labelOverlay.sceneToLocal(scenePt.getX(), scenePt.getY());
            if (localPt == null
                    || localPt.getX() < 12 || localPt.getX() > getWidth() - 12
                    || localPt.getY() < 12 || localPt.getY() > getHeight() - 12) {
                continue;
            }

            int priority = isAlertDst ? 100
                    : isAlertSrc ? 95
                    : isSelected ? 90
                    : isHovered ? 85
                    : isFlowEndpoint ? 80
                    : hasAlerts ? 60 : 30;
            String text = isAlertSrc ? "SRC · " + ip
                    : isAlertDst ? "DST · " + ip
                    : ip;
            String borderColor = isAlertDst ? "#EF4444"
                    : isAlertSrc ? "#F97316"
                    : (isSelected || isHovered) ? "#38BDF8"
                    : "rgba(148, 163, 184, 0.40)";
            candidates.add(new LabelCandidate(text, localPt.getX(), localPt.getY() + 14, priority, borderColor));
        }

        candidates.sort(Comparator.comparingInt(LabelCandidate::priority).reversed());

        List<double[]> placedBoxes = new ArrayList<>();
        int used = 0;
        for (LabelCandidate candidate : candidates) {
            if (used >= MAX_VISIBLE_HUD_LABELS) {
                break;
            }
            double estWidth = candidate.text.length() * 6.4 + 14.0;
            double boxX = candidate.x - estWidth / 2.0;
            double boxY = candidate.y;

            boolean overlaps = false;
            if (candidate.priority < 85) {
                for (double[] box : placedBoxes) {
                    if (Math.abs(box[0] - boxX) < (box[2] + estWidth) * 0.48
                            && Math.abs(box[1] - boxY) < 20.0) {
                        overlaps = true;
                        break;
                    }
                }
            }
            if (overlaps) {
                continue;
            }

            Label label = acquireLabel(used++);
            label.setText(candidate.text);
            label.setStyle("-fx-background-color: rgba(8, 15, 32, 0.84);"
                    + "-fx-text-fill: #F1F5F9; -fx-font-size: 10px; -fx-font-weight: bold;"
                    + "-fx-padding: 2 6; -fx-background-radius: 4;"
                    + "-fx-border-color: " + candidate.borderColor + "; -fx-border-radius: 4;");
            label.setLayoutX(clamp(boxX, 8, Math.max(8, getWidth() - estWidth - 8)));
            label.setLayoutY(clamp(boxY, 8, Math.max(8, getHeight() - 24)));
            label.setVisible(true);
            placedBoxes.add(new double[]{boxX, boxY, estWidth});
        }

        for (int i = used; i < labelPool.size(); i++) {
            labelPool.get(i).setVisible(false);
        }
    }

    private Label acquireLabel(int index) {
        while (labelPool.size() <= index) {
            Label label = new Label();
            label.setMouseTransparent(true);
            labelPool.add(label);
            labelOverlay.getChildren().add(label);
        }
        return labelPool.get(index);
    }

    private void focusCameraTowardPoint(Point3D point, double targetDistance) {
        Point3D dir = point.magnitude() > 1e-4 ? point.normalize() : new Point3D(0, 0, -1);
        double targetYaw = Math.toDegrees(Math.atan2(dir.getX(), -dir.getZ()));
        double xz = Math.hypot(dir.getX(), dir.getZ());
        double rawPitch = Math.toDegrees(Math.atan2(-dir.getY(), xz));
        double targetPitch = clamp(Math.abs(rawPitch) < 6.0 ? -14.0 : rawPitch, -76.0, 76.0);
        animateCamera(targetPitch, targetYaw, 0, 0, targetDistance);
    }

    private void animateCamera(
            double targetRotX,
            double targetRotY,
            double targetPanX,
            double targetPanY,
            double targetDistance) {
        stopCameraAnimation();
        double startYaw = rotateY.getAngle();
        double shortestDeltaYaw = shortestAngleDelta(startYaw, targetRotY);
        double endYaw = startYaw + shortestDeltaYaw;

        javafx.beans.property.DoubleProperty distProp = new javafx.beans.property.SimpleDoubleProperty(cameraDistance);
        distProp.addListener((obs, oldVal, newVal) -> setCameraDistance(newVal.doubleValue()));

        cameraAnimation = new Timeline(
                new KeyFrame(Duration.ZERO,
                        new KeyValue(rotateX.angleProperty(), rotateX.getAngle()),
                        new KeyValue(rotateY.angleProperty(), startYaw),
                        new KeyValue(cameraPan.xProperty(), cameraPan.getX()),
                        new KeyValue(cameraPan.yProperty(), cameraPan.getY()),
                        new KeyValue(distProp, cameraDistance)),
                new KeyFrame(Duration.millis(420),
                        new KeyValue(rotateX.angleProperty(), targetRotX, Interpolator.EASE_BOTH),
                        new KeyValue(rotateY.angleProperty(), endYaw, Interpolator.EASE_BOTH),
                        new KeyValue(cameraPan.xProperty(), targetPanX, Interpolator.EASE_BOTH),
                        new KeyValue(cameraPan.yProperty(), targetPanY, Interpolator.EASE_BOTH),
                        new KeyValue(distProp, targetDistance, Interpolator.EASE_BOTH)));
        cameraAnimation.setOnFinished(event -> {
            rotateY.setAngle(normalizeAngle(rotateY.getAngle()));
            updateHudLabels();
        });
        cameraAnimation.play();
    }

    private void stopCameraAnimation() {
        if (cameraAnimation != null) {
            cameraAnimation.stop();
        }
    }

    private void setCameraDistance(double distance) {
        cameraDistance = clamp(distance, MIN_CAMERA_DISTANCE, MAX_CAMERA_DISTANCE);
        cameraZoom.setZ(cameraDistance);
        updateHudLabels();
    }

    private void updateAnimationState() {
        boolean shouldRun = active && isVisible() && getScene() != null;
        if (shouldRun) {
            lastFrameNanos = 0L;
            animationTimer.start();
        } else {
            animationTimer.stop();
        }
    }

    private void applyCanvasStyle() {
        String bg = darkTheme
                ? "-fx-background-color: radial-gradient(center 50% 50%, radius 75%, #0D1B36 0%, #060B18 72%, #03060E 100%);"
                        + "-fx-border-color: #1E293B; -fx-border-width: 1; -fx-border-radius: 6; -fx-background-radius: 6;"
                : "-fx-background-color: radial-gradient(center 50% 50%, radius 75%, #112244 0%, #091224 72%, #050A14 100%);"
                        + "-fx-border-color: #CBD5E1; -fx-border-width: 1; -fx-border-radius: 6; -fx-background-radius: 6;";
        setStyle(bg);
    }

    private static void alignYNodeToVector(Node node, Point3D vector) {
        if (vector.magnitude() < 1e-6) {
            return;
        }
        Point3D dir = vector.normalize();
        Point3D yAxis = new Point3D(0, 1, 0);
        Point3D axis = yAxis.crossProduct(dir);
        double dot = clamp(yAxis.dotProduct(dir), -1.0, 1.0);
        double angle = Math.toDegrees(Math.acos(dot));
        node.getTransforms().clear();
        if (axis.magnitude() > 1e-4) {
            node.getTransforms().add(new Rotate(angle, axis));
        } else if (dot < 0) {
            node.getTransforms().add(new Rotate(180, Rotate.X_AXIS));
        }
    }

    private static PhongMaterial createGlowMaterial(Color diffuse, Color specular) {
        PhongMaterial mat = new PhongMaterial(diffuse);
        mat.setSpecularColor(specular);
        mat.setSpecularPower(36);
        return mat;
    }

    private static PhongMaterial createFlatMaterial(Color diffuse) {
        PhongMaterial mat = new PhongMaterial(diffuse);
        mat.setSpecularColor(Color.rgb(180, 200, 230, 0.25));
        mat.setSpecularPower(10);
        return mat;
    }

    private static PhongMaterial createTranslucentMaterial(Color color) {
        PhongMaterial mat = new PhongMaterial(color);
        mat.setSpecularColor(Color.TRANSPARENT);
        return mat;
    }

    private static double shortestAngleDelta(double fromDeg, double toDeg) {
        double diff = normalizeAngle(toDeg) - normalizeAngle(fromDeg);
        if (diff > 180.0) {
            diff -= 360.0;
        } else if (diff < -180.0) {
            diff += 360.0;
        }
        return diff;
    }

    private static double normalizeAngle(double angle) {
        double res = angle % 360.0;
        return res > 180.0 ? res - 360.0 : (res <= -180.0 ? res + 360.0 : res);
    }

    private static double clamp(double value, double min, double max) {
        return Math.max(min, Math.min(max, value));
    }

    private static String portText(java.util.OptionalInt port) {
        return port.isPresent() ? ":" + port.getAsInt() : "";
    }

    private static final class NodeVisual {
        final TopologyEndpoint endpoint;
        final Sphere core;
        final Sphere aura;
        final Point3D position;
        final double radius;
        boolean alertBeacon;

        NodeVisual(TopologyEndpoint endpoint, Sphere core, Sphere aura, Point3D position, double radius) {
            this.endpoint = endpoint;
            this.core = core;
            this.aura = aura;
            this.position = position;
            this.radius = radius;
        }
    }

    private static final class FlowVisual {
        final Group group;
        final MeshView tube;
        final MeshView cone;
        final FlowPulse pulse;

        FlowVisual(Group group, MeshView tube, MeshView cone, FlowPulse pulse) {
            this.group = group;
            this.tube = tube;
            this.cone = cone;
            this.pulse = pulse;
        }
    }

    private static final class FlowPulse {
        final Sphere sphere;
        final NeuralPlanetLayout.CubicBezier3D curve;
        double progress;
        double speed;

        FlowPulse(Sphere sphere, NeuralPlanetLayout.CubicBezier3D curve, double progress, double speed) {
            this.sphere = sphere;
            this.curve = curve;
            this.progress = progress;
            this.speed = speed;
        }
    }

    private record LabelCandidate(String text, double x, double y, int priority, String borderColor) {
    }
}
