package com.soc.topology.ui;

import com.soc.model.IntrusionAlert;
import com.soc.topology.ForceDirectedTopologyLayout;
import com.soc.topology.NetworkTopologySnapshot;
import com.soc.topology.TopologyEndpoint;
import com.soc.topology.TopologyFlow;
import javafx.geometry.Point2D;
import javafx.geometry.Pos;
import javafx.scene.Cursor;
import javafx.scene.Group;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.input.MouseEvent;
import javafx.scene.input.ScrollEvent;
import javafx.scene.layout.Pane;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.scene.shape.CubicCurve;
import javafx.scene.shape.Polygon;
import javafx.scene.shape.Rectangle;
import javafx.scene.text.Text;
import javafx.scene.transform.Scale;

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

public final class NetworkTopologyGraph extends Pane {
    private static final double NODE_RADIUS = 12;
    private static final double MIN_ZOOM = 0.4;
    private static final double MAX_ZOOM = 2.8;
    private static final Color NORMAL_EDGE = Color.web("#94A3B8");
    private static final Color ALERT_COLOR = Color.web("#DC2626");
    private static final Color SELECTED_COLOR = Color.web("#2563EB");

    private final Group graphContent = new Group();
    private final Scale zoom = new Scale(1, 1, 0, 0);
    private final Consumer<TopologyEndpoint> endpointSelection;
    private final Consumer<TopologyFlow> flowSelection;
    private final Consumer<String> groupSelection;
    private final Consumer<IntrusionAlert> alertSelection;
    private final Map<String, Point2D> draggedPositions = new HashMap<>();
    private final Set<String> collapsedGroups = new HashSet<>();
    private final Map<String, Group> endpointGraphics = new HashMap<>();
    private final Map<TopologyFlow, Group> flowGraphics = new LinkedHashMap<>();
    private NetworkTopologySnapshot snapshot;
    private ForceDirectedTopologyLayout.Layout layout;
    private boolean darkTheme;
    private String selectedIp;
    private TopologyFlow selectedFlow;
    private double dragX;
    private double dragY;
    private String draggingIp;
    private Point2D dragOffset;
    private Point2D dragStartPoint;
    private boolean movedNode;
    private IntrusionAlert selectedAlert;

    public NetworkTopologyGraph(
            Consumer<TopologyEndpoint> endpointSelection,
            Consumer<TopologyFlow> flowSelection,
            Consumer<String> groupSelection) {
        this(endpointSelection, flowSelection, groupSelection, alert -> {});
    }

    public NetworkTopologyGraph(
            Consumer<TopologyEndpoint> endpointSelection,
            Consumer<TopologyFlow> flowSelection,
            Consumer<String> groupSelection,
            Consumer<IntrusionAlert> alertSelection) {
        this.endpointSelection = Objects.requireNonNull(endpointSelection, "endpointSelection");
        this.flowSelection = Objects.requireNonNull(flowSelection, "flowSelection");
        this.groupSelection = Objects.requireNonNull(groupSelection, "groupSelection");
        this.alertSelection = Objects.requireNonNull(alertSelection, "alertSelection");
        graphContent.getTransforms().add(zoom);
        getChildren().add(graphContent);
        setMinSize(900, 520);
        setPrefSize(1000, 560);
        setStyle("-fx-background-color: #F8FAFC; -fx-border-color: #E2E8F0; -fx-border-width: 1;");
        setOnMousePressed(this::beginPan);
        setOnMouseDragged(this::pan);
        setOnMouseReleased(event -> {
            if (draggingIp != null) {
                render();
            }
            draggingIp = null;
            dragStartPoint = null;
            setCursor(Cursor.DEFAULT);
        });
        setOnMouseClicked(event -> {
            if (event.getTarget() == this) {
                selectedIp = null;
                selectedFlow = null;
                updateSelectionStyles();
                groupSelection.accept("");
            }
        });
        setOnScroll(this::zoomWithScroll);
        widthProperty().addListener((observable, oldValue, newValue) -> updateZoomPivot());
        heightProperty().addListener((observable, oldValue, newValue) -> updateZoomPivot());
    }

    public void setSnapshot(NetworkTopologySnapshot snapshot, ForceDirectedTopologyLayout.Layout layout) {
        this.snapshot = Objects.requireNonNull(snapshot, "snapshot");
        this.layout = Objects.requireNonNull(layout, "layout");
        draggedPositions.keySet().retainAll(layout.positions().keySet());
        collapsedGroups.retainAll(layout.groups().stream()
                .map(ForceDirectedTopologyLayout.Group::id).toList());
        if (selectedIp != null && snapshot.endpoints().stream()
                .noneMatch(endpoint -> endpoint.ipAddress().equals(selectedIp))) {
            selectedIp = null;
        }
        if (selectedFlow != null && !snapshot.flows().contains(selectedFlow)) {
            selectedFlow = null;
        }
        if (selectedAlert != null && snapshot.alerts().stream()
                .noneMatch(alert -> alert.id().equals(selectedAlert.id()))) {
            selectedAlert = null;
        }
        render();
    }

    public void focusAlert(IntrusionAlert alert) {
        if (snapshot == null) {
            return;
        }
        selectedAlert = alert;
        selectedIp = null;
        selectedFlow = null;
        if (alert.sourceAddress().isPresent()) {
            String source = alert.sourceAddress().orElseThrow();
            if (layout.positions().containsKey(source)) {
                collapsedGroups.remove(layout.groups().stream()
                        .filter(group -> group.positions().containsKey(source))
                        .map(ForceDirectedTopologyLayout.Group::id)
                        .findFirst().orElse(""));
            }
        }
        if (alert.destinationAddress().isPresent()) {
            String destination = alert.destinationAddress().orElseThrow();
            if (layout.positions().containsKey(destination)) {
                collapsedGroups.remove(layout.groups().stream()
                        .filter(group -> group.positions().containsKey(destination))
                        .map(ForceDirectedTopologyLayout.Group::id)
                        .findFirst().orElse(""));
            }
        }
        render();
    }

    public void clearSelection() {
        selectedIp = null;
        selectedFlow = null;
        selectedAlert = null;
        updateSelectionStyles();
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
        if (snapshot != null && layout != null) {
            if (alert != null) {
                alert.sourceAddress().ifPresent(src -> layout.groups().stream()
                        .filter(g -> g.positions().containsKey(src))
                        .findFirst().ifPresent(g -> collapsedGroups.remove(g.id())));
                alert.destinationAddress().ifPresent(dst -> layout.groups().stream()
                        .filter(g -> g.positions().containsKey(dst))
                        .findFirst().ifPresent(g -> collapsedGroups.remove(g.id())));
            } else if (ip != null) {
                layout.groups().stream()
                        .filter(g -> g.positions().containsKey(ip))
                        .findFirst().ifPresent(g -> collapsedGroups.remove(g.id()));
            }
            render();
        }
    }

    public void setDarkTheme(boolean darkTheme) {
        this.darkTheme = darkTheme;
        setStyle(darkTheme
                ? "-fx-background-color: #111827; -fx-border-color: #334155; -fx-border-width: 1;"
                : "-fx-background-color: #F8FAFC; -fx-border-color: #E2E8F0; -fx-border-width: 1;");
        render();
    }

    public void zoomIn() {
        setZoom(Math.min(MAX_ZOOM, zoom.getX() * 1.2));
    }

    public void zoomOut() {
        setZoom(Math.max(MIN_ZOOM, zoom.getX() / 1.2));
    }

    public void resetView() {
        setZoom(1);
        graphContent.setTranslateX(0);
        graphContent.setTranslateY(0);
        draggedPositions.clear();
        collapsedGroups.clear();
        if (snapshot != null && layout != null) {
            render();
        }
    }

    public void fitToScreen() {
        fitToScreen(getWidth(), getHeight());
    }

    public void fitToScreen(double viewportWidth, double viewportHeight) {
        if (layout == null || layout.positions().isEmpty()) {
            resetView();
            return;
        }
        double scaleX = Math.max(1, viewportWidth - 48) / layout.width();
        double scaleY = Math.max(1, viewportHeight - 48) / layout.height();
        double fitted = Math.max(MIN_ZOOM, Math.min(1, Math.min(scaleX, scaleY)));
        setZoom(fitted);
        graphContent.setTranslateX(viewportWidth / 2 - layout.width() / 2);
        graphContent.setTranslateY(viewportHeight / 2 - layout.height() / 2);
    }

    public void focusEndpoint(String ipAddress) {
        focusEndpoint(ipAddress, getWidth(), getHeight());
    }

    public void focusEndpoint(String ipAddress, double viewportWidth, double viewportHeight) {
        if (snapshot == null || layout == null || ipAddress == null) {
            return;
        }
        TopologyEndpoint endpoint = snapshot.endpoints().stream()
                .filter(value -> value.ipAddress().equalsIgnoreCase(ipAddress.trim()))
                .findFirst().orElse(null);
        if (endpoint == null) {
            return;
        }
        ForceDirectedTopologyLayout.Group group = layout.groups().stream()
                .filter(value -> value.positions().containsKey(endpoint.ipAddress()))
                .findFirst().orElse(null);
        if (group != null) {
            collapsedGroups.remove(group.id());
        }
        selectedIp = endpoint.ipAddress();
        selectedFlow = null;
        render();
        Point2D point = position(endpoint.ipAddress());
        setZoom(Math.max(1.25, zoom.getX()));
        double pivotX = layout.width() / 2;
        double pivotY = layout.height() / 2;
        graphContent.setTranslateX(viewportWidth / 2
                - (pivotX + zoom.getX() * (point.getX() - pivotX)));
        graphContent.setTranslateY(viewportHeight / 2
                - (pivotY + zoom.getY() * (point.getY() - pivotY)));
        endpointSelection.accept(endpoint);
    }

    private void render() {
        graphContent.getChildren().clear();
        endpointGraphics.clear();
        flowGraphics.clear();
        if (snapshot == null || snapshot.endpoints().isEmpty() || layout == null) {
            graphContent.setTranslateX(0);
            graphContent.setTranslateY(0);
            setMinSize(900, 520);
            setPrefSize(1000, 560);
            Label empty = new Label("No observed IP-to-IP traffic matches these filters.");
            empty.setStyle("-fx-text-fill: " + (darkTheme ? "#94A3B8" : "#64748B")
                    + "; -fx-font-size: 14px;");
            empty.setLayoutX(30);
            empty.setLayoutY(30);
            graphContent.getChildren().add(empty);
            return;
        }
        setMinSize(layout.width(), layout.height());
        setPrefSize(layout.width(), layout.height());
        zoom.setPivotX(layout.width() / 2);
        zoom.setPivotY(layout.height() / 2);

        for (ForceDirectedTopologyLayout.Group cluster : layout.groups()) {
            graphContent.getChildren().add(createClusterGraphic(cluster));
        }
        List<TopologyFlow> orderedFlows = new ArrayList<>(snapshot.flows());
        orderedFlows.sort(Comparator.comparingInt(flow -> flow.equals(selectedFlow) ? 1 : 0));
        Map<String, Integer> parallelCounts = new HashMap<>();
        for (TopologyFlow flow : orderedFlows) {
            parallelCounts.merge(pairKey(flow.sourceIp(), flow.destinationIp()), 1, Integer::sum);
        }
        Map<String, Integer> parallelIndexes = new HashMap<>();
        for (TopologyFlow flow : orderedFlows) {
            if (!isVisible(flow.sourceIp()) || !isVisible(flow.destinationIp())) {
                continue;
            }
            String pair = pairKey(flow.sourceIp(), flow.destinationIp());
            int index = parallelIndexes.merge(pair, 1, Integer::sum) - 1;
            double offset = (index - (parallelCounts.get(pair) - 1) / 2.0) * 18;
            Group graphic = createFlowGraphic(flow, position(flow.sourceIp()), position(flow.destinationIp()), offset);
            flowGraphics.put(flow, graphic);
            graphContent.getChildren().add(graphic);
        }
        for (TopologyEndpoint endpoint : snapshot.endpoints()) {
            if (isVisible(endpoint.ipAddress())) {
                Group graphic = createEndpointGraphic(endpoint, position(endpoint.ipAddress()));
                endpointGraphics.put(endpoint.ipAddress(), graphic);
                graphContent.getChildren().add(graphic);
            }
        }
        updateSelectionStyles();
    }

    private Group createClusterGraphic(ForceDirectedTopologyLayout.Group cluster) {
        double x = 28 + cluster.column() * 502;
        double y = clusterY(cluster);
        Rectangle box = new Rectangle(x, y, cluster.width(), cluster.height());
        box.setArcWidth(8);
        box.setArcHeight(8);
        box.setFill(darkTheme ? Color.web("#1F2937") : Color.web("#FFFFFF"));
        box.setStroke(darkTheme ? Color.web("#475569") : Color.web("#CBD5E1"));
        box.setStrokeWidth(1.2);
        Text title = new Text(cluster.label() + "  ·  " + cluster.endpointCount() + " endpoints");
        title.setX(x + 16);
        title.setY(y + 23);
        title.setFill(darkTheme ? Color.web("#F1F5F9") : Color.web("#1F2937"));
        title.setStyle("-fx-font-size: 13px; -fx-font-weight: bold;");
        Text subtitle = new Text(cluster.flowCount() + " related directed flows     "
                + (collapsedGroups.contains(cluster.id()) ? "Expand +" : "Collapse −"));
        subtitle.setX(x + 16);
        subtitle.setY(y + 40);
        subtitle.setFill(darkTheme ? Color.web("#94A3B8") : Color.web("#64748B"));
        subtitle.setStyle("-fx-font-size: 10px;");
        Group graphic = new Group(box, title, subtitle);
        graphic.setCursor(Cursor.HAND);
        graphic.setOnMouseClicked(event -> {
            if (collapsedGroups.contains(cluster.id())) {
                collapsedGroups.remove(cluster.id());
            } else {
                collapsedGroups.add(cluster.id());
            }
            selectedIp = null;
            selectedFlow = null;
            groupSelection.accept(cluster.label() + " · " + cluster.endpointCount() + " endpoints");
            render();
            event.consume();
        });
        Tooltip.install(graphic, new Tooltip("Click to "
                + (collapsedGroups.contains(cluster.id()) ? "expand " : "collapse ") + cluster.label()));
        if (collapsedGroups.contains(cluster.id())) {
            Rectangle collapsed = new Rectangle(x + 12, y + 54, cluster.width() - 24, 35);
            collapsed.setArcWidth(5);
            collapsed.setArcHeight(5);
            collapsed.setFill(darkTheme ? Color.web("#334155") : Color.web("#F1F5F9"));
            collapsed.setStroke(Color.TRANSPARENT);
            Label collapsedLabel = new Label(cluster.endpointCount() + " endpoints hidden");
            collapsedLabel.setLayoutX(x + 22);
            collapsedLabel.setLayoutY(y + 61);
            collapsedLabel.setStyle("-fx-text-fill: " + (darkTheme ? "#CBD5E1" : "#475569") + ";");
            graphic.getChildren().addAll(collapsed, collapsedLabel);
        }
        return graphic;
    }

    private double clusterY(ForceDirectedTopologyLayout.Group cluster) {
        double y = 28;
        for (int row = 0; row < cluster.row(); row++) {
            int currentRow = row;
            double rowHeight = layout.groups().stream()
                    .filter(group -> group.row() == currentRow)
                    .mapToDouble(ForceDirectedTopologyLayout.Group::height)
                    .max().orElse(0);
            y += rowHeight + 28;
        }
        return y;
    }

    private Group createEndpointGraphic(TopologyEndpoint endpoint, Point2D point) {
        boolean hasAlerts = !endpoint.relatedAlertIds().isEmpty();
        Circle circle = new Circle(point.getX(), point.getY(), NODE_RADIUS,
                hasAlerts ? ALERT_COLOR : Color.web("#2563EB"));
        circle.setStroke(endpoint.ipAddress().equals(selectedIp)
                ? SELECTED_COLOR : darkTheme ? Color.web("#E2E8F0") : Color.WHITE);
        circle.setStrokeWidth(endpoint.ipAddress().equals(selectedIp) ? 4 : 2);
        Label label = new Label(displayLabel(endpoint.ipAddress()));
        label.setMouseTransparent(true);
        configureEndpointLabel(label, endpoint.ipAddress(), point);
        label.setStyle("-fx-text-fill: " + (darkTheme ? "#E2E8F0" : "#334155")
                + "; -fx-font-size: 10px; -fx-font-weight: bold;");
        Group graphic = new Group(circle, label);
        if (hasAlerts) {
            Text alertMarker = new Text("!");
            alertMarker.setX(point.getX() + 7);
            alertMarker.setY(point.getY() - 6);
            alertMarker.setFill(Color.WHITE);
            alertMarker.setStyle("-fx-font-size: 13px; -fx-font-weight: bold;");
            graphic.getChildren().add(alertMarker);
        }
        graphic.setCursor(Cursor.HAND);
        Tooltip.install(graphic, new Tooltip(endpoint.ipAddress() + "\n"
                + endpoint.packetCount() + " sampled packets · "
                + endpoint.connectionCount() + " directed flows\n"
                + endpoint.relatedAlertIds().size() + " related alerts"));
        graphic.setOnMousePressed(event -> {
            if (event.isPrimaryButtonDown()) {
                draggingIp = endpoint.ipAddress();
                movedNode = false;
                Point2D local = graphContent.sceneToLocal(event.getSceneX(), event.getSceneY());
                dragOffset = local.subtract(point);
                dragStartPoint = point;
                event.consume();
            }
        });
        graphic.setOnMouseDragged(event -> {
            if (draggingIp != null && draggingIp.equals(endpoint.ipAddress())) {
                Point2D local = graphContent.sceneToLocal(event.getSceneX(), event.getSceneY());
                Point2D next = local.subtract(dragOffset);
                movedNode |= next.distance(dragStartPoint) > 3;
                draggedPositions.put(draggingIp, next);
                graphic.setTranslateX(next.getX() - dragStartPoint.getX());
                graphic.setTranslateY(next.getY() - dragStartPoint.getY());
                setCursor(Cursor.CLOSED_HAND);
                event.consume();
            }
        });
        graphic.setOnMouseReleased(event -> {
            if (endpoint.ipAddress().equals(draggingIp)) {
                draggingIp = null;
                dragStartPoint = null;
                render();
                event.consume();
            }
        });
        graphic.setOnMouseClicked(event -> {
            if (movedNode) {
                movedNode = false;
                event.consume();
                return;
            }
            selectedIp = endpoint.ipAddress();
            selectedFlow = null;
            updateSelectionStyles();
            endpointSelection.accept(endpoint);
            event.consume();
        });
        return graphic;
    }

    private Group createFlowGraphic(
            TopologyFlow flow,
            Point2D source,
            Point2D destination,
            double offset) {
        Group graphic = new Group();
        graphic.setCursor(Cursor.HAND);
        boolean selected = flow.equals(selectedFlow);
        boolean emphasized = selected || selectedIp != null
                && (selectedIp.equals(flow.sourceIp()) || selectedIp.equals(flow.destinationIp()))
                || selectedAlert != null && flow.relatedAlertIds().contains(selectedAlert.id());
        Color color = selected ? SELECTED_COLOR
                : flow.relatedAlertIds().isEmpty() ? NORMAL_EDGE : ALERT_COLOR;
        if (selectedIp != null && !emphasized && selectedFlow == null) {
            color = darkTheme ? Color.web("#475569") : Color.web("#CBD5E1");
        }
        double opacity = emphasized || selectedIp == null ? 0.78 : 0.2;
        if (flow.sourceIp().equals(flow.destinationIp())) {
            double x = source.getX();
            double y = source.getY();
            CubicCurve loop = new CubicCurve(
                    x - 8, y - NODE_RADIUS,
                    x - 48, y - 64,
                    x + 48, y - 64,
                    x + 8, y - NODE_RADIUS);
            loop.setFill(Color.TRANSPARENT);
            loop.setStroke(color);
            loop.setStrokeWidth(selected ? 3.2 : 1.5);
            loop.setOpacity(opacity);
            graphic.getChildren().add(loop);
        } else {
            double dx = destination.getX() - source.getX();
            double dy = destination.getY() - source.getY();
            double length = Math.max(1, Math.hypot(dx, dy));
            double px = -dy / length;
            double py = dx / length;
            double controlX = (source.getX() + destination.getX()) / 2 + px * (offset + 18);
            double controlY = (source.getY() + destination.getY()) / 2 + py * (offset + 18);
            double ux = dx / length;
            double uy = dy / length;
            CubicCurve curve = new CubicCurve(
                    source.getX() + ux * NODE_RADIUS, source.getY() + uy * NODE_RADIUS,
                    controlX, controlY,
                    controlX, controlY,
                    destination.getX() - ux * (NODE_RADIUS + 5),
                    destination.getY() - uy * (NODE_RADIUS + 5));
            curve.setFill(Color.TRANSPARENT);
            curve.setStroke(color);
            curve.setStrokeWidth(selected ? 2.8 : 1.3);
            curve.setOpacity(opacity);
            CubicCurve hitArea = new CubicCurve(
                    curve.getStartX(), curve.getStartY(), curve.getControlX1(), curve.getControlY1(),
                    curve.getControlX2(), curve.getControlY2(), curve.getEndX(), curve.getEndY());
            hitArea.setFill(Color.TRANSPARENT);
            hitArea.setStroke(Color.TRANSPARENT);
            hitArea.setStrokeWidth(14);
            hitArea.setOnMouseClicked(event -> selectFlow(flow, event));
            Polygon arrow = arrow(curve.getEndX(), curve.getEndY(), controlX, controlY, color);
            arrow.setOpacity(opacity);
            Text label = new Text(flow.protocol().name() + " · " + flow.packetCount());
            label.setFill(darkTheme ? Color.web("#CBD5E1") : Color.web("#475569"));
            label.setStyle("-fx-font-size: 9px;");
            label.setX(controlX + 4);
            label.setY(controlY - 4);
            graphic.getChildren().addAll(curve, arrow, label, hitArea);
        }
        Tooltip.install(graphic, new Tooltip(flow.sourceIp() + port(flow.sourcePort()) + " → "
                + flow.destinationIp() + port(flow.destinationPort()) + "\n"
                + flow.protocol() + " · " + flow.packetCount() + " packets · "
                + flow.byteCount() + " bytes · " + flow.relatedAlertIds().size() + " alerts"));
        graphic.setOnMouseClicked(event -> selectFlow(flow, event));
        return graphic;
    }

    private void selectFlow(TopologyFlow flow, MouseEvent event) {
        selectedIp = null;
        selectedFlow = flow;
        render();
        flowSelection.accept(flow);
        event.consume();
    }

    private void updateSelectionStyles() {
        boolean hasSelection = selectedIp != null || selectedFlow != null || selectedAlert != null;
        for (Map.Entry<String, Group> entry : endpointGraphics.entrySet()) {
            boolean incident = selectedFlow != null
                    && (entry.getKey().equals(selectedFlow.sourceIp())
                        || entry.getKey().equals(selectedFlow.destinationIp()));
            boolean alertEndpoint = selectedAlert != null
                    && (selectedAlert.sourceAddress().map(entry.getKey()::equals).orElse(false)
                        || selectedAlert.destinationAddress().map(entry.getKey()::equals).orElse(false));
            boolean selected = entry.getKey().equals(selectedIp) || incident || alertEndpoint;
            entry.getValue().setOpacity(!hasSelection || selected ? 1 : 0.35);
            if (entry.getValue().getChildren().get(0) instanceof Circle node) {
                node.setStroke(selected
                        ? SELECTED_COLOR : darkTheme ? Color.web("#E2E8F0") : Color.WHITE);
                node.setStrokeWidth(selected ? 4 : 2);
            }
        }
        for (Map.Entry<TopologyFlow, Group> entry : flowGraphics.entrySet()) {
            TopologyFlow flow = entry.getKey();
            boolean related = selectedIp != null
                    && (selectedIp.equals(flow.sourceIp()) || selectedIp.equals(flow.destinationIp()));
            boolean alertRelated = selectedAlert != null
                    && flow.relatedAlertIds().contains(selectedAlert.id());
            boolean selected = flow.equals(selectedFlow) || alertRelated;
            entry.getValue().setOpacity(!hasSelection || related || selected ? 1 : 0.2);
            entry.getValue().getChildren().stream()
                    .filter(Text.class::isInstance)
                    .map(Text.class::cast)
                    .forEach(label -> label.setVisible(zoom.getX() >= 0.7 || selected));
        }
    }

    private boolean isVisible(String ip) {
        return layout.groups().stream()
                .filter(group -> group.positions().containsKey(ip))
                .noneMatch(group -> collapsedGroups.contains(group.id()));
    }

    private Point2D position(String ip) {
        return draggedPositions.getOrDefault(ip, new Point2D(
                layout.positions().get(ip).x(), layout.positions().get(ip).y()));
    }

    private String displayLabel(String ip) {
        if (zoom.getX() >= 1.35 || ip.equals(selectedIp)) {
            return ip;
        }
        if (zoom.getX() < 0.65) {
            return "";
        }
        if (ip.indexOf(':') >= 0) {
            return ip.substring(0, Math.min(12, ip.length())) + "…";
        }
        int lastOctet = ip.lastIndexOf('.');
        return lastOctet >= 0 ? "…" + ip.substring(lastOctet) : ip;
    }

    private void beginPan(MouseEvent event) {
        if (event.getTarget() != this) {
            return;
        }
        dragX = event.getSceneX() - graphContent.getTranslateX();
        dragY = event.getSceneY() - graphContent.getTranslateY();
        setCursor(Cursor.CLOSED_HAND);
    }

    private void pan(MouseEvent event) {
        if (draggingIp != null) {
            return;
        }
        if (!event.isPrimaryButtonDown() || event.getTarget() != this) {
            return;
        }
        graphContent.setTranslateX(event.getSceneX() - dragX);
        graphContent.setTranslateY(event.getSceneY() - dragY);
    }

    private void zoomWithScroll(ScrollEvent event) {
        double multiplier = event.getDeltaY() > 0 ? 1.08 : 0.92;
        Point2D anchor = graphContent.sceneToLocal(event.getSceneX(), event.getSceneY());
        setZoom(Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, zoom.getX() * multiplier)));
        Point2D after = graphContent.localToScene(anchor);
        graphContent.setTranslateX(graphContent.getTranslateX() + event.getSceneX() - after.getX());
        graphContent.setTranslateY(graphContent.getTranslateY() + event.getSceneY() - after.getY());
        renderLabels();
        event.consume();
    }

    private void renderLabels() {
        if (snapshot == null) {
            return;
        }
        for (Map.Entry<String, Group> entry : endpointGraphics.entrySet()) {
            Group graphic = entry.getValue();
            if (graphic.getChildren().size() > 1 && graphic.getChildren().get(1) instanceof Label label) {
                configureEndpointLabel(label, entry.getKey(), position(entry.getKey()));
            }
        }
        for (Map.Entry<TopologyFlow, Group> entry : flowGraphics.entrySet()) {
            boolean selected = entry.getKey().equals(selectedFlow);
            entry.getValue().getChildren().stream()
                    .filter(Text.class::isInstance)
                    .map(Text.class::cast)
                    .forEach(label -> label.setVisible(zoom.getX() >= 0.7 || selected));
        }
    }

    private void setZoom(double value) {
        zoom.setX(value);
        zoom.setY(value);
        renderLabels();
    }

    private void configureEndpointLabel(Label label, String ip, Point2D point) {
        boolean full = zoom.getX() >= 1.35 || ip.equals(selectedIp);
        double width = full ? 250 : 100;
        label.setText(displayLabel(ip));
        label.setAlignment(Pos.CENTER);
        label.setPrefWidth(width);
        label.setMaxWidth(width);
        label.setLayoutX(point.getX() - width / 2);
        label.setLayoutY(point.getY() + NODE_RADIUS + 4);
    }

    private void updateZoomPivot() {
        zoom.setPivotX(getWidth() / 2);
        zoom.setPivotY(getHeight() / 2);
    }

    private static Polygon arrow(double tipX, double tipY, double tailX, double tailY, Color color) {
        double dx = tipX - tailX;
        double dy = tipY - tailY;
        double length = Math.max(1, Math.hypot(dx, dy));
        double px = -dy / length * 4;
        double py = dx / length * 4;
        Polygon arrow = new Polygon(
                tipX, tipY,
                tipX - dx / length * 9 + px, tipY - dy / length * 9 + py,
                tipX - dx / length * 9 - px, tipY - dy / length * 9 - py);
        arrow.setFill(color);
        return arrow;
    }

    private static String pairKey(String first, String second) {
        return first.compareTo(second) <= 0 ? first + "\u0000" + second : second + "\u0000" + first;
    }

    private static String port(java.util.OptionalInt value) {
        return value.isPresent() ? ":" + value.getAsInt() : "";
    }
}
