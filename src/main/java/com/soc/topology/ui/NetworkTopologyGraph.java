package com.soc.topology.ui;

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
import javafx.scene.shape.Line;
import javafx.scene.shape.Polygon;
import javafx.scene.text.Text;
import javafx.scene.transform.Scale;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;

public final class NetworkTopologyGraph extends Pane {
    private static final double NODE_RADIUS = 25;
    private static final double COLUMN_SPACING = 155;
    private static final double ROW_SPACING = 125;

    private final Group graphContent = new Group();
    private final Scale zoom = new Scale(1, 1, 0, 0);
    private final Consumer<TopologyEndpoint> endpointSelection;
    private final Consumer<TopologyFlow> flowSelection;
    private NetworkTopologySnapshot snapshot;
    private boolean darkTheme;
    private double dragX;
    private double dragY;

    public NetworkTopologyGraph(
            Consumer<TopologyEndpoint> endpointSelection,
            Consumer<TopologyFlow> flowSelection) {
        this.endpointSelection = Objects.requireNonNull(endpointSelection, "endpointSelection");
        this.flowSelection = Objects.requireNonNull(flowSelection, "flowSelection");
        graphContent.getTransforms().add(zoom);
        getChildren().add(graphContent);
        setMinSize(900, 520);
        setPrefSize(1000, 560);
        setStyle("-fx-background-color: #F8FAFC; -fx-border-color: #E2E8F0; -fx-border-width: 1;");
        setOnMousePressed(this::beginPan);
        setOnMouseDragged(this::pan);
        setOnMouseReleased(event -> setCursor(Cursor.DEFAULT));
        setOnScroll(this::zoomWithControlScroll);
        widthProperty().addListener((observable, oldValue, newValue) -> updateZoomPivot());
        heightProperty().addListener((observable, oldValue, newValue) -> updateZoomPivot());
    }

    public void setSnapshot(NetworkTopologySnapshot snapshot) {
        this.snapshot = Objects.requireNonNull(snapshot, "snapshot");
        render();
    }

    public void setDarkTheme(boolean darkTheme) {
        this.darkTheme = darkTheme;
        setStyle(darkTheme
                ? "-fx-background-color: #111827; -fx-border-color: #334155; -fx-border-width: 1;"
                : "-fx-background-color: #F8FAFC; -fx-border-color: #E2E8F0; -fx-border-width: 1;");
        render();
    }

    public void zoomIn() {
        setZoom(Math.min(2.5, zoom.getX() * 1.2));
    }

    public void zoomOut() {
        setZoom(Math.max(0.55, zoom.getX() / 1.2));
    }

    public void resetView() {
        setZoom(1);
        graphContent.setTranslateX(0);
        graphContent.setTranslateY(0);
    }

    private void render() {
        graphContent.getChildren().clear();
        if (snapshot == null || snapshot.endpoints().isEmpty()) {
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

        List<TopologyEndpoint> endpoints = snapshot.endpoints();
        int columns = Math.min(6, Math.max(1, (int) Math.ceil(Math.sqrt(endpoints.size() * 1.5))));
        int rows = (int) Math.ceil(endpoints.size() / (double) columns);
        double graphWidth = Math.max(900, columns * COLUMN_SPACING + 80);
        double graphHeight = Math.max(520, rows * ROW_SPACING + 80);
        setMinSize(graphWidth, graphHeight);
        setPrefSize(graphWidth, graphHeight);
        zoom.setPivotX(graphWidth / 2);
        zoom.setPivotY(graphHeight / 2);

        Map<String, Point2D> positions = new HashMap<>();
        double top = Math.max(55, (graphHeight - rows * ROW_SPACING) / 2);
        for (int index = 0; index < endpoints.size(); index++) {
            TopologyEndpoint endpoint = endpoints.get(index);
            int row = index / columns;
            int rowCount = Math.min(columns, endpoints.size() - row * columns);
            double rowLeft = Math.max(55, (graphWidth - rowCount * COLUMN_SPACING) / 2);
            Point2D point = new Point2D(
                    rowLeft + (index % columns) * COLUMN_SPACING,
                    top + row * ROW_SPACING);
            positions.put(endpoint.ipAddress(), point);
        }

        Map<String, Integer> parallelCounts = new HashMap<>();
        for (TopologyFlow flow : snapshot.flows()) {
            parallelCounts.merge(pairKey(flow.sourceIp(), flow.destinationIp()), 1, Integer::sum);
        }
        Map<String, Integer> parallelIndexes = new HashMap<>();
        for (TopologyFlow flow : snapshot.flows()) {
            Point2D source = positions.get(flow.sourceIp());
            Point2D destination = positions.get(flow.destinationIp());
            if (source == null || destination == null) {
                continue;
            }
            String pair = pairKey(flow.sourceIp(), flow.destinationIp());
            int index = parallelIndexes.merge(pair, 1, Integer::sum) - 1;
            double offset = (index - (parallelCounts.get(pair) - 1) / 2.0) * 12;
            graphContent.getChildren().add(createFlowGraphic(flow, source, destination, offset));
        }
        for (TopologyEndpoint endpoint : endpoints) {
            Point2D point = positions.get(endpoint.ipAddress());
            graphContent.getChildren().add(createEndpointGraphic(endpoint, point));
        }
    }

    private Group createEndpointGraphic(TopologyEndpoint endpoint, Point2D point) {
        Color fill = endpoint.relatedAlertIds().isEmpty()
                ? Color.web("#2563EB") : Color.web("#DC2626");
        Circle circle = new Circle(point.getX(), point.getY(), NODE_RADIUS, fill);
        circle.setStroke(darkTheme ? Color.web("#E2E8F0") : Color.WHITE);
        circle.setStrokeWidth(2);
        Label label = new Label(endpoint.ipAddress());
        label.setAlignment(Pos.CENTER);
        label.setWrapText(true);
        label.setMaxWidth(145);
        label.setLayoutX(point.getX() - 72.5);
        label.setLayoutY(point.getY() + NODE_RADIUS + 6);
        label.setStyle("-fx-text-fill: " + (darkTheme ? "#F8FAFC" : "#1F2937")
                + "; -fx-font-size: 11px; -fx-font-weight: bold;");
        Group graphic = new Group(circle, label);
        graphic.setCursor(Cursor.HAND);
        Tooltip.install(graphic, new Tooltip(endpoint.ipAddress() + "\n"
                + endpoint.packetCount() + " sampled packets · "
                + endpoint.connectionCount() + " directed flows\n"
                + endpoint.relatedAlertIds().size() + " related alerts"));
        graphic.setOnMouseClicked(event -> {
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
        Color color = flow.relatedAlertIds().isEmpty() ? Color.web("#64748B") : Color.web("#DC2626");
        Group graphic = new Group();
        graphic.setCursor(Cursor.HAND);
        if (flow.sourceIp().equals(flow.destinationIp())) {
            double x = source.getX();
            double y = source.getY();
            CubicCurve loop = new CubicCurve(
                    x - 12, y - NODE_RADIUS + 2,
                    x - 70, y - 100,
                    x + 70, y - 100,
                    x + 12, y - NODE_RADIUS + 2);
            loop.setFill(Color.TRANSPARENT);
            loop.setStroke(color);
            loop.setStrokeWidth(2.2);
            graphic.getChildren().add(loop);
            addArrow(graphic, x + 12, y - NODE_RADIUS + 2, x + 25, y - NODE_RADIUS + 7, color);
        } else {
            double dx = destination.getX() - source.getX();
            double dy = destination.getY() - source.getY();
            double length = Math.max(1, Math.hypot(dx, dy));
            double px = -dy / length;
            double py = dx / length;
            double x1 = source.getX() + px * offset;
            double y1 = source.getY() + py * offset;
            double x2 = destination.getX() + px * offset;
            double y2 = destination.getY() + py * offset;
            double ux = (x2 - x1) / length;
            double uy = (y2 - y1) / length;
            double startX = x1 + ux * NODE_RADIUS;
            double startY = y1 + uy * NODE_RADIUS;
            double endX = x2 - ux * (NODE_RADIUS + 7);
            double endY = y2 - uy * (NODE_RADIUS + 7);
            Line line = new Line(startX, startY, endX, endY);
            line.setStroke(color);
            line.setStrokeWidth(2.2);
            graphic.getChildren().add(line);
            addArrow(graphic, endX, endY, endX - ux * 10, endY - uy * 10, color);
            Text label = new Text((flow.protocol().name() + " · " + flow.packetCount()).toUpperCase());
            label.setFill(darkTheme ? Color.web("#CBD5E1") : Color.web("#475569"));
            label.setStyle("-fx-font-size: 9px;");
            label.setX((startX + endX) / 2 + 4);
            label.setY((startY + endY) / 2 - 4);
            graphic.getChildren().add(label);
            line.setOnMouseClicked(event -> selectFlow(flow, event));
        }
        Tooltip.install(graphic, new Tooltip(flow.sourceIp() + port(flow.sourcePort()) + " → "
                + flow.destinationIp() + port(flow.destinationPort()) + "\n"
                + flow.protocol() + " · " + flow.packetCount() + " packets · "
                + flow.byteCount() + " bytes · " + flow.relatedAlertIds().size() + " alerts"));
        graphic.setOnMouseClicked(event -> selectFlow(flow, event));
        return graphic;
    }

    private void selectFlow(TopologyFlow flow, MouseEvent event) {
        flowSelection.accept(flow);
        event.consume();
    }

    private static void addArrow(Group parent, double tipX, double tipY, double tailX, double tailY, Color color) {
        double dx = tipX - tailX;
        double dy = tipY - tailY;
        double length = Math.max(1, Math.hypot(dx, dy));
        double px = -dy / length * 4;
        double py = dx / length * 4;
        Polygon arrow = new Polygon(
                tipX, tipY,
                tailX + px, tailY + py,
                tailX - px, tailY - py);
        arrow.setFill(color);
        parent.getChildren().add(arrow);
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
        if (!event.isPrimaryButtonDown() || event.getTarget() != this) {
            return;
        }
        graphContent.setTranslateX(event.getSceneX() - dragX);
        graphContent.setTranslateY(event.getSceneY() - dragY);
    }

    private void zoomWithControlScroll(ScrollEvent event) {
        if (!event.isControlDown()) {
            return;
        }
        setZoom(Math.max(0.55, Math.min(2.5, zoom.getX() * (event.getDeltaY() > 0 ? 1.1 : 0.9))));
        event.consume();
    }

    private void setZoom(double value) {
        zoom.setX(value);
        zoom.setY(value);
    }

    private void updateZoomPivot() {
        zoom.setPivotX(getWidth() / 2);
        zoom.setPivotY(getHeight() / 2);
    }

    private static String pairKey(String first, String second) {
        return first.compareTo(second) <= 0 ? first + "\u0000" + second : second + "\u0000" + first;
    }

    private static String port(java.util.OptionalInt value) {
        return value.isPresent() ? ":" + value.getAsInt() : "";
    }
}
