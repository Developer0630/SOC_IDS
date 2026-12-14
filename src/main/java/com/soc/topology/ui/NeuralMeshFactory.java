package com.soc.topology.ui;

import javafx.geometry.Point3D;
import javafx.scene.shape.TriangleMesh;

/**
 * Procedural TriangleMesh builders for the 3D Neural Planet, orbit rings, curved synapse tubes,
 * directional cones, and sparse deep-space backdrop. Designed to minimize draw calls.
 */
final class NeuralMeshFactory {

    private NeuralMeshFactory() {
    }

    static TriangleMesh createPlanetWireframeMesh(
            double radius,
            int latitudeRings,
            int longitudeMeridians,
            int segmentsPerCircle,
            double ribbonHalfWidth) {
        TriangleMesh mesh = new TriangleMesh();
        mesh.getTexCoords().addAll(0f, 0f);

        // Latitude rings
        for (int lat = 1; lat < latitudeRings; lat++) {
            double phi = Math.PI * lat / latitudeRings;
            double y = Math.cos(phi) * radius;
            double ringRadius = Math.sin(phi) * radius;
            for (int seg = 0; seg < segmentsPerCircle; seg++) {
                double a0 = 2.0 * Math.PI * seg / segmentsPerCircle;
                double a1 = 2.0 * Math.PI * (seg + 1) / segmentsPerCircle;
                Point3D p0 = new Point3D(Math.cos(a0) * ringRadius, y, Math.sin(a0) * ringRadius);
                Point3D p1 = new Point3D(Math.cos(a1) * ringRadius, y, Math.sin(a1) * ringRadius);
                appendSegmentRibbon(mesh, p0, p1, ribbonHalfWidth);
            }
        }

        // Longitude meridians
        for (int lon = 0; lon < longitudeMeridians; lon++) {
            double theta = 2.0 * Math.PI * lon / longitudeMeridians;
            double cosT = Math.cos(theta);
            double sinT = Math.sin(theta);
            for (int seg = 0; seg < segmentsPerCircle; seg++) {
                double phi0 = 2.0 * Math.PI * seg / segmentsPerCircle;
                double phi1 = 2.0 * Math.PI * (seg + 1) / segmentsPerCircle;
                Point3D p0 = new Point3D(
                        Math.sin(phi0) * cosT * radius,
                        Math.cos(phi0) * radius,
                        Math.sin(phi0) * sinT * radius);
                Point3D p1 = new Point3D(
                        Math.sin(phi1) * cosT * radius,
                        Math.cos(phi1) * radius,
                        Math.sin(phi1) * sinT * radius);
                appendSegmentRibbon(mesh, p0, p1, ribbonHalfWidth);
            }
        }
        return mesh;
    }

    static TriangleMesh createTorusMesh(
            double majorRadius,
            double minorRadius,
            int majorSegments,
            int minorSegments) {
        TriangleMesh mesh = new TriangleMesh();
        mesh.getTexCoords().addAll(0f, 0f);

        for (int i = 0; i < majorSegments; i++) {
            double u = 2.0 * Math.PI * i / majorSegments;
            double cosU = Math.cos(u);
            double sinU = Math.sin(u);
            for (int j = 0; j < minorSegments; j++) {
                double v = 2.0 * Math.PI * j / minorSegments;
                double cosV = Math.cos(v);
                double sinV = Math.sin(v);
                double r = majorRadius + minorRadius * cosV;
                float x = (float) (r * cosU);
                float y = (float) (minorRadius * sinV);
                float z = (float) (r * sinU);
                mesh.getPoints().addAll(x, y, z);
            }
        }

        for (int i = 0; i < majorSegments; i++) {
            int nextI = (i + 1) % majorSegments;
            for (int j = 0; j < minorSegments; j++) {
                int nextJ = (j + 1) % minorSegments;
                int p00 = i * minorSegments + j;
                int p10 = nextI * minorSegments + j;
                int p01 = i * minorSegments + nextJ;
                int p11 = nextI * minorSegments + nextJ;
                mesh.getFaces().addAll(
                        p00, 0, p10, 0, p11, 0,
                        p00, 0, p11, 0, p01, 0);
            }
        }
        return mesh;
    }

    static TriangleMesh createBezierTubeMesh(
            NeuralPlanetLayout.CubicBezier3D curve,
            double tubeRadius,
            int pathSegments,
            int radialSides) {
        TriangleMesh mesh = new TriangleMesh();
        mesh.getTexCoords().addAll(0f, 0f);

        Point3D prevTangent = curve.tangent(0).normalize();
        Point3D normal = perpendicular(prevTangent);
        Point3D binormal = prevTangent.crossProduct(normal).normalize();

        for (int step = 0; step <= pathSegments; step++) {
            double t = step / (double) pathSegments;
            Point3D center = curve.evaluate(t);
            Point3D tangent = curve.tangent(t).normalize();

            // Parallel-transport frame prevents sudden twisting along 3D curves
            Point3D rotAxis = prevTangent.crossProduct(tangent);
            double rotMag = rotAxis.magnitude();
            if (rotMag > 1e-5) {
                double dot = Math.max(-1.0, Math.min(1.0, prevTangent.dotProduct(tangent)));
                double angle = Math.acos(dot);
                normal = rotateAroundAxis(normal, rotAxis.normalize(), angle).normalize();
                binormal = tangent.crossProduct(normal).normalize();
            }
            prevTangent = tangent;

            for (int side = 0; side < radialSides; side++) {
                double theta = 2.0 * Math.PI * side / radialSides;
                Point3D radial = normal.multiply(Math.cos(theta)).add(binormal.multiply(Math.sin(theta)));
                Point3D vertex = center.add(radial.multiply(tubeRadius));
                mesh.getPoints().addAll((float) vertex.getX(), (float) vertex.getY(), (float) vertex.getZ());
            }
        }

        for (int step = 0; step < pathSegments; step++) {
            int rowA = step * radialSides;
            int rowB = (step + 1) * radialSides;
            for (int side = 0; side < radialSides; side++) {
                int nextSide = (side + 1) % radialSides;
                int a0 = rowA + side;
                int a1 = rowA + nextSide;
                int b0 = rowB + side;
                int b1 = rowB + nextSide;
                mesh.getFaces().addAll(
                        a0, 0, b0, 0, b1, 0,
                        a0, 0, b1, 0, a1, 0);
            }
        }
        return mesh;
    }

    /**
     * Cone pointing along +Y with base at y = -height/2 and tip at y = +height/2.
     */
    static TriangleMesh createConeMesh(double radius, double height, int sides) {
        TriangleMesh mesh = new TriangleMesh();
        mesh.getTexCoords().addAll(0f, 0f);

        float halfH = (float) (height * 0.5);
        // Vertex 0: tip, Vertex 1: base center
        mesh.getPoints().addAll(0f, halfH, 0f);
        mesh.getPoints().addAll(0f, -halfH, 0f);

        for (int i = 0; i < sides; i++) {
            double angle = 2.0 * Math.PI * i / sides;
            mesh.getPoints().addAll(
                    (float) (Math.cos(angle) * radius),
                    -halfH,
                    (float) (Math.sin(angle) * radius));
        }

        for (int i = 0; i < sides; i++) {
            int curr = 2 + i;
            int next = 2 + ((i + 1) % sides);
            mesh.getFaces().addAll(0, 0, next, 0, curr, 0);
            mesh.getFaces().addAll(1, 0, curr, 0, next, 0);
        }
        return mesh;
    }

    static TriangleMesh createStarfieldMesh(int count, double minRadius, double maxRadius) {
        TriangleMesh mesh = new TriangleMesh();
        mesh.getTexCoords().addAll(0f, 0f);
        double goldenAngle = Math.PI * (3.0 - Math.sqrt(5.0));

        for (int i = 0; i < count; i++) {
            double y = 1.0 - (2.0 * (i + 0.5) / count);
            double r = Math.sqrt(Math.max(0.0, 1.0 - y * y));
            double theta = goldenAngle * i * 1.37;
            double radius = minRadius + ((i * 73) % 100) / 100.0 * (maxRadius - minRadius);
            Point3D center = new Point3D(Math.cos(theta) * r, y, Math.sin(theta) * r).multiply(radius);
            double size = 1.6 + (i % 3) * 0.55;

            int base = i * 3;
            mesh.getPoints().addAll(
                    (float) (center.getX()), (float) (center.getY() + size), (float) center.getZ(),
                    (float) (center.getX() - size * 0.86), (float) (center.getY() - size * 0.5), (float) center.getZ(),
                    (float) (center.getX() + size * 0.86), (float) (center.getY() - size * 0.5), (float) center.getZ());
            mesh.getFaces().addAll(base, 0, base + 1, 0, base + 2, 0);
        }
        return mesh;
    }

    private static void appendSegmentRibbon(TriangleMesh mesh, Point3D p0, Point3D p1, double halfWidth) {
        Point3D dir = p1.subtract(p0);
        if (dir.magnitude() < 1e-5) {
            return;
        }
        Point3D radial = p0.midpoint(p1);
        Point3D outward = radial.magnitude() > 1e-4 ? radial.normalize() : new Point3D(0, 1, 0);
        Point3D side = dir.crossProduct(outward);
        if (side.magnitude() < 1e-4) {
            side = perpendicular(dir);
        }
        side = side.normalize().multiply(halfWidth);

        int base = mesh.getPoints().size() / 3;
        Point3D a = p0.add(side);
        Point3D b = p0.subtract(side);
        Point3D c = p1.add(side);
        Point3D d = p1.subtract(side);
        mesh.getPoints().addAll(
                (float) a.getX(), (float) a.getY(), (float) a.getZ(),
                (float) b.getX(), (float) b.getY(), (float) b.getZ(),
                (float) c.getX(), (float) c.getY(), (float) c.getZ(),
                (float) d.getX(), (float) d.getY(), (float) d.getZ());
        mesh.getFaces().addAll(
                base, 0, base + 1, 0, base + 2, 0,
                base + 1, 0, base + 3, 0, base + 2, 0);
    }

    private static Point3D perpendicular(Point3D v) {
        Point3D ref = Math.abs(v.getY()) < 0.85 ? new Point3D(0, 1, 0) : new Point3D(1, 0, 0);
        return v.crossProduct(ref).normalize();
    }

    private static Point3D rotateAroundAxis(Point3D v, Point3D axis, double angleRad) {
        double cos = Math.cos(angleRad);
        double sin = Math.sin(angleRad);
        return v.multiply(cos)
                .add(axis.crossProduct(v).multiply(sin))
                .add(axis.multiply(axis.dotProduct(v) * (1.0 - cos)));
    }
}
