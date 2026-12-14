package com.soc.ui.controller;

import com.soc.auth.UserRole;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RoleNavigationTest {
    @Test
    void adminOnlyNavigationIsDeniedToViewerAndAnalyst() {
        assertFalse(MainDashboardController.isNavigationAllowed(
                "Account Management", UserRole.VIEWER));
        assertFalse(MainDashboardController.isNavigationAllowed(
                "System Logs", UserRole.ANALYST));
        assertFalse(MainDashboardController.isNavigationAllowed(
                "Detection Rules", UserRole.VIEWER));
    }

    @Test
    void adminCanUseAdminNavigationAndOtherRolesCanReadOperationalPages() {
        assertTrue(MainDashboardController.isNavigationAllowed(
                "Account Management", UserRole.ADMIN));
        assertTrue(MainDashboardController.isNavigationAllowed(
                "System Logs", UserRole.ADMIN));
        assertTrue(MainDashboardController.isNavigationAllowed(
                "Incident Management", UserRole.VIEWER));
        assertTrue(MainDashboardController.isNavigationAllowed(
                "Reports & Analytics", UserRole.ANALYST));
        assertTrue(MainDashboardController.isNavigationAllowed(
                "Network Topology", UserRole.ADMIN));
        assertTrue(MainDashboardController.isNavigationAllowed(
                "Network Topology", UserRole.ANALYST));
        assertTrue(MainDashboardController.isNavigationAllowed(
                "Network Topology", UserRole.VIEWER));
    }
}
