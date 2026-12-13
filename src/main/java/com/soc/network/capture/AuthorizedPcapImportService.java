package com.soc.network.capture;

import com.soc.auth.AuthSession;
import com.soc.auth.MonitoringAccessService;
import com.soc.detection.DetectionRuleSettings;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Objects;
import java.util.UUID;
import java.util.function.BooleanSupplier;

public final class AuthorizedPcapImportService {
    private final PcapImportService importService;
    private final MonitoringAccessService accessService;

    public AuthorizedPcapImportService(PcapImportService importService, AuthSession session) {
        this.importService = Objects.requireNonNull(importService, "importService");
        this.accessService = new MonitoringAccessService(Objects.requireNonNull(session, "session"));
    }

    public ImportSummary importFile(
            Path file,
            UUID importId,
            DetectionRuleSettings settings,
            BooleanSupplier cancelled,
            PcapFileReader.ProgressListener progress) throws IOException {
        accessService.requireMonitoringAccess();
        return importService.importFile(file, importId, settings, cancelled, progress);
    }
}
