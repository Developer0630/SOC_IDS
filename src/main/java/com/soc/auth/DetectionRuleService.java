package com.soc.auth;

import com.soc.detection.DetectionRuleSettings;
import com.soc.persistence.DetectionRuleSettingsRepository;

import java.util.Objects;

public final class DetectionRuleService {
    private final DetectionRuleSettingsRepository repository;
    private final AuthSession session;

    public DetectionRuleService(
            DetectionRuleSettingsRepository repository,
            AuthSession session) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.session = Objects.requireNonNull(session, "session");
    }

    public DetectionRuleSettings load() {
        session.currentUser();
        return repository.loadOrCreateRuleSettings();
    }

    public void update(DetectionRuleSettings settings) {
        session.requireRole(UserRole.ADMIN);
        repository.saveRuleSettings(Objects.requireNonNull(settings, "settings"));
    }
}
