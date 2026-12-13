package com.soc.persistence;

import com.soc.model.AlertStatus;

import java.util.UUID;
import java.util.Optional;

public interface AlertInvestigationRepository {
    void update(UUID alertId, AlertStatus status, String note, long updatedByAccountId);

    Optional<String> findNote(UUID alertId);
}
