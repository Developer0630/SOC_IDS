package com.soc.persistence;

import com.soc.model.WatchlistEntry;

import java.util.List;
import java.util.Optional;

public interface WatchlistRepository {
    WatchlistEntry add(
            String networkCidr,
            String note,
            long createdByAccountId,
            String createdByUsername);

    List<WatchlistEntry> find(String search, int limit);

    Optional<WatchlistEntry> findById(long id);

    void remove(long id);
}
