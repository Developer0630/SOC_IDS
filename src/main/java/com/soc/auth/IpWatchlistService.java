package com.soc.auth;

import com.soc.model.WatchlistEntry;
import com.soc.persistence.WatchlistRepository;

import java.util.List;
import java.util.Objects;

public final class IpWatchlistService {
    private final WatchlistRepository repository;

    public IpWatchlistService(WatchlistRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository");
    }

    public WatchlistEntry add(AuthSession session, String network, String note) {
        AuthenticatedUser user = Objects.requireNonNull(session, "session").currentUser();
        session.requireRole(UserRole.ADMIN, UserRole.ANALYST);
        String normalizedNote = Objects.requireNonNullElse(note, "").trim();
        if (normalizedNote.length() > 1_000) {
            throw new IllegalArgumentException("Watchlist note cannot exceed 1,000 characters.");
        }
        IpNetwork parsed = IpNetwork.parse(network);
        return repository.add(parsed.canonicalCidr(), normalizedNote, user.id(), user.username());
    }

    public List<WatchlistEntry> find(AuthSession session, String search, int limit) {
        Objects.requireNonNull(session, "session").currentUser();
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException("Watchlist query limit must be between 1 and 500.");
        }
        return repository.find(Objects.requireNonNullElse(search, "").trim(), limit);
    }

    public void remove(AuthSession session, long id) {
        Objects.requireNonNull(session, "session").requireRole(UserRole.ADMIN, UserRole.ANALYST);
        repository.remove(id);
    }
}
