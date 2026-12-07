package com.witcher.audit;

import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class AuditService {

    private final AuditRepository repo;

    public AuditService(AuditRepository repo) {
        this.repo = repo;
    }

    public void record(UUID deviceId, String action, String detail) {
        String d = detail == null ? null : (detail.length() > 200 ? detail.substring(0, 200) : detail);
        repo.save(new AuditEvent(deviceId, action, d, Instant.now()));
    }

    public List<AuditEvent> recent(UUID deviceId, int limit) {
        return repo.findByDeviceIdOrderByCreatedAtDesc(deviceId, PageRequest.of(0, limit));
    }
}
