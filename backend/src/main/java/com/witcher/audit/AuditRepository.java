package com.witcher.audit;

import org.springframework.data.domain.PageRequest;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AuditRepository extends JpaRepository<AuditEvent, Long> {
    List<AuditEvent> findByDeviceIdOrderByCreatedAtDesc(UUID deviceId, PageRequest page);
}
