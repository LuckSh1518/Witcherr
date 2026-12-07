package com.witcher.scan;

import com.witcher.analysis.Verdict;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ScanRepository extends JpaRepository<ScanRecord, UUID> {

    List<ScanRecord> findByDeviceIdOrderByCreatedAtDesc(UUID deviceId, PageRequest page);

    Optional<ScanRecord> findByIdAndDeviceId(UUID id, UUID deviceId);

    long countByDeviceIdAndVerdict(UUID deviceId, Verdict verdict);

    @Modifying
    @Query("delete from ScanRecord s where s.deviceId = :deviceId")
    int deleteAllForDevice(UUID deviceId);
}
