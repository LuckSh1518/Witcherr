package com.witcher.scan;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import com.witcher.analysis.RiskEngine;
import com.witcher.analysis.Verdict;

import java.time.Instant;
import java.util.UUID;

/** Stored scan result. Holds only a redacted excerpt, never the raw submitted content. */
@Entity
@Table(name = "scans", indexes = @Index(name = "idx_scans_device_created", columnList = "device_id,created_at"))
public class ScanRecord {

    @Id
    private UUID id;

    @Column(name = "device_id", nullable = false)
    private UUID deviceId;

    @Enumerated(EnumType.STRING)
    @Column(name = "input_type", nullable = false, length = 10)
    private RiskEngine.InputType inputType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Verdict verdict;

    @Column(nullable = false)
    private int score;

    @Column(name = "redacted_excerpt", length = 400)
    private String redactedExcerpt;

    @Column(length = 1000)
    private String hosts;

    @Column(name = "signals_json", columnDefinition = "text")
    private String signalsJson;

    @Column(name = "engine_version", nullable = false, length = 20)
    private String engineVersion;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected ScanRecord() {}

    public ScanRecord(UUID id, UUID deviceId, RiskEngine.InputType inputType, Verdict verdict, int score,
                      String redactedExcerpt, String hosts, String signalsJson, String engineVersion, Instant createdAt) {
        this.id = id;
        this.deviceId = deviceId;
        this.inputType = inputType;
        this.verdict = verdict;
        this.score = score;
        this.redactedExcerpt = redactedExcerpt;
        this.hosts = hosts;
        this.signalsJson = signalsJson;
        this.engineVersion = engineVersion;
        this.createdAt = createdAt;
    }

    public UUID getId() { return id; }
    public UUID getDeviceId() { return deviceId; }
    public RiskEngine.InputType getInputType() { return inputType; }
    public Verdict getVerdict() { return verdict; }
    public int getScore() { return score; }
    public String getRedactedExcerpt() { return redactedExcerpt; }
    public String getHosts() { return hosts; }
    public String getSignalsJson() { return signalsJson; }
    public String getEngineVersion() { return engineVersion; }
    public Instant getCreatedAt() { return createdAt; }
}
