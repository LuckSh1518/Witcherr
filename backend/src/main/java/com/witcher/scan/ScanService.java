package com.witcher.scan;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witcher.analysis.Redactor;
import com.witcher.analysis.RiskEngine;
import com.witcher.analysis.Signal;
import com.witcher.analysis.Verdict;
import com.witcher.audit.AuditService;
import com.witcher.neutralize.ContainmentAdvisor;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
public class ScanService {

    public static final List<String> LIMITATIONS = List.of(
            "Analysis uses local deterministic rules only; no AI and no network lookups were used.",
            "Links were inspected by structure only and were not opened, so redirects were not followed.",
            "A result without warnings is not proof that something is safe.");

    private final RiskEngine engine;
    private final Redactor redactor;
    private final ScanRepository repo;
    private final AuditService audit;
    private final ObjectMapper mapper;
    private final ContainmentAdvisor containment;

    public ScanService(RiskEngine engine, Redactor redactor, ScanRepository repo, AuditService audit,
                       ObjectMapper mapper, ContainmentAdvisor containment) {
        this.engine = engine;
        this.redactor = redactor;
        this.repo = repo;
        this.audit = audit;
        this.mapper = mapper;
        this.containment = containment;
    }

    public record ScanResult(UUID id, RiskEngine.InputType inputType, Verdict verdict, String label, String guidance,
                             int score, List<Signal> signals, List<String> hosts, String redactedExcerpt,
                             boolean stored, String engineVersion, long analysisMicros, Instant analyzedAt,
                             List<String> limitations, ContainmentAdvisor.ContainmentPlan containment) {}

    @Transactional
    public ScanResult scan(UUID deviceId, RiskEngine.InputType type, String content, boolean store) {
        long t0 = System.nanoTime();
        RiskEngine.Assessment a = engine.assess(type, content);
        long micros = (System.nanoTime() - t0) / 1_000;

        String excerpt = excerpt(type, content);
        Instant now = Instant.now();
        UUID id = UUID.randomUUID();
        if (store) {
            repo.save(new ScanRecord(id, deviceId, type, a.verdict(), a.score(), excerpt,
                    truncate(String.join(",", a.hosts()), 1000), toJson(a.signals()), RiskEngine.ENGINE_VERSION, now));
        }
        audit.record(deviceId, "SCAN", type + ":" + a.verdict() + (store ? "" : ":not-stored"));
        return new ScanResult(store ? id : null, type, a.verdict(), a.verdict().label(), a.verdict().guidance(),
                a.score(), a.signals(), a.hosts(), excerpt, store, RiskEngine.ENGINE_VERSION, micros, now, LIMITATIONS,
                containment.plan(a.verdict(), a.signals(), a.hosts()));
    }

    public List<ScanResult> history(UUID deviceId, int limit) {
        return repo.findByDeviceIdOrderByCreatedAtDesc(deviceId, PageRequest.of(0, limit))
                .stream().map(this::toResult).toList();
    }

    public Optional<ScanResult> get(UUID deviceId, UUID scanId) {
        return repo.findByIdAndDeviceId(scanId, deviceId).map(this::toResult);
    }

    /**
     * Hosts flagged across this device's stored High-risk / Suspicious scans, as a hosts-file.
     * This is the artifact the user applies to their own device or router to neutralise the domains.
     */
    public String blocklist(UUID deviceId) {
        var hosts = new java.util.LinkedHashSet<String>();
        for (ScanResult s : history(deviceId, 100)) {
            if ((s.verdict() == Verdict.HIGH_RISK || s.verdict() == Verdict.SUSPICIOUS) && !s.containment().blockedHosts().isEmpty()) {
                hosts.addAll(s.containment().blockedHosts());
            }
        }
        StringBuilder sb = new StringBuilder("# WITCHER local blocklist — generated ").append(Instant.now())
                .append("\n# Apply on THIS device (hosts file) or your router's DNS filter. Reversible: delete the lines.\n");
        for (String h : hosts) {
            if (h.isBlank() || h.matches(".*[\\s#].*")) continue; // never emit a malformed host line
            sb.append("0.0.0.0 ").append(h).append('\n');
        }
        return sb.toString();
    }

    public Map<Verdict, Long> counts(UUID deviceId) {
        Map<Verdict, Long> m = new EnumMap<>(Verdict.class);
        for (Verdict v : Verdict.values()) m.put(v, repo.countByDeviceIdAndVerdict(deviceId, v));
        return m;
    }

    @Transactional
    public int deleteHistory(UUID deviceId) {
        int n = repo.deleteAllForDevice(deviceId);
        audit.record(deviceId, "HISTORY_DELETED", String.valueOf(n));
        return n;
    }

    private ScanResult toResult(ScanRecord r) {
        List<String> hosts = r.getHosts() == null || r.getHosts().isEmpty() ? List.of() : List.of(r.getHosts().split(","));
        List<Signal> signals = fromJson(r.getSignalsJson());
        return new ScanResult(r.getId(), r.getInputType(), r.getVerdict(), r.getVerdict().label(), r.getVerdict().guidance(),
                r.getScore(), signals, hosts, r.getRedactedExcerpt(), true, r.getEngineVersion(),
                -1, r.getCreatedAt(), LIMITATIONS, containment.plan(r.getVerdict(), signals, hosts));
    }

    /** URLs lose their query string and fragment (often carry tokens or personal data) before redaction. */
    private String excerpt(RiskEngine.InputType type, String content) {
        String c = content.strip();
        if (type == RiskEngine.InputType.URL) {
            int cut = c.length();
            int q = c.indexOf('?');
            int h = c.indexOf('#');
            if (q >= 0) cut = Math.min(cut, q);
            if (h >= 0) cut = Math.min(cut, h);
            c = c.substring(0, cut);
        }
        return truncate(redactor.redact(c.replaceAll("\\s+", " ")), 300);
    }

    private static String truncate(String s, int max) {
        return s.length() > max ? s.substring(0, max - 1) + "…" : s;
    }

    private String toJson(List<Signal> signals) {
        try {
            return mapper.writeValueAsString(signals);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private List<Signal> fromJson(String json) {
        if (json == null) return List.of();
        try {
            return mapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return List.of();
        }
    }
}
