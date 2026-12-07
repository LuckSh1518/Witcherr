package com.witcher.api;

import com.witcher.analysis.RiskEngine;
import com.witcher.analysis.Verdict;
import com.witcher.audit.AuditService;
import com.witcher.device.Device;
import com.witcher.device.DeviceService;
import com.witcher.scan.ScanService;
import com.witcher.security.DeviceAuthFilter;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
@SecurityScheme(name = "deviceToken", type = SecuritySchemeType.HTTP, scheme = "bearer")
public class ApiController {

    public static final int MAX_CONTENT = 10_000;

    private final DeviceService devices;
    private final ScanService scans;
    private final AuditService audit;

    public ApiController(DeviceService devices, ScanService scans, AuditService audit) {
        this.devices = devices;
        this.scans = scans;
        this.audit = audit;
    }

    // ---- devices -------------------------------------------------------------------------

    public record RegisterRequest(
            @NotBlank @Size(max = 60) @Pattern(regexp = "[\\p{L}\\p{N} ._'-]+") String name,
            @NotBlank @Pattern(regexp = "ANDROID|WEB|IOS|WINDOWS|MACOS|LINUX") String platform) {}

    public record RegisterResponse(UUID deviceId, String deviceToken, String note) {}

    public record DeviceView(UUID deviceId, String name, String platform, Instant registeredAt, Instant lastSeenAt) {}

    @Operation(summary = "Register a device. The token is returned once; store it in platform secure storage.")
    @PostMapping("/devices")
    @ResponseStatus(HttpStatus.CREATED)
    public RegisterResponse register(@Valid @RequestBody RegisterRequest req) {
        DeviceService.Registration r = devices.register(req.name().strip(), req.platform());
        return new RegisterResponse(r.device().getId(), r.token(),
                "This token is shown only once. WITCHER stores only its hash.");
    }

    @Operation(summary = "Current device", security = @SecurityRequirement(name = "deviceToken"))
    @GetMapping("/devices/me")
    public DeviceView me(@Parameter(hidden = true) @RequestAttribute(DeviceAuthFilter.DEVICE_ATTR) Device d) {
        return new DeviceView(d.getId(), d.getName(), d.getPlatform(), d.getCreatedAt(), d.getLastSeenAt());
    }

    // ---- scans ---------------------------------------------------------------------------

    public record ScanRequest(
            @NotNull RiskEngine.InputType type,
            @NotBlank @Size(max = MAX_CONTENT) String content,
            Boolean storeHistory) {}

    @Operation(summary = "Analyse text or a URL with local deterministic rules",
            description = "Content is analysed in memory. Only a redacted excerpt is stored, and only when storeHistory is true (default).",
            security = @SecurityRequirement(name = "deviceToken"))
    @PostMapping("/scans")
    public ScanService.ScanResult scan(@Parameter(hidden = true) @RequestAttribute(DeviceAuthFilter.DEVICE_ATTR) Device d,
                                       @Valid @RequestBody ScanRequest req) {
        if (req.type() == RiskEngine.InputType.URL && req.content().strip().length() > 2048) {
            throw new IllegalArgumentException("URL is too long (max 2048 characters).");
        }
        boolean store = req.storeHistory() == null || req.storeHistory();
        return scans.scan(d.getId(), req.type(), req.content(), store);
    }

    @Operation(summary = "Recent scan history for this device", security = @SecurityRequirement(name = "deviceToken"))
    @GetMapping("/scans")
    public List<ScanService.ScanResult> history(@Parameter(hidden = true) @RequestAttribute(DeviceAuthFilter.DEVICE_ATTR) Device d,
                                                @RequestParam(defaultValue = "20") int limit) {
        return scans.history(d.getId(), Math.max(1, Math.min(limit, 100)));
    }

    @Operation(summary = "One scan", security = @SecurityRequirement(name = "deviceToken"))
    @GetMapping("/scans/{id}")
    public ResponseEntity<ScanService.ScanResult> one(@Parameter(hidden = true) @RequestAttribute(DeviceAuthFilter.DEVICE_ATTR) Device d,
                                                      @PathVariable UUID id) {
        return scans.get(d.getId(), id).map(ResponseEntity::ok).orElse(ResponseEntity.notFound().build());
    }

    @Operation(summary = "Delete all stored scan history for this device", security = @SecurityRequirement(name = "deviceToken"))
    @DeleteMapping("/scans")
    public Map<String, Integer> deleteHistory(@Parameter(hidden = true) @RequestAttribute(DeviceAuthFilter.DEVICE_ATTR) Device d) {
        return Map.of("deleted", scans.deleteHistory(d.getId()));
    }

    @Operation(summary = "Local blocklist (hosts file) of flagged domains, to apply on this device or router",
            security = @SecurityRequirement(name = "deviceToken"))
    @GetMapping(value = "/blocklist", produces = "text/plain")
    public ResponseEntity<String> blocklist(@Parameter(hidden = true) @RequestAttribute(DeviceAuthFilter.DEVICE_ATTR) Device d) {
        return ResponseEntity.ok()
                .header("Content-Disposition", "attachment; filename=\"witcher-blocklist.txt\"")
                .body(scans.blocklist(d.getId()));
    }

    // ---- command centre --------------------------------------------------------------------

    public record AuditView(String action, String detail, Instant at) {}

    public record Summary(DeviceView device, Map<Verdict, Long> verdictCounts, List<ScanService.ScanResult> recent,
                          List<AuditView> timeline, List<ModuleStatus> modules) {}

    public record ModuleStatus(String module, String status, String note) {}

    @Operation(summary = "Command-centre summary", security = @SecurityRequirement(name = "deviceToken"))
    @GetMapping("/dashboard")
    public Summary dashboard(@Parameter(hidden = true) @RequestAttribute(DeviceAuthFilter.DEVICE_ATTR) Device d) {
        List<AuditView> timeline = audit.recent(d.getId(), 15).stream()
                .map(e -> new AuditView(e.getAction(), e.getDetail(), e.getCreatedAt())).toList();
        return new Summary(me(d), scans.counts(d.getId()), scans.history(d.getId(), 10), timeline, List.of(
                new ModuleStatus("Scam & message text scanner", "Protected by enabled check", "Local rules, on request"),
                new ModuleStatus("URL structure checks", "Protected by enabled check", "Offline; links are not opened"),
                new ModuleStatus("Redirect / live reputation lookups", "Not connected", "Planned milestone"),
                new ModuleStatus("QR / screenshot OCR", "Not connected", "Planned with the Android app"),
                new ModuleStatus("AI explanation (optional, consent-based)", "Not connected", "Planned milestone"),
                new ModuleStatus("Device security posture", "Not supported", "Requires the native Android app"),
                new ModuleStatus("Email / SMS integrations", "Not connected", "User-initiated share only")));
    }
}
