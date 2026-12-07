package com.witcher.device;

import com.witcher.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

@Service
public class DeviceService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Duration TOUCH_INTERVAL = Duration.ofMinutes(1);

    private final DeviceRepository repo;
    private final AuditService audit;

    public DeviceService(DeviceRepository repo, AuditService audit) {
        this.repo = repo;
        this.audit = audit;
    }

    public record Registration(Device device, String token) {}

    @Transactional
    public Registration register(String name, String platform) {
        byte[] raw = new byte[32];
        RANDOM.nextBytes(raw);
        String token = "wd_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        Device d = repo.save(new Device(UUID.randomUUID(), name, platform, hash(token), Instant.now()));
        audit.record(d.getId(), "DEVICE_REGISTERED", platform);
        return new Registration(d, token);
    }

    @Transactional
    public Optional<Device> authenticate(String token) {
        if (token == null || !token.startsWith("wd_") || token.length() > 100) return Optional.empty();
        Optional<Device> d = repo.findByTokenHash(hash(token));
        d.ifPresent(dev -> {
            Instant now = Instant.now();
            if (dev.getLastSeenAt().plus(TOUCH_INTERVAL).isBefore(now)) dev.touch(now);
        });
        return d;
    }

    public Optional<Device> find(UUID id) {
        return repo.findById(id);
    }

    static String hash(String token) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
