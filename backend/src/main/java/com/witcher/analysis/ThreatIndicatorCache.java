package com.witcher.analysis;

import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Local, offline cache of known-bad hosts. The MVP ships only reserved example domains;
 * real threat-feed ingestion (with provenance + freshness) is a later milestone.
 */
@Component
public class ThreatIndicatorCache {

    public static final String SOURCE = "local-indicator-cache";
    private final Set<String> blockedHosts = new HashSet<>();

    public ThreatIndicatorCache() {
        ClassPathResource res = new ClassPathResource("indicators/blocked-hosts.txt");
        if (!res.exists()) {
            return;
        }
        try (BufferedReader r = new BufferedReader(new InputStreamReader(res.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim().toLowerCase(Locale.ROOT);
                if (!line.isEmpty() && !line.startsWith("#")) {
                    blockedHosts.add(line);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException("Could not load threat indicators", e);
        }
    }

    /** Matches the host itself or any parent domain. */
    public boolean isBlocked(String host) {
        String h = host;
        while (true) {
            if (blockedHosts.contains(h)) return true;
            int dot = h.indexOf('.');
            if (dot < 0) return false;
            h = h.substring(dot + 1);
        }
    }

    public int size() {
        return blockedHosts.size();
    }
}
