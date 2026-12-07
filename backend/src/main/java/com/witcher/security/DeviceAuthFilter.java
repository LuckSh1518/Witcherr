package com.witcher.security;

import com.witcher.device.Device;
import com.witcher.device.DeviceService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Optional;

/**
 * Bearer device-token authentication for /api/v1/**, plus per-device and per-IP rate limits and
 * security headers on every response.
 */
@Component
public class DeviceAuthFilter extends OncePerRequestFilter {

    public static final String DEVICE_ATTR = "witcher.device";

    private final DeviceService devices;
    private final RateLimiter limiter;

    public DeviceAuthFilter(DeviceService devices, RateLimiter limiter) {
        this.devices = devices;
        this.limiter = limiter;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("X-Frame-Options", "DENY");
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        res.setHeader("Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");

        String path = req.getRequestURI();
        if (!path.startsWith("/api/v1/")) {
            chain.doFilter(req, res);
            return;
        }
        res.setHeader("Cache-Control", "no-store");

        if (path.startsWith("/api/v1/guidance/")) {
            chain.doFilter(req, res);
            return;
        }
        if (path.equals("/api/v1/devices") && "POST".equals(req.getMethod())) {
            if (!limiter.tryAcquire("register:" + req.getRemoteAddr(), 10, Duration.ofHours(1))) {
                error(res, 429, "Too many registrations from this network. Try again later.");
                return;
            }
            chain.doFilter(req, res);
            return;
        }

        String auth = req.getHeader("Authorization");
        String token = auth != null && auth.startsWith("Bearer ") ? auth.substring(7).trim() : null;
        Optional<Device> device = devices.authenticate(token);
        if (device.isEmpty()) {
            error(res, 401, "Missing or invalid device token.");
            return;
        }
        if (!limiter.tryAcquire("device:" + device.get().getId(), 60, Duration.ofMinutes(1))) {
            error(res, 429, "Rate limit exceeded. Slow down and retry shortly.");
            return;
        }
        req.setAttribute(DEVICE_ATTR, device.get());
        chain.doFilter(req, res);
    }

    private static void error(HttpServletResponse res, int status, String message) throws IOException {
        res.setStatus(status);
        res.setContentType("application/problem+json");
        res.getWriter().write("{\"status\":" + status + ",\"detail\":\"" + message + "\"}");
    }
}
