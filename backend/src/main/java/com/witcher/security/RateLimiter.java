package com.witcher.security;

import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory sliding-window limiter. Fine for a single instance; replace with a shared store
 * (e.g. Redis) before running more than one replica.
 */
@Component
public class RateLimiter {

    private static final int MAX_KEYS = 50_000;
    private final Map<String, Deque<Long>> windows = new ConcurrentHashMap<>();

    public boolean tryAcquire(String key, int max, Duration window) {
        long now = System.currentTimeMillis();
        long cutoff = now - window.toMillis();
        if (windows.size() > MAX_KEYS) {
            windows.entrySet().removeIf(e -> {
                synchronized (e.getValue()) {
                    Long last = e.getValue().peekLast();
                    return last == null || last < cutoff;
                }
            });
        }
        Deque<Long> q = windows.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && q.peekFirst() < cutoff) q.pollFirst();
            if (q.size() >= max) return false;
            q.addLast(now);
            return true;
        }
    }
}
