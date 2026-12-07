package com.witcher.benchmark;

import com.witcher.analysis.Redactor;
import com.witcher.analysis.RiskEngine;
import com.witcher.analysis.TextAnalyzer;
import com.witcher.analysis.ThreatIndicatorCache;
import com.witcher.analysis.UrlAnalyzer;
import com.witcher.analysis.Verdict;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Reproducible accuracy + latency harness: {@code mvn test -Dtest=BenchmarkTest}.
 * Writes target/benchmark-report.md. A "positive" prediction is HIGH_RISK or SUSPICIOUS.
 * The dataset is small, synthetic and written alongside the rules, so these numbers are
 * optimistic and are NOT a claim about real-world detection rates.
 */
class BenchmarkTest {

    record Sample(boolean scam, RiskEngine.InputType type, String content) {}

    @Test
    void runBenchmark() throws IOException {
        List<Sample> samples = load();
        assertThat(samples).hasSizeGreaterThan(20);
        RiskEngine engine = new RiskEngine(new UrlAnalyzer(new ThreatIndicatorCache()), new TextAnalyzer(), new Redactor());

        for (int i = 0; i < 200; i++) for (Sample s : samples) engine.assess(s.type(), s.content()); // JIT warm-up

        int tp = 0, fp = 0, tn = 0, fn = 0;
        List<String> misses = new ArrayList<>();
        long[] latencies = new long[samples.size() * 50];
        int li = 0;
        for (Sample s : samples) {
            Verdict v = engine.assess(s.type(), s.content()).verdict();
            boolean predicted = v == Verdict.HIGH_RISK || v == Verdict.SUSPICIOUS;
            if (predicted && s.scam()) tp++;
            else if (predicted) { fp++; misses.add("FP " + v + ": " + s.content()); }
            else if (s.scam()) { fn++; misses.add("FN " + v + ": " + s.content()); }
            else tn++;
            for (int k = 0; k < 50; k++) {
                long t0 = System.nanoTime();
                engine.assess(s.type(), s.content());
                latencies[li++] = System.nanoTime() - t0;
            }
        }
        Arrays.sort(latencies);
        double p50 = latencies[latencies.length / 2] / 1e6;
        double p95 = latencies[(int) (latencies.length * 0.95)] / 1e6;
        double precision = tp + fp == 0 ? 0 : (double) tp / (tp + fp);
        double recall = tp + fn == 0 ? 0 : (double) tp / (tp + fn);
        double f1 = precision + recall == 0 ? 0 : 2 * precision * recall / (precision + recall);
        double fpr = fp + tn == 0 ? 0 : (double) fp / (fp + tn);
        double fnr = tp + fn == 0 ? 0 : (double) fn / (tp + fn);

        StringBuilder r = new StringBuilder();
        r.append("# WITCHER deterministic engine benchmark\n\n");
        r.append("Engine ").append(RiskEngine.ENGINE_VERSION).append(" | samples ").append(samples.size())
                .append(" | JVM ").append(System.getProperty("java.version")).append(" | ")
                .append(System.getProperty("os.name")).append("\n\n");
        r.append("> Small synthetic dataset authored alongside the rules: results are optimistic and do not represent real-world accuracy.\n\n");
        r.append("| Metric | Value |\n|---|---|\n");
        r.append(row("TP / FP / TN / FN", tp + " / " + fp + " / " + tn + " / " + fn));
        r.append(row("Precision", fmt(precision)));
        r.append(row("Recall", fmt(recall)));
        r.append(row("F1", fmt(f1)));
        r.append(row("False-positive rate", fmt(fpr)));
        r.append(row("False-negative rate", fmt(fnr)));
        r.append(row("Local rule latency p50 (ms)", String.format(Locale.ROOT, "%.3f", p50)));
        r.append(row("Local rule latency p95 (ms)", String.format(Locale.ROOT, "%.3f", p95)));
        r.append("\n## Misclassified\n\n");
        if (misses.isEmpty()) r.append("None.\n");
        misses.forEach(m -> r.append("- ").append(m).append('\n'));

        Path out = Path.of("target", "benchmark-report.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, r.toString());
        System.out.println(r);

        // Performance budget from the brief: local rule evaluation p95 < 50 ms.
        assertThat(p95).isLessThan(50.0);
    }

    private static String row(String k, String v) { return "| " + k + " | " + v + " |\n"; }
    private static String fmt(double d) { return String.format(Locale.ROOT, "%.3f", d); }

    private static List<Sample> load() throws IOException {
        List<Sample> out = new ArrayList<>();
        try (InputStream in = BenchmarkTest.class.getResourceAsStream("/benchmark/samples.tsv")) {
            String all = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            for (String line : all.split("\\R")) {
                if (line.isBlank() || line.startsWith("#")) continue;
                String[] p = line.split("\t", 3);
                out.add(new Sample(p[0].equals("SCAM"), RiskEngine.InputType.valueOf(p[1]), p[2]));
            }
        }
        return out;
    }
}
