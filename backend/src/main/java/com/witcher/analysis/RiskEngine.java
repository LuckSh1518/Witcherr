package com.witcher.analysis;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Transparent multi-signal engine. The score is a prioritisation aid, not proof of fraud.
 * No AI is involved here: this is the deterministic layer that any optional AI explanation
 * must never override.
 */
@Component
public class RiskEngine {

    public static final String ENGINE_VERSION = "0.1.0";
    private static final int MAX_URLS = 10;
    private static final Pattern URL_IN_TEXT = Pattern.compile(
            "(?i)\\b(?:https?://|www\\.)[^\\s<>\"'()]+"
                    + "|\\b(?:[a-z0-9-]+\\.)+(?:com|in|net|org|xyz|top|click|info|online|site|live|link|shop|store|app|me|co|io|tk|ml|ga|cf|gq|buzz|icu|sbs|cfd|bank|sbi)(?:/[^\\s<>\"'()]*)?\\b");

    public enum InputType { TEXT, URL }

    public record Assessment(Verdict verdict, int score, List<Signal> signals, List<String> hosts) {}

    private final UrlAnalyzer urlAnalyzer;
    private final TextAnalyzer textAnalyzer;
    private final Redactor redactor;

    public RiskEngine(UrlAnalyzer urlAnalyzer, TextAnalyzer textAnalyzer, Redactor redactor) {
        this.urlAnalyzer = urlAnalyzer;
        this.textAnalyzer = textAnalyzer;
        this.redactor = redactor;
    }

    public Assessment assess(InputType type, String content) {
        List<Signal> signals = new ArrayList<>();
        Set<String> hosts = new LinkedHashSet<>();
        if (type == InputType.URL) {
            UrlAnalyzer.UrlReport r = urlAnalyzer.analyze(content);
            if (!r.host().isEmpty()) hosts.add(r.host());
            signals.addAll(r.signals());
        } else {
            signals.addAll(textAnalyzer.analyze(content, redactor));
            for (String url : extractUrls(content)) {
                UrlAnalyzer.UrlReport r = urlAnalyzer.analyze(url);
                if (!r.host().isEmpty()) hosts.add(r.host());
                signals.addAll(r.signals());
            }
        }
        signals = dedupe(signals);
        return new Assessment(verdictFor(signals), score(signals), signals, List.copyOf(hosts));
    }

    public static List<String> extractUrls(String text) {
        List<String> urls = new ArrayList<>();
        Matcher m = URL_IN_TEXT.matcher(text);
        while (m.find() && urls.size() < MAX_URLS) {
            String u = m.group().replaceAll("[.,;:!?]+$", "");
            if (!urls.contains(u)) urls.add(u);
        }
        return urls;
    }

    static int score(List<Signal> signals) {
        return Math.min(100, signals.stream().mapToInt(Signal::weight).sum());
    }

    static Verdict verdictFor(List<Signal> signals) {
        int score = score(signals);
        boolean strong = signals.stream()
                .anyMatch(s -> s.confidence() == Signal.Confidence.HIGH && s.weight() >= 30);
        long categories = signals.stream().map(Signal::category).distinct().count();
        if (strong || score >= 60) return Verdict.HIGH_RISK;
        if (score >= 25 || (categories >= 2 && score >= 20)) return Verdict.SUSPICIOUS;
        if (score > 0) return Verdict.UNCLEAR;
        return Verdict.NO_KNOWN_WARNING;
    }

    private static List<Signal> dedupe(List<Signal> in) {
        Set<String> seen = new HashSet<>();
        List<Signal> out = new ArrayList<>();
        for (Signal s : in) {
            if (seen.add(s.code() + "|" + s.evidence())) out.add(s);
        }
        return out;
    }
}
