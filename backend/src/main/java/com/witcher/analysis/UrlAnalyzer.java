package com.witcher.analysis;

import com.witcher.analysis.Signal.Confidence;
import org.springframework.stereotype.Component;

import java.net.IDN;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Offline, deterministic URL structure checks. Never fetches the URL (no SSRF surface, no tipping
 * off the attacker). Redirect resolution via an isolated fetcher is a later milestone.
 */
@Component
public class UrlAnalyzer {

    static final String PROVENANCE = "local-rules/url@" + RiskEngine.ENGINE_VERSION;

    private static final Set<String> SHORTENERS = Set.of(
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
            "ow.ly", "tiny.cc", "s.id", "t.ly", "rebrand.ly", "bitly.com");
    private static final Set<String> RISKY_TLDS = Set.of(
            "zip", "mov", "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "buzz", "rest",
            "cam", "icu", "sbs", "cfd", "monster", "quest", "lol", "work", "support", "live");
    private static final Set<String> SECOND_LEVEL = Set.of(
            "co", "com", "gov", "org", "net", "ac", "nic", "edu", "res", "gen", "firm", "ind");
    private static final List<String> CREDENTIAL_PATH_WORDS = List.of(
            "login", "signin", "verify", "kyc", "update", "wallet", "secure", "account", "reward", "claim", "refund");

    /** Brand token -> registrable domains that legitimately use it. */
    private static final Map<String, Set<String>> BRANDS = Map.ofEntries(
            Map.entry("sbi", Set.of("onlinesbi.sbi", "sbi.co.in", "sbi.bank.in", "sbicard.com")),
            Map.entry("hdfc", Set.of("hdfcbank.com", "hdfc.com", "hdfc.bank.in")),
            Map.entry("icici", Set.of("icicibank.com", "icicidirect.com", "icici.bank.in")),
            Map.entry("axis", Set.of("axisbank.com", "axis.bank.in")),
            Map.entry("kotak", Set.of("kotak.com", "kotak.bank.in")),
            Map.entry("paytm", Set.of("paytm.com", "paytm.in")),
            Map.entry("phonepe", Set.of("phonepe.com")),
            Map.entry("gpay", Set.of("google.com")),
            Map.entry("amazon", Set.of("amazon.in", "amazon.com", "amazonaws.com", "amazon.co.uk")),
            Map.entry("flipkart", Set.of("flipkart.com")),
            Map.entry("paypal", Set.of("paypal.com", "paypal.me")),
            Map.entry("google", Set.of("google.com", "google.co.in", "googleapis.com", "googleusercontent.com")),
            Map.entry("microsoft", Set.of("microsoft.com", "microsoftonline.com", "office.com", "live.com")),
            Map.entry("apple", Set.of("apple.com", "icloud.com")),
            Map.entry("netflix", Set.of("netflix.com", "netflix.net")),
            Map.entry("whatsapp", Set.of("whatsapp.com", "whatsapp.net")),
            Map.entry("instagram", Set.of("instagram.com")),
            Map.entry("facebook", Set.of("facebook.com", "facebook.net")),
            Map.entry("irctc", Set.of("irctc.co.in")),
            Map.entry("uidai", Set.of("uidai.gov.in")),
            Map.entry("incometax", Set.of("incometax.gov.in")),
            Map.entry("indiapost", Set.of("indiapost.gov.in")));
    private static final List<String> BRAND_AFFIXES = List.of(
            "bank", "online", "kyc", "login", "secure", "verify", "support", "care", "help", "reward",
            "rewards", "update", "my", "netbanking", "official", "refund");

    private final ThreatIndicatorCache indicators;

    public UrlAnalyzer(ThreatIndicatorCache indicators) {
        this.indicators = indicators;
    }

    public record UrlReport(String host, List<Signal> signals) {}

    public UrlReport analyze(String raw) {
        List<Signal> out = new ArrayList<>();
        String s = raw == null ? "" : raw.trim();
        boolean hadScheme = s.matches("(?i)^[a-z][a-z0-9+.-]*://.*");
        if (!hadScheme) {
            s = "http://" + s;
        }
        String scheme = s.substring(0, s.indexOf("://")).toLowerCase(Locale.ROOT);
        String afterScheme = s.substring(s.indexOf("://") + 3);
        int end = indexOfAny(afterScheme, "/?#");
        String authority = end < 0 ? afterScheme : afterScheme.substring(0, end);
        String rest = end < 0 ? "" : afterScheme.substring(end);

        boolean userInfo = false;
        int at = authority.lastIndexOf('@');
        String hostPort = authority;
        if (at >= 0) {
            userInfo = true;
            hostPort = authority.substring(at + 1);
        }
        String host;
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            host = close > 0 ? hostPort.substring(0, close + 1) : hostPort;
        } else {
            int colon = hostPort.lastIndexOf(':');
            host = colon >= 0 ? hostPort.substring(0, colon) : hostPort;
        }
        host = host.toLowerCase(Locale.ROOT);
        while (host.endsWith(".")) host = host.substring(0, host.length() - 1);

        if (host.isEmpty() || host.length() > 253) {
            out.add(sig("MALFORMED_URL", "url-structure", "The link could not be parsed as a normal web address.",
                    truncate(raw), 15, Confidence.MEDIUM));
            return new UrlReport("", out);
        }

        if (!host.chars().allMatch(c -> c < 128)) {
            out.add(sig("NON_ASCII_HOST", "lookalike", "The domain uses non-Latin characters, which can imitate a familiar name.",
                    host, 25, Confidence.MEDIUM));
            try {
                host = IDN.toASCII(host, IDN.ALLOW_UNASSIGNED);
            } catch (IllegalArgumentException e) {
                out.add(sig("MALFORMED_URL", "url-structure", "The domain name is not valid.", truncate(raw), 15, Confidence.MEDIUM));
                return new UrlReport(host, out);
            }
        }

        if (indicators.isBlocked(host)) {
            out.add(new Signal("KNOWN_BAD_HOST", "threat-intel",
                    "This domain is on WITCHER's local list of known malicious hosts.",
                    host, 60, Confidence.HIGH, ThreatIndicatorCache.SOURCE));
        }
        if (userInfo) {
            out.add(sig("USERINFO_TRICK", "url-structure",
                    "The link contains '@': browsers ignore everything before it, a common trick to disguise the real site.",
                    host, 30, Confidence.HIGH));
        }
        if (host.matches("\\d{1,3}(\\.\\d{1,3}){3}") || host.startsWith("[") || host.matches("\\d+")) {
            out.add(sig("IP_ADDRESS_HOST", "url-structure",
                    "The link points to a raw IP address instead of a named website.", host, 25, Confidence.MEDIUM));
        }
        if (host.startsWith("xn--") || host.contains(".xn--")) {
            out.add(sig("PUNYCODE_HOST", "lookalike",
                    "The domain is internationalised (punycode) and may imitate another name.", host, 25, Confidence.MEDIUM));
        }
        if (hadScheme && scheme.equals("http")) {
            out.add(sig("NO_TLS", "url-structure", "The link does not use HTTPS.", host, 10, Confidence.LOW));
        }
        String registrable = registrableDomain(host);
        if (SHORTENERS.contains(registrable)) {
            out.add(sig("URL_SHORTENER", "url-structure",
                    "A link shortener hides the real destination.", host, 10, Confidence.LOW));
        }
        String tld = host.contains(".") ? host.substring(host.lastIndexOf('.') + 1) : "";
        if (RISKY_TLDS.contains(tld)) {
            out.add(sig("RISKY_TLD", "url-structure",
                    "The domain ending ." + tld + " is frequently abused in scams (not proof on its own).", host, 10, Confidence.LOW));
        }
        if (host.split("\\.").length > 4) {
            out.add(sig("DEEP_SUBDOMAIN", "url-structure",
                    "Unusually many subdomains, often used to push a fake brand name to the front.", host, 10, Confidence.LOW));
        }
        if (host.chars().filter(c -> c == '-').count() >= 3) {
            out.add(sig("MANY_HYPHENS", "url-structure", "The domain contains many hyphens.", host, 8, Confidence.LOW));
        }
        brandCheck(host, registrable, out);

        String lowerRest = rest.toLowerCase(Locale.ROOT);
        for (String word : CREDENTIAL_PATH_WORDS) {
            if (lowerRest.contains(word)) {
                out.add(sig("CREDENTIAL_PATH", "url-structure",
                        "The link path mentions '" + word + "', typical of login or payment lure pages.", host, 5, Confidence.LOW));
                break;
            }
        }
        if (s.length() > 200) {
            out.add(sig("VERY_LONG_URL", "url-structure", "The link is unusually long.", host, 5, Confidence.LOW));
        }
        return new UrlReport(host, out);
    }

    private void brandCheck(String host, String registrable, List<Signal> out) {
        String normalized = deLeet(host);
        boolean leet = !normalized.equals(host);
        for (String token : normalized.split("[.-]")) {
            for (Map.Entry<String, Set<String>> e : BRANDS.entrySet()) {
                String brand = e.getKey();
                boolean exact = token.equals(brand) || isAffixed(token, brand);
                boolean fuzzy = !exact && brand.length() >= 6 && token.startsWith(brand);
                if ((exact || fuzzy) && !isOfficial(registrable, e.getValue())) {
                    Confidence c = exact ? Confidence.HIGH : Confidence.MEDIUM;
                    String why = leet ? " (look-alike characters such as 0/1 are used)" : "";
                    out.add(sig("BRAND_LOOKALIKE", "impersonation",
                            "The domain uses the name '" + brand + "' but is not one of its known official domains" + why + ".",
                            host, exact ? 35 : 25, c));
                    return;
                }
            }
        }
    }

    private static boolean isAffixed(String token, String brand) {
        for (String a : BRAND_AFFIXES) {
            if (token.equals(brand + a) || token.equals(a + brand)) return true;
        }
        return false;
    }

    private static boolean isOfficial(String registrable, Set<String> official) {
        if (official.contains(registrable)) return true;
        // e.g. "sbi.bank.in" style registrable names with 3 labels
        for (String o : official) {
            if (registrable.endsWith("." + o)) return true;
        }
        return false;
    }

    static String registrableDomain(String host) {
        if (host.endsWith(".bank.in")) {
            String[] l = host.split("\\.");
            return l.length >= 3 ? l[l.length - 3] + ".bank.in" : host;
        }
        String[] l = host.split("\\.");
        if (l.length <= 2) return host;
        String tld = l[l.length - 1];
        String sld = l[l.length - 2];
        if (tld.length() == 2 && SECOND_LEVEL.contains(sld)) {
            return l[l.length - 3] + "." + sld + "." + tld;
        }
        return sld + "." + tld;
    }

    private static String deLeet(String s) {
        return s.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('4', 'a')
                .replace('5', 's').replace('7', 't');
    }

    private static int indexOfAny(String s, String chars) {
        for (int i = 0; i < s.length(); i++) {
            if (chars.indexOf(s.charAt(i)) >= 0) return i;
        }
        return -1;
    }

    private static String truncate(String s) {
        if (s == null) return "";
        return s.length() > 80 ? s.substring(0, 80) + "…" : s;
    }

    private static Signal sig(String code, String category, String description, String evidence, int weight, Confidence c) {
        return new Signal(code, category, description, evidence, weight, c, PROVENANCE);
    }
}
